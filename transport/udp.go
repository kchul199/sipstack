package transport

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sipstack/internal/clock"
	"sipstack/obs"
	"sipstack/stun"
	"sipstack/syntax"
)

// UDPConfig configures a UDP transport.
type UDPConfig struct {
	Listen  netip.AddrPort // port 0 picks a free port
	Readers int            // reader goroutines, default 1
	Limits  syntax.Limits  // parser limits; MaxMessageSize also bounds datagrams
	// RecvBuffer and SendBuffer are the socket buffer sizes in bytes; default
	// 4 MiB each. The kernel may cap them (net.core.rmem_max); the size
	// granted is in UDP.RecvBufferGranted. A small receive buffer is the
	// usual place where a burst is lost without any trace in the stack.
	RecvBuffer, SendBuffer int
	// Clock stamps Inbound.At (default: the real clock). Give the stack's clock
	// here so a test with a fake clock sees one time (design review R-13).
	Clock clock.Clock
	// Log receives transport events: start, parse errors, oversize datagrams,
	// read errors, panics. Never message content. Default: no output.
	Log *slog.Logger
}

// UDPStats are the counters of a UDP transport (design chapter 5, metrics).
type UDPStats struct {
	RxPackets, RxBytes, TxPackets, TxBytes atomic.Uint64
	TooLarge                               atomic.Uint64 // datagram over the size limit, dropped (TPT-006)
	ParseErrors                            atomic.Uint64
	ErrorResponses                         atomic.Uint64 // 4xx/5xx sent for unparsable requests (TPT-008)
	Dropped                                atomic.Uint64 // datagrams not handed to the handler: too large or unparsable
	Panics                                 atomic.Uint64 // a datagram whose handling panicked; the reader went on
	TxErrors                               atomic.Uint64 // writes that failed (every sender, quality review P0-5)
	ReadErrors                             atomic.Uint64 // socket read errors other than close
	Pings, PingsLost                       atomic.Uint64 // Outbound STUN keepalives, and those without an answer
}

// UDP is the datagram transport.
type UDP struct {
	cfg   UDPConfig
	conn  *net.UDPConn
	local netip.AddrPort
	wg    sync.WaitGroup
	Stats UDPStats
	clk   clock.Clock
	log   *slog.Logger // module "transport"; never nil
	pings stunPings    // Outbound keepalives in flight (keepalive.go)
}

// NewUDP creates a UDP transport; call Start to open the socket.
func NewUDP(cfg UDPConfig) *UDP {
	if cfg.Readers <= 0 {
		cfg.Readers = 1
	}
	u := &UDP{cfg: cfg, clk: cfg.Clock, log: cfg.Log}
	if u.clk == nil {
		u.clk = clock.Real{}
	}
	if u.log == nil {
		u.log = obs.Discard()
	}
	u.log = obs.For(u.log, "transport", "-", "-", -1)
	return u
}

// RecvBufferGranted is the receive buffer size the kernel reports for the
// socket (on Linux twice the requested size, as the kernel counts it), or 0
// when it cannot be read. Compare it with net.core.rmem_max when bursts get lost.
func (u *UDP) RecvBufferGranted() int { return recvBuffer(u.conn) }

// LocalAddr is the bound address; valid after Start.
func (u *UDP) LocalAddr() netip.AddrPort { return u.local }

// Start opens the socket and starts the readers.
func (u *UDP) Start(ctx context.Context, h Handler) error {
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(u.cfg.Listen))
	if err != nil {
		return err
	}
	u.conn = c
	u.local = c.LocalAddr().(*net.UDPAddr).AddrPort()
	rb, sb := u.cfg.RecvBuffer, u.cfg.SendBuffer
	if rb <= 0 {
		rb = 4 << 20
	}
	if sb <= 0 {
		sb = 4 << 20
	}
	_ = c.SetReadBuffer(rb) // the kernel may grant less; RecvBufferGranted says how much
	_ = c.SetWriteBuffer(sb)
	u.log.Info("udp listening", "addr", u.local.String(), "readers", u.cfg.Readers,
		"recv_buffer", u.RecvBufferGranted(), "recv_buffer_asked", rb)
	lim := u.cfg.Limits
	if lim.MaxMessageSize <= 0 {
		lim.MaxMessageSize = syntax.DefaultLimits().MaxMessageSize
	}
	for i := 0; i < u.cfg.Readers; i++ {
		u.wg.Add(1)
		go u.read(h, lim)
	}
	return nil
}

func (u *UDP) read(h Handler, lim syntax.Limits) {
	defer u.wg.Done()
	buf := make([]byte, lim.MaxMessageSize+1) // one extra byte detects oversize
	errs := 0
	for {
		n, src, err := u.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if n := u.Stats.ReadErrors.Add(1); obs.Every(n) {
				u.log.Error("udp read error", "err", err.Error(), "count", n)
			}
			// back off a little more on each consecutive error, so a socket in a
			// permanent error state does not spin a core
			if errs < 100 {
				errs++
			}
			time.Sleep(time.Duration(errs) * time.Millisecond)
			continue
		}
		errs = 0
		u.packet(h, lim, buf, n, src)
	}
}

// packet handles one datagram. A panic in parsing or in the handler is
// caught here: it costs this datagram, not the reader (security review S-03).
func (u *UDP) packet(h Handler, lim syntax.Limits, buf []byte, n int, src netip.AddrPort) {
	defer func() {
		if v := recover(); v != nil {
			n := u.Stats.Panics.Add(1)
			u.Stats.Dropped.Add(1)
			u.log.Error("udp datagram handling panicked", "src", src.String(), "value", clip(fmt.Sprint(v), 200), "count", n)
		}
	}()
	u.Stats.RxPackets.Add(1)
	u.Stats.RxBytes.Add(uint64(n))
	if n > lim.MaxMessageSize {
		if k := u.Stats.TooLarge.Add(1); obs.Every(k) {
			u.log.Warn("udp datagram over the size limit dropped", "src", src.String(), "limit", lim.MaxMessageSize, "count", k)
		}
		u.Stats.Dropped.Add(1)
		return
	}
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	if stun.IsSTUN(buf[:n]) { // a keepalive answer on the SIP socket (RFC 5626 §8, OUT-005)
		u.stunIn(buf[:n])
		return
	}
	msg, perr := syntax.ParseMessage(buf[:n], lim) // copies its input
	if perr != nil {
		if k := u.Stats.ParseErrors.Add(1); obs.Every(k) {
			u.log.Warn("udp message did not parse", "src", src.String(), "code", parseCode(perr), "count", k)
		}
		u.Stats.Dropped.Add(1)
		act := syntax.Dispose(perr, msg, syntax.Datagram)
		if act.Respond != 0 && msg != nil {
			resp := syntax.NewResponse(msg, act.Respond, "")
			resp.EnsureToTag(RandomTag())
			dst := src
			if msg.IsRequest {
				markVia(msg, src)
				if vs, err := msg.Via(); err == nil && len(vs) > 0 {
					if ap, err := ResponseDest(vs[0]); err == nil {
						dst = ap
					}
				}
			}
			if u.sendTo(dst, resp) == nil {
				u.Stats.ErrorResponses.Add(1)
			}
		}
		return
	}
	if msg.IsRequest {
		markVia(msg, src)
	}
	h.OnMessage(Inbound{Msg: msg, Src: Addr{Proto: ProtoUDP, Remote: src, Local: u.local}, At: u.clk.Now()})
}

// Collect reports the transport counters; the signature matches obs.Collector.
func (u *UDP) Collect(emit func(name, kind, help string, value float64, labels ...string)) {
	s := &u.Stats
	emit("sip_udp_rx_packets_total", "counter", "UDP datagrams received.", float64(s.RxPackets.Load()))
	emit("sip_udp_rx_bytes_total", "counter", "UDP bytes received.", float64(s.RxBytes.Load()))
	emit("sip_udp_tx_packets_total", "counter", "UDP datagrams sent.", float64(s.TxPackets.Load()))
	emit("sip_udp_tx_errors_total", "counter", "UDP writes that failed.", float64(s.TxErrors.Load()))
	emit("sip_udp_tx_bytes_total", "counter", "UDP bytes sent.", float64(s.TxBytes.Load()))
	emit("sip_udp_too_large_total", "counter", "Datagrams over the size limit.", float64(s.TooLarge.Load()))
	emit("sip_udp_parse_errors_total", "counter", "Datagrams that did not parse.", float64(s.ParseErrors.Load()))
	emit("sip_udp_error_responses_total", "counter", "4xx answers sent for unparsable requests.", float64(s.ErrorResponses.Load()))
	emit("sip_udp_dropped_total", "counter", "Datagrams not handed to the stack.", float64(s.Dropped.Load()))
	emit("sip_udp_panics_total", "counter", "Datagrams whose handling panicked.", float64(s.Panics.Load()))
	emit("sip_udp_read_errors_total", "counter", "Socket read errors.", float64(s.ReadErrors.Load()))
	emit("sip_udp_pings_total", "counter", "Outbound STUN keepalives sent.", float64(s.Pings.Load()))
	emit("sip_udp_pings_lost_total", "counter", "Outbound STUN keepalives without an answer.", float64(s.PingsLost.Load()))
	emit("sip_udp_recv_buffer_bytes", "gauge", "Granted receive buffer size (0 = unknown).", float64(u.RecvBufferGranted()))
}

// markVia makes the top Via of a received request say where the packet really
// came from (RFC 3261 §18.2.1, RFC 3581 §4). Whatever "received" the sender
// wrote is dropped first, and an "rport" is always set to the real source port,
// so the response destination derived from this Via cannot be steered to a
// third party. "received" is added only when the sent-by host differs from the
// source address.
func markVia(m *syntax.Message, src netip.AddrPort) {
	vias, err := m.Via()
	if err != nil || len(vias) == 0 {
		return
	}
	top := vias[0]
	ps := dropParam(top.Params, "received")
	if ip := src.Addr().String(); !strings.EqualFold(top.Host, ip) {
		ps = setParam(ps, "received", ip)
	}
	if present, _ := top.Rport(); present {
		ps = setParam(ps, "rport", itoa(int(src.Port())))
	}
	top.Params = ps
	m.ReplaceTopVia(top)
}

func dropParam(ps []syntax.Param, name string) []syntax.Param {
	out := make([]syntax.Param, 0, len(ps))
	for _, p := range ps {
		if !strings.EqualFold(p.Name, name) {
			out = append(out, p)
		}
	}
	return out
}

func setParam(ps []syntax.Param, name, value string) []syntax.Param {
	out := append([]syntax.Param(nil), ps...)
	for i := range out {
		if strings.EqualFold(out[i].Name, name) {
			out[i].Value, out[i].HasValue = value, true
			return out
		}
	}
	return append(out, syntax.Param{Name: name, Value: value, HasValue: true})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func (u *UDP) sendTo(dst netip.AddrPort, m *syntax.Message) error {
	b := m.Bytes()
	n, err := u.conn.WriteToUDPAddrPort(b, dst)
	if err == nil {
		u.Stats.TxPackets.Add(1)
		u.Stats.TxBytes.Add(uint64(n))
	} else {
		u.Stats.TxErrors.Add(1)
	}
	return err
}

// Send writes m to dst.Remote.
func (u *UDP) Send(ctx context.Context, dst Addr, m *syntax.Message) error {
	if u.conn == nil {
		return errors.New("transport: UDP not started")
	}
	return u.sendTo(dst.Remote, m)
}

// Stop closes the socket and waits for the readers.
func (u *UDP) Stop(ctx context.Context) error {
	if u.conn == nil {
		return nil
	}
	err := u.conn.Close()
	u.wg.Wait()
	return err
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// parseCode names the error class without the text of the message.
func parseCode(err error) string {
	var pe *syntax.ParseError
	if errors.As(err, &pe) {
		return fmt.Sprint(pe.Code)
	}
	return "unknown"
}
