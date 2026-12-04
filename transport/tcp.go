package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sipstack/internal/clock"
	"sipstack/obs"
	"sipstack/syntax"
)

// Errors of the stream transport.
var (
	// ErrWriteQueueFull is returned by Send when the connection's write queue
	// holds WriteQueue messages already (TCP-010, LIM-001). Send never waits.
	ErrWriteQueueFull = errors.New("transport: connection write queue full")
	// ErrConnClosed is returned by Send for a connection that is gone.
	ErrConnClosed = errors.New("transport: connection closed")
	// ErrIdle is the close reason of a connection without traffic for IdleTimeout.
	ErrIdle = errors.New("transport: connection idle too long")
	// ErrStopped is returned by Send after Stop.
	ErrStopped = errors.New("transport: stopped")
)

// ConnError is the error OnConnClosed gets. It names the peer so that the
// stack can also fail client transactions that were sent to that address
// before their connection existed (TCP-009).
type ConnError struct {
	ID     ConnID
	Remote netip.AddrPort
	Err    error
}

func (e *ConnError) Error() string {
	return fmt.Sprintf("transport: connection %d to %s closed: %v", e.ID, e.Remote, e.Err)
}
func (e *ConnError) Unwrap() error { return e.Err }

// TCPConfig configures a TCP transport.
type TCPConfig struct {
	Listen netip.AddrPort // port 0 picks a free port; the zero value means no listener (client only)
	Limits syntax.Limits  // MaxMessageSize bounds head + body of one message
	// MaxConns bounds open connections, inbound and outbound; further inbound
	// connections are closed at once and outbound Sends fail. Default 10000.
	MaxConns int
	// MaxConnsPerSource bounds inbound connections from one source IP; further
	// ones from it are closed at once, other sources are unaffected (LIM-003).
	// 0 means 100; negative means no per-source limit.
	MaxConnsPerSource int
	// IdleTimeout closes a connection without traffic in either direction.
	// Default 2 minutes; negative turns it off.
	IdleTimeout time.Duration
	// MsgTimeout bounds how long the rest of a message may take once its first
	// byte has arrived (slow-sender defence). Default 30 s.
	MsgTimeout time.Duration
	// WriteQueue is the number of messages a connection may have queued;
	// WriteTimeout bounds one write. Defaults 256 and 10 s.
	WriteQueue   int
	WriteTimeout time.Duration
	// DialTimeout bounds opening an outbound connection. Default 5 s.
	DialTimeout time.Duration
	// Dial opens outbound connections (tests inject failures; TLS reuses it).
	// Default: net.Dialer.
	Dial  func(ctx context.Context, remote netip.AddrPort) (net.Conn, error)
	Clock clock.Clock
	Log   *slog.Logger
	// TLS, when set, makes this the TLS transport (Via "TLS", TLS-001): the
	// same framing, limits and connection rules over crypto/tls.
	TLS *TLSConfig
	// WS, when set, makes this the WebSocket transport (RFC 7118, F7): Via
	// "WS", or "WSS" with TLS. It accepts only; it never dials.
	WS *WSConfig
}

// TCPStats are the counters of a TCP transport.
type TCPStats struct {
	Accepted, Dialed, DialFailed atomic.Uint64
	Rejected                     atomic.Uint64 // connections refused for MaxConns
	RejectedSource               atomic.Uint64 // connections refused for MaxConnsPerSource
	Closed                       atomic.Uint64
	IdleClosed                   atomic.Uint64
	RxMessages, RxBytes          atomic.Uint64
	TxMessages, TxBytes          atomic.Uint64
	ParseErrors                  atomic.Uint64
	ErrorResponses               atomic.Uint64
	Keepalives                   atomic.Uint64 // CRLFCRLF answered with CRLF
	Pings, PingsLost             atomic.Uint64 // our Outbound keepalives, and those without an answer
	QueueFull                    atomic.Uint64 // Sends refused: write queue full
	WriteErrors                  atomic.Uint64
	Paused                       atomic.Uint64 // times a reader waited for a full shard queue (TCP-011)
	Panics                       atomic.Uint64
	// TLS only (TLS-007, TLS-015, TLS-024)
	Handshakes                           atomic.Uint64 // completed
	HandshakeRefused                     atomic.Uint64 // too many handshakes at once
	HSChain, HSName, HSNoCert, HSTimeout atomic.Uint64
	HSOther                              atomic.Uint64
	TLS12, TLS13                         atomic.Uint64 // completed handshakes by version
	Handshaking                          atomic.Int64
	Conns                                atomic.Int64 // open connections
	Readers                              atomic.Int64 // live reader goroutines (TCP-001)
}

// TryHandler is an optional interface of the Handler. A stream transport that
// finds it uses TryMessage instead of OnMessage: false means "queue full, I
// did not take the message", and the reader waits and offers it again, so a
// slow consumer slows the connection down and loses nothing (TCP-011).
type TryHandler interface {
	TryMessage(in Inbound) bool
}

// TCP is the stream transport.
type TCP struct {
	cfg   TCPConfig
	ln    net.Listener
	local netip.AddrPort
	h     Handler
	try   TryHandler
	clk   clock.Clock
	log   *slog.Logger
	Stats TCPStats

	nextID  atomic.Uint64
	stopped atomic.Bool
	srcFull atomic.Bool // set by register when the refusal was for the source limit
	wg      sync.WaitGroup

	proto  Proto  // ProtoTCP, ProtoTLS, ProtoWS or ProtoWSS
	metric string // "sip_tcp", "sip_tls", "sip_ws" or "sip_wss"

	wsMu    sync.Mutex
	wsStats WSStats

	mu    sync.Mutex
	conns map[ConnID]*tconn
	out   map[outKey]*tconn  // outbound connections by peer and, for TLS, the name checked (TCP-008, TLS-003)
	bySrc map[netip.Addr]int // inbound connections per source IP (LIM-003)
}

// NewTCP creates a TCP transport; call Start to open the listener.
func NewTCP(cfg TCPConfig) *TCP {
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 10000
	}
	if cfg.MaxConnsPerSource == 0 { // one address must not take every slot (security S5); negative = off
		cfg.MaxConnsPerSource = 100
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 2 * time.Minute
	}
	if cfg.MsgTimeout <= 0 {
		cfg.MsgTimeout = 30 * time.Second
	}
	if cfg.WriteQueue <= 0 {
		cfg.WriteQueue = 256
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 10 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	if cfg.Limits.MaxMessageSize <= 0 {
		cfg.Limits.MaxMessageSize = syntax.DefaultLimits().MaxMessageSize
	}
	t := &TCP{cfg: cfg, clk: cfg.Clock, log: cfg.Log, conns: map[ConnID]*tconn{}, out: map[outKey]*tconn{}, bySrc: map[netip.Addr]int{},
		proto: ProtoTCP, metric: "sip_tcp"}
	if cfg.TLS != nil {
		cfg.TLS.defaults()
		t.proto, t.metric = ProtoTLS, "sip_tls"
	}
	if cfg.WS != nil {
		cfg.WS.defaults()
		t.proto, t.metric = ProtoWS, "sip_ws"
		if cfg.TLS != nil {
			t.proto, t.metric = ProtoWSS, "sip_wss"
		}
	}
	if t.clk == nil {
		t.clk = clock.Real{}
	}
	if t.log == nil {
		t.log = obs.Discard()
	}
	t.log = obs.For(t.log, "transport", "-", "-", -1)
	return t
}

// outKey names an outbound connection: TLS connections to one address for
// two SIP domains are two connections, each checked for its own name.
type outKey struct {
	remote netip.AddrPort
	name   string
}

// Proto is the protocol of this transport: TCP, or TLS with Config.TLS.
func (t *TCP) Proto() Proto { return t.proto }

// LocalAddr is the listening address; valid after Start.
func (t *TCP) LocalAddr() netip.AddrPort { return t.local }

// Start opens the listener (if Listen is set) and starts accepting.
func (t *TCP) Start(ctx context.Context, h Handler) error {
	t.h = h
	t.try, _ = h.(TryHandler)
	if !t.cfg.Listen.IsValid() {
		return nil
	}
	ln, err := net.Listen("tcp", t.cfg.Listen.String())
	if err != nil {
		return err
	}
	t.ln = ln
	t.local = ln.Addr().(*net.TCPAddr).AddrPort()
	t.log.Info(strings.ToLower(t.proto.String())+" listening", "addr", t.local.String(), "max_conns", t.cfg.MaxConns)
	t.wg.Add(1)
	go t.accept()
	return nil
}

func (t *TCP) accept() {
	defer t.wg.Done()
	errs := 0
	for {
		nc, err := t.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || t.stopped.Load() {
				return
			}
			if errs < 100 {
				errs++
			}
			time.Sleep(time.Duration(errs) * time.Millisecond)
			continue
		}
		errs = 0
		if t.cfg.TLS != nil {
			if int(t.Stats.Handshaking.Load()) >= t.cfg.TLS.MaxHandshakes { // TLS-007
				t.Stats.HandshakeRefused.Add(1)
				_ = nc.Close()
				continue
			}
			nc = tls.Server(nc, t.cfg.TLS.server())
		}
		c, _, ok := t.register(nc, false, outKey{})
		if !ok {
			if t.srcFull.CompareAndSwap(true, false) {
				t.Stats.RejectedSource.Add(1)
			}
			t.Stats.Rejected.Add(1)
			_ = nc.Close()
			continue
		}
		t.Stats.Accepted.Add(1)
		t.wg.Add(2)
		go c.readLoop()
		go c.writeLoop()
	}
}

// register creates the tconn and counts it against MaxConns.
func (t *TCP) register(nc net.Conn, outbound bool, key outKey) (c *tconn, fresh, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if outbound {
		if old := t.out[key]; old != nil { // another Send was first (TCP-008)
			return old, false, true
		}
	}
	if t.stopped.Load() || len(t.conns) >= t.cfg.MaxConns {
		return nil, false, false
	}
	var src netip.Addr
	if !outbound && t.cfg.MaxConnsPerSource > 0 {
		if ra, ok := nc.RemoteAddr().(*net.TCPAddr); ok {
			src = ra.AddrPort().Addr().Unmap()
			if t.bySrc[src] >= t.cfg.MaxConnsPerSource {
				t.srcFull.Store(true)
				return nil, false, false
			}
			t.bySrc[src]++
		}
	}
	c = &tconn{t: t, src: src, id: ConnID(t.nextID.Add(1)), outbound: outbound,
		wq: make(chan []byte, t.cfg.WriteQueue), done: make(chan struct{})}
	c.touch()
	if outbound {
		c.remote, c.name = key.remote, key.name
		c.ready = make(chan struct{})
	} else {
		c.attach(nc)
	}
	t.conns[c.id] = c
	if outbound {
		t.out[key] = c
	}
	t.Stats.Conns.Add(1)
	return c, true, true
}

// tconn is one TCP connection. Its reads belong to readLoop, its writes to
// writeLoop; no other goroutine touches the socket (TCP-018).
type tconn struct {
	t        *TCP
	id       ConnID
	outbound bool
	src      netip.Addr // inbound source IP counted against MaxConnsPerSource
	mu       sync.Mutex // guards nc and local, which an outbound dial sets late
	nc       net.Conn
	remote   netip.AddrPort // fixed at creation (outbound: the dialed address)
	local    netip.AddrPort
	name     string // TLS: the domain checked (outbound) or the client's verified domain (inbound)
	wq       chan []byte
	done     chan struct{}
	once     sync.Once
	ready    chan struct{} // outbound: closed when the dial finished
	last     atomic.Int64  // unix nanos of the last traffic
	lastCRLF atomic.Int64  // unix nanos of the last CRLF between messages (a keepalive pong, OUT-004)
}

func (c *tconn) touch() { c.last.Store(time.Now().UnixNano()) }

// attach gives the connection its socket. It reports false when the
// connection was closed meanwhile; the caller then closes the socket.
func (c *tconn) attach(nc net.Conn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
		return false
	default:
	}
	c.nc = nc
	if !c.outbound {
		if ra, ok := nc.RemoteAddr().(*net.TCPAddr); ok {
			c.remote = netip.AddrPortFrom(ra.AddrPort().Addr().Unmap(), ra.AddrPort().Port())
		}
	}
	if la, ok := nc.LocalAddr().(*net.TCPAddr); ok {
		c.local = netip.AddrPortFrom(la.AddrPort().Addr().Unmap(), la.AddrPort().Port())
	}
	return true
}

func (c *tconn) addr() Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Addr{Proto: c.t.proto, Remote: c.remote, Local: c.local, Conn: c.id, Name: c.name}
}

// close ends the connection once, tells the handler and forgets it.
func (c *tconn) close(err error) {
	c.once.Do(func() {
		c.mu.Lock()
		close(c.done)
		if c.nc != nil {
			_ = c.nc.Close()
		}
		c.mu.Unlock()
		t := c.t
		t.mu.Lock()
		delete(t.conns, c.id)
		if c.src.IsValid() {
			if t.bySrc[c.src]--; t.bySrc[c.src] <= 0 {
				delete(t.bySrc, c.src)
			}
		}
		if k := (outKey{c.remote, c.name}); t.out[k] == c {
			delete(t.out, k)
		}
		t.mu.Unlock()
		t.Stats.Conns.Add(-1)
		t.Stats.Closed.Add(1)
		if errors.Is(err, ErrIdle) {
			t.Stats.IdleClosed.Add(1)
		}
		if !t.stopped.Load() && t.h != nil {
			t.h.OnConnClosed(c.id, &ConnError{ID: c.id, Remote: c.remote, Err: err})
		}
	})
}

// enqueue puts b into the write queue without waiting.
func (c *tconn) enqueue(b []byte) error {
	select {
	case <-c.done:
		return ErrConnClosed
	default:
	}
	select {
	case c.wq <- b:
		return nil
	default:
		c.t.Stats.QueueFull.Add(1)
		return ErrWriteQueueFull
	}
}

func (c *tconn) writeLoop() {
	defer c.t.wg.Done()
	if c.ready != nil {
		// outbound: the dial runs here so that Send never waits for it
		nc, err := c.t.dial(c.remote)
		if err == nil && c.t.cfg.TLS != nil {
			nc, err = c.t.clientHandshake(nc, c.name)
		}
		if err != nil {
			c.t.Stats.DialFailed.Add(1)
			c.close(err)
			return
		}
		if !c.attach(nc) { // closed while dialing (Stop)
			_ = nc.Close()
			return
		}
		c.t.Stats.Dialed.Add(1)
		close(c.ready)
		c.t.wg.Add(1)
		go c.readLoop()
	}
	for {
		select {
		case <-c.done:
			return
		case b := <-c.wq:
			if c.t.cfg.WriteTimeout > 0 {
				_ = c.nc.SetWriteDeadline(time.Now().Add(c.t.cfg.WriteTimeout))
			}
			n, err := c.nc.Write(b)
			if err != nil {
				c.t.Stats.WriteErrors.Add(1)
				c.close(err)
				return
			}
			c.touch()
			c.t.Stats.TxMessages.Add(1)
			c.t.Stats.TxBytes.Add(uint64(n))
		}
	}
}

func (t *TCP) dial(remote netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), t.cfg.DialTimeout)
	defer cancel()
	if t.cfg.Dial != nil {
		return t.cfg.Dial(ctx, remote)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", remote.String())
}

// Send writes m to the connection dst.Conn, or, without one, to the open
// outbound connection to dst.Remote, or to a new one (TCP-007, TCP-008).
// It returns when the message is queued.
func (t *TCP) Send(ctx context.Context, dst Addr, m *syntax.Message) error {
	if t.stopped.Load() {
		return ErrStopped
	}
	b := t.frame(m.Bytes())
	t.mu.Lock()
	var c *tconn
	switch {
	case dst.Conn != 0:
		c = t.conns[dst.Conn]
		if c == nil {
			t.mu.Unlock()
			return ErrConnClosed
		}
	case t.cfg.WS != nil:
		c = t.wsConnTo(dst)
		if c == nil {
			t.mu.Unlock()
			return ErrWSNoConn
		}
	default:
		c = t.out[t.keyFor(dst)]
	}
	t.mu.Unlock()
	if c == nil {
		var err error
		if c, err = t.open(t.keyFor(dst)); err != nil {
			return err
		}
	}
	return c.enqueue(b)
}

// open starts an outbound connection; two Sends racing for one peer end up on
// one connection.
func (t *TCP) open(key outKey) (*tconn, error) {
	c, fresh, ok := t.register(nil, true, key)
	if !ok {
		t.Stats.Rejected.Add(1)
		return nil, errors.New("transport: connection limit reached")
	}
	if fresh {
		t.wg.Add(1)
		go c.writeLoop()
	}
	return c, nil
}

// Stop closes the listener and every connection and waits for the goroutines.
func (t *TCP) Stop(ctx context.Context) error {
	if !t.stopped.CompareAndSwap(false, true) {
		return nil
	}
	var err error
	if t.ln != nil {
		err = t.ln.Close()
	}
	t.mu.Lock()
	cs := make([]*tconn, 0, len(t.conns))
	for _, c := range t.conns {
		cs = append(cs, c)
	}
	t.mu.Unlock()
	for _, c := range cs {
		c.close(ErrStopped)
	}
	t.wg.Wait()
	return err
}

// Collect reports the transport counters; the signature matches obs.Collector.
func (t *TCP) Collect(emit func(name, kind, help string, value float64, labels ...string)) {
	s := &t.Stats
	m := t.metric
	if t.cfg.TLS != nil && t.cfg.WS == nil { // the sip_tls_* handshake counters belong to SIP over TLS
		t.collectTLS(emit)
	}
	if t.cfg.WS != nil {
		t.collectWS(emit)
	}
	out := emit
	emit = func(name, kind, help string, value float64, labels ...string) {
		out(m+strings.TrimPrefix(name, "sip_tcp"), kind, help, value, labels...)
	}
	emit("sip_tcp_connections", "gauge", "Open TCP connections.", float64(s.Conns.Load()))
	emit("sip_tcp_accepted_total", "counter", "Inbound connections accepted.", float64(s.Accepted.Load()))
	emit("sip_tcp_dialed_total", "counter", "Outbound connections opened.", float64(s.Dialed.Load()))
	emit("sip_tcp_dial_failed_total", "counter", "Outbound connections that failed to open.", float64(s.DialFailed.Load()))
	emit("sip_tcp_rejected_total", "counter", "Connections refused for the connection limit.", float64(s.Rejected.Load()))
	emit("sip_tcp_closed_total", "counter", "Connections closed.", float64(s.Closed.Load()))
	emit("sip_tcp_idle_closed_total", "counter", "Connections closed for idleness.", float64(s.IdleClosed.Load()))
	emit("sip_tcp_rx_messages_total", "counter", "Messages received.", float64(s.RxMessages.Load()))
	emit("sip_tcp_rx_bytes_total", "counter", "Bytes of received messages.", float64(s.RxBytes.Load()))
	emit("sip_tcp_tx_messages_total", "counter", "Messages written.", float64(s.TxMessages.Load()))
	emit("sip_tcp_tx_bytes_total", "counter", "Bytes written.", float64(s.TxBytes.Load()))
	emit("sip_tcp_parse_errors_total", "counter", "Messages that did not parse.", float64(s.ParseErrors.Load()))
	emit("sip_tcp_error_responses_total", "counter", "4xx answers sent for unparsable requests.", float64(s.ErrorResponses.Load()))
	emit("sip_tcp_keepalives_total", "counter", "CRLFCRLF keep-alives answered.", float64(s.Keepalives.Load()))
	emit("sip_tcp_pings_total", "counter", "Outbound CRLF keepalives sent.", float64(s.Pings.Load()))
	emit("sip_tcp_pings_lost_total", "counter", "Outbound CRLF keepalives without an answer.", float64(s.PingsLost.Load()))
	emit("sip_tcp_write_queue_full_total", "counter", "Sends refused: write queue full.", float64(s.QueueFull.Load()))
	emit("sip_tcp_write_errors_total", "counter", "Failed socket writes.", float64(s.WriteErrors.Load()))
	emit("sip_tcp_read_paused_total", "counter", "Times a reader waited for a full shard queue.", float64(s.Paused.Load()))
	emit("sip_tcp_panics_total", "counter", "Messages whose handling panicked.", float64(s.Panics.Load()))
}

// ---- reading ----

var crlf2 = []byte("\r\n\r\n")

func (c *tconn) readLoop() {
	t := c.t
	defer t.wg.Done()
	t.Stats.Readers.Add(1)
	defer t.Stats.Readers.Add(-1)
	if tc, ok := c.nc.(*tls.Conn); ok && !c.outbound {
		if err := t.serverHandshake(c, tc); err != nil {
			c.close(err)
			return
		}
	}
	if t.cfg.WS != nil {
		c.wsLoop()
		return
	}
	br := bufio.NewReaderSize(c.nc, 4096)
	lim := t.cfg.Limits
	for {
		msg, err := c.readMessage(br, lim)
		if err != nil {
			c.close(err)
			return
		}
		if msg != nil {
			c.deliver(msg)
		}
	}
}

// readMessage returns the next message, or nil with a nil error when
// something was handled inside (a keep-alive, a 400 for a bad message that
// leaves the connection usable). A non-nil error ends the connection.
func (c *tconn) readMessage(br *bufio.Reader, lim syntax.Limits) (*syntax.Message, error) {
	t := c.t
	// Idle: wait for the first byte; CRLF before a message is skipped (TCP-005)
	// and a CRLFCRLF is a keep-alive ping (TCP-006).
	pairs, pendingCR := 0, false
	var first byte
	for {
		if err := c.idleDeadline(); err != nil {
			return nil, err
		}
		b, err := br.ReadByte()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if c.idleExpired() {
					return nil, ErrIdle
				}
				continue
			}
			return nil, err
		}
		c.touch()
		switch {
		case b == '\r' && !pendingCR:
			pendingCR = true
			continue
		case b == '\n' && pendingCR:
			pendingCR = false
			c.lastCRLF.Store(time.Now().UnixNano())
			pairs++
			if pairs == 2 {
				pairs = 0
				t.Stats.Keepalives.Add(1)
				_ = c.enqueue([]byte("\r\n"))
			}
			continue
		}
		first = b
		break
	}
	// A message has started: the rest must arrive in MsgTimeout.
	_ = c.nc.SetReadDeadline(time.Now().Add(t.cfg.MsgTimeout))
	head := make([]byte, 0, 1024)
	if pendingCR {
		head = append(head, '\r')
	}
	head = append(head, first)
	for !bytes.HasSuffix(head, crlf2) {
		if len(head) >= lim.MaxMessageSize {
			return nil, c.reject(nil, 513)
		}
		b, err := br.ReadByte()
		if err != nil {
			return nil, err
		}
		head = append(head, b)
	}
	clen, err := contentLength(head)
	partial, _ := syntax.ParseMessage(head, lim) // for the 400, if there is a Via
	switch {
	case err != nil: // missing, malformed or conflicting Content-Length (TCP-004)
		return nil, c.reject(partial, 400)
	case len(head)+clen > lim.MaxMessageSize:
		return nil, c.reject(partial, 513)
	}
	full := head
	if clen > 0 {
		// Grow with the bytes that really arrive: a claimed length with no data
		// behind it must not pin its whole size per connection (security S5).
		full = head
		for left := clen; left > 0; {
			n := left
			if n > 8192 {
				n = 8192
			}
			off := len(full)
			full = append(full, make([]byte, n)...)
			if _, err := io.ReadFull(br, full[off:]); err != nil {
				return nil, err
			}
			left -= n
		}
	}
	t.Stats.RxMessages.Add(1)
	t.Stats.RxBytes.Add(uint64(len(full)))
	msg, perr := syntax.ParseMessage(full, lim)
	if perr != nil {
		t.Stats.ParseErrors.Add(1)
		act := syntax.Dispose(perr, msg, syntax.Stream)
		if act.Respond != 0 && msg != nil && msg.IsRequest {
			c.respond(msg, act.Respond)
		}
		if act.Close {
			return nil, c.flushAndClose(perr)
		}
		return nil, nil
	}
	return msg, nil
}

func (c *tconn) idleDeadline() error {
	if d := c.t.cfg.IdleTimeout; d > 0 {
		// wake at most every d/4 to see traffic on the write side too
		w := d / 4
		if w < time.Millisecond {
			w = time.Millisecond
		}
		return c.nc.SetReadDeadline(time.Now().Add(w))
	}
	return c.nc.SetReadDeadline(time.Time{})
}

func (c *tconn) idleExpired() bool {
	d := c.t.cfg.IdleTimeout
	return d > 0 && time.Since(time.Unix(0, c.last.Load())) >= d
}

// reject answers a bad stream message with 400 or 513 and closes (TCP-004).
func (c *tconn) reject(partial *syntax.Message, code int) error {
	c.t.Stats.ParseErrors.Add(1)
	if partial != nil && partial.IsRequest && partial.Method != "ACK" {
		c.respond(partial, code)
	}
	return c.flushAndClose(errors.New("transport: unusable message framing"))
}

func (c *tconn) respond(req *syntax.Message, code int) {
	resp := syntax.NewResponse(req, code, "")
	resp.EnsureToTag(RandomTag())
	if c.enqueue(c.t.frame(resp.Bytes())) == nil {
		c.t.Stats.ErrorResponses.Add(1)
	}
}

// flushAndClose gives the write loop a moment to put the queued answer on the
// wire, then returns err for the caller to close with.
func (c *tconn) flushAndClose(err error) error {
	deadline := time.Now().Add(250 * time.Millisecond)
	for len(c.wq) > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(2 * time.Millisecond) // the write that left the queue may still be in progress
	return err
}

// contentLength finds the Content-Length (or "l") of a header block. A stream
// message needs it (RFC 3261 §18.3); several values must agree.
func contentLength(head []byte) (int, error) {
	n, found := 0, false
	lines := strings.Split(string(head), "\r\n")
	for _, ln := range lines[1:] { // line 0 is the start line
		if ln == "" {
			break
		}
		if ln[0] == ' ' || ln[0] == '\t' {
			continue
		}
		i := strings.IndexByte(ln, ':')
		if i < 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(ln[:i]))
		if name != "content-length" && name != "l" {
			continue
		}
		v, err := strconv.Atoi(strings.TrimSpace(ln[i+1:]))
		if err != nil || v < 0 || (found && v != n) {
			return 0, errors.New("bad Content-Length")
		}
		n, found = v, true
	}
	if !found {
		return 0, errors.New("no Content-Length")
	}
	return n, nil
}

func (c *tconn) deliver(msg *syntax.Message) {
	t := c.t
	defer func() {
		if v := recover(); v != nil {
			n := t.Stats.Panics.Add(1)
			t.log.Error("tcp message handling panicked", "src", c.remote.String(), "value", clip(fmt.Sprint(v), 200), "count", n)
		}
	}()
	if msg.IsRequest {
		markVia(msg, c.remote)
	}
	in := Inbound{Msg: msg, Src: c.addr(), At: t.clk.Now()}
	if t.try == nil {
		t.h.OnMessage(in)
		return
	}
	for paused := false; !t.try.TryMessage(in); {
		if !paused {
			paused = true
			t.Stats.Paused.Add(1)
		}
		select {
		case <-c.done:
			return
		case <-time.After(2 * time.Millisecond):
		}
	}
}
