package transport

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/obs"
	"sipstack/syntax"
)

type chanHandler struct{ ch chan Inbound }

func (h *chanHandler) OnMessage(in Inbound)       { h.ch <- in }
func (h *chanHandler) OnConnClosed(ConnID, error) {}

func startUDP(t *testing.T, cfg UDPConfig) (*UDP, *chanHandler) {
	t.Helper()
	if !cfg.Listen.IsValid() {
		cfg.Listen = netip.MustParseAddrPort("127.0.0.1:0")
	}
	u := NewUDP(cfg)
	h := &chanHandler{ch: make(chan Inbound, 16)}
	if err := u.Start(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Stop(context.Background()) })
	return u, h
}

func client(t *testing.T, to netip.AddrPort) *net.UDPConn {
	t.Helper()
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(to))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func sipText(via, extra string) string {
	return strings.ReplaceAll("OPTIONS sip:bob@biloxi.com SIP/2.0\n"+via+"\n"+extra+"To: <sip:bob@biloxi.com>\nFrom: <sip:alice@atlanta.com>;tag=1\nCall-ID: c1\nCSeq: 1 OPTIONS\n\n", "\n", "\r\n")
}

const goodVia = "Via: SIP/2.0/UDP client.example.com:5060;branch=z9hG4bK1;rport"

// req: TPT-001, TPT-007, TPT-024, TPT-025
func TestUDP_ReceivesAndAnnotates(t *testing.T) {
	u, h := startUDP(t, UDPConfig{})
	c := client(t, u.LocalAddr())
	if _, err := c.Write([]byte(sipText(goodVia, "Max-Forwards: 70\n"))); err != nil {
		t.Fatal(err)
	}
	select {
	case in := <-h.ch:
		if in.Src.Remote != c.LocalAddr().(*net.UDPAddr).AddrPort() || in.Src.Proto != ProtoUDP || in.At.IsZero() {
			t.Fatalf("src %+v", in.Src)
		}
		v, _ := in.Msg.Via()
		if v[0].Received() != "127.0.0.1" {
			t.Errorf("received=%q", v[0].Received())
		}
		if present, port := v[0].Rport(); !present || port != int(in.Src.Remote.Port()) {
			t.Errorf("rport %v %d", present, port)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no message")
	}
	if u.Stats.RxPackets.Load() != 1 {
		t.Fatalf("rx %d", u.Stats.RxPackets.Load())
	}
}

// req: TPT-002
func TestUDP_PortInUse(t *testing.T) {
	u, _ := startUDP(t, UDPConfig{})
	u2 := NewUDP(UDPConfig{Listen: u.LocalAddr()})
	if err := u2.Start(context.Background(), &chanHandler{ch: make(chan Inbound, 1)}); err == nil {
		u2.Stop(context.Background())
		t.Fatal("second Start on the same port succeeded")
	}
}

// req: TPT-006
func TestUDP_OversizeDropped(t *testing.T) {
	u, h := startUDP(t, UDPConfig{Limits: syntax.Limits{MaxMessageSize: 1000}})
	c := client(t, u.LocalAddr())
	big := sipText(goodVia, "Max-Forwards: 70\nX: "+strings.Repeat("a", 1500)+"\n")
	c.Write([]byte(big))
	c.Write([]byte(sipText(goodVia, "Max-Forwards: 70\n"))) // small one proves the reader still runs
	select {
	case in := <-h.ch:
		if in.Msg == nil {
			t.Fatal("nil message")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no message after the oversize one")
	}
	if u.Stats.TooLarge.Load() != 1 {
		t.Fatalf("TooLarge %d", u.Stats.TooLarge.Load())
	}
	select {
	case <-h.ch:
		t.Fatal("oversize datagram reached the handler")
	case <-time.After(100 * time.Millisecond):
	}
}

// req: TPT-008, SYN-030
func TestUDP_ParseErrorPolicy(t *testing.T) {
	u, h := startUDP(t, UDPConfig{})
	c := client(t, u.LocalAddr())
	// header-level error with a readable Via: 400 comes back
	c.Write([]byte(strings.Replace(sipText(goodVia, ""), "CSeq: 1 OPTIONS", "CSeq: 1 INVITE", 1))) // CSeq method mismatch
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no 400: %v", err)
	}
	resp, perr := syntax.ParseMessage(buf[:n], syntax.Limits{})
	if perr != nil || resp.IsRequest || resp.StatusCode != 400 {
		t.Fatalf("response %v %v", resp, perr)
	}
	// structural error: dropped silently
	c.Write([]byte("this is not SIP at all\r\n\r\n"))
	c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, err := c.Read(buf); err == nil {
		t.Fatalf("answered garbage with %q", buf[:n])
	}
	select {
	case <-h.ch:
		t.Fatal("bad message reached the handler")
	default:
	}
	if u.Stats.ParseErrors.Load() != 2 || u.Stats.ErrorResponses.Load() != 1 {
		t.Fatalf("parse errors %d, error responses %d", u.Stats.ParseErrors.Load(), u.Stats.ErrorResponses.Load())
	}
}

// req: TPT-009
func TestUDP_EmptyAndBlank(t *testing.T) {
	u, h := startUDP(t, UDPConfig{})
	c := client(t, u.LocalAddr())
	c.Write([]byte{})
	c.Write([]byte("\r\n\r\n   \r\n"))
	c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	buf := make([]byte, 100)
	if _, err := c.Read(buf); err == nil {
		t.Fatal("answered a blank datagram")
	}
	select {
	case <-h.ch:
		t.Fatal("blank datagram reached the handler")
	default:
	}
	_ = u
}

// req: TPT-020
func TestUDP_Send(t *testing.T) {
	u, _ := startUDP(t, UDPConfig{})
	peer, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	m, _ := syntax.ParseMessage([]byte(sipText(goodVia, "Max-Forwards: 70\n")), syntax.Limits{})
	if err := u.Send(context.Background(), Addr{Proto: ProtoUDP, Remote: peer.LocalAddr().(*net.UDPAddr).AddrPort()}, m); err != nil {
		t.Fatal(err)
	}
	peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, err := peer.Read(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "OPTIONS sip:bob@biloxi.com SIP/2.0\r\n") {
		t.Fatalf("%v %q", err, buf[:n])
	}
}

type panicHandler struct {
	n  int
	ch chan Inbound
}

func (h *panicHandler) OnMessage(in Inbound) {
	h.n++
	if h.n == 1 {
		panic("handler bug")
	}
	h.ch <- in
}
func (h *panicHandler) OnConnClosed(ConnID, error) {}

// req: OPS-005
func TestUDP_ReaderSurvivesPanic(t *testing.T) {
	u := NewUDP(UDPConfig{Listen: netip.MustParseAddrPort("127.0.0.1:0")})
	h := &panicHandler{ch: make(chan Inbound, 4)}
	if err := u.Start(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	defer u.Stop(context.Background())
	c := client(t, u.LocalAddr())
	c.Write([]byte(sipText(goodVia, "Max-Forwards: 70\n"))) // the handler panics on this one
	c.Write([]byte(sipText(goodVia, "Max-Forwards: 70\n")))
	select {
	case <-h.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("reader died after a panic")
	}
	if u.Stats.Panics.Load() != 1 {
		t.Fatalf("panics %d", u.Stats.Panics.Load())
	}
}

// req: OPS-006
func TestUDP_RecvBuffer(t *testing.T) {
	u, _ := startUDP(t, UDPConfig{RecvBuffer: 1 << 20})
	if runtime.GOOS != "linux" {
		t.Skip("granted buffer size is read on Linux only")
	}
	if got := u.RecvBufferGranted(); got <= 0 {
		t.Fatalf("granted %d", got)
	}
}

// req: OPS-010
// Inbound.At comes from the injected clock (design review R-13).
func TestUDP_AtUsesInjectedClock(t *testing.T) {
	fake := clock.NewFake(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC))
	u, h := startUDP(t, UDPConfig{Clock: fake})
	c := client(t, u.LocalAddr())
	c.Write([]byte(sipText(goodVia, "Max-Forwards: 70\n")))
	select {
	case in := <-h.ch:
		if !in.At.Equal(fake.Now()) {
			t.Fatalf("At %v, want %v", in.At, fake.Now())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no message")
	}
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// req: LOG-006, LOG-010
// Transport events carry the four fields and never the text of the message.
func TestUDP_EventsAreLoggedWithoutContent(t *testing.T) {
	var buf lockedBuf
	log := obs.NewLogger(&buf, slog.LevelInfo)
	u, _ := startUDP(t, UDPConfig{Log: log, Limits: syntax.Limits{MaxMessageSize: 1000}})
	c := client(t, u.LocalAddr())
	c.Write([]byte(strings.Replace(sipText(goodVia, "Max-Forwards: 70\n"), "CSeq: 1 OPTIONS", "CSeq: 1 INVITE", 1))) // header error, text has "alice"
	c.Write([]byte("X: " + strings.Repeat("a", 1500)))                                                               // too large
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !(strings.Contains(buf.String(), "did not parse") && strings.Contains(buf.String(), "size limit")) {
		time.Sleep(10 * time.Millisecond)
	}
	out := buf.String()
	for _, want := range []string{"udp listening", "did not parse", "size limit"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
		for _, f := range []string{`"call_id"`, `"branch"`, `"shard"`, `"module":"transport"`} {
			if !strings.Contains(ln, f) {
				t.Fatalf("line without %s: %s", f, ln)
			}
		}
	}
	if strings.Contains(out, "alice") || strings.Contains(out, "biloxi") {
		t.Fatalf("message content in the log:\n%s", out)
	}
}

// req: UAS-013, SYN-030
// An unknown Request-URI scheme is answered with 416 from the transport (the
// parser reports it as a header-level error), the request never reaches the
// handler, and a known scheme (sips) still passes.
func TestUDP_UnknownSchemeAnswers416(t *testing.T) {
	u, h := startUDP(t, UDPConfig{})
	c := client(t, u.LocalAddr())
	bad := strings.Replace(sipText(goodVia, ""), "OPTIONS sip:bob@biloxi.com", "OPTIONS http://biloxi.com/x", 1)
	c.Write([]byte(bad))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no 416: %v", err)
	}
	resp, perr := syntax.ParseMessage(buf[:n], syntax.Limits{})
	if perr != nil || resp.IsRequest || resp.StatusCode != 416 {
		t.Fatalf("response %v %v", resp, perr)
	}
	if to, err := resp.To(); err != nil || to.Tag() == "" {
		t.Fatalf("416 has no To tag: %v", err)
	}
	select {
	case <-h.ch:
		t.Fatal("request with unknown scheme reached the handler")
	default:
	}
	// the reader counts the answer after sendTo returns, so the client can read
	// the 416 before the counter moves: wait for it
	waitFor(t, "error response counted", func() bool { return u.Stats.ErrorResponses.Load() == 1 })
	ok := strings.Replace(sipText(goodVia, ""), "OPTIONS sip:bob@biloxi.com", "OPTIONS sips:bob@biloxi.com", 1)
	c.Write([]byte(ok))
	select {
	case in := <-h.ch:
		if in.Msg.Method != "OPTIONS" {
			t.Fatalf("method %v", in.Msg.Method)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sips request not delivered")
	}
}
