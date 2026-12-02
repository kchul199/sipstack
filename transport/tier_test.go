package transport

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/syntax"
)

func via(t *testing.T, s string) syntax.Via {
	t.Helper()
	m, err := syntax.ParseMessage([]byte(sipText("Via: "+s, "Max-Forwards: 70\n")), syntax.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	vs, _ := m.Via()
	v := vs[0]
	return v
}

// req: TPT-027
func TestDefaultPort(t *testing.T) {
	if DefaultPort("UDP") != 5060 || DefaultPort("TCP") != 5060 || DefaultPort("TLS") != 5061 {
		t.Fatal("default ports")
	}
}

// req: TPT-004
func TestUDP_DualStack(t *testing.T) {
	h := &chanHandler{ch: make(chan Inbound, 4)}
	u := NewUDP(UDPConfig{Listen: netip.MustParseAddrPort("[::]:0")})
	if err := u.Start(context.Background(), h); err != nil {
		t.Skip("no IPv6:", err)
	}
	defer u.Stop(context.Background())
	pkt := []byte(sipText(goodVia, "Max-Forwards: 70\n"))
	for _, ip := range []string{"127.0.0.1", "::1"} {
		c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(ip), Port: int(u.LocalAddr().Port())})
		if err != nil {
			t.Skip("no", ip, err)
		}
		c.Write(pkt)
		c.Close()
		select {
		case in := <-h.ch:
			if !in.Src.Remote.Addr().Unmap().IsLoopback() {
				t.Errorf("%s: src %v", ip, in.Src.Remote)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("nothing received over %s", ip)
		}
	}
}

// req: TPT-026
func TestResponseDest(t *testing.T) {
	cases := []struct{ via, want string }{
		{"SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKa", "192.0.2.1:5060"},
		{"SIP/2.0/UDP 192.0.2.1:5070;branch=z9hG4bKa", "192.0.2.1:5070"},
		{"SIP/2.0/UDP 192.0.2.1:5070;rport=6000;branch=z9hG4bKa", "192.0.2.1:6000"},
		{"SIP/2.0/UDP 192.0.2.1:5070;rport;branch=z9hG4bKa", "192.0.2.1:5070"},
		{"SIP/2.0/UDP 192.0.2.1:5070;received=198.51.100.7;rport=6000;branch=z9hG4bKa", "198.51.100.7:6000"},
		{"SIP/2.0/UDP 192.0.2.1;received=198.51.100.7;branch=z9hG4bKa", "198.51.100.7:5060"},
		{"SIP/2.0/TLS 192.0.2.1;branch=z9hG4bKa", "192.0.2.1:5061"},
	}
	for _, c := range cases {
		got, err := ResponseDest(via(t, c.via))
		if err != nil || got.String() != c.want {
			t.Errorf("%s: got %v %v want %s", c.via, got, err, c.want)
		}
	}
	if _, err := ResponseDest(via(t, "SIP/2.0/UDP host.example.com;branch=z9hG4bKa")); err != ErrNeedResolve {
		t.Errorf("host name: %v", err)
	}
}

// req: TPT-021
func TestUDP_SendErrors(t *testing.T) {
	m, _ := syntax.ParseMessage([]byte(sipText(goodVia, "Max-Forwards: 70\n")), syntax.Limits{})
	u := NewUDP(UDPConfig{Listen: netip.MustParseAddrPort("127.0.0.1:0")})
	if err := u.Send(context.Background(), Addr{}, m); err == nil {
		t.Error("send before Start must fail")
	}
	u2, _ := startUDP(t, UDPConfig{})
	if err := u2.Send(context.Background(), Addr{}, m); err == nil {
		t.Error("send to zero address must fail")
	}
	u2.Stop(context.Background())
	if err := u2.Send(context.Background(), Addr{Remote: netip.MustParseAddrPort("127.0.0.1:9")}, m); err == nil {
		t.Error("send after Stop must fail")
	}
}

func readerCount() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Count(string(buf[:n]), "transport.(*UDP).read")
}

// stableReaderCount waits until the number of reader goroutines stops changing,
// so readers of earlier tests that are still winding down do not skew the base.
func stableReaderCount() int {
	prev := readerCount()
	for i := 0; i < 50; i++ {
		time.Sleep(20 * time.Millisecond)
		cur := readerCount()
		if cur == prev {
			return cur
		}
		prev = cur
	}
	return prev
}

// req: TPT-003, TPT-030, TPT-031
func TestUDP_ReaderLifecycle(t *testing.T) {
	base := stableReaderCount()
	h := &chanHandler{ch: make(chan Inbound, 8)}
	u := NewUDP(UDPConfig{Listen: netip.MustParseAddrPort("127.0.0.1:0"), Readers: 3})
	if err := u.Start(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && readerCount()-base != 3; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if got := readerCount() - base; got != 3 {
		t.Fatalf("readers = %d, want 3", got)
	}
	addr := u.LocalAddr()
	u.Stop(context.Background())
	// wg.Done runs inside the reader, so its frame can outlive Stop by a moment
	for i := 0; i < 200 && readerCount()-base != 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if got := readerCount() - base; got != 0 {
		t.Fatalf("readers after Stop = %d", got)
	}
	c, _ := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
	c.Write([]byte(sipText(goodVia, "Max-Forwards: 70\n")))
	c.Close()
	select {
	case <-h.ch:
		t.Fatal("handler called after Stop")
	case <-time.After(100 * time.Millisecond):
	}
}

// req: TPT-032
func TestUDP_ExactCounters(t *testing.T) {
	u, h := startUDP(t, UDPConfig{Limits: syntax.Limits{MaxMessageSize: 512}})
	c := client(t, u.LocalAddr())
	good := sipText(goodVia, "Max-Forwards: 70\n")
	c.Write([]byte(good))
	<-h.ch
	c.Write([]byte(strings.Repeat("x", 600)))
	c.Write([]byte("garbage\r\n\r\n"))
	deadline := time.Now().Add(2 * time.Second)
	for u.Stats.Dropped.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	s := &u.Stats
	if s.RxPackets.Load() != 3 || s.TooLarge.Load() != 1 || s.ParseErrors.Load() != 1 || s.Dropped.Load() != 2 {
		t.Fatalf("rx=%d large=%d parse=%d dropped=%d", s.RxPackets.Load(), s.TooLarge.Load(), s.ParseErrors.Load(), s.Dropped.Load())
	}
}

// req: TPT-040, TPT-041, TPT-042, TPT-043
func TestFake(t *testing.T) {
	clk := clock.NewFake(time.Unix(1000, 0))
	var pending []func()
	f := NewFake(clk, func(d time.Duration, fn func()) { pending = append(pending, fn) })
	h := &chanHandler{ch: make(chan Inbound, 16)}
	f.Connect(h, Addr{Proto: ProtoUDP})
	m, _ := syntax.ParseMessage([]byte(sipText(goodVia, "Max-Forwards: 70\n")), syntax.Limits{})
	send := func() { f.Send(context.Background(), Addr{}, m) }

	send() // 1: delivered
	f.On(2, Action{Drop: true})
	clk.Advance(time.Second)
	send() // 2: dropped
	f.On(3, Action{Copies: 2})
	send() // 3: duplicated
	f.On(4, Action{Delay: time.Second})
	send() // 4: delayed
	if len(h.ch) != 3 || len(pending) != 1 {
		t.Fatalf("delivered=%d pending=%d", len(h.ch), len(pending))
	}
	pending[0]()
	if len(h.ch) != 4 {
		t.Fatal("delayed message not delivered")
	}
	rec := f.Sent()
	if len(rec) != 4 || !rec[1].At.After(rec[0].At) {
		t.Fatalf("record: %d", len(rec))
	}
	f.On(5, Action{HoldUntilNext: true})
	send() // 5: held
	n := len(h.ch)
	send() // 6: delivers 6 then 5
	if len(h.ch) != n+2 {
		t.Fatal("reorder failed")
	}
}

// req: TPT-005
func TestUDP_AllocationBound(t *testing.T) {
	u, h := startUDP(t, UDPConfig{})
	c := client(t, u.LocalAddr())
	pkt := []byte(sipText(goodVia, "Max-Forwards: 70\n"))
	var ms0, ms1 runtime.MemStats
	const N = 200
	runtime.GC()
	runtime.ReadMemStats(&ms0)
	for i := 0; i < N; i++ {
		c.Write(pkt)
		<-h.ch
	}
	runtime.ReadMemStats(&ms1)
	if per := (ms1.TotalAlloc - ms0.TotalAlloc) / N; per > 16*1024 {
		t.Fatalf("%d bytes allocated per message", per)
	}
}

func topVia(t *testing.T, m *syntax.Message) syntax.Via {
	t.Helper()
	vs, err := m.Via()
	if err != nil || len(vs) == 0 {
		t.Fatal(err)
	}
	return vs[0]
}

// req: TPT-024, TPT-025
// What the sender wrote in "received" and "rport" never decides where the
// response goes: received is dropped or replaced, rport is set to the real port.
func TestMarkVia_IgnoresSenderValues(t *testing.T) {
	src := netip.MustParseAddrPort("192.0.2.7:5555")
	cases := []struct {
		name, via, wantRecv string
		wantRport           int // 0 = no rport expected
	}{
		{"spoofed received, sent-by is the source", "SIP/2.0/UDP 192.0.2.7:5060;received=203.0.113.9;rport=53;branch=z9hG4bKa", "", 5555},
		{"spoofed received, other sent-by", "SIP/2.0/UDP 10.9.9.9;received=203.0.113.9;rport=53;branch=z9hG4bKa", "192.0.2.7", 5555},
		{"sent-by equals source, no rport", "SIP/2.0/UDP 192.0.2.7:5060;branch=z9hG4bKa", "", 0},
		{"valueless rport", "SIP/2.0/UDP 10.9.9.9;rport;branch=z9hG4bKa", "192.0.2.7", 5555},
		{"no rport, other sent-by", "SIP/2.0/UDP 10.9.9.9:5099;branch=z9hG4bKa", "192.0.2.7", 0},
	}
	for _, c := range cases {
		m, err := syntax.ParseMessage([]byte(sipText("Via: "+c.via, "Max-Forwards: 70\n")), syntax.Limits{})
		if err != nil {
			t.Fatal(c.name, err)
		}
		markVia(m, src)
		v := topVia(t, m)
		if v.Received() != c.wantRecv {
			t.Errorf("%s: received=%q want %q", c.name, v.Received(), c.wantRecv)
		}
		present, p := v.Rport()
		if c.wantRport == 0 && present || c.wantRport != 0 && (!present || p != c.wantRport) {
			t.Errorf("%s: rport present=%v value=%d want %d", c.name, present, p, c.wantRport)
		}
		d, err := ResponseDest(v)
		if err != nil || d.Addr() == netip.MustParseAddr("203.0.113.9") {
			t.Errorf("%s: destination %v %v", c.name, d, err)
		}
	}
}

// req: TPT-026
func TestResponseDest_RefusesBadTargets(t *testing.T) {
	for _, s := range []string{
		"SIP/2.0/UDP 224.0.0.1;branch=z9hG4bKa",
		"SIP/2.0/UDP 0.0.0.0;branch=z9hG4bKa",
		"SIP/2.0/UDP [ff02::1];branch=z9hG4bKa",
	} {
		if d, err := ResponseDest(via(t, s)); err != ErrBadDest {
			t.Errorf("%s: %v %v", s, d, err)
		}
	}
	// "received" with brackets (RFC 5118 §4.5)
	d, err := ResponseDest(via(t, "SIP/2.0/UDP [2001:db8::9:1];received=[2001:db8::9:255];branch=z9hG4bKa"))
	if err != nil || d.String() != "[2001:db8::9:255]:5060" {
		t.Errorf("bracketed received: %v %v", d, err)
	}
}

// req: TPT-008
// Error responses go where the Via says, with a random To tag.
func TestUDP_ErrorResponseTagAndDest(t *testing.T) {
	u, _ := startUDP(t, UDPConfig{})
	c := client(t, u.LocalAddr())
	bad := strings.Replace(sipText(goodVia, ""), "CSeq: 1 OPTIONS", "CSeq: 1 INVITE", 1)
	tags := map[string]bool{}
	for i := 0; i < 2; i++ {
		c.Write([]byte(bad))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 2048)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := syntax.ParseMessage(buf[:n], syntax.Limits{})
		to, _ := m.To()
		tags[to.Tag()] = true
	}
	if len(tags) != 2 {
		t.Fatalf("To tags repeat: %v", tags)
	}
}
