package transaction

import (
	"net/netip"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/syntax"
	"sipstack/transport"
)

// req: OPS-011 (request amplification): the same request sent 10 times at once gets one answer.
func TestAmplificationAbsorbed(t *testing.T) {
	for _, method := range []string{"OPTIONS", "INVITE"} {
		e := newEnv(t, Config{RetransGap: 125 * time.Millisecond})
		m := request(t, method, "z9hG4bKamp1", "c1", 1)
		e.in(m, e.udp())
		if method == "OPTIONS" {
			e.tu.srv.Respond(respond(m, 200))
		} else {
			e.tu.srv.Respond(respond(m, 486))
		}
		before := e.tp.count(func(*syntax.Message) bool { return true })
		for i := 0; i < 9; i++ {
			e.in(m, e.udp())
		}
		if got := e.tp.count(func(*syntax.Message) bool { return true }) - before; got != 0 {
			t.Fatalf("%s: %d answers to 9 immediate duplicates, want 0 (the answer just went out)", method, got)
		}
		if e.m.Absorbed.Load() != 9 {
			t.Fatalf("%s: absorbed %d", method, e.m.Absorbed.Load())
		}
		// a legal retransmission much later is answered
		e.adv(499 * time.Millisecond)
		before = e.tp.count(func(*syntax.Message) bool { return true })
		e.in(m, e.udp())
		if e.tp.count(func(*syntax.Message) bool { return true })-before != 1 {
			t.Fatalf("%s: retransmission after the gap not answered", method)
		}
	}
}

// req: OPS-012
func TestSourceLimit(t *testing.T) {
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	l := newLimiter(SourceLimit{Rate: 10, Burst: 5, Exempt: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}, clk)
	a := netip.MustParseAddr("192.0.2.1")
	pass := 0
	for i := 0; i < 20; i++ {
		if l.allow(a) {
			pass++
		}
	}
	if pass != 5 {
		t.Fatalf("burst: %d passed, want 5", pass)
	}
	clk.Advance(500 * time.Millisecond) // 5 tokens
	pass = 0
	for i := 0; i < 20; i++ {
		if l.allow(a) {
			pass++
		}
	}
	if pass != 5 {
		t.Fatalf("refill: %d passed, want 5", pass)
	}
	for i := 0; i < 1000; i++ { // an exempt peer is never limited
		if !l.allow(netip.MustParseAddr("198.51.100.7")) {
			t.Fatal("exempt source limited")
		}
	}
	if !l.allow(netip.MustParseAddr("192.0.2.2")) { // other sources have their own bucket
		t.Fatal("second source limited by the first")
	}
	var off *limiter
	if !off.allow(a) || newLimiter(SourceLimit{}, clk) != nil {
		t.Fatal("zero Rate must switch the limit off")
	}
}

// The table of tracked sources is bounded (spoofed sources).
func TestSourceLimitBounded(t *testing.T) {
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	l := newLimiter(SourceLimit{Rate: 1, Burst: 1}, clk)
	for i := 0; i < maxLimited+500; i++ {
		l.allow(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}))
	}
	if n := l.tracked(); n > maxLimited {
		t.Fatalf("tracked %d > %d", n, maxLimited)
	}
	clk.Advance(5 * time.Second) // all refilled: gc frees the table
	l.allow(netip.MustParseAddr("203.0.113.1"))
	if n := l.tracked(); n > 2 {
		t.Fatalf("after gc tracked %d", n)
	}
}

var _ = transport.ProtoUDP
