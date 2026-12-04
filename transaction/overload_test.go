package transaction

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/transport"
)

// Between the light mark and the high mark only the light methods are
// refused; from the high mark everything new is (OVL-002).
// req: OVL-002
func TestShedGateLightMethods(t *testing.T) {
	g := &shedGate{high: 30, low: 20, light: 15}
	for _, c := range []struct {
		method string
		queue  int
		want   bool
	}{
		{"OPTIONS", 14, false}, {"OPTIONS", 15, true}, {"REGISTER", 20, true}, {"SUBSCRIBE", 29, true},
		{"INVITE", 15, false}, {"INVITE", 29, false}, {"BYE", 29, false}, {"INVITE", 30, true},
	} {
		if got := g.refuse(c.method, c.queue); got != c.want {
			t.Errorf("%s at %d: %v, want %v", c.method, c.queue, got, c.want)
		}
	}
}

// A queue that swings between the low and the high mark turns refusing on
// once and off once (OVL-003).
// req: OVL-003
func TestShedGateHysteresis(t *testing.T) {
	g := &shedGate{high: 30, low: 20, light: 15}
	var states []bool
	for _, q := range []int{10, 29, 30, 25, 21, 29, 22, 20, 19, 25, 29} {
		states = append(states, g.refuse("INVITE", q))
	}
	want := []bool{false, false, true, true, true, true, true, true, false, false, false}
	for i := range want {
		if states[i] != want[i] {
			t.Fatalf("states %v, want %v", states, want)
		}
	}
	if g.Turns != 1 {
		t.Fatalf("turns %d", g.Turns)
	}
}

// One source gets at most rate 503s a second; others keep theirs, the next
// second starts again, and the table of sources is bounded (OVL-006).
// req: OVL-006
func TestRefuseLimit(t *testing.T) {
	l := refuseLimit{rate: 3}
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	now := time.Unix(1000, 0)
	n := 0
	for i := 0; i < 10; i++ {
		if l.allow(a, now) {
			n++
		}
	}
	if n != 3 || !l.allow(b, now) {
		t.Fatalf("a answered %d times; b refused", n)
	}
	if !l.allow(a, now.Add(time.Second)) {
		t.Fatal("next second still silent")
	}
	full := refuseLimit{rate: 1}
	for i := 0; i < limitSources; i++ {
		full.allow(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), now)
	}
	if full.allow(a, now) || len(full.n) != limitSources {
		t.Fatalf("table grew past its bound: %d", len(full.n))
	}
}

// Through the stack: a flood from one source while the shard sheds gets
// RefuseRate answers, the rest is dropped and counted (OVL-006).
// req: OVL-006
func TestStackRefuseRate(t *testing.T) {
	tp := &recTP{}
	tu := &holdTU{gate: make(chan struct{})}
	s := NewStack(StackConfig{Shards: 1, QueueLen: 32, QueueHigh: 3, Tick: 5 * time.Millisecond, Timers: Config{RefuseRate: 2}},
		tp, clock.Real{}, func(int) TU { return tu })
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Stop(context.Background())
	s.OnMessage(inbound(request(t, "INVITE", "z9hG4bKr0", "r0", 1), transport.ProtoUDP))
	waitFor(t, "first request blocks the loop", func() bool { return tu.has("INVITE") == 1 })
	for i := 1; i <= 12; i++ {
		s.OnMessage(inbound(request(t, "INVITE", fmt.Sprintf("z9hG4bKr%d", i), fmt.Sprintf("r%d", i), 1), transport.ProtoUDP))
	}
	close(tu.gate)
	waitFor(t, "queue drained", func() bool { return s.QueueLens()[0] == 0 && s.Shed() > 2 })
	var silent uint64
	for _, m := range s.mgrs {
		silent += m.ShedSilent.Load()
	}
	if tp.count(503) != 2 || silent != s.Shed()-2 {
		t.Fatalf("503 sent %d, shed %d, unanswered %d", tp.count(503), s.Shed(), silent)
	}
}
