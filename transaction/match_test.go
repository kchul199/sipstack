package transaction

import (
	"testing"
	"time"
)

// req: MAT-01, MAT-02
func TestMAT01_ClientMatching(t *testing.T) {
	e := newEnv(t, Config{})
	tuA, tuB := &recTU{}, &recTU{}
	inv := request(t, "INVITE", "z9hG4bKx", "c1", 1)
	can := request(t, "CANCEL", "z9hG4bKx", "c1", 1) // same branch, other method
	a, _ := e.m.NewClient(inv, e.udp(), tuA)
	b, _ := e.m.NewClient(can, e.udp(), tuB)
	e.in(respond(can, 200), e.udp())
	if tuA.n("resp:200") != 0 || tuB.n("resp:200") != 1 {
		t.Fatalf("CANCEL response reached the wrong transaction: A=%v B=%v", tuA.ev, tuB.ev)
	}
	e.in(respond(inv, 487), e.udp())
	if tuA.n("resp:487") != 1 || tuB.n("resp:487") != 0 {
		t.Fatalf("INVITE response misrouted: A=%v B=%v", tuA.ev, tuB.ev)
	}
	_, _ = a, b
}

// req: MAT-05
func TestMAT05_AckFor2xxIsStray(t *testing.T) {
	e, _, _ := newIST(t, nil)
	e.in(ackFor(e.tu.srv.Request(), "z9hG4bKnewbranch"), e.udp())
	if e.tu.n("stray") != 1 {
		t.Fatalf("events %v", e.tu.ev)
	}
}

// req: MAT-06
func TestMAT06_LateResponseIsStray(t *testing.T) {
	e := newEnv(t, Config{})
	late := respond(request(t, "INVITE", "z9hG4bKgone", "c9", 1), 200)
	e.in(late, e.udp())
	if e.tu.n("stray") != 1 || e.m.Len() != 0 {
		t.Fatalf("events %v", e.tu.ev)
	}
}

// req: MAT-07
func TestMAT07_CancelFindsInvite(t *testing.T) {
	tu := &cancelTU{}
	e := newEnvTU(t, Config{}, tu)
	e.in(request(t, "INVITE", "z9hG4bKs1", "c1", 1), e.udp())
	e.in(request(t, "CANCEL", "z9hG4bKs1", "c1", 1), e.udp())
	if len(tu.cancels) != 1 || tu.targets[0] == nil {
		t.Fatalf("events %v", tu.ev)
	}
	if tu.cancels[0].Key().Method != "CANCEL" || tu.targets[0].Key().Method != "INVITE" {
		t.Fatal("CANCEL and INVITE must be separate transactions with separate keys")
	}
	if e.m.Len() != 2 {
		t.Fatalf("len %d", e.m.Len())
	}
}

// req: MAT-08
func TestMAT08_CancelWithoutInvite(t *testing.T) {
	tu := &cancelTU{}
	e := newEnvTU(t, Config{}, tu)
	e.in(request(t, "CANCEL", "z9hG4bKnone", "c1", 1), e.udp())
	if len(tu.cancels) != 1 || tu.targets[0] != nil {
		t.Fatalf("target must be nil: %v", tu.ev)
	}
}

// req: MAT-11
// Default policy until the owner decides: a request whose branch lacks the
// magic cookie is accepted; retransmissions match through a key that also
// holds Call-ID and CSeq.
func TestMAT11_NoMagicCookie(t *testing.T) {
	e := newEnv(t, Config{})
	r := request(t, "OPTIONS", "oldstyle1", "c7", 1)
	e.in(r, e.udp())
	e.in(r, e.udp())
	if e.tu.n("req:OPTIONS") != 1 || e.m.Len() != 1 {
		t.Fatalf("events %v len %d", e.tu.ev, e.m.Len())
	}
	e.in(request(t, "OPTIONS", "oldstyle1", "c8", 1), e.udp()) // same branch, other call
	if e.tu.n("req:OPTIONS") != 2 {
		t.Fatal("unrelated requests collided")
	}
}

// req: MAT-12, TMR-007
func TestMAT12_TerminatedAreRemoved(t *testing.T) {
	e := newEnv(t, Config{})
	e.m.NewClient(request(t, "INVITE", "z9hG4bKc1", "c1", 1), e.udp(), e.tu)
	e.m.NewClient(request(t, "OPTIONS", "z9hG4bKc2", "c2", 1), e.udp(), e.tu)
	e.in(request(t, "INVITE", "z9hG4bKs1", "c3", 1), e.udp())
	inv := e.tu.srv
	e.in(request(t, "OPTIONS", "z9hG4bKs2", "c4", 1), e.udp())
	opt := e.tu.srv
	inv.Respond(respond(inv.Request(), 200))
	opt.Respond(respond(opt.Request(), 200))
	if e.m.Len() != 4 || e.w.Active() == 0 {
		t.Fatalf("len %d", e.m.Len())
	}
	e.adv(120 * time.Second)
	if e.m.Len() != 0 || e.w.Active() != 0 {
		t.Fatalf("len %d, timers %d", e.m.Len(), e.w.Active())
	}
}

// req: TMR-001, TMR-002
func TestTMR_Defaults(t *testing.T) {
	c := Config{}.withDefaults()
	want := map[string][2]time.Duration{
		"T1": {c.T1, 500 * time.Millisecond}, "T2": {c.T2, 4 * time.Second}, "T4": {c.T4, 5 * time.Second},
		"A": {c.A(), 500 * time.Millisecond}, "B": {c.B(), 32 * time.Second}, "D": {c.D(false), 32 * time.Second},
		"F": {c.F(), 32 * time.Second}, "H": {c.H(), 32 * time.Second}, "I": {c.I(false), 5 * time.Second},
		"J": {c.JT(false), 32 * time.Second}, "K": {c.K(false), 5 * time.Second}, "L": {c.L(), 32 * time.Second},
		"M": {c.M(), 32 * time.Second}, "100": {c.Provisional100(), 3500 * time.Millisecond},
		"D reliable": {c.D(true), 0}, "I reliable": {c.I(true), 0}, "J reliable": {c.JT(true), 0}, "K reliable": {c.K(true), 0},
	}
	for name, v := range want {
		if v[0] != v[1] {
			t.Errorf("%s = %v, want %v", name, v[0], v[1])
		}
	}
	// TMR-001: changing T1 moves the derived timers
	d := Config{T1: 100 * time.Millisecond}.withDefaults()
	if d.A() != 100*time.Millisecond || d.B() != 6400*time.Millisecond || d.F() != d.B() || d.H() != d.B() ||
		d.JT(false) != d.B() || d.L() != d.B() || d.M() != d.B() {
		t.Errorf("derived timers did not follow T1: %+v", d)
	}
	e := newEnv(t, Config{T1: 100 * time.Millisecond})
	tx, _ := e.m.NewClient(request(t, "INVITE", "z9hG4bKc1", "c1", 1), e.udp(), e.tu)
	e.adv(6500 * time.Millisecond)
	wantState(t, tx, Terminated)
}
