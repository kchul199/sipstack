package transaction

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/syntax"
	"sipstack/transport"
)

// req: LIM-004, LIM-006, LIM-007
func TestLimit_MaxTransactions(t *testing.T) {
	e := newEnv(t, Config{MaxTransactions: 2, RetryAfter: 7})
	e.in(request(t, "OPTIONS", "z9hG4bKa1", "c1", 1), e.udp())
	e.in(request(t, "OPTIONS", "z9hG4bKa2", "c2", 1), e.udp())
	if e.m.Len() != 2 || e.m.Limited.Load() != 0 {
		t.Fatalf("len=%d limited=%d", e.m.Len(), e.m.Limited.Load())
	}
	e.in(request(t, "OPTIONS", "z9hG4bKa3", "c3", 1), e.udp())
	if e.m.Len() != 2 || e.m.Limited.Load() != 1 {
		t.Fatalf("len=%d limited=%d", e.m.Len(), e.m.Limited.Load())
	}
	if e.tu.n("req:OPTIONS") != 2 {
		t.Fatal("TU saw the refused request")
	}
	last := e.tp.sent[len(e.tp.sent)-1].msg
	if last.StatusCode != 503 {
		t.Fatalf("status %d", last.StatusCode)
	}
	if v, _ := last.Headers.Get("Retry-After"); atoi(v) < 7 || atoi(v) > 10 { // 7 + jitter up to half
		t.Fatalf("Retry-After %q", v)
	}
	// a retransmission of an existing transaction still passes at the limit
	e.in(request(t, "OPTIONS", "z9hG4bKa1", "c1", 1), e.udp())
	if e.m.Limited.Load() != 1 {
		t.Fatal("retransmission was counted as limited")
	}
	// client side
	req := request(t, "OPTIONS", "z9hG4bKc1", "c9", 1)
	if _, err := e.m.NewClient(req, e.udp(), nil); err != ErrLimit {
		t.Fatalf("NewClient: %v", err)
	}
	// default limit applies when unset
	if d := (Config{}).withDefaults(); d.MaxTransactions != DefaultMaxTransactions || d.RetryAfter != 5 {
		t.Fatalf("defaults %+v", d)
	}
}

type panicTU struct {
	recTU
	seen atomic.Int64
}

func (p *panicTU) OnRequest(tx ServerTx, req *syntax.Message) {
	p.seen.Add(1)
	if id, _ := req.CallID(); strings.HasPrefix(id, "bad") {
		panic("boom")
	}
}

type stackEnv struct {
	s   *Stack
	clk *clock.Fake
	tu  *panicTU
	tp  *transport.Fake
}

func newStackEnv(t *testing.T, f FaultConfig) *stackEnv {
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	tp := transport.NewFake(clk, nil)
	tu := &panicTU{}
	s := NewStack(StackConfig{Shards: 1, Tick: 10 * time.Millisecond, Fault: f}, tp, clk, func(int) TU { return tu })
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Stop(context.Background()) })
	return &stackEnv{s, clk, tu, tp}
}

func (e *stackEnv) feed(t *testing.T, m *syntax.Message, src string) {
	e.s.OnMessage(transport.Inbound{Msg: m, Src: transport.Addr{Proto: transport.ProtoUDP, Remote: netip.MustParseAddrPort(src)}, At: e.clk.Now()})
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

// req: FLT-002
func TestFault_PanicIsolatesTransaction(t *testing.T) {
	e := newStackEnv(t, FaultConfig{})
	bad := request(t, "OPTIONS", "z9hG4bKp1", "bad1", 1)
	e.feed(t, bad, "10.0.0.2:5060")
	waitFor(t, "panic", func() bool { return e.s.Panics.Load() == 1 })
	lenCh := make(chan int, 1)
	e.s.loops[0].Post(func() { lenCh <- e.s.mgrs[0].Len() })
	if n := <-lenCh; n != 0 {
		t.Fatalf("transaction survived panic: %d", n)
	}
	// the same message again is a new transaction, not a retransmission
	e.feed(t, bad, "10.0.0.2:5060")
	waitFor(t, "second panic", func() bool { return e.s.Panics.Load() == 2 })
	if e.tu.seen.Load() != 2 {
		t.Fatalf("TU saw %d, want 2", e.tu.seen.Load())
	}
	// the loop still works
	e.feed(t, request(t, "OPTIONS", "z9hG4bKp2", "good1", 1), "10.0.0.2:5060")
	waitFor(t, "good", func() bool { return e.tu.seen.Load() == 3 })
}

// req: FLT-003, FLT-004
func TestFault_BlockSourceAfterRepeatedPanics(t *testing.T) {
	var logs []string
	e := newStackEnv(t, FaultConfig{BlockAfter: 3, BlockFor: time.Minute, Log: func(l string) { logs = append(logs, l) }})
	for i := 0; i < 3; i++ {
		e.feed(t, request(t, "OPTIONS", "z9hG4bKb"+string(rune('a'+i)), "bad"+string(rune('a'+i)), 1), "10.0.0.9:5060")
		n := uint64(i + 1)
		waitFor(t, "panic", func() bool { return e.s.Panics.Load() == n })
	}
	e.feed(t, request(t, "OPTIONS", "z9hG4bKbz", "good", 1), "10.0.0.9:7000") // same address, other port
	if e.s.Blocked.Load() != 1 || e.tu.seen.Load() != 3 {
		t.Fatalf("blocked=%d seen=%d", e.s.Blocked.Load(), e.tu.seen.Load())
	}
	e.feed(t, request(t, "OPTIONS", "z9hG4bKby", "good2", 1), "10.0.0.8:5060") // other source unaffected
	waitFor(t, "other source", func() bool { return e.tu.seen.Load() == 4 })
	e.clk.Advance(time.Minute + time.Second)
	e.feed(t, request(t, "OPTIONS", "z9hG4bKbx", "good3", 1), "10.0.0.9:5060")
	waitFor(t, "unblocked", func() bool { return e.tu.seen.Load() == 5 })
	if len(logs) != 3 || !strings.Contains(logs[0], "src=10.0.0.9:5060") || strings.Contains(logs[0], "OPTIONS") || strings.Contains(logs[0], "biloxi") {
		t.Fatalf("log lines %q", logs)
	}
}

// req: FLT-003
func TestFault_SuccessResetsStreak(t *testing.T) {
	e := newStackEnv(t, FaultConfig{BlockAfter: 2, BlockFor: time.Minute})
	e.feed(t, request(t, "OPTIONS", "z9hG4bKc1", "bad1", 1), "10.0.0.9:5060")
	waitFor(t, "p1", func() bool { return e.s.Panics.Load() == 1 })
	e.feed(t, request(t, "OPTIONS", "z9hG4bKc2", "good", 1), "10.0.0.9:5060")
	waitFor(t, "ok", func() bool { return e.tu.seen.Load() == 2 })
	e.feed(t, request(t, "OPTIONS", "z9hG4bKc3", "bad2", 1), "10.0.0.9:5060")
	waitFor(t, "p2", func() bool { return e.s.Panics.Load() == 2 })
	e.feed(t, request(t, "OPTIONS", "z9hG4bKc4", "good2", 1), "10.0.0.9:5060")
	waitFor(t, "not blocked", func() bool { return e.tu.seen.Load() == 4 })
	if e.s.Blocked.Load() != 0 {
		t.Fatal("blocked although panics were not consecutive")
	}
}

// req: FLT-005
func TestFault_ShutdownSignalOnPanicRate(t *testing.T) {
	var fatal atomic.Int32
	e := newStackEnv(t, FaultConfig{ShutdownAfter: 3, ShutdownWindow: 10 * time.Second, OnFatal: func() { fatal.Add(1) }})
	for i := 0; i < 2; i++ {
		e.feed(t, request(t, "OPTIONS", "z9hG4bKd"+string(rune('a'+i)), "bad"+string(rune('a'+i)), 1), "10.0.0.1:5060")
		n := uint64(i + 1)
		waitFor(t, "panic", func() bool { return e.s.Panics.Load() == n })
	}
	e.clk.Advance(11 * time.Second) // the first two fall out of the window
	e.feed(t, request(t, "OPTIONS", "z9hG4bKdc", "badc", 1), "10.0.0.2:5060")
	waitFor(t, "p3", func() bool { return e.s.Panics.Load() == 3 })
	if fatal.Load() != 0 {
		t.Fatal("fired for panics spread over more than the window")
	}
	for i := 0; i < 2; i++ {
		e.feed(t, request(t, "OPTIONS", "z9hG4bKe"+string(rune('a'+i)), "bade"+string(rune('a'+i)), 1), "10.0.0.3:5060")
		n := uint64(4 + i)
		waitFor(t, "panic", func() bool { return e.s.Panics.Load() == n })
	}
	waitFor(t, "fatal", func() bool { return fatal.Load() == 1 })
	e.feed(t, request(t, "OPTIONS", "z9hG4bKef", "badf", 1), "10.0.0.3:5060")
	waitFor(t, "p6", func() bool { return e.s.Panics.Load() == 6 })
	if fatal.Load() != 1 {
		t.Fatalf("fatal fired %d times", fatal.Load())
	}
}

// req: SHD-010
func TestStack_QueueLen(t *testing.T) {
	clk := clock.NewFake(time.Unix(1, 0))
	s := NewStack(StackConfig{Shards: 2, QueueLen: 8}, transport.NewFake(clk, nil), clk, func(int) TU { return &recTU{} })
	// loops not started: events stay queued
	s.loops[1].Post(func() {})
	s.loops[1].Post(func() {})
	if q := s.QueueLens(); q[0] != 0 || q[1] != 2 {
		t.Fatalf("queue lens %v", q)
	}
}

// req: TPT-022, TPT-023
func TestStack_SendViaAndRport(t *testing.T) {
	for _, no := range []bool{false, true} {
		clk := clock.NewFake(time.Unix(1, 0))
		tp := transport.NewFake(clk, nil)
		s := NewStack(StackConfig{Shards: 4, NoRport: no, SentBy: "192.0.2.10:5070"}, tp, clk, func(int) TU { return &recTU{} })
		if err := s.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := s.Send(msg(t, "OPTIONS", "call-x"), netip.MustParseAddrPort("192.0.2.20:5060"), nil); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "sent", func() bool { return len(tp.Sent()) == 1 })
		vs, _ := tp.Sent()[0].Msg.Via()
		v := vs[0]
		if v.Host != "192.0.2.10" || v.Port != 5070 || !strings.HasPrefix(v.Branch(), "z9hG4bK") {
			t.Fatalf("via %+v", v)
		}
		if p, _ := v.Rport(); p == no {
			t.Fatalf("NoRport=%v but rport present=%v", no, p)
		}
		s.Stop(context.Background())
	}
}

// timerPanicTU panics in OnTimeout and counts what else happens.
type timerPanicTU struct {
	recTU
	terminated int
}

func (p *timerPanicTU) OnTimeout(tx Tx)    { panic("timeout boom") }
func (p *timerPanicTU) OnTerminated(tx Tx) { p.terminated++ }

// req: FLT-001, FLT-002
// A panic in a timer callback does not stop the other timers of the same tick,
// and it is counted like any other panic.
func TestFault_TimerPanicDoesNotLoseTimers(t *testing.T) {
	tu := &timerPanicTU{}
	e := newEnvTU(t, Config{}, tu)
	var panics int
	e.w.OnPanic = func(any) { panics++ }
	for _, id := range []string{"a", "b"} {
		req := request(t, "OPTIONS", "z9hG4bKt"+id, "tc"+id, 1)
		req.Headers.Del("Via")
		req.Headers.Prepend("Via", "SIP/2.0/UDP 10.0.0.9;branch=z9hG4bKt"+id)
		if _, err := e.m.NewClient(req, e.udp(), tu); err != nil {
			t.Fatal(err)
		}
	}
	e.adv(33 * time.Second) // both Timer F fire in the same tick; the first panics
	if panics != 2 {
		t.Fatalf("panics %d, want 2 (one per transaction)", panics)
	}
	if e.m.Len() != 0 {
		t.Fatalf("a transaction was left behind: %d", e.m.Len())
	}
}

// req: FLT-002
// Isolate frees the key, stops the old transaction's timers and callbacks, and
// the old transaction cannot remove its successor.
func TestFault_IsolateStopsOldTransaction(t *testing.T) {
	e := newEnv(t, Config{})
	inv := request(t, "INVITE", "z9hG4bKiso", "ciso", 1)
	e.in(inv, e.udp())
	if e.m.Len() != 1 {
		t.Fatal("no transaction")
	}
	e.tu.srv.Respond(respond(inv, 486)) // Completed: Timer G and H running
	sent := len(e.tp.sent)
	e.m.Isolate(inv)
	if e.m.Len() != 0 {
		t.Fatal("transaction still registered")
	}
	// same key again: new transaction
	e.in(inv, e.udp())
	if e.m.Len() != 1 {
		t.Fatal("no new transaction after Isolate")
	}
	evBefore := len(e.tu.ev)
	e.adv(40 * time.Second)
	// the old transaction's timers must not have sent anything or called the TU
	retrans := 0
	for _, s := range e.tp.sent[sent:] {
		if s.msg.StatusCode == 486 {
			retrans++
		}
	}
	if retrans != 0 {
		t.Fatalf("isolated transaction retransmitted %d times", retrans)
	}
	for _, ev := range e.tu.ev[evBefore:] {
		if ev == "timeout" {
			t.Fatal("isolated transaction reported a timeout")
		}
	}
}

// req: NIST-13
func TestNIST_NoRequest408(t *testing.T) {
	e := newEnv(t, Config{})
	req := request(t, "OPTIONS", "z9hG4bKn408", "c408", 1)
	e.in(req, e.udp())
	if err := e.tu.srv.Respond(respond(req, 408)); err != ErrNotAllowed {
		t.Fatalf("408: %v", err)
	}
	if len(e.tp.sent) != 0 {
		t.Fatal("a 408 went out")
	}
	if err := e.tu.srv.Respond(respond(req, 200)); err != nil {
		t.Fatal(err)
	}
}

// req: MAT-01
func TestClient_ACKHasNoTransaction(t *testing.T) {
	e := newEnv(t, Config{})
	ack := request(t, "ACK", "z9hG4bKack1", "cack", 1)
	if _, err := e.m.NewClient(ack, e.udp(), nil); err != ErrACK {
		t.Fatalf("ACK: %v", err)
	}
	if e.m.Len() != 0 {
		t.Fatal("transaction created for ACK")
	}
}

// req: NIST-13, IST-01
// A TU that never answers does not keep the transaction for ever.
func TestServerTx_TUTimeout(t *testing.T) {
	e := newEnv(t, Config{})
	e.in(request(t, "OPTIONS", "z9hG4bKto1", "cto1", 1), e.udp())
	e.in(request(t, "INVITE", "z9hG4bKto2", "cto2", 1), e.udp())
	if e.m.Len() != 2 {
		t.Fatal("setup")
	}
	e.adv(31 * time.Second)
	if e.tu.n("timeout") != 0 {
		t.Fatal("non-INVITE timed out early (64*T1 = 32s)")
	}
	e.adv(2 * time.Second)
	if e.tu.n("timeout") != 1 || e.tp.count(isResp(500)) != 1 {
		t.Fatalf("after 33s: timeouts %d, 500s %d", e.tu.n("timeout"), e.tp.count(isResp(500)))
	}
	e.adv(4*time.Minute + 20*time.Second) // INVITE: 5 minutes in all
	if e.tu.n("timeout") != 1 {
		t.Fatal("INVITE timed out early")
	}
	e.adv(30 * time.Second)
	if e.tu.n("timeout") != 2 || e.tp.count(isResp(500)) < 2 { // the INVITE 500 is also retransmitted (Timer G)
		t.Fatalf("after 5 min: timeouts %d, 500s %d", e.tu.n("timeout"), e.tp.count(isResp(500)))
	}
	e.adv(time.Minute)
	if e.m.Len() != 0 {
		t.Fatalf("transactions left: %d", e.m.Len())
	}
}

// req: ICT-05, ICT-06, ICT-07, NICT-05, NICT-06
// Response classes at their edges: 199, 200, 299, 300 and 699.
func TestResponseClassBoundaries(t *testing.T) {
	cases := []struct {
		code      int
		ictState  State
		nictState State
	}{
		{199, Proceeding, Proceeding},
		{200, Accepted, Completed},
		{299, Accepted, Completed},
		{300, Completed, Completed},
		{699, Completed, Completed},
	}
	for _, c := range cases {
		e, tx, req := newICT(t, false)
		e.in(respond(req, c.code), e.udp())
		wantState(t, tx, c.ictState)
		if c.code >= 300 && e.tp.count(isReq("ACK")) != 1 {
			t.Errorf("ICT %d: ACK count %d", c.code, e.tp.count(isReq("ACK")))
		}
		if c.code < 300 && e.tp.count(isReq("ACK")) != 0 {
			t.Errorf("ICT %d: transaction sent an ACK", c.code)
		}
		e2, tx2, req2 := newNICT(t, false)
		e2.in(respond(req2, c.code), e2.udp())
		wantState(t, tx2, c.nictState)
	}
}

// req: IST-07
// Timer H ends a Completed server transaction exactly at 64*T1.
func TestIST_TimerHBoundary(t *testing.T) {
	e := newEnv(t, Config{})
	inv := request(t, "INVITE", "z9hG4bKh1", "ch1", 1)
	e.in(inv, e.udp())
	e.tu.srv.Respond(respond(inv, 486))
	e.adv(31900 * time.Millisecond)
	if e.tu.srv.State() != Completed || e.tu.n("timeout") != 0 {
		t.Fatalf("state %v, timeouts %d at 31.9s", e.tu.srv.State(), e.tu.n("timeout"))
	}
	e.adv(200 * time.Millisecond)
	if e.tu.srv.State() != Terminated || e.tu.n("timeout") != 1 {
		t.Fatalf("state %v, timeouts %d at 32.1s", e.tu.srv.State(), e.tu.n("timeout"))
	}
}

// req: SHD-009
// Responses whose branch carries no usable shard id, or one beyond the shard
// count (for example after a restart with fewer shards), are dropped and counted.
func TestStack_ShardIDBoundaries(t *testing.T) {
	clk := clock.NewFake(time.Unix(1, 0))
	s := NewStack(StackConfig{Shards: 2, Tick: 10 * time.Millisecond}, transport.NewFake(clk, nil), clk, func(int) TU { return &recTU{} })
	s.Start(context.Background())
	defer s.Stop(context.Background())
	resp := func(branch string) transport.Inbound {
		m := mkMsg(t, "SIP/2.0 200 OK\nVia: SIP/2.0/UDP h.example.com;branch="+branch+"\nTo: <sip:b@x>;tag=1\nFrom: <sip:a@x>;tag=2\nCall-ID: c\nCSeq: 1 OPTIONS\n\n")
		return transport.Inbound{Msg: m, Src: transport.Addr{Proto: transport.ProtoUDP, Remote: netip.MustParseAddrPort("10.0.0.2:5060")}}
	}
	for _, br := range []string{"z9hG4bKnoshard", "z9hG4bK2.abcdef0123456789", "z9hG4bK3.abcdef0123456789", "z9hG4bKff.abcdef0123456789"} {
		s.OnMessage(resp(br))
	}
	if got := s.Unidentified.Load(); got != 4 {
		t.Fatalf("unidentified %d, want 4", got)
	}
	for _, br := range []string{"z9hG4bK0.abcdef0123456789", "z9hG4bK1.abcdef0123456789"} {
		s.OnMessage(resp(br))
	}
	if got := s.Unidentified.Load(); got != 4 {
		t.Fatalf("valid shard ids were counted as unidentified: %d", got)
	}
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
