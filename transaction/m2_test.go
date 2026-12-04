package transaction

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/internal/shard"
	"sipstack/syntax"
	"sipstack/transport"
)

func withToTag(m *syntax.Message, tag string) *syntax.Message {
	m.EnsureToTag(tag)
	return m
}

// req: OPS-009
// Decision D-1: requests of an established call use a reserve above the limit.
func TestLimit_InDialogReserve(t *testing.T) {
	e := newEnv(t, Config{MaxTransactions: 2, InDialogReserve: 2})
	e.in(request(t, "OPTIONS", "z9hG4bKa1", "c1", 1), e.udp())
	e.in(request(t, "OPTIONS", "z9hG4bKa2", "c2", 1), e.udp())
	// a new out-of-dialog request is refused
	e.in(request(t, "OPTIONS", "z9hG4bKa3", "c3", 1), e.udp())
	if e.m.Limited.Load() != 1 || e.m.Len() != 2 {
		t.Fatalf("limited=%d len=%d", e.m.Limited.Load(), e.m.Len())
	}
	// BYE with a To tag passes, so does CANCEL
	e.in(withToTag(request(t, "BYE", "z9hG4bKb1", "c1", 2), "t1"), e.udp())
	e.in(request(t, "CANCEL", "z9hG4bKb2", "c2", 1), e.udp())
	if e.m.Limited.Load() != 1 || e.m.Len() != 4 {
		t.Fatalf("in-dialog requests refused: limited=%d len=%d", e.m.Limited.Load(), e.m.Len())
	}
	// the reserve is finite
	e.in(withToTag(request(t, "BYE", "z9hG4bKb3", "c9", 2), "t9"), e.udp())
	if e.m.Limited.Load() != 2 || e.m.Len() != 4 {
		t.Fatalf("limited=%d len=%d", e.m.Limited.Load(), e.m.Len())
	}
	// a new INVITE is never let into the reserve
	e.in(request(t, "INVITE", "z9hG4bKb4", "c10", 1), e.udp())
	if e.m.Limited.Load() != 3 {
		t.Fatalf("INVITE took reserve: limited=%d", e.m.Limited.Load())
	}
	if d := (Config{MaxTransactions: 1000}).withDefaults(); d.InDialogReserve != 100 {
		t.Fatalf("default reserve %d", d.InDialogReserve)
	}
}

// req: MAT-11
// Decision D-2: a branch without the magic cookie, or with the cookie alone,
// is accepted and matched by a key that also holds Call-ID and CSeq.
func TestMatch_CookielessBranch(t *testing.T) {
	e := newEnv(t, Config{})
	for _, br := range []string{"abc", "z9hG4bK"} {
		e.in(request(t, "OPTIONS", br, "c1", 1), e.udp())
		e.in(request(t, "OPTIONS", br, "c2", 1), e.udp()) // same branch, other call: not the same transaction
	}
	if got := e.m.Len(); got != 4 {
		t.Fatalf("len %d: unrelated requests with the same cookie-less branch collided", got)
	}
	e.in(request(t, "OPTIONS", "z9hG4bK", "c1", 1), e.udp()) // a retransmission
	if got := e.m.Len(); got != 4 {
		t.Fatalf("retransmission made a new transaction: %d", got)
	}
}

// req: MAT-06, SHD-004
// Decision D-3: a response no transaction matches is counted and also handed
// to the TU through OnStray (the UAC core needs it to re-ACK a repeated 200).
func TestStray_CountedAndDelivered(t *testing.T) {
	e := newEnv(t, Config{})
	r := syntax.NewResponse(request(t, "OPTIONS", "z9hG4bKzz", "c1", 1), 200, "")
	e.in(r, e.udp())
	if e.m.Strays.Load() != 1 || e.tu.n("stray") != 1 {
		t.Fatalf("strays=%d callbacks=%d", e.m.Strays.Load(), e.tu.n("stray"))
	}
	_ = strings.TrimSpace
}

// recTP records what a Stack sends.
type recTP struct {
	mu   sync.Mutex
	sent []*syntax.Message
}

func (r *recTP) Start(context.Context, transport.Handler) error { return nil }
func (r *recTP) Stop(context.Context) error                     { return nil }
func (r *recTP) Send(_ context.Context, _ transport.Addr, m *syntax.Message) error {
	r.mu.Lock()
	r.sent = append(r.sent, m.Clone())
	r.mu.Unlock()
	return nil
}
func (r *recTP) count(code int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, m := range r.sent {
		if !m.IsRequest && m.StatusCode == code {
			n++
		}
	}
	return n
}

// holdTU keeps every request until released and records which methods it saw.
type holdTU struct {
	recTU
	mu      sync.Mutex
	gate    chan struct{}
	blocked bool
	seen    []string
	txs     []ServerTx
}

func (h *holdTU) OnRequest(tx ServerTx, req *syntax.Message) {
	h.mu.Lock()
	h.seen = append(h.seen, string(req.Method))
	h.txs = append(h.txs, tx)
	first := !h.blocked
	h.blocked = true
	h.mu.Unlock()
	if first && h.gate != nil {
		<-h.gate
	}
}
func (h *holdTU) has(method string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, s := range h.seen {
		if s == method {
			n++
		}
	}
	return n
}

func inbound(m *syntax.Message, proto transport.Proto) transport.Inbound {
	return transport.Inbound{Msg: m, Src: transport.Addr{Proto: proto, Remote: netip.MustParseAddrPort("10.0.0.2:5060"), Conn: 1}, At: time.Now()}
}

// req: OPS-003, OVL-001, OVL-004, OVL-005
func TestStack_ShedAtWatermark(t *testing.T) {
	tp := &recTP{}
	tu := &holdTU{gate: make(chan struct{})}
	s := NewStack(StackConfig{Shards: 1, QueueLen: 16, QueueHigh: 3, Tick: 5 * time.Millisecond, Timers: Config{RetryAfter: 4}},
		tp, clock.Real{}, func(int) TU { return tu })
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Stop(context.Background())
	s.OnMessage(inbound(request(t, "OPTIONS", "z9hG4bKh0", "c0", 1), transport.ProtoUDP))
	waitFor(t, "first request blocks the loop", func() bool { return tu.has("OPTIONS") == 1 })
	for i := 1; i <= 8; i++ { // eight new requests queue up behind the blocked one
		s.OnMessage(inbound(request(t, "OPTIONS", fmt.Sprintf("z9hG4bKh%d", i), fmt.Sprintf("c%d", i), 1), transport.ProtoUDP))
	}
	// a BYE of a call in progress and a retransmission of the first request, queued last
	s.OnMessage(inbound(withToTag(request(t, "BYE", "z9hG4bKbye", "cc", 2), "t1"), transport.ProtoUDP))
	s.OnMessage(inbound(request(t, "OPTIONS", "z9hG4bKh0", "c0", 1), transport.ProtoUDP))
	close(tu.gate)
	waitFor(t, "queue drained", func() bool { return s.QueueLens()[0] == 0 && tp.count(503) > 0 })
	waitFor(t, "BYE handled", func() bool { return tu.has("BYE") == 1 })
	if s.Shed() == 0 || tp.count(503) != int(s.Shed()) {
		t.Fatalf("shed=%d, 503 sent=%d", s.Shed(), tp.count(503))
	}
	if got := tu.has("OPTIONS"); got >= 9 {
		t.Fatalf("nothing was shed: %d OPTIONS reached the TU", got)
	}
	tp.mu.Lock()
	defer tp.mu.Unlock()
	for _, m := range tp.sent {
		if !m.IsRequest && m.StatusCode == 503 {
			if v, _ := m.Headers.Get("Retry-After"); atoi(v) < 4 || atoi(v) > 6 {
				t.Fatalf("Retry-After %q", v)
			}
		}
	}
}

// req: OPS-004, HAA-003, HAA-006
func TestStack_Drain(t *testing.T) {
	tp := &recTP{}
	tu := &holdTU{}
	s := NewStack(StackConfig{Shards: 2, Tick: 5 * time.Millisecond}, tp, clock.Real{}, func(int) TU { return tu })
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Stop(context.Background())
	// empty stack: Drain returns at once
	ctx0, c0 := context.WithTimeout(context.Background(), time.Second)
	n, err := s.Drain(ctx0)
	c0()
	if n != 0 || err != nil || !s.Draining() {
		t.Fatalf("empty drain: %d %v", n, err)
	}
	// a second stack: one request in progress (reliable transport, so it ends at once when answered)
	s2 := NewStack(StackConfig{Shards: 2, Tick: 5 * time.Millisecond}, tp, clock.Real{}, func(int) TU { return tu })
	if err := s2.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s2.Stop(context.Background())
	s2.OnMessage(inbound(request(t, "OPTIONS", "z9hG4bKd1", "cd1", 1), transport.ProtoTCP))
	waitFor(t, "request in TU", func() bool { return tu.has("OPTIONS") == 1 })
	ctx1, c1 := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer c1()
	done := make(chan int, 1)
	go func() { n, _ := s2.Drain(ctx1); done <- n }()
	waitFor(t, "draining", s2.Draining)
	// a new request during the drain is refused
	s2.OnMessage(inbound(request(t, "OPTIONS", "z9hG4bKd2", "cd2", 1), transport.ProtoTCP))
	waitFor(t, "503 for the new request", func() bool { return tp.count(503) == 1 })
	if tu.has("OPTIONS") != 1 {
		t.Fatal("new request reached the TU while draining")
	}
	if n := <-done; n != 1 {
		t.Fatalf("remaining %d, want 1 (still unanswered)", n)
	}
	// answer it: the transaction ends and a new Drain returns 0
	tu.mu.Lock()
	tx := tu.txs[0]
	tu.mu.Unlock()
	idx := shard.Index("cd1", 2)
	if !s2.loops[idx].Post(func() { _ = tx.Respond(syntax.NewResponse(tx.Request(), 200, "")) }) {
		t.Fatal("queue full")
	}
	ctx2, c2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer c2()
	if n, err := s2.Drain(ctx2); n != 0 || err != nil {
		t.Fatalf("after the answer: %d %v", n, err)
	}
}

// req: OPS-004
func TestManager_BusyIgnoresLingeringTransactions(t *testing.T) {
	e := newEnv(t, Config{})
	req := request(t, "OPTIONS", "z9hG4bKbusy", "cb", 1)
	e.in(req, e.udp())
	if e.m.Busy() != 1 {
		t.Fatalf("a request without answer must be busy, got %d", e.m.Busy())
	}
	_ = e.tu.srv.Respond(syntax.NewResponse(req, 200, "")) // UDP: lingers in Completed for Timer J
	if e.m.Len() != 1 || e.m.Busy() != 0 {
		t.Fatalf("len=%d busy=%d: Completed non-INVITE only absorbs retransmissions", e.m.Len(), e.m.Busy())
	}
}
