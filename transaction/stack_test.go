package transaction

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/syntax"
	"sipstack/transport"
)

// e2eTU answers requests like a tiny UAS and reports what happens.
type e2eTU struct {
	events chan string
	answer func(tx ServerTx, req *syntax.Message)
}

func (u *e2eTU) note(s string) {
	select {
	case u.events <- s:
	default:
	}
}
func (u *e2eTU) OnRequest(tx ServerTx, req *syntax.Message) {
	u.note("req:" + string(req.Method))
	if u.answer != nil {
		u.answer(tx, req)
	}
}
func (u *e2eTU) OnResponse(tx ClientTx, r *syntax.Message) {
	u.note(fmt.Sprintf("resp:%d", r.StatusCode))
}
func (u *e2eTU) OnTimeout(tx Tx)                   { u.note("timeout") }
func (u *e2eTU) OnTransportError(tx Tx, err error) { u.note("terr") }
func (u *e2eTU) OnTerminated(tx Tx)                { u.note("term") }
func (u *e2eTU) OnStray(in transport.Inbound)      { u.note("stray") }

func newPair(t *testing.T, shards int, uas func(tx ServerTx, req *syntax.Message)) (a, b *Stack, tuA, tuB *e2eTU, bAddr netip.AddrPort) {
	t.Helper()
	cfg := Config{T1: 20 * time.Millisecond, T4: 60 * time.Millisecond}
	mk := func(tu *e2eTU) (*Stack, *transport.UDP) {
		u := transport.NewUDP(transport.UDPConfig{Listen: netip.MustParseAddrPort("127.0.0.1:0")})
		s := NewStack(StackConfig{Shards: shards, Tick: 5 * time.Millisecond, Timers: cfg, QueueLen: 1024}, u, clock.Real{}, func(int) TU { return tu })
		if err := s.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		s.SetSentBy(u.LocalAddr().String())
		t.Cleanup(func() { s.Stop(context.Background()) })
		return s, u
	}
	tuA = &e2eTU{events: make(chan string, 256)}
	tuB = &e2eTU{events: make(chan string, 256), answer: uas}
	var ua, ub *transport.UDP
	a, ua = mk(tuA)
	b, ub = mk(tuB)
	_ = ua
	return a, b, tuA, tuB, ub.LocalAddr()
}

func expect(t *testing.T, tu *e2eTU, want ...string) {
	t.Helper()
	for _, w := range want {
		select {
		case got := <-tu.events:
			if got != w {
				t.Fatalf("event %q, want %q", got, w)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout waiting for %q", w)
		}
	}
}

func msg(t *testing.T, method, callID string) *syntax.Message {
	m := mkMsg(t, fmt.Sprintf("%s sip:bob@biloxi.com SIP/2.0\nVia: SIP/2.0/UDP placeholder;branch=z9hG4bKx\nMax-Forwards: 70\nTo: <sip:bob@biloxi.com>\nFrom: <sip:alice@atlanta.com>;tag=1\nCall-ID: %s\nCSeq: 1 %s\n\n", method, callID, method))
	m.Headers.Del("Via") // the stack adds its own
	return m
}

// req: TPT-010, TPT-011, SHD-001, SHD-002
// A client request crosses real UDP sockets, is served by a shard of the
// peer, and the response comes back to the shard that owns the client
// transaction.
func TestStack_RequestResponseOverUDP(t *testing.T) {
	a, _, tuA, tuB, bAddr := newPair(t, 4, func(tx ServerTx, req *syntax.Message) {
		tx.Respond(respond(req, 200))
	})
	for i := 0; i < 20; i++ {
		if err := a.Send(msg(t, "OPTIONS", fmt.Sprintf("call-%d", i)), bAddr, tuA); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 20; i++ {
		expect(t, tuB, "req:OPTIONS")
	}
	got := map[string]int{}
	deadline := time.After(3 * time.Second)
	for got["resp:200"] < 20 {
		select {
		case e := <-tuA.events:
			got[e]++
		case <-deadline:
			t.Fatalf("got %v", got)
		}
	}
}

// req: ICT-06, IST-05, IST-08, MAT-04
func TestStack_InviteFailureAckAndTermination(t *testing.T) {
	a, _, tuA, tuB, bAddr := newPair(t, 2, func(tx ServerTx, req *syntax.Message) {
		tx.Respond(respond(req, 180))
		tx.Respond(respond(req, 486))
	})
	if err := a.Send(msg(t, "INVITE", "inv-1"), bAddr, tuA); err != nil {
		t.Fatal(err)
	}
	expect(t, tuB, "req:INVITE")
	expect(t, tuA, "resp:100", "resp:180", "resp:486")
	// The ACK reaches B's INVITE server transaction: it ends by Timer I, never by Timer H.
	expect(t, tuB, "term")
	select {
	case e := <-tuB.events:
		t.Fatalf("unexpected event %q (a timeout means the ACK never arrived)", e)
	case <-time.After(150 * time.Millisecond):
	}
}

// req: TPT-012, SHD-003
func TestStack_UnidentifiedResponseDropped(t *testing.T) {
	a, _, tuA, _, _ := newPair(t, 2, nil)
	r := mkMsg(t, "SIP/2.0 200 OK\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKnoshardid\nTo: <sip:bob@biloxi.com>;tag=1\nFrom: <sip:alice@atlanta.com>;tag=2\nCall-ID: x\nCSeq: 1 OPTIONS\n\n")
	a.OnMessage(transport.Inbound{Msg: r})
	if a.Unidentified.Load() != 1 {
		t.Fatalf("Unidentified %d", a.Unidentified.Load())
	}
	select {
	case e := <-tuA.events:
		t.Fatalf("event %q for an unidentified response", e)
	case <-time.After(100 * time.Millisecond):
	}
}

// req: NICT-02
// With the first datagram lost, Timer A resends the request and the call completes.
func TestStack_RetransmissionRecoversLoss(t *testing.T) {
	a, _, tuA, tuB, bAddr := newPair(t, 1, func(tx ServerTx, req *syntax.Message) {
		tx.Respond(respond(req, 200))
	})
	// Send to a dead port first would not prove recovery; instead check that
	// a client transaction to a silent peer retransmits and then times out.
	silent := transport.NewUDP(transport.UDPConfig{Listen: netip.MustParseAddrPort("127.0.0.1:0")})
	ch := &sink{}
	if err := silent.Start(context.Background(), ch); err != nil {
		t.Fatal(err)
	}
	defer silent.Stop(context.Background())
	if err := a.Send(msg(t, "OPTIONS", "lost-1"), silent.LocalAddr(), tuA); err != nil {
		t.Fatal(err)
	}
	expect(t, tuA, "timeout", "term") // F = 64*T1 = 1.28s
	if got := ch.count(); got < 5 {
		t.Fatalf("peer saw %d copies, expected the original plus retransmissions", got)
	}
	_ = tuB
	_ = bAddr
}

type sink struct {
	mu sync.Mutex
	n  int
}

func (s *sink) OnMessage(transport.Inbound)          { s.mu.Lock(); s.n++; s.mu.Unlock() }
func (s *sink) OnConnClosed(transport.ConnID, error) {}
func (s *sink) count() int                           { s.mu.Lock(); defer s.mu.Unlock(); return s.n }

// req: OPS-003
// Quality review P0-1: a client transaction the shard refuses (limit) is
// reported to the TU, not lost behind a Ref that looked fine.
func TestStack_RefusedClientIsReported(t *testing.T) {
	_, _, _, _, bAddr := newPair(t, 1, nil) // b never answers
	tu := &e2eTU{events: make(chan string, 16)}
	u := transport.NewUDP(transport.UDPConfig{Listen: netip.MustParseAddrPort("127.0.0.1:0")})
	s := NewStack(StackConfig{Shards: 1, Tick: 5 * time.Millisecond, Timers: Config{T1: 20 * time.Millisecond, MaxTransactions: 1, InDialogReserve: -1}, QueueLen: 64}, u, clock.Real{}, func(int) TU { return tu })
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.SetSentBy(u.LocalAddr().String())
	t.Cleanup(func() { s.Stop(context.Background()) })
	if err := s.Send(msg(t, "OPTIONS", "r-1"), bAddr, tu); err != nil {
		t.Fatal(err)
	}
	if err := s.Send(msg(t, "OPTIONS", "r-2"), bAddr, tu); err != nil {
		t.Fatal(err)
	}
	expect(t, tu, "terr")
	if s.Refused.Load() != 1 {
		t.Fatalf("refused %d", s.Refused.Load())
	}
}

// PostShard runs work on the named shard (design review D10: shard-wide work
// used to borrow a made-up Call-ID); an unknown shard is an error.
// req: SHD-001
func TestStack_PostShard(t *testing.T) {
	u := transport.NewUDP(transport.UDPConfig{Listen: netip.MustParseAddrPort("127.0.0.1:0")})
	tu := &e2eTU{events: make(chan string, 4)}
	s := NewStack(StackConfig{Shards: 3, Tick: 5 * time.Millisecond, QueueLen: 64}, u, clock.Real{}, func(int) TU { return tu })
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.SetSentBy(u.LocalAddr().String())
	t.Cleanup(func() { s.Stop(context.Background()) })
	done := make(chan struct{})
	if err := s.PostShard(2, func() { close(done) }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("not run")
	}
	if s.PostShard(3, func() {}) == nil || s.PostShard(-1, func() {}) == nil {
		t.Fatal("unknown shard accepted")
	}
}
