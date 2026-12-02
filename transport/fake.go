package transport

import (
	"context"
	"sync"
	"time"

	"sipstack/syntax"
)

// FakeClock is the time source of a Fake transport.
type FakeClock interface{ Now() time.Time }

// Action says what the Fake does with its n-th Send (1-based).
type Action struct {
	Drop          bool          // record the message but never deliver it (TPT-041)
	Copies        int           // deliver this many copies; 0 means one (TPT-043)
	Delay         time.Duration // deliver after this long, on the fake clock (TPT-042)
	HoldUntilNext bool          // deliver after the next message instead (reordering, TPT-043)
}

// Sent is one recorded Send.
type Sent struct {
	At  time.Time
	Dst Addr
	Msg *syntax.Message
}

// Fake is an in-memory transport for tests. Everything it sends is recorded
// with its time (TPT-040). Delivery goes to the Handler given to Connect, so
// two stacks can be wired through a Fake without sockets.
type Fake struct {
	clk   FakeClock
	after func(d time.Duration, fn func())

	mu      sync.Mutex
	sent    []Sent
	actions map[int]Action
	peer    Handler
	peerSrc Addr
	held    []func()
}

// NewFake creates a fake transport. after schedules fn at clk.Now()+d; with a
// virtual clock it fires only when that clock's timers are advanced.
func NewFake(clk FakeClock, after func(d time.Duration, fn func())) *Fake {
	return &Fake{clk: clk, after: after, actions: map[int]Action{}}
}

// Connect sets where delivered messages go and the source address they carry.
func (f *Fake) Connect(h Handler, src Addr) {
	f.mu.Lock()
	f.peer, f.peerSrc = h, src
	f.mu.Unlock()
}

// On sets the Action for the n-th Send.
func (f *Fake) On(n int, a Action) {
	f.mu.Lock()
	f.actions[n] = a
	f.mu.Unlock()
}

// Sent returns a copy of the record, in send order.
func (f *Fake) Sent() []Sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Sent(nil), f.sent...)
}

func (f *Fake) Start(ctx context.Context, h Handler) error { return nil }
func (f *Fake) Stop(ctx context.Context) error             { return nil }

// Send records m and delivers it as the Action for this send says.
func (f *Fake) Send(ctx context.Context, dst Addr, m *syntax.Message) error {
	f.mu.Lock()
	now := f.clk.Now()
	f.sent = append(f.sent, Sent{At: now, Dst: dst, Msg: m.Clone()})
	n := len(f.sent)
	act := f.actions[n]
	peer, src := f.peer, f.peerSrc
	f.mu.Unlock()
	if act.Drop || peer == nil {
		return nil
	}
	copies := act.Copies
	if copies <= 0 {
		copies = 1
	}
	deliver := func() {
		for i := 0; i < copies; i++ {
			peer.OnMessage(Inbound{Msg: m.Clone(), Src: src, At: f.clk.Now()})
		}
	}
	if act.HoldUntilNext {
		f.mu.Lock()
		f.held = append(f.held, deliver)
		f.mu.Unlock()
		return nil
	}
	f.run(deliver, act.Delay)
	f.mu.Lock()
	held := f.held
	f.held = nil
	f.mu.Unlock()
	for _, h := range held {
		f.run(h, act.Delay)
	}
	return nil
}

func (f *Fake) run(fn func(), d time.Duration) {
	if d > 0 && f.after != nil {
		f.after(d, fn)
		return
	}
	fn()
}
