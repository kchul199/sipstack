package b2b

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"sipstack/mctl"
	"sipstack/media"
	"sipstack/mediasrv"
	"sipstack/vbg"
)

// mediaProc is one media process in the test, which can be cut off.
type mediaProc struct {
	srv  *mediasrv.Server
	addr string
	l    net.Listener
	mu   sync.Mutex
	open bool
	last *mctl.Conn
}

func newMediaProc(t *testing.T, base int) *mediaProc {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := mediasrv.New(mediasrv.Config{Pool: &media.PortPool{Min: base, Max: base + 19, IP: netip.MustParseAddr("127.0.0.1")},
		Epoch: uint64(base), Heartbeat: 20 * time.Millisecond, Dead: 100 * time.Millisecond})
	go func() { _ = s.Serve(l) }()
	t.Cleanup(func() { _ = l.Close() })
	return &mediaProc{srv: s, addr: l.Addr().String(), l: l, open: true}
}

func (m *mediaProc) node(name string) *MediaNode {
	return &MediaNode{Name: name, Dial: func(ctx context.Context, onEvt func(*mctl.Conn, *mctl.Msg)) (*mctl.Conn, error) {
		m.mu.Lock()
		open := m.open
		m.mu.Unlock()
		if !open {
			return nil, net.ErrClosed
		}
		c, err := mctl.Dial(ctx, "tcp", m.addr, mctl.Config{Role: mctl.RoleSignal, Epoch: 77, Heartbeat: 20 * time.Millisecond, Dead: 100 * time.Millisecond, OnEvt: onEvt})
		if err == nil {
			m.mu.Lock()
			m.last = c
			m.mu.Unlock()
		}
		return c, err
	}}
}

// cut drops the current connection; dead also refuses new ones (the process died).
func (m *mediaProc) cut(dead bool) {
	m.mu.Lock()
	if dead {
		m.open = false
	}
	c := m.last
	m.mu.Unlock()
	_ = c.Close()
}

type evRec struct {
	mu  sync.Mutex
	evs []string
}

func (e *evRec) add(callID, mid, op string, a json.RawMessage) {
	e.mu.Lock()
	e.evs = append(e.evs, callID+" "+mid+" "+op+" "+string(a))
	e.mu.Unlock()
}

func (e *evRec) count(s string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, x := range e.evs {
		if len(x) >= len(s) && x[:len(s)] == s {
			n++
		}
	}
	return n
}

func alloc(t *testing.T, p *MediaPool, mid, callID string) int {
	t.Helper()
	ch := make(chan struct {
		port int
		err  error
	}, 1)
	p.Alloc(mid, callID, func(_ netip.Addr, port int, err error) {
		ch <- struct {
			port int
			err  error
		}{port, err}
	})
	r := <-ch
	if r.err != nil {
		t.Fatalf("alloc %s: %v", mid, r.err)
	}
	return r.port
}

func pool2(t *testing.T) (*MediaPool, *mediaProc, *mediaProc, *evRec) {
	m1, m2 := newMediaProc(t, 47000), newMediaProc(t, 47100)
	ev := &evRec{}
	p := &MediaPool{Grace: 300 * time.Millisecond, OnEvent: ev.add, Nodes: []*MediaNode{m1.node("m1"), m2.node("m2")}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p.Run(ctx)
	waitFor(t, "both media up", func() bool { return p.Up() == 2 })
	return p, m1, m2, ev
}

// New calls spread over the processes by load; a call's second leg goes
// with its first; a draining process is passed over (MCT-011, MCT-012).
// req: MCT-011, MCT-012
func TestPoolPlacement(t *testing.T) {
	p, m1, m2, _ := pool2(t)
	in := func(port int, m *mediaProc) bool {
		return (m == m1 && port >= 47000 && port < 47100) || (m == m2 && port >= 47100)
	}
	a1 := alloc(t, p, "c-77-1", "call-1")
	a2 := alloc(t, p, "c-77-2", "call-2")
	if (in(a1, m1) && in(a2, m1)) || (in(a1, m2) && in(a2, m2)) {
		t.Fatalf("both calls on one process: %d %d", a1, a2)
	}
	b1 := alloc(t, p, "c-77-3", "call-1") // B leg of call-1
	if in(a1, m1) != in(b1, m1) {
		t.Fatalf("B leg on another process: A %d B %d", a1, b1)
	}
	if got := p.Busy(); got[0]+got[1] != 3 {
		t.Fatalf("busy %v", got)
	}
	// the process with fewer calls drains: new calls go to the other
	light := m2
	if p.Busy()[1] > p.Busy()[0] {
		light = m1
	}
	var c *mctl.Conn
	light.mu.Lock()
	c = light.last
	light.mu.Unlock()
	if err := c.Do(context.Background(), "drain", "", map[string]any{"on": true}, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		port := alloc(t, p, "c-77-1"+string(rune('0'+i)), "new-"+string(rune('0'+i)))
		if in(port, light) {
			t.Fatalf("alloc on the draining process: %d", port)
		}
	}
	if p.Stats.Failovers.Load() == 0 {
		t.Fatal("no failover counted")
	}
	p.Release("c-77-3", "")
	if p.Busy()[0]+p.Busy()[1] != 5 {
		t.Fatalf("after release %v", p.Busy())
	}
}

// A media process dies: its calls end with released/media_lost (so the
// B2BUA hangs them up, MCT-009) and new calls go to the other; a short cut
// that comes back within Grace keeps the calls (sync, MCT-010).
// req: MCT-015, MCT-009, MCT-010
func TestPoolLossAndReconnect(t *testing.T) {
	p, m1, m2, ev := pool2(t)
	for i := 0; i < 4; i++ {
		alloc(t, p, "c-77-"+string(rune('1'+i)), "call-"+string(rune('1'+i)))
	}
	on1 := p.Busy()[0]
	// a cut that heals: the calls stay
	m1.cut(false)
	waitFor(t, "reconnect", func() bool { return p.Stats.Reconnects.Load() == 1 && p.Up() == 2 })
	time.Sleep(400 * time.Millisecond) // past Grace
	if ev.count("") != 0 || p.Stats.Synced.Load() != uint64(on1) || m1.srv.Calls() != on1 {
		t.Fatalf("after a short cut: events %d synced %d media calls %d", ev.count(""), p.Stats.Synced.Load(), m1.srv.Calls())
	}
	// m1 dies: its calls end after Grace, m2's stay
	m1.cut(true)
	waitFor(t, "calls of m1 ended", func() bool { return ev.count("call-") == on1 })
	for _, x := range ev.evs {
		if len(x) < 10 || !contains(x, "released") || !contains(x, "media_lost") {
			t.Fatalf("event %q", x)
		}
	}
	if p.Busy()[0] != 0 || p.Busy()[1] != 4-on1 || m2.srv.Calls() != 4-on1 {
		t.Fatalf("busy %v, m2 calls %d", p.Busy(), m2.srv.Calls())
	}
	alloc(t, p, "c-77-9", "call-9") // goes to m2
	if p.Busy()[1] != 5-on1 {
		t.Fatalf("new call not on m2: %v", p.Busy())
	}
	// m1 comes back (a new process): it is used again
	m1.mu.Lock()
	m1.open = true
	m1.mu.Unlock()
	waitFor(t, "m1 back", func() bool { return p.Up() == 2 })
	// both dead: no media for a new call
	m1.cut(true)
	m2.cut(true)
	waitFor(t, "all down", func() bool { return p.Up() == 0 })
	p.Alloc("c-77-20", "call-20", func(_ netip.Addr, _ int, err error) {
		if err == nil {
			t.Error("alloc with no media")
		}
	})
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// Bot readiness: a process counts only after it answered a poll and says its
// bot engine is ok; one without a bot engine does not (HAA-002, HAA-005).
// req: HAA-002, HAA-005
func TestPoolBotUp(t *testing.T) {
	m1 := newMediaProc(t, 47200) // no bot engine
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { _ = l.Close() })
	s := mediasrv.New(mediasrv.Config{Pool: &media.PortPool{Min: 47300, Max: 47319, IP: netip.MustParseAddr("127.0.0.1")},
		Epoch: 9, Heartbeat: 20 * time.Millisecond, Dead: 100 * time.Millisecond, Bot: vbg.Config{URL: "ws://127.0.0.1:1/bot"}})
	go func() { _ = s.Serve(l) }()
	m2 := &mediaProc{srv: s, addr: l.Addr().String(), l: l, open: true}
	p := &MediaPool{Poll: 50 * time.Millisecond, Nodes: []*MediaNode{m1.node("m1")}}
	if p.BotUp() != 0 {
		t.Fatal("bot up before any poll")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p.Run(ctx)
	waitFor(t, "media up", func() bool { return p.Up() == 1 })
	time.Sleep(150 * time.Millisecond)
	if p.BotUp() != 0 {
		t.Fatal("a process without a bot engine counted")
	}
	q := &MediaPool{Poll: 50 * time.Millisecond, Nodes: []*MediaNode{m2.node("m2")}}
	q.Run(ctx)
	waitFor(t, "bot up", func() bool { return q.BotUp() == 1 })
	m2.cut(true)
	waitFor(t, "bot down with its process", func() bool { return q.BotUp() == 0 })
}

// Accepting counts connected processes that are neither draining nor full,
// from the polls; /readyz uses it so a node whose media cannot take calls
// is not ready (service review V3).
// req: HAA-002, MCT-012
func TestPoolAccepting(t *testing.T) {
	m1 := newMediaProc(t, 47400)
	p := &MediaPool{Poll: 30 * time.Millisecond, Nodes: []*MediaNode{m1.node("m1")}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p.Run(ctx)
	waitFor(t, "media up", func() bool { return p.Up() == 1 })
	waitFor(t, "accepting", func() bool { return p.Accepting() == 1 })
	m1.srv.SetDraining(true)
	waitFor(t, "draining media not accepting", func() bool { return p.Accepting() == 0 })
	m1.srv.SetDraining(false)
	waitFor(t, "accepting again", func() bool { return p.Accepting() == 1 })
}

// The per-leg commands go to the leg's process: start, send, update,
// bridge (both legs on one process), transfer result, release; a leg the
// pool does not know gets no media (MCT-011).
// req: MCT-011
func TestPoolCommands(t *testing.T) {
	p, m1, m2, _ := pool2(t)
	pa := alloc(t, p, "c-77-1", "call-1")
	alloc(t, p, "c-77-2", "call-1") // B with A
	srv := m1.srv
	if pa >= 47100 {
		srv = m2.srv
	}
	done := make(chan error, 4)
	peer := netip.MustParseAddrPort("127.0.0.1:47999")
	p.Start("c-77-1", Params{Remote: peer, PT: 0, DTMF: 101}, "bridge_only", nil, func(err error) { done <- err })
	p.Start("c-77-2", Params{Remote: peer, PT: 0, DTMF: 101}, "bridge_only", nil, func(err error) { done <- err })
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	p.Bridge("c-77-1", "c-77-2", func(err error) { done <- err })
	if err := <-done; err != nil {
		t.Fatal("bridge:", err)
	}
	p.Send("c-77-1", true)
	p.Update("c-77-1", Params{Remote: peer, PT: 0, DTMF: 101}, true)
	p.TransferResult("c-77-1", true, 200, "")
	p.Bridge("c-77-1", "nope", func(err error) { done <- err })
	if err := <-done; err == nil {
		t.Fatal("bridge with an unknown leg")
	}
	p.Start("nope", Params{Remote: peer, PT: 0, DTMF: 101}, "echo", nil, func(err error) { done <- err })
	if err := <-done; err == nil {
		t.Fatal("start of an unknown leg")
	}
	p.Release("c-77-1", "")
	p.Release("c-77-2", "")
	waitFor(t, "released on the process", func() bool { return srv.Calls() == 0 })
}

// slowMedia is a media process stand-in whose alloc answers after delay;
// it records the commands it got and can send an event for a call.
type slowMedia struct {
	mu    sync.Mutex
	delay time.Duration
	cmds  []string
	conn  *mctl.Conn
	addr  string
}

func newSlowMedia(t *testing.T, delay time.Duration) *slowMedia {
	m := &slowMedia{delay: delay}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	m.addr = l.Addr().String()
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			c, err := mctl.Accept(nc, mctl.Config{Role: mctl.RoleMedia, Heartbeat: 20 * time.Millisecond, Dead: time.Second,
				OnCmd: func(_ *mctl.Conn, msg *mctl.Msg) (any, *mctl.Error) {
					m.mu.Lock()
					m.cmds = append(m.cmds, msg.Op+" "+msg.Call)
					d := m.delay
					m.mu.Unlock()
					if msg.Op == "alloc" {
						time.Sleep(d)
						return map[string]any{"addr": "127.0.0.1", "rtp": 40000}, nil
					}
					return nil, nil
				}})
			if err == nil {
				m.mu.Lock()
				m.conn = c
				m.mu.Unlock()
			}
		}
	}()
	return m
}

func (m *slowMedia) node(name string) *MediaNode {
	return &MediaNode{Name: name, Dial: func(ctx context.Context, onEvt func(*mctl.Conn, *mctl.Msg)) (*mctl.Conn, error) {
		return mctl.Dial(ctx, "tcp", m.addr, mctl.Config{Role: mctl.RoleSignal, Epoch: 77, Heartbeat: 20 * time.Millisecond, Dead: time.Second, OnEvt: onEvt})
	}}
}

func (m *slowMedia) got(cmd string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.cmds {
		if c == cmd {
			return true
		}
	}
	return false
}

// A leg released while its alloc is in flight is not kept: when the alloc
// answers, the pool releases it on the process and counts nothing (function
// review F2: the leg stayed in the maps and in the load count for good).
// req: MCT-011
func TestPoolReleaseDuringAlloc(t *testing.T) {
	sm := newSlowMedia(t, 150*time.Millisecond)
	p := &MediaPool{Nodes: []*MediaNode{sm.node("s")}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p.Run(ctx)
	waitFor(t, "media up", func() bool { return p.Up() == 1 })
	done := make(chan error, 1)
	p.Alloc("c-77-1", "call-1", func(_ netip.Addr, _ int, err error) { done <- err })
	time.Sleep(30 * time.Millisecond)
	p.Release("c-77-1", "")
	if err := <-done; err == nil {
		t.Fatal("alloc of a released leg succeeded")
	}
	waitFor(t, "release sent", func() bool { return sm.got("release c-77-1") })
	if b := p.Busy(); b[0] != 0 {
		t.Fatalf("busy %v", b)
	}
}

// An alloc that times out on one process goes to the next; when the first
// one answers late and later reports on that leg (its lease ran out), the
// event is dropped and the stray leg released there: the call, which lives
// on the second process, goes on (function review F1).
// req: MCT-012
func TestPoolLateAllocOnOtherProcess(t *testing.T) {
	slow := newSlowMedia(t, 700*time.Millisecond) // over the 500 ms command timeout
	fast := newSlowMedia(t, 0)
	ev := &evRec{}
	p := &MediaPool{OnEvent: ev.add, Nodes: []*MediaNode{slow.node("slow"), fast.node("fast")}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p.Run(ctx)
	waitFor(t, "media up", func() bool { return p.Up() == 2 })
	alloc(t, p, "c-77-1", "call-1")
	if !fast.got("alloc c-77-1") {
		t.Fatal("no failover to the second process")
	}
	waitFor(t, "late alloc done", func() bool { return slow.got("alloc c-77-1") })
	time.Sleep(800 * time.Millisecond)
	slow.mu.Lock()
	c := slow.conn
	slow.mu.Unlock()
	_ = c.Event("released", "c-77-1", map[string]any{"reason": "lease"})
	_ = c.Event("rx_silence", "c-77-1", nil)
	waitFor(t, "stray leg released", func() bool { return slow.got("release c-77-1") })
	if n := ev.count("call-1"); n != 0 {
		t.Fatalf("events of the stray leg reached the call: %v", ev.evs)
	}
}
