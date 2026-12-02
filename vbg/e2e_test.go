package vbg_test

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"sipstack/test/botengine"
	"sipstack/vbg"
)

func listen(t *testing.T, serve func(net.Listener) error) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = serve(l) }()
	t.Cleanup(func() { _ = l.Close() })
	return l.Addr().String()
}

type events struct {
	mu sync.Mutex
	ev []vbg.Event
}

func (e *events) add(x vbg.Event) { e.mu.Lock(); e.ev = append(e.ev, x); e.mu.Unlock() }
func (e *events) has(op string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, x := range e.ev {
		if x.Op == op {
			return true
		}
	}
	return false
}

func wait(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out: " + what)
}

// The same session over both transports against the test bot engine:
// start, beep, echo, DTMF, transfer request and result, hangup, end.
// req: VBG-001, VBG-006, VBG-007, VBG-008, VBG-020
func TestBothTransports(t *testing.T) {
	e := &botengine.Engine{Token: "s3cret", Transfer: "sip:1002@pbx", Mode: "bridge", BeepMs: 100}
	urls := map[string]string{
		"ws":   "ws://" + listen(t, e.ServeWS) + "/v0/session",
		"grpc": "grpc://" + listen(t, e.ServeGRPC),
	}
	for i, name := range []string{"ws", "grpc"} {
		ev := &events{}
		s, err := vbg.Open(context.Background(), vbg.Config{URL: urls[name], Token: "s3cret"},
			&vbg.Msg{SessionID: "c-1-1", To: "1588", From: "0101234", CallerIDSource: "pai"}, ev.add)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		frame := make([]int16, 160)
		for j := 0; j < 20; j++ {
			frame[0] = int16(j)
			s.FromCaller(frame)
			time.Sleep(5 * time.Millisecond)
		}
		played := 0
		dst := make([]int16, 160)
		wait(t, name+" playback (beep 5 + echo)", func() bool {
			for s.Pull(dst) {
				played++
			}
			return played >= 20
		})
		s.Digit('9', 100)
		wait(t, name+" transfer request", func() bool { return ev.has("bot_transfer") })
		s.TransferResult(false, 486, "busy")
		s.Digit('#', 100)
		wait(t, name+" hangup", func() bool { return ev.has("bot_hangup") })
		s.End("bot_hangup", 0)
		wait(t, name+" end at the bot", func() bool {
			r := e.Sessions()
			return len(r) == i+1 && r[i].End != nil
		})
		r := e.Sessions()[i]
		if r.Transport != name || r.Start == nil || r.Start.SessionID != "c-1-1" || r.Start.From != "0101234" || r.FramesIn < 20 ||
			r.Digits != "9#" || len(r.Results) != 1 || r.Results[0].SIPCode != 486 || r.End.Reason != "bot_hangup" {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	// a wrong token is refused on both (VBG-008)
	for name, u := range urls {
		if _, err := vbg.Open(context.Background(), vbg.Config{URL: u, Token: "nope"}, &vbg.Msg{}, func(vbg.Event) {}); err == nil || !vbg.IsAuth(err) {
			t.Errorf("%s: bad token: %v", name, err)
		}
	}
	if e.Stats.Unauthorized.Load() != 2 {
		t.Fatalf("unauthorized %d", e.Stats.Unauthorized.Load())
	}
}

// Several bot engines: in turn, a refused one is skipped for Hold and the
// next one takes the call within the same connect time (vbgw-protocol 1장).
// req: VBG-010
func TestTargetsFailover(t *testing.T) {
	e := &botengine.Engine{BeepMs: 100}
	good := "ws://" + listen(t, e.ServeWS) + "/v0/session"
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := "ws://" + l.Addr().String() + "/v0/session"
	_ = l.Close() // nothing listens: refused at once
	tg := vbg.NewTargets(dead + ", " + good)
	tg.Hold = 200 * time.Millisecond
	open := func() {
		t.Helper()
		s, err := vbg.Open(context.Background(), vbg.Config{Targets: tg}, &vbg.Msg{SessionID: "s"}, func(vbg.Event) {})
		if err != nil {
			t.Fatal(err)
		}
		s.End("caller_hangup", 0)
	}
	open() // dead first: fails over to good
	if tg.Stats.Failovers.Load() != 1 {
		t.Fatalf("failovers %d", tg.Stats.Failovers.Load())
	}
	open() // good now in turn
	open() // dead is on hold: skipped, good used, no new failover
	if tg.Stats.Failovers.Load() != 1 || tg.Stats.Skipped.Load() == 0 {
		t.Fatalf("hold: failovers %d skipped %d", tg.Stats.Failovers.Load(), tg.Stats.Skipped.Load())
	}
	time.Sleep(250 * time.Millisecond)
	open() // good's turn
	open() // dead's turn again and the hold is over: tried (and fails over again)
	if tg.Stats.Failovers.Load() != 2 {
		t.Fatalf("after hold: failovers %d", tg.Stats.Failovers.Load())
	}
	wait(t, "5 sessions at the good engine", func() bool { return len(e.Sessions()) == 5 })
	// all down: the call fails within the connect time
	all := vbg.NewTargets(dead + "," + dead)
	t0 := time.Now()
	if _, err := vbg.Open(context.Background(), vbg.Config{Targets: all}, &vbg.Msg{}, func(vbg.Event) {}); err == nil || time.Since(t0) > 4*time.Second {
		t.Fatal("all down")
	}
}
