package vbg

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// pipeT is an in-memory transport: the test plays the bot engine.
type pipeT struct {
	toBot   chan *Msg
	fromBot chan *Msg
	closed  chan struct{}
	code    chan int
	once    sync.Once
	failErr error
}

func newPipe() *pipeT {
	return &pipeT{toBot: make(chan *Msg, 1000), fromBot: make(chan *Msg, 1000), closed: make(chan struct{}), code: make(chan int, 1)}
}

func (p *pipeT) Send(m *Msg) error {
	select {
	case <-p.closed:
		return io.EOF
	default:
	}
	p.toBot <- m
	return nil
}

func (p *pipeT) Recv() (*Msg, error) {
	select {
	case m, ok := <-p.fromBot:
		if !ok {
			if p.failErr != nil {
				return nil, p.failErr
			}
			return nil, io.EOF
		}
		return m, nil
	case <-p.closed:
		return nil, io.EOF
	}
}

func (p *pipeT) Close(code int) {
	p.once.Do(func() { p.code <- code; close(p.closed) })
}

type rig struct {
	p      *pipeT
	s      *Session
	mu     sync.Mutex
	events []Event
}

func open(t *testing.T, cfg Config) *rig { return openPipe(t, cfg, newPipe()) }

func openPipe(t *testing.T, cfg Config, p *pipeT) *rig {
	t.Helper()
	r := &rig{p: p}
	cfg.Dial = func(context.Context, string, string, int) (Transport, error) { return r.p, nil }
	s, err := Open(context.Background(), cfg, &Msg{SessionID: "c-3-1", Direction: "inbound", From: "0101234", To: "1588", Privacy: true}, func(e Event) {
		r.mu.Lock()
		r.events = append(r.events, e)
		r.mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	r.s = s
	t.Cleanup(func() { s.End("test", 0) })
	return r
}

func (r *rig) next(t *testing.T, typ string) *Msg {
	t.Helper()
	for {
		select {
		case m := <-r.p.toBot:
			if m.Type == typ {
				return m
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("no %s to the bot", typ)
		}
	}
}

func (r *rig) event(t *testing.T, op string) Event {
	t.Helper()
	for i := 0; i < 200; i++ {
		r.mu.Lock()
		for _, e := range r.events {
			if e.Op == op {
				r.mu.Unlock()
				return e
			}
		}
		r.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no event %s", op)
	return Event{}
}

func pcmBytes(frames int, v int16) []byte {
	b := make([]byte, frames*FrameBytes)
	for i := 0; i < len(b); i += 2 {
		binary.LittleEndian.PutUint16(b[i:], uint16(v))
	}
	return b
}

// req: VBG-001, VBG-002, VBG-007
func TestStartAudioEnd(t *testing.T) {
	r := open(t, Config{})
	st := r.next(t, TStart)
	if st.SessionID != "c-3-1" || st.From != "" || !st.Privacy || st.To != "1588" || st.Version != Version || st.Audio == nil || st.Audio.Rate != 8000 {
		t.Fatalf("start %+v", st)
	}
	f := make([]int16, 160)
	f[0], f[159] = -2, 300
	r.s.FromCaller(f)
	a := r.next(t, TAudio)
	if len(a.PCM) != FrameBytes || int16(binary.LittleEndian.Uint16(a.PCM)) != -2 || binary.LittleEndian.Uint16(a.PCM[318:]) != 300 {
		t.Fatalf("audio %d", len(a.PCM))
	}
	r.s.Digit('5', 120)
	if d := r.next(t, TDTMF); d.Digit != "5" || d.DurationMs != 120 {
		t.Fatal("dtmf")
	}
	r.s.End("caller_hangup", 0)
	if e := r.next(t, TEnd); e.Reason != "caller_hangup" {
		t.Fatal("end")
	}
	if code := <-r.p.code; code != 1000 {
		t.Fatalf("close %d", code)
	}
}

// req: VBG-003
func TestPlaybackQueueAndFlowControl(t *testing.T) {
	r := open(t, Config{PlayFrames: 10})
	r.p.fromBot <- &Msg{Type: TAudio, PCM: pcmBytes(3, 7)}  // 3 frames in one message
	r.p.fromBot <- &Msg{Type: TAudio, PCM: pcmBytes(20, 9)} // more than the queue holds
	time.Sleep(50 * time.Millisecond)
	r.s.mu.Lock()
	queued := r.s.frames
	r.s.mu.Unlock()
	if queued != 10 {
		t.Fatalf("queued %d, want the queue full and the reader waiting", queued)
	}
	dst := make([]int16, 160)
	got := 0
	for i := 0; i < 100 && got < 23; i++ {
		if r.s.Pull(dst) {
			got++
		} else {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if got != 23 || dst[0] != 9 {
		t.Fatalf("played %d (nothing dropped expected)", got)
	}
	if r.s.Pull(dst) {
		t.Fatal("empty queue played")
	}
}

// req: VBG-004
func TestToBotDropsOldest(t *testing.T) {
	p := newPipe()
	p.toBot = make(chan *Msg, 1) // start fits, then the writer blocks: the bot reads nothing
	r := openPipe(t, Config{BotFrames: 5}, p)
	before := Counters.DroppedToBot.Load()
	for i := 0; i < 50; i++ {
		f := make([]int16, 160)
		f[0] = int16(i)
		r.s.FromCaller(f) // never blocks
	}
	if Counters.DroppedToBot.Load()-before < 40 {
		t.Fatalf("dropped %d", Counters.DroppedToBot.Load()-before)
	}
	// the bot reads again: what is left are the newest frames (the oldest
	// were dropped; function review F11), at most one older one in flight
	var got []int
	deadline := time.After(time.Second)
	for len(got) < 6 {
		select {
		case m := <-p.toBot:
			if m.Type == TAudio && len(m.PCM) >= 2 {
				got = append(got, int(int16(m.PCM[0])|int16(m.PCM[1])<<8))
			}
		case <-deadline:
			if len(got) == 0 {
				t.Fatal("no audio after the bot read again")
			}
			goto check
		}
	}
check:
	if last := got[len(got)-1]; last != 49 {
		t.Fatalf("newest frame lost: got %v", got)
	}
	old := 0
	for _, v := range got {
		if v < 45 {
			old++
		}
	}
	if old > 1 {
		t.Fatalf("old frames kept: %v", got)
	}
}

// req: VBG-005
func TestMarksAndClear(t *testing.T) {
	r := open(t, Config{})
	r.p.fromBot <- &Msg{Type: TMark, Name: "now"} // nothing queued: reached at once
	if m := r.next(t, TMark); m.Name != "now" || m.Cleared {
		t.Fatalf("%+v", m)
	}
	r.p.fromBot <- &Msg{Type: TAudio, PCM: pcmBytes(2, 1)}
	r.p.fromBot <- &Msg{Type: TMark, Name: "a"}
	r.p.fromBot <- &Msg{Type: TAudio, PCM: pcmBytes(5, 2)}
	r.p.fromBot <- &Msg{Type: TMark, Name: "b"}
	r.p.fromBot <- &Msg{Type: "future_thing"}
	time.Sleep(50 * time.Millisecond)
	dst := make([]int16, 160)
	r.s.Pull(dst)
	r.s.Pull(dst) // the second frame: mark a is reached with it
	if m := r.next(t, TMark); m.Name != "a" || m.Cleared {
		t.Fatalf("%+v", m)
	}
	r.p.fromBot <- &Msg{Type: TClear}
	if m := r.next(t, TMark); m.Name != "b" || !m.Cleared {
		t.Fatalf("cleared %+v", m)
	}
	if r.s.Pull(dst) {
		t.Fatal("audio left after clear")
	}
	if Counters.Unknown.Load() == 0 {
		t.Fatal("unknown message not counted")
	}
}

// req: VBG-006, VBG-007
func TestBotRequests(t *testing.T) {
	r := open(t, Config{})
	r.p.fromBot <- &Msg{Type: TTransfer, Target: "sip:1002@pbx", Mode: "bridge"}
	if e := r.event(t, "bot_transfer"); e.Target != "sip:1002@pbx" || e.Mode != "bridge" {
		t.Fatalf("%+v", e)
	}
	r.s.TransferResult(false, 486, "busy")
	if m := r.next(t, TTransferResult); m.OK || m.SIPCode != 486 {
		t.Fatalf("%+v", m)
	}
	r.p.fromBot <- &Msg{Type: TTransfer, Target: "x", Mode: "teleport"}
	if m := r.next(t, TTransferResult); m.OK || m.Reason != "bad transfer" {
		t.Fatal("bad transfer not refused")
	}
	r.p.fromBot <- &Msg{Type: TSendDTMF, Digits: "12#"}
	if e := r.event(t, "send_dtmf"); e.Digits != "12#" || e.DurMs != 100 {
		t.Fatalf("%+v", e)
	}
	r.p.fromBot <- &Msg{Type: TSendDTMF, Digits: "12X"}
	r.p.fromBot <- &Msg{Type: THangup, Reason: "done"}
	if e := r.event(t, "bot_hangup"); e.Reason != "done" {
		t.Fatal(e)
	}
	r.s.End("bot_hangup", 0)
	if e := r.next(t, TEnd); e.Reason != "bot_hangup" {
		t.Fatal("end after bot hangup")
	}
}

// req: VBG-009, VBG-010
func TestLimitsAndLoss(t *testing.T) {
	r := open(t, Config{MaxCtlPerSec: 5})
	for i := 0; i < 10; i++ {
		r.p.fromBot <- &Msg{Type: TClear}
	}
	if e := r.event(t, "bot_lost"); e.Reason != "protocol_error: too many control messages" {
		t.Fatalf("%+v", e)
	}
	if code := <-r.p.code; code != 1008 {
		t.Fatalf("close %d", code)
	}
	r = open(t, Config{})
	r.p.fromBot <- &Msg{Type: TAudio, PCM: make([]byte, 100)} // not a frame multiple
	if e := r.event(t, "bot_lost"); e.Reason != "protocol_error: audio size" {
		t.Fatal(e)
	}
	// the largest message is 16000 bytes (50 frames): exactly that plays, one
	// frame more is a protocol error (VBG-002; function review F11)
	r = open(t, Config{PlayFrames: 100})
	r.p.fromBot <- &Msg{Type: TAudio, PCM: pcmBytes(50, 1)}
	time.Sleep(30 * time.Millisecond)
	r.s.mu.Lock()
	queued := r.s.frames
	r.s.mu.Unlock()
	if queued != 50 {
		t.Fatalf("16000 bytes: %d frames queued", queued)
	}
	r.p.fromBot <- &Msg{Type: TAudio, PCM: pcmBytes(51, 1)}
	if e := r.event(t, "bot_lost"); e.Reason != "protocol_error: audio size" {
		t.Fatal(e)
	}
	r = open(t, Config{})
	r.p.failErr = errors.New("reset")
	close(r.p.fromBot)
	if e := r.event(t, "bot_lost"); e.Reason != "connection" {
		t.Fatal(e)
	}
	// connection refused, and a bot engine that never answers within the timeout
	cfg := Config{Dial: func(context.Context, string, string, int) (Transport, error) { return nil, errors.New("refused") }}
	if _, err := Open(context.Background(), cfg, &Msg{}, func(Event) {}); err == nil {
		t.Fatal("refused dial")
	}
	cfg = Config{ConnectTimeout: 50 * time.Millisecond, Dial: func(ctx context.Context, _, _ string, _ int) (Transport, error) {
		<-ctx.Done()
		time.Sleep(10 * time.Millisecond)
		return newPipe(), nil
	}}
	t0 := time.Now()
	if _, err := Open(context.Background(), cfg, &Msg{}, func(Event) {}); err == nil || time.Since(t0) > time.Second {
		t.Fatal("timeout")
	}
}

// The counters move with what a session does (VBG-026).
// req: VBG-026
func TestCounters(t *testing.T) {
	s0, f0, c0 := Counters.Sessions.Load(), Counters.FramesToBot.Load(), Counters.CtlIn.Load()
	r := open(t, Config{})
	r.next(t, TStart)
	r.s.FromCaller(make([]int16, 160))
	r.next(t, TAudio)
	r.p.fromBot <- &Msg{Type: TAudio, PCM: pcmBytes(1, 3)}
	r.p.fromBot <- &Msg{Type: TClear}
	time.Sleep(30 * time.Millisecond)
	if Counters.Sessions.Load() != s0+1 || Counters.FramesToBot.Load() < f0+1 || Counters.CtlIn.Load() < c0+1 {
		t.Fatal("counters did not move")
	}
}

// A bot engine that does not accept TCP is put on hold, and the targets are
// not healthy until one answers again (HAA-002).
// req: HAA-002
func TestTargetsProbe(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	up := "ws://" + l.Addr().String() + "/bot"
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	down := "grpc://" + l2.Addr().String()
	_ = l2.Close()
	tg := NewTargets(down + "," + up)
	tg.Probe(context.Background(), time.Second)
	if !tg.Healthy() || len(tg.failed) != 1 {
		t.Fatalf("one up: healthy %v failed %v", tg.Healthy(), tg.failed)
	}
	_ = l.Close()
	tg.Probe(context.Background(), time.Second)
	if tg.Healthy() {
		t.Fatal("both down but healthy")
	}
	if NewTargets("").Healthy() || hostPort("ws://h/x") != "h:80" || hostPort("grpc://h") != "" {
		t.Fatal("edge cases")
	}
}
