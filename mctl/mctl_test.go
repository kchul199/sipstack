package mctl

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// req: MCT-002
func TestFrames(t *testing.T) {
	var b bytes.Buffer
	in := &Msg{T: KindCmd, ID: 7, Op: "alloc", Call: "c-3-1", A: json.RawMessage(`{"codecs":["PCMU"]}`)}
	if err := WriteFrame(&b, in); err != nil {
		t.Fatal(err)
	}
	if n := binary.BigEndian.Uint32(b.Bytes()); int(n) != b.Len()-4 {
		t.Fatalf("length %d of %d", n, b.Len())
	}
	out, err := ReadFrame(&b)
	if err != nil || out.ID != 7 || out.Op != "alloc" || out.Call != "c-3-1" || string(out.A) != `{"codecs":["PCMU"]}` {
		t.Fatalf("%+v %v", out, err)
	}
	frame := func(body []byte) *bytes.Reader {
		return bytes.NewReader(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
	}
	for name, r := range map[string]*bytes.Reader{
		"zero":     bytes.NewReader([]byte{0, 0, 0, 0}),
		"too long": bytes.NewReader(binary.BigEndian.AppendUint32(nil, MaxFrame+1)),
		"not json": frame([]byte("hello")),
		"no kind":  frame([]byte(`{"op":"x"}`)),
		"array":    frame([]byte(`[1,2]`)),
	} {
		if _, err := ReadFrame(r); !errors.Is(err, ErrFrame) {
			t.Errorf("%s: %v", name, err)
		}
	}
	big := &Msg{T: KindEvt, A: json.RawMessage(`"` + string(bytes.Repeat([]byte("x"), MaxFrame)) + `"`)}
	if err := WriteFrame(&b, big); !errors.Is(err, ErrFrame) {
		t.Errorf("oversized write: %v", err)
	}
}

// req: MCT-002
func FuzzMctlFrame(f *testing.F) {
	f.Add([]byte(`{"t":"cmd","id":1,"op":"alloc","call":"c-1-1","a":{}}`))
	f.Add([]byte(`{"t":"hello","v":"0.1","role":"media","ports":[1,2]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Decode(b)
		if err != nil {
			return
		}
		var buf bytes.Buffer
		if len(b) <= MaxFrame {
			if err := WriteFrame(&buf, m); err == nil {
				if _, err := ReadFrame(&buf); err != nil {
					t.Fatalf("written frame does not read: %v", err)
				}
			}
		}
	})
}

// pair runs a media server on loopback and dials it.
func pair(t *testing.T, media, signal Config) (*Conn, chan *Conn, net.Listener) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	accepted := make(chan *Conn, 4)
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			if c, err := Accept(nc, media); err == nil {
				accepted <- c
			} else {
				accepted <- nil
			}
		}
	}()
	c, err := Dial(context.Background(), "tcp", l.Addr().String(), signal)
	if err != nil {
		return nil, accepted, l
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, accepted, l
}

// req: MCT-003, MCT-013
func TestHello(t *testing.T) {
	media := Config{Role: RoleMedia, Node: "med-1", Epoch: 7, Token: "s3cret", Hello: func(m *Msg) { m.Addr, m.Ports, m.Calls = "10.0.0.5", []int{20000, 29999}, 3 }}
	c, acc, l := pair(t, media, Config{Role: RoleSignal, Node: "sig-a", Epoch: 3, Token: "s3cret"})
	if c == nil {
		t.Fatal("dial failed")
	}
	if c.Peer.Role != RoleMedia || c.Peer.Node != "med-1" || c.Peer.Epoch != 7 || c.Peer.Addr != "10.0.0.5" || c.Peer.Calls != 3 || c.Peer.Token != "" {
		t.Fatalf("media hello %+v", c.Peer)
	}
	if m := <-acc; m == nil || m.Peer.Node != "sig-a" || m.Peer.Epoch != 3 {
		t.Fatalf("signal hello %+v", m)
	}
	// wrong token: refused with auth
	if _, err := Dial(context.Background(), "tcp", l.Addr().String(), Config{Role: RoleSignal, Token: "nope"}); err == nil {
		t.Fatal("wrong token accepted")
	} else if e := new(Error); !errors.As(err, &e) || e.Code != ErrAuth {
		t.Fatalf("wrong token: %v", err)
	}
	// another major version: refused
	nc, _ := net.Dial("tcp", l.Addr().String())
	_ = WriteFrame(nc, &Msg{T: KindHello, V: "1.0", Role: RoleSignal, Token: "s3cret"})
	_ = nc.SetReadDeadline(time.Now().Add(time.Second))
	m, err := ReadFrame(nc)
	if err != nil || m.Err == nil || m.Err.Code != ErrVersion {
		t.Fatalf("version: %+v %v", m, err)
	}
	_ = nc.Close()
}

// req: MCT-004
func TestCommandsAndEvents(t *testing.T) {
	var mu sync.Mutex
	var evs []*Msg
	evt := make(chan struct{}, 10)
	media := Config{Role: RoleMedia, OnCmd: func(c *Conn, m *Msg) (any, *Error) {
		switch m.Op {
		case "alloc":
			return map[string]any{"addr": "10.0.0.5", "rtp": 20000}, nil
		case "slow":
			time.Sleep(300 * time.Millisecond)
			return nil, nil
		case "fail":
			return nil, &Error{Code: ErrNoPorts, Msg: "range exhausted"}
		}
		return nil, &Error{Code: ErrUnknownOp, Msg: m.Op}
	}}
	signal := Config{Role: RoleSignal, Timeout: 100 * time.Millisecond, OnEvt: func(c *Conn, m *Msg) {
		mu.Lock()
		evs = append(evs, m)
		mu.Unlock()
		evt <- struct{}{}
	}}
	c, acc, _ := pair(t, media, signal)
	mc := <-acc
	var res struct {
		Addr string
		RTP  int
	}
	// many commands at once: each response reaches its own caller
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var r struct{ RTP int }
			if err := c.Do(context.Background(), "alloc", "c-1-1", nil, &r); err != nil || r.RTP != 20000 {
				t.Errorf("alloc %v %v", r, err)
			}
		}()
	}
	wg.Wait()
	if err := c.Do(context.Background(), "alloc", "c-1-1", map[string]any{"codecs": []string{"PCMU"}}, &res); err != nil || res.Addr != "10.0.0.5" {
		t.Fatalf("alloc %+v %v", res, err)
	}
	if err := c.Do(context.Background(), "fail", "c-1-1", nil, nil); err == nil {
		t.Fatal("error not returned")
	} else if e := new(Error); !errors.As(err, &e) || e.Code != ErrNoPorts {
		t.Fatalf("fail: %v", err)
	}
	if err := c.Do(context.Background(), "bogus", "", nil, nil); err == nil || err.(*Error).Code != ErrUnknownOp {
		t.Fatalf("unknown op: %v", err)
	}
	// a slow command times out; its late answer is dropped and counted; pings go on meanwhile
	if err := c.Do(context.Background(), "slow", "c-1-2", nil, nil); !errors.Is(err, ErrTimeout) {
		t.Fatalf("slow: %v", err)
	}
	time.Sleep(400 * time.Millisecond)
	if c.Stats.Late.Load() != 1 || c.Stats.Timeouts.Load() != 1 {
		t.Fatalf("late %d timeouts %d", c.Stats.Late.Load(), c.Stats.Timeouts.Load())
	}
	// DoAsync never blocks the caller
	got := make(chan error, 1)
	start := time.Now()
	c.DoAsync("slow", "c-1-3", nil, time.Second, func(_ json.RawMessage, err error) { got <- err })
	if time.Since(start) > 20*time.Millisecond {
		t.Fatal("DoAsync blocked")
	}
	if err := <-got; err != nil {
		t.Fatalf("async: %v", err)
	}
	// events in order with a sequence number
	for _, op := range []string{"dtmf", "rx_silence", "bot_hangup"} {
		if err := mc.Event(op, "c-1-1", map[string]any{"digit": "5"}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		<-evt
	}
	mu.Lock()
	defer mu.Unlock()
	for i, want := range []string{"dtmf", "rx_silence", "bot_hangup"} {
		if evs[i].Op != want || evs[i].Seq != uint64(i+1) || evs[i].Call != "c-1-1" {
			t.Fatalf("event %d: %+v", i, evs[i])
		}
	}
}

// req: MCT-008
func TestHeartbeatDeath(t *testing.T) {
	media := Config{Role: RoleMedia, Heartbeat: 20 * time.Millisecond, Dead: 80 * time.Millisecond}
	signal := Config{Role: RoleSignal, Heartbeat: 20 * time.Millisecond, Dead: 80 * time.Millisecond}
	c, acc, _ := pair(t, media, signal)
	mc := <-acc
	time.Sleep(200 * time.Millisecond) // pings keep both alive
	if c.Err() != nil || mc.Err() != nil {
		t.Fatalf("died while pinging: %v %v", c.Err(), mc.Err())
	}
	// a peer that answered hello and then hangs: socket open, nothing more
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		nc, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = ReadFrame(nc)
		_ = WriteFrame(nc, &Msg{T: KindHello, V: Version, Role: RoleMedia})
		time.Sleep(2 * time.Second)
		_ = nc.Close()
	}()
	closed := make(chan error, 1)
	signal.OnClose = func(_ *Conn, err error) { closed <- err }
	hc, err := Dial(context.Background(), "tcp", l.Addr().String(), signal)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hc.Close() }()
	select {
	case err := <-closed:
		if !errors.Is(err, ErrDead) {
			t.Fatalf("closed with %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("silent peer not detected")
	}
}

// The default timing (D-29): heartbeat every second, the peer counts as gone
// after 3 s of silence, a command waits 500 ms (function review F12).
// req: MCT-008, MCT-004
func TestDefaults(t *testing.T) {
	var c Config
	c.defaults()
	if c.Heartbeat != time.Second || c.Dead != 3*time.Second || c.Timeout != 500*time.Millisecond {
		t.Fatalf("%+v", c)
	}
}
