package mediasrv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"sipstack/mctl"
	"sipstack/media"
	"sipstack/test/botengine"
	"sipstack/vbg"
)

var lo = netip.MustParseAddr("127.0.0.1")

func freePool(t *testing.T, n int) *media.PortPool {
	t.Helper()
	for base := 47000; base < 60000; base += 200 {
		ok := true
		var cs []*net.UDPConn
		for p := base; p < base+n*2; p++ {
			c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(lo, uint16(p))))
			if err != nil {
				ok = false
				break
			}
			cs = append(cs, c)
		}
		for _, c := range cs {
			_ = c.Close()
		}
		if ok {
			return &media.PortPool{Min: base, Max: base + n*2 - 1, IP: lo}
		}
	}
	t.Fatal("no ports")
	return nil
}

type rig struct {
	srv  *Server
	addr string
	c    *mctl.Conn
	mu   sync.Mutex
	evs  []*mctl.Msg
}

func newRig(t *testing.T, cfg Config) *rig {
	t.Helper()
	if cfg.Pool == nil {
		cfg.Pool = freePool(t, 6)
	}
	cfg.Epoch, cfg.Heartbeat, cfg.Dead = 9, 20*time.Millisecond, 100*time.Millisecond
	s := New(cfg)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() { _ = s.Serve(l) }()
	g := &rig{srv: s, addr: l.Addr().String()}
	g.c = g.dial(t, 3)
	return g
}

func (g *rig) dial(t *testing.T, epoch uint64) *mctl.Conn {
	t.Helper()
	c, err := mctl.Dial(context.Background(), "tcp", g.addr, mctl.Config{Role: mctl.RoleSignal, Epoch: epoch, Heartbeat: 20 * time.Millisecond, Dead: 100 * time.Millisecond,
		OnEvt: func(_ *mctl.Conn, m *mctl.Msg) { g.mu.Lock(); g.evs = append(g.evs, m); g.mu.Unlock() }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (g *rig) do(t *testing.T, op, call string, args any) map[string]any {
	t.Helper()
	var out map[string]any
	if err := g.c.Do(context.Background(), op, call, args, &out); err != nil {
		t.Fatalf("%s %s: %v", op, call, err)
	}
	return out
}

func (g *rig) events(op string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, e := range g.evs {
		if e.Op == op {
			n++
		}
	}
	return n
}

func code(err error) string {
	var e *mctl.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// req: MCT-005, MCT-006
func TestAllocIdempotentAndLease(t *testing.T) {
	g := newRig(t, Config{Lease: 150 * time.Millisecond})
	a := g.do(t, "alloc", "c-3-1", nil)
	b := g.do(t, "alloc", "c-3-1", nil)
	if a["rtp"] != b["rtp"] || a["addr"] != "127.0.0.1" || g.srv.Calls() != 1 {
		t.Fatalf("alloc twice: %v %v", a, b)
	}
	time.Sleep(300 * time.Millisecond) // no start: the lease runs out
	if g.srv.Calls() != 0 || g.srv.Stats.LeaseExpired.Load() != 1 || g.events("released") != 1 {
		t.Fatalf("lease: calls %d expired %d", g.srv.Calls(), g.srv.Stats.LeaseExpired.Load())
	}
	g.do(t, "release", "c-3-1", nil) // gone already: still ok
}

// A call that rings longer than the lease is kept while signalling renews it
// with alloc (lab 20261202-101859: 34.6 s ring, 32 s lease).
// req: MCT-006
func TestAllocRenewsLease(t *testing.T) {
	g := newRig(t, Config{Lease: 150 * time.Millisecond})
	a := g.do(t, "alloc", "c-3-1", nil)
	for i := 0; i < 5; i++ { // 500 ms in all, renewed every 100 ms
		time.Sleep(100 * time.Millisecond)
		if b := g.do(t, "alloc", "c-3-1", nil); b["rtp"] != a["rtp"] {
			t.Fatalf("port changed on renew: %v %v", a, b)
		}
	}
	if g.srv.Calls() != 1 || g.srv.Stats.LeaseExpired.Load() != 0 || g.srv.Stats.Renewed.Load() != 5 {
		t.Fatalf("renew: calls %d expired %d renewed %d", g.srv.Calls(), g.srv.Stats.LeaseExpired.Load(), g.srv.Stats.Renewed.Load())
	}
	time.Sleep(300 * time.Millisecond) // renewals stop: the lease runs out
	if g.srv.Calls() != 0 || g.srv.Stats.LeaseExpired.Load() != 1 {
		t.Fatalf("after renewals: calls %d", g.srv.Calls())
	}
}

// req: MCT-010
func TestEpochSyncAndDrain(t *testing.T) {
	g := newRig(t, Config{})
	if err := g.c.Do(context.Background(), "alloc", "c-2-1", nil, nil); code(err) != mctl.ErrStaleEpoch {
		t.Fatalf("old epoch: %v", err)
	}
	g.do(t, "alloc", "c-3-1", nil)
	g.do(t, "alloc", "c-3-2", nil)
	out := g.do(t, "sync", "", map[string]any{"calls": []string{"c-3-2"}})
	if l, _ := out["calls"].([]any); len(l) != 1 || l[0] != "c-3-2" || g.srv.Calls() != 1 {
		t.Fatalf("sync %v, calls %d", out, g.srv.Calls())
	}
	g.do(t, "drain", "", map[string]any{"on": true})
	if err := g.c.Do(context.Background(), "alloc", "c-3-9", nil, nil); code(err) != mctl.ErrDraining {
		t.Fatalf("draining: %v", err)
	}
}

// req: MCT-009
func TestSignallingLostFreesCalls(t *testing.T) {
	g := newRig(t, Config{})
	g.do(t, "alloc", "c-3-1", nil)
	used := g.srv.cfg.Pool.InUse()
	_ = g.c.Close()
	time.Sleep(400 * time.Millisecond)
	if g.srv.Calls() != 0 || g.srv.cfg.Pool.InUse() != used-1 || g.srv.Stats.Orphans.Load() != 1 {
		t.Fatalf("calls %d ports %d", g.srv.Calls(), g.srv.cfg.Pool.InUse())
	}
	// a reconnect inside the dead interval keeps the calls
	g.c = g.dial(t, 3)
	g.do(t, "alloc", "c-3-5", nil)
	old := g.c
	_ = old.Close()
	g.c = g.dial(t, 3)
	g.do(t, "sync", "", map[string]any{"calls": []string{"c-3-5"}})
	time.Sleep(300 * time.Millisecond)
	if g.srv.Calls() != 1 {
		t.Fatalf("reconnected calls lost: %d", g.srv.Calls())
	}
}

func udp(t *testing.T) (*net.UDPConn, string) {
	t.Helper()
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(lo, 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, c.LocalAddr().String()
}

func rtp(seq uint16, pt uint8, payload []byte) []byte {
	p := media.Packet{Header: media.Header{PT: pt, Seq: seq, Timestamp: uint32(seq) * 160, SSRC: 77}, Payload: payload}
	return p.Marshal(nil)
}

func count(c *net.UDPConn, wait time.Duration) (n int, pts map[uint8]int) {
	pts = map[uint8]int{}
	b := make([]byte, 1500)
	end := time.Now().Add(10 * wait) // a started session sends every 20 ms: stop anyway
	for time.Now().Before(end) {
		_ = c.SetReadDeadline(time.Now().Add(wait))
		k, _, err := c.ReadFromUDP(b)
		if err != nil {
			return
		}
		var p media.Packet
		if media.Parse(b[:k], &p) == nil {
			n++
			pts[p.PT]++
		}
	}
	return
}

// req: MCT-007, MCT-005
func TestEchoCallAndDTMFEvent(t *testing.T) {
	g := newRig(t, Config{Tone: 5})
	peer, paddr := udp(t)
	a := g.do(t, "alloc", "c-3-1", nil)
	g.do(t, "start", "c-3-1", map[string]any{"remote": paddr, "pt": 0, "dtmf_pt": 101, "mode": "echo"})
	g.do(t, "start", "c-3-1", map[string]any{"remote": paddr, "pt": 0, "dtmf_pt": 101, "mode": "echo"}) // MCT-005
	g.do(t, "send", "c-3-1", map[string]any{"on": true})
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(a["rtp"].(float64))}
	for i := 0; i < 20; i++ {
		_, _ = peer.WriteToUDP(rtp(uint16(i), 0, make([]byte, 160)), dst)
		time.Sleep(20 * time.Millisecond)
	}
	for i := 0; i < 3; i++ {
		_, _ = peer.WriteToUDP(rtp(100, 101, []byte{7, 0x8a, 0, 160}), dst)
	}
	n, pts := count(peer, 200*time.Millisecond)
	if n < 10 || pts[0] < 10 {
		t.Fatalf("echo: %d packets %v", n, pts)
	}
	time.Sleep(50 * time.Millisecond)
	if g.events("dtmf") != 1 {
		t.Fatalf("dtmf events %d", g.events("dtmf"))
	}
	out := g.do(t, "release", "c-3-1", nil)
	if out["rx"].(float64) < 20 || g.srv.Calls() != 0 {
		t.Fatalf("release %v", out)
	}
}

// req: MCT-004
func TestBridgeTwoCalls(t *testing.T) {
	g := newRig(t, Config{})
	pa, aaddr := udp(t)
	pb, baddr := udp(t)
	a := g.do(t, "alloc", "c-3-1", nil)
	g.do(t, "alloc", "c-3-2", nil)
	for id, rem := range map[string]string{"c-3-1": aaddr, "c-3-2": baddr} {
		g.do(t, "start", id, map[string]any{"remote": rem, "pt": 0, "dtmf_pt": 101, "mode": "bridge_only"})
		g.do(t, "send", id, map[string]any{"on": true})
	}
	g.do(t, "bridge", "c-3-1", map[string]any{"peer": "c-3-2"})
	g.do(t, "bridge", "c-3-1", map[string]any{"peer": "c-3-2"}) // MCT-005
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(a["rtp"].(float64))}
	for i := 0; i < 5; i++ {
		_, _ = pa.WriteToUDP(rtp(uint16(i), 0, make([]byte, 160)), dst)
	}
	if n, _ := count(pb, 200*time.Millisecond); n != 5 {
		t.Fatalf("relayed %d", n)
	}
	if err := g.c.Do(context.Background(), "bridge", "c-3-1", map[string]any{"peer": "c-3-9"}, nil); code(err) != mctl.ErrUnknownCall {
		t.Fatalf("unknown peer: %v", err)
	}
	g.do(t, "unbridge", "c-3-1", nil)
	var raw json.RawMessage
	_ = raw
}

func botEngine(t *testing.T) (*botengine.Engine, string) {
	e := &botengine.Engine{BeepMs: 100, Transfer: "sip:1002@pbx", Mode: "refer"}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = e.ServeWS(l) }()
	t.Cleanup(func() { _ = l.Close() })
	return e, "ws://" + l.Addr().String() + "/v0/session"
}

func waitUntil(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out: " + what)
}

// start mode bot: the bot engine gets start before start returns (D-28), the
// caller's audio and digits reach it, its audio plays as RTP, its transfer
// request comes up as an event, the result goes down, release ends it with
// the reason. Without a bot engine start fails with bot_unavailable.
// req: VBG-001, VBG-006, VBG-007, MCT-007
func TestBotMode(t *testing.T) {
	e, url := botEngine(t)
	g := newRig(t, Config{Bot: vbg.Config{URL: url}})
	peer, paddr := udp(t)
	a := g.do(t, "alloc", "c-3-1", nil)
	g.do(t, "start", "c-3-1", map[string]any{"remote": paddr, "pt": 0, "dtmf_pt": 101, "mode": "bot",
		"bot": map[string]any{"to": "1588", "from": "0101234", "privacy": true, "caller_id_source": "pai"}})
	waitUntil(t, "start at the bot", func() bool { s := e.Sessions(); return len(s) == 1 && s[0].Start != nil })
	s := e.Sessions()
	if len(s) != 1 || s[0].Start == nil || s[0].Start.SessionID != "c-3-1" || s[0].Start.From != "" || !s[0].Start.Privacy || s[0].Start.To != "1588" {
		t.Fatalf("start at the bot: %+v", s)
	}
	g.do(t, "send", "c-3-1", map[string]any{"on": true})
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(a["rtp"].(float64))}
	for i := 0; i < 20; i++ {
		_, _ = peer.WriteToUDP(rtp(uint16(i), 0, make([]byte, 160)), dst)
		time.Sleep(20 * time.Millisecond)
	}
	if n, pts := count(peer, 300*time.Millisecond); n < 10 || pts[0] < 10 {
		t.Fatalf("bot audio as RTP: %d %v", n, pts)
	}
	for i := 0; i < 3; i++ { // DTMF 9: the scripted bot asks for a transfer
		_, _ = peer.WriteToUDP(rtp(100, 101, []byte{9, 0x8a, 0, 160}), dst)
	}
	waitUntil(t, "bot_transfer event", func() bool { return g.events("bot_transfer") == 1 })
	g.do(t, "transfer_result", "c-3-1", map[string]any{"ok": false, "sip_code": 486})
	waitUntil(t, "result at the bot", func() bool {
		s := e.Sessions()
		return len(s) > 0 && len(s[0].Results) == 1 && s[0].Results[0].SIPCode == 486
	})
	if r := e.Sessions()[0]; r.FramesIn < 15 || r.Digits != "9" {
		t.Fatalf("at the bot: %d frames, digits %q", r.FramesIn, r.Digits)
	}
	g.do(t, "release", "c-3-1", map[string]any{"reason": "caller_hangup"})
	waitUntil(t, "end at the bot", func() bool {
		s := e.Sessions()
		return len(s) > 0 && s[0].End != nil && s[0].End.Reason == "caller_hangup"
	})

	g2 := newRig(t, Config{})
	g2.do(t, "alloc", "c-3-1", nil)
	err := g2.c.Do(context.Background(), "start", "c-3-1", map[string]any{"remote": paddr, "pt": 0, "mode": "bot"}, nil)
	if code(err) != mctl.ErrBotUnavailable {
		t.Fatalf("no bot engine: %v", err)
	}
}

// req: MCT-007
// A started call whose peer sends nothing raises rx_silence after
// rx_timeout_s (design review D1: the session used to be made without the
// timeout, so the event never came and a vanished peer was never reclaimed).
func TestRxSilenceEvent(t *testing.T) {
	g := newRig(t, Config{})
	_, paddr := udp(t)
	g.do(t, "alloc", "c-3-1", nil)
	g.do(t, "start", "c-3-1", map[string]any{"remote": paddr, "pt": 0, "dtmf_pt": 101, "mode": "echo", "rx_timeout_s": 1})
	g.do(t, "send", "c-3-1", map[string]any{"on": true})
	waitUntil(t, "rx_silence", func() bool { return g.events("rx_silence") == 1 })
	g.do(t, "release", "c-3-1", nil)
}

// A call ID is c-<epoch>-<number>: anything else is refused, so it cannot
// name a recording outside RecordDir (security review S6).
// req: MCT-002
func TestCallIDShape(t *testing.T) {
	for id, ok := range map[string]bool{"c-3-1": true, "c-3-../../x": false, "c-3-1/x": false, "c-x-1": false, "c-3": false} {
		if _, got := epochOf(id); got != ok {
			t.Errorf("%q: %v", id, got)
		}
	}
	g := newRig(t, Config{RecordDir: t.TempDir()})
	if err := g.c.Do(context.Background(), "alloc", "c-3-../../x", nil, nil); code(err) != mctl.ErrBadArgs {
		t.Fatalf("traversal id: %v", err)
	}
}

// Defaults: a port lease lasts 32 s (MCT-006), 1000 legs at most (function
// review F12).
// req: MCT-006
func TestServerDefaults(t *testing.T) {
	s := New(Config{})
	if s.cfg.Lease != 32*time.Second || s.cfg.MaxCalls != 1000 {
		t.Fatalf("lease %v, max %d", s.cfg.Lease, s.cfg.MaxCalls)
	}
}

// -bot-rate 16000: start says 16000, the bot hears and speaks 640-byte
// frames, on a G.711 leg and on a G.722 leg (VBG-029, VBG-030).
// req: VBG-029, VBG-030
func TestBotWide(t *testing.T) {
	e, url := botEngine(t)
	g := newRig(t, Config{Bot: vbg.Config{URL: url}, BotRate: 16000})
	for i, pt := range []uint8{0, media.PTG722} {
		id := fmt.Sprintf("c-3-%d", i+1)
		peer, paddr := udp(t)
		a := g.do(t, "alloc", id, nil)
		g.do(t, "start", id, map[string]any{"remote": paddr, "pt": pt, "dtmf_pt": 101, "mode": "bot", "bot": map[string]any{"to": "1588"}})
		waitUntil(t, "start", func() bool { return len(e.Sessions()) == i+1 && e.Sessions()[i].Start != nil })
		if st := e.Sessions()[i].Start; st.Audio == nil || st.Audio.Rate != 16000 {
			t.Fatalf("start audio %+v", st.Audio)
		}
		g.do(t, "send", id, map[string]any{"on": true})
		dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(a["rtp"].(float64))}
		for k := 0; k < 15; k++ {
			_, _ = peer.WriteToUDP(rtp(uint16(k), pt, make([]byte, 160)), dst)
			time.Sleep(20 * time.Millisecond)
		}
		waitUntil(t, "caller audio at the bot", func() bool { r := e.Sessions()[i]; return r.FramesIn >= 10 })
		if r := e.Sessions()[i]; r.InBytes != 640 {
			t.Fatalf("pt %d: frames of %d bytes at the bot", pt, r.InBytes)
		}
		if n, pts := count(peer, 300*time.Millisecond); n < 10 || pts[pt] < 10 {
			t.Fatalf("pt %d: bot audio as RTP: %d %v", pt, n, pts)
		}
		g.do(t, "release", id, map[string]any{"reason": "caller_hangup"})
	}
}
