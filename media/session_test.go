package media

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var lo = netip.MustParseAddr("127.0.0.1")

// pool finds an even base port with room for n ports in a row.
func pool(t *testing.T, n int) *PortPool {
	t.Helper()
	for base := 41000; base < 60000; base += 20 {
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
			c.Close()
		}
		if ok {
			return &PortPool{Min: base, Max: base + n*2 - 1, IP: lo}
		}
	}
	t.Fatal("no free ports")
	return nil
}

// peer is a bare UDP socket that plays the remote side.
func peer(t *testing.T) (*net.UDPConn, netip.AddrPort) {
	t.Helper()
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(lo, 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func readAll(c *net.UDPConn, wait time.Duration) []Packet {
	var out []Packet
	b := make([]byte, 1500)
	for {
		c.SetReadDeadline(time.Now().Add(wait))
		n, _, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return out
		}
		var p Packet
		if Parse(append([]byte(nil), b[:n]...), &p) == nil {
			out = append(out, p)
		}
	}
}

func newSess(t *testing.T, pl *PortPool, rem netip.AddrPort, mod func(*Config)) *Session {
	t.Helper()
	cfg := Config{Pool: pl, PT: 0, DTMFPT: 101, Remote: rem}
	if mod != nil {
		mod(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// req: REL-001
func TestPortEvenAndRTCP(t *testing.T) {
	pl := pool(t, 2)
	s := newSess(t, pl, netip.AddrPort{}, nil)
	if s.Port()%2 != 0 || s.Port() < pl.Min || s.Port() > pl.Max {
		t.Fatalf("port %d", s.Port())
	}
	// the RTCP port is bound by the session
	if c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(lo, uint16(s.Port()+1)))); err == nil {
		c.Close()
		t.Fatal("RTCP port is free")
	}
}

// req: REL-002
func TestPortExhaustionAndReuse(t *testing.T) {
	pl := pool(t, 2)
	a := newSess(t, pl, netip.AddrPort{}, nil)
	b := newSess(t, pl, netip.AddrPort{}, nil)
	if a.Port() == b.Port() {
		t.Fatal("same port twice")
	}
	if _, err := New(Config{Pool: pl}); err != ErrPortsExhausted || pl.Exhausted.Load() != 1 {
		t.Fatalf("err %v count %d", err, pl.Exhausted.Load())
	}
	p := a.Port()
	a.Close()
	c := newSess(t, pl, netip.AddrPort{}, nil)
	if c.Port() != p {
		t.Fatalf("port %d not reused (%d)", p, c.Port())
	}
	if pl.InUse() != 2 {
		t.Fatalf("in use %d", pl.InUse())
	}
}

// req: REL-004
// Ticks send one packet each with consecutive sequence numbers and a timestamp
// step of 160; the frame content survives encode and decode.
func TestSendFrames(t *testing.T) {
	pc, pa := peer(t)
	s := newSess(t, pool(t, 1), pa, nil)
	now := time.Now()
	for i := 0; i < 50; i++ {
		f := make([]int16, FrameSamples)
		for j := range f {
			f[j] = int16(i*100 + j)
		}
		if err := s.Send(f); err != nil {
			t.Fatal(err)
		}
		s.Tick(now.Add(time.Duration(i) * 20 * time.Millisecond))
	}
	got := readAll(pc, 100*time.Millisecond)
	if len(got) != 50 {
		t.Fatalf("%d packets", len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i].Seq != got[i-1].Seq+1 || got[i].Timestamp != got[i-1].Timestamp+160 {
			t.Fatalf("packet %d seq %d ts %d", i, got[i].Seq, got[i].Timestamp)
		}
	}
	if !got[0].Marker || got[1].Marker {
		t.Fatal("marker bit")
	}
	pcm := make([]int16, FrameSamples)
	DecodeULawFrame(pcm, got[3].Payload)
	if d := int(pcm[10]) - 310; d > 600 || d < -600 {
		t.Fatalf("sample %d", pcm[10])
	}
	if err := s.Send(make([]int16, 100)); err != ErrFrameSize {
		t.Fatal("size check")
	}
}

// req: REL-004
// With the real clock about 50 packets leave per second.
func TestRunPacing(t *testing.T) {
	pc, pa := peer(t)
	s := newSess(t, pool(t, 1), pa, nil)
	s.Run()
	time.Sleep(time.Second)
	s.Close()
	n := len(readAll(pc, 50*time.Millisecond))
	if n < 45 || n > 52 {
		t.Fatalf("%d packets in a second", n)
	}
}

// req: REL-005
func TestSilence(t *testing.T) {
	pc, pa := peer(t)
	s := newSess(t, pool(t, 1), pa, nil)
	now := time.Now()
	for i := 0; i < 3; i++ {
		s.Tick(now)
	}
	if got := readAll(pc, 50*time.Millisecond); len(got) != 3 || s.Stats.TxSilence.Load() != 3 || got[0].Payload[0] != 0xFF {
		t.Fatalf("%d packets", len(got))
	}
	pc2, pa2 := peer(t)
	s2 := newSess(t, pool(t, 1), pa2, func(c *Config) { c.SuppressSilence = true })
	s2.Send(make([]int16, FrameSamples))
	for i := 0; i < 3; i++ {
		s2.Tick(now)
	}
	got := readAll(pc2, 50*time.Millisecond)
	if len(got) != 1 {
		t.Fatalf("suppressed: %d packets", len(got))
	}
	// after a pause the next frame starts a talk spurt: marker set, timestamp jumped
	s2.Send(make([]int16, FrameSamples))
	s2.Tick(now)
	g2 := readAll(pc2, 50*time.Millisecond)
	if len(g2) != 1 || !g2[0].Marker || g2[0].Timestamp-got[0].Timestamp != 160*3 {
		t.Fatalf("resume %+v", g2)
	}
}

func fdCount() int {
	e, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(e)
}

// req: REL-006
func TestCloseCleansUp(t *testing.T) {
	pl := pool(t, 4)
	_, pa := peer(t)
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	g0, f0 := runtime.NumGoroutine(), fdCount()
	var ss []*Session
	for i := 0; i < 4; i++ {
		s, err := New(Config{Pool: pl, Remote: pa})
		if err != nil {
			t.Fatal(err)
		}
		s.Run()
		ss = append(ss, s)
	}
	time.Sleep(60 * time.Millisecond)
	if runtime.NumGoroutine() <= g0 {
		t.Fatal("no goroutines started")
	}
	var wg sync.WaitGroup
	for _, s := range ss {
		wg.Add(1)
		go func() { defer wg.Done(); s.Close(); s.Close() }()
	}
	wg.Wait()
	time.Sleep(50 * time.Millisecond)
	if g := runtime.NumGoroutine(); g > g0 {
		t.Fatalf("goroutines %d -> %d", g0, g)
	}
	if f := fdCount(); f >= 0 && f != f0 {
		t.Fatalf("fds %d -> %d", f0, f)
	}
	if err := ss[0].Send(make([]int16, FrameSamples)); err != ErrClosed {
		t.Fatal("send after close")
	}
}

func rtpBytes(pt uint8, seq uint16, ts uint32, payload []byte) []byte {
	p := Packet{Header: Header{PT: pt, Seq: seq, Timestamp: ts, SSRC: 7}, Payload: payload}
	return p.Marshal(nil)
}

// req: REL-007
func TestReceiveFiltering(t *testing.T) {
	_, pa := peer(t)
	got := make(chan int, 10)
	s := newSess(t, pool(t, 1), pa, func(c *Config) { c.OnFrame = func(p []int16) { got <- len(p) } })
	now := time.Now()
	frame := make([]byte, FrameSamples)
	other := netip.MustParseAddrPort("127.0.0.1:9")
	s.handle(now, other, rtpBytes(0, 1, 160, frame)) // wrong address
	s.handle(now, pa, rtpBytes(18, 2, 320, frame))   // wrong payload type
	s.handle(now, pa, []byte{1, 2, 3})               // garbage
	s.handle(now, pa, rtpBytes(0, 3, 480, frame))    // good
	if len(got) != 1 || s.Stats.RxBadAddr.Load() != 1 || s.Stats.RxBadPT.Load() != 1 || s.Stats.RxParseErr.Load() != 1 {
		t.Fatalf("frames %d addr %d pt %d parse %d", len(got), s.Stats.RxBadAddr.Load(), s.Stats.RxBadPT.Load(), s.Stats.RxParseErr.Load())
	}
	// follow mode takes the new address
	s2 := newSess(t, pool(t, 1), pa, func(c *Config) { c.Latch = LatchFollow })
	s2.handle(now, other, rtpBytes(0, 1, 160, frame))
	if s2.remote != other || s2.Stats.RxLatched.Load() != 1 {
		t.Fatalf("remote %v", s2.remote)
	}
}

// req: REL-007, DTM-003, DTM-005
// Two sessions talk over loopback: audio and a DTMF digit arrive intact.
func TestLoopbackDigitAndAudio(t *testing.T) {
	pl := pool(t, 2)
	var mu sync.Mutex
	var digits []byte
	frames := 0
	a := newSess(t, pl, netip.AddrPort{}, nil)
	b := newSess(t, pl, a.LocalAddr(), func(c *Config) {
		c.OnDigit = func(d byte) { mu.Lock(); digits = append(digits, d); mu.Unlock() }
		c.OnFrame = func([]int16) { mu.Lock(); frames++; mu.Unlock() }
	})
	// a must come with b's address and b's DTMF handling; a sends, b receives
	a.SetRemote(b.LocalAddr())
	b.SetRemote(a.LocalAddr())
	now := time.Now()
	for i := 0; i < 5; i++ {
		a.Send(make([]int16, FrameSamples))
		a.Tick(now.Add(time.Duration(i) * 20 * time.Millisecond))
	}
	if err := a.SendDigit('5'); err != nil {
		t.Fatal(err)
	}
	for i := 5; i < 20; i++ {
		a.Tick(now.Add(time.Duration(i) * 20 * time.Millisecond))
	}
	time.Sleep(400 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if string(digits) != "5" || uint64(frames) != 5+a.Stats.TxSilence.Load() {
		t.Fatalf("digits %q frames %d", digits, frames)
	}
}

// req: OAN-009
func TestHoldStopsSending(t *testing.T) {
	pc, pa := peer(t)
	s := newSess(t, pool(t, 1), pa, nil)
	s.SetHold(true)
	s.Tick(time.Now())
	if len(readAll(pc, 50*time.Millisecond)) != 0 {
		t.Fatal("sent on hold")
	}
	s.SetHold(false)
	s.Tick(time.Now())
	g := readAll(pc, 50*time.Millisecond)
	if len(g) != 1 || !g[0].Marker {
		t.Fatal("resume")
	}
}

// req: REL-008
// A packet with 40 ms of audio gives two frames. 30 ms packets are cut into
// 20 ms frames in order (rfc-gap, RFC 3551 §4.5): three packets, 90 ms, give
// four frames with 10 ms carried over, and the samples keep their order. A gap
// drops the carried-over part. An oversized packet is refused.
func TestReceiveLongPtime(t *testing.T) {
	_, pa := peer(t)
	var got [][]int16
	s := newSess(t, pool(t, 1), pa, func(c *Config) {
		c.OnFrame = func(f []int16) { got = append(got, append([]int16(nil), f...)) }
	})
	now := time.Now()
	s.handle(now, pa, rtpBytes(0, 1, 160, make([]byte, 320)))
	if len(got) != 2 {
		t.Fatalf("40 ms: %d frames", len(got))
	}
	got = nil
	// mu-law bytes chosen so each 30 ms packet decodes to its own value
	pkt := func(seq uint16, ts uint32, b byte) []byte {
		pl := make([]byte, 240)
		for i := range pl {
			pl[i] = b
		}
		return rtpBytes(0, seq, ts, pl)
	}
	vals := []byte{0x10, 0x20, 0x30}
	for i, b := range vals {
		s.handle(now, pa, pkt(uint16(10+i), uint32(1000+240*i), b))
	}
	if len(got) != 4 {
		t.Fatalf("90 ms in 30 ms packets: %d frames", len(got))
	}
	var flat []int16
	for _, f := range got {
		flat = append(flat, f...)
	}
	for i, b := range vals {
		want := DecodeULaw(b)
		for k := 0; k < 240 && i*240+k < len(flat); k++ {
			if flat[i*240+k] != want {
				t.Fatalf("sample %d of packet %d = %d want %d", k, i, flat[i*240+k], want)
			}
		}
	}
	got = nil
	s.handle(now, pa, pkt(20, 1000+240*5, 0x40)) // two packets lost: carry-over dropped
	if len(got) != 1 {
		t.Fatalf("after a gap: %d frames", len(got))
	}
	s.handle(now, pa, rtpBytes(0, 30, 9000, make([]byte, 2000)))
	if s.Stats.RxParseErr.Load() != 1 {
		t.Fatalf("oversized: parse errors %d", s.Stats.RxParseErr.Load())
	}
}

// req: REL-007
// Security review S10: with no peer address (not negotiated yet, or the peer
// holds with 0.0.0.0) nothing is accepted, even in follow mode.
func TestReceiveDropsWithoutRemote(t *testing.T) {
	got := make(chan int, 4)
	s := newSess(t, pool(t, 1), netip.AddrPort{}, func(c *Config) {
		c.Latch = LatchFollow
		c.OnFrame = func(p []int16) { got <- len(p) }
	})
	src := netip.MustParseAddrPort("127.0.0.1:40000")
	s.handle(time.Now(), src, rtpBytes(0, 1, 160, make([]byte, FrameSamples)))
	if len(got) != 0 || s.Stats.RxBadAddr.Load() != 1 {
		t.Fatalf("frames %d badaddr %d", len(got), s.Stats.RxBadAddr.Load())
	}
}

// req: REL-007
// Security review S9: follow mode latches the first new source once; a later
// packet from a third address is dropped.
func TestLatchFollowOnce(t *testing.T) {
	_, pa := peer(t)
	s := newSess(t, pool(t, 1), pa, func(c *Config) { c.Latch = LatchFollow })
	f := make([]byte, FrameSamples)
	a := netip.MustParseAddrPort("127.0.0.1:9")
	b := netip.MustParseAddrPort("127.0.0.1:10")
	now := time.Now()
	s.handle(now, a, rtpBytes(0, 1, 160, f))
	s.handle(now, b, rtpBytes(0, 2, 320, f))
	if s.remote != a || s.Stats.RxLatched.Load() != 1 || s.Stats.RxBadAddr.Load() != 1 {
		t.Fatalf("remote %v latched %d bad %d", s.remote, s.Stats.RxLatched.Load(), s.Stats.RxBadAddr.Load())
	}
}

// req: REL-007
// Both PCMU and PCMA of the answer are accepted on receive; others are not.
func TestReceiveAcceptsAnsweredCodecs(t *testing.T) {
	_, pa := peer(t)
	got := make(chan int, 4)
	s := newSess(t, pool(t, 1), pa, func(c *Config) { c.OnFrame = func(p []int16) { got <- len(p) } })
	s.AcceptCodecs(0, 8)
	f := make([]byte, FrameSamples)
	now := time.Now()
	s.handle(now, pa, rtpBytes(0, 1, 160, f))
	s.handle(now, pa, rtpBytes(8, 2, 320, f))
	s.handle(now, pa, rtpBytes(18, 3, 480, f))
	if len(got) != 2 || s.Stats.RxBadPT.Load() != 1 {
		t.Fatalf("frames %d badpt %d", len(got), s.Stats.RxBadPT.Load())
	}
}

// req: REL-007
// Service review V1: a peer that sends nothing for RxTimeout while it is
// expected to send is reported once; packets, hold, and SetWatch(false) hold it off.
func TestRxTimeout(t *testing.T) {
	_, pa := peer(t)
	fired := make(chan struct{}, 4)
	s := newSess(t, pool(t, 1), pa, func(c *Config) {
		c.RxTimeout = 30 * time.Second
		c.OnRxTimeout = func() { fired <- struct{}{} }
	})
	now := time.Now()
	s.Tick(now.Add(40 * time.Second)) // not watching yet: nothing
	if len(fired) != 0 {
		t.Fatal("fired while not watching")
	}
	s.SetWatch(true)
	s.Tick(now.Add(29 * time.Second))
	if len(fired) != 0 {
		t.Fatal("fired early")
	}
	s.handle(now.Add(29*time.Second), pa, rtpBytes(0, 1, 160, make([]byte, FrameSamples)))
	s.Tick(now.Add(58 * time.Second)) // 29 s after the packet
	if len(fired) != 0 {
		t.Fatal("a packet did not restart the count")
	}
	s.Tick(now.Add(61 * time.Second))
	s.Tick(now.Add(90 * time.Second))
	if len(fired) != 1 || s.Stats.RxTimeouts.Load() != 1 {
		t.Fatalf("fired %d times", len(fired))
	}
	s.SetWatch(false) // peer holds
	s.SetWatch(true)
	s.Tick(now.Add(100 * time.Second))
	if len(fired) != 1 {
		t.Fatal("fired right after SetWatch")
	}
}

// req: REL-001
// Review R6: Close called from a frame callback returns instead of waiting for itself.
func TestCloseInsideCallback(t *testing.T) {
	_, pa := peer(t)
	var s *Session
	closed := make(chan struct{})
	s = newSess(t, pool(t, 1), pa, func(c *Config) {
		c.OnFrame = func([]int16) { s.Close(); close(closed) }
	})
	s.handle(time.Now(), pa, rtpBytes(0, 1, 160, make([]byte, FrameSamples)))
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close deadlocked inside the callback")
	}
}

func TestSessionStatsAddToAndCollect(t *testing.T) {
	var a, total SessionStats
	a.RxTimeouts.Add(2)
	a.RTCPTx.Add(5)
	a.AddTo(&total)
	a.AddTo(&total)
	got := map[string]float64{}
	total.Collect(func(_, _, _ string, v float64, l ...string) { got[l[1]] = v })
	if got["rx_timeouts"] != 4 || got["rtcp_tx"] != 10 || len(got) != 22 {
		t.Fatalf("%v", got)
	}
}

// req: REL-009
// rfc-gap D1: comfort noise (PT 13) from the peer keeps the receive timeout
// quiet; it is counted, not played; from another address it counts for nothing.
func TestComfortNoiseKeepsCallAlive(t *testing.T) {
	_, pa := peer(t)
	fired := make(chan struct{}, 4)
	frames := 0
	s := newSess(t, pool(t, 1), pa, func(c *Config) {
		c.RxTimeout = 30 * time.Second
		c.OnRxTimeout = func() { fired <- struct{}{} }
		c.OnFrame = func([]int16) { frames++ }
	})
	now := time.Now()
	s.SetWatch(true)
	for i := 1; i <= 5; i++ { // a long silence carried by CN every 20 s
		at := now.Add(time.Duration(i) * 20 * time.Second)
		s.handle(at, pa, rtpBytes(PTComfortNoise, uint16(i), uint32(i*160), []byte{40}))
		s.Tick(at.Add(time.Second))
	}
	if len(fired) != 0 || frames != 0 || s.Stats.RxCN.Load() != 5 {
		t.Fatalf("fired %d frames %d cn %d", len(fired), frames, s.Stats.RxCN.Load())
	}
	other := netip.MustParseAddrPort("127.0.0.1:9")
	s.handle(now.Add(110*time.Second), other, rtpBytes(PTComfortNoise, 9, 9*160, []byte{40}))
	s.Tick(now.Add(131 * time.Second))
	if len(fired) != 1 {
		t.Fatal("CN from a stranger kept the call alive")
	}
}

// A Pull source fills the ticks Send leaves empty, and is not asked on hold.
// req: VBG-003
func TestPullSource(t *testing.T) {
	pc, pa := peer(t)
	asked := 0
	s := newSess(t, pool(t, 1), pa, func(c *Config) {
		c.Pull = func(dst []int16) bool {
			asked++
			if asked > 3 {
				return false
			}
			for i := range dst {
				dst[i] = 4000
			}
			return true
		}
	})
	now := time.Now()
	_ = s.Send(make([]int16, FrameSamples)) // a queued frame goes first
	for i := 0; i < 5; i++ {
		s.Tick(now.Add(time.Duration(i) * 20 * time.Millisecond))
	}
	s.SetHold(true)
	s.Tick(now.Add(200 * time.Millisecond))
	got := readAll(pc, 100*time.Millisecond)
	if len(got) != 5 || asked != 4 {
		t.Fatalf("%d packets, pull asked %d", len(got), asked)
	}
	pcm := make([]int16, FrameSamples)
	DecodeULawFrame(pcm, got[1].Payload)
	if pcm[0] < 3500 || s.Stats.TxSilence.Load() != 1 {
		t.Fatalf("pulled frame %d, silence %d", pcm[0], s.Stats.TxSilence.Load())
	}
}

// With FillGaps, a gap in the audio (here comfort noise only) gives silence
// frames from the Tick, so the listener's time goes on.
// req: VBG-002
func TestFillGaps(t *testing.T) {
	var n atomic.Int64
	_, pa := peer(t)
	s := newSess(t, pool(t, 1), pa, func(c *Config) {
		c.FillGaps = true
		c.OnFrame = func([]int16) { n.Add(1) }
	})
	now := time.Now()
	s.handle(now, pa, rtpBytes(0, 1, 160, make([]byte, FrameSamples)))
	for i := 1; i <= 10; i++ {
		s.Tick(now.Add(time.Duration(i) * 20 * time.Millisecond))
	}
	if n.Load() < 8 || s.Stats.RxFilled.Load() < 7 {
		t.Fatalf("frames %d, filled %d", n.Load(), s.Stats.RxFilled.Load())
	}
}
