package media

import (
	"sync"
	"testing"
	"time"
)

// g722Frames codes a 16 kHz signal into 20 ms G.722 payloads.
func g722Frames(pcm []int16) [][]byte {
	enc := NewG722Encoder()
	var out [][]byte
	for off := 0; off+WideSamples <= len(pcm); off += WideSamples {
		b := make([]byte, FrameSamples)
		enc.Encode(b, pcm[off:off+WideSamples])
		out = append(out, b)
	}
	return out
}

// A G.722 leg gives 20 ms frames at the application's rate, and codes what
// it sends as G.722 PT 9 (COD-009, COD-010, VBG-030).
// req: COD-010, VBG-030
func TestSessionG722(t *testing.T) {
	for _, wide := range []bool{false, true} {
		pl := pool(t, 1)
		pc, pa := peer(t)
		var mu sync.Mutex
		var got []int16
		s := newSess(t, pl, pa, func(c *Config) {
			c.PT, c.Wide = PTG722, wide
			c.OnFrame = func(f []int16) { mu.Lock(); got = append(got, f...); mu.Unlock() }
		})
		in := sine(16000, 1000, 16000, 8000)
		for i, b := range g722Frames(in) {
			p := Packet{Header: Header{PT: PTG722, Seq: uint16(i), Timestamp: uint32(i * FrameSamples), SSRC: 7}, Payload: b}
			if _, err := pc.WriteToUDPAddrPort(p.Marshal(nil), s.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(200 * time.Millisecond)
		mu.Lock()
		rate, ref := 8000.0, 8000
		if wide {
			rate, ref = 16000, 16000
		}
		want := sine(ref, 1000, rate, 8000)
		if len(got) != ref || len(got)%s.appFrame() != 0 {
			t.Fatalf("wide %v: %d samples", wide, len(got))
		}
		if snr, _ := snrAligned(want, got, 80, ref/10); snr < 25 {
			t.Errorf("wide %v: received SNR %.1f", wide, snr)
		}
		mu.Unlock()

		// sending: one frame of the application's size goes out as 160 bytes of PT 9
		f := sine(s.appFrame(), 1000, rate, 8000)
		if err := s.Send(f[:FrameSamples*map[bool]int{false: 1, true: 2}[wide]]); err != nil {
			t.Fatal(err)
		}
		if err := s.Send(make([]int16, 3)); err != ErrFrameSize {
			t.Fatalf("odd frame: %v", err)
		}
		s.Tick(time.Now())
		ps := readAll(pc, 100*time.Millisecond)
		if len(ps) != 1 || ps[0].PT != PTG722 || len(ps[0].Payload) != FrameSamples {
			t.Fatalf("wide %v: sent %v", wide, ps)
		}
	}
}

// A wide application on a G.711 leg: 8 kHz up on the way in, down on the
// way out (VBG-030).
// req: VBG-030
func TestSessionWideG711(t *testing.T) {
	pl := pool(t, 1)
	pc, pa := peer(t)
	var n int
	var mu sync.Mutex
	s := newSess(t, pl, pa, func(c *Config) {
		c.Wide = true
		c.OnFrame = func(f []int16) { mu.Lock(); n = len(f); mu.Unlock() }
	})
	p := Packet{Header: Header{PT: 0, SSRC: 9}, Payload: make([]byte, FrameSamples)}
	pc.WriteToUDPAddrPort(p.Marshal(nil), s.LocalAddr())
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	if n != WideSamples {
		t.Fatalf("frame of %d", n)
	}
	mu.Unlock()
	if err := s.Send(make([]int16, FrameSamples)); err != ErrFrameSize {
		t.Fatal("an 8 kHz frame on a wide session")
	}
	_ = s.Send(make([]int16, WideSamples))
	s.Tick(time.Now())
	if ps := readAll(pc, 100*time.Millisecond); len(ps) != 1 || len(ps[0].Payload) != FrameSamples || ps[0].PT != 0 {
		t.Fatalf("sent %v", ps)
	}
	if _, err := New(Config{Pool: pl, Wide: true, Jitter: &JitterConfig{}}); err == nil {
		t.Fatal("wide with a jitter buffer")
	}
}

// A bridge between G.722 and PCMU converts both ways; G.722 to G.722 goes
// through unchanged (COD-011).
// req: COD-011
func TestRelayG722(t *testing.T) {
	g := newRelayRig(t, PTG722, 0, 0, 0)
	for _, b := range g722Frames(sine(16000, 1000, 16000, 8000)) {
		g.send(t, PTG722, b)
	}
	got := readAll(g.pb, 200*time.Millisecond)
	if len(got) != 50 {
		t.Fatalf("%d packets", len(got))
	}
	var pcm []int16
	for _, p := range got {
		if p.PT != 0 || len(p.Payload) != FrameSamples {
			t.Fatalf("PT %d len %d", p.PT, len(p.Payload))
		}
		f := make([]int16, FrameSamples)
		DecodeULawFrame(f, p.Payload)
		pcm = append(pcm, f...)
	}
	if snr, _ := snrAligned(sine(8000, 1000, 8000, 8000), pcm, 80, 800); snr < 25 {
		t.Errorf("G.722 to PCMU: SNR %.1f", snr)
	}
	if g.r.Stats.Transcoded[0].Load() != 50 {
		t.Fatalf("transcoded %d", g.r.Stats.Transcoded[0].Load())
	}

	same := newRelayRig(t, PTG722, PTG722, 0, 0)
	same.send(t, PTG722, frame(3))
	if got := readAll(same.pb, 200*time.Millisecond); len(got) != 1 || string(got[0].Payload) != string(frame(3)) || got[0].PT != PTG722 {
		t.Fatalf("same codec changed: %v", got)
	}
}
