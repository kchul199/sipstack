package media

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// The tap gets each direction decoded with its direction and RTP timestamp;
// a slow tap does not hold up the relay: frames over the queue are dropped
// and counted, the relayed packets are all there.
// req: ANC-011, ANC-012
func TestRelayTap(t *testing.T) {
	g := newRelayRig(t, 0, 8, 101, 101)
	var mu sync.Mutex
	var got []TapFrame
	g.r.SetTap(func(f TapFrame) { mu.Lock(); got = append(got, f); mu.Unlock() })
	g.send(t, 0, frame(10))
	g.send(t, 0, frame(20))
	g.send(t, 101, []byte{5, 0x8a, 0, 160}) // DTMF is not recorded
	readAll(g.pb, 200*time.Millisecond)
	g.r.SetTap(nil) // waits for the queued frames
	if len(got) != 2 || got[0].Dir != 0 || got[0].TS != 1000 || got[1].TS != 1160 || len(got[0].PCM) != FrameSamples ||
		got[0].PCM[3] != DecodeULaw(frame(10)[3]) {
		t.Fatalf("tap %+v", got)
	}
	// a tap that never returns quickly
	block := make(chan struct{})
	g.r.SetTap(func(TapFrame) { <-block })
	for i := 0; i < 2*tapQueue+40; i++ {
		g.send(t, 0, frame(1))
		if i%50 == 0 {
			time.Sleep(5 * time.Millisecond)
		}
	}
	readAll(g.pb, 300*time.Millisecond)
	close(block)
	g.r.SetTap(nil)
	st := &g.r.Stats
	relayed := st.Forwarded[0].Load() + st.Transcoded[0].Load()
	if st.TapDropped[0].Load() == 0 || st.Tapped[0].Load()+st.TapDropped[0].Load() != relayed || relayed < tapQueue {
		t.Fatalf("relayed %d, tapped %d, tap dropped %d", relayed, st.Tapped[0].Load(), st.TapDropped[0].Load())
	}
}

func frames(dir int, ts uint32, at time.Time, n int, v int16) []TapFrame {
	var out []TapFrame
	for i := 0; i < n; i++ {
		pcm := make([]int16, FrameSamples)
		for j := range pcm {
			pcm[j] = v
		}
		out = append(out, TapFrame{Dir: dir, TS: ts + uint32(i*FrameSamples), At: at.Add(time.Duration(i) * 20 * time.Millisecond), PCM: pcm})
	}
	return out
}

// Two channels in time: a direction that starts later starts later in the
// file; a gap in its timestamps is silence; the header says the length.
// req: ANC-013
func TestWAVRecorder(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.wav")
	r, err := NewWAVRecorder(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	t0 := r.start
	for _, f := range frames(0, 5000, t0, 50, 100) { // 1 s from the caller
		r.Add(f)
	}
	b := frames(1, 90000, t0.Add(500*time.Millisecond), 10, -200)                             // the agent 0.5 s later, 0.2 s
	b = append(b, frames(1, 90000+20*FrameSamples, t0.Add(900*time.Millisecond), 5, -200)...) // after a 0.2 s gap
	for _, f := range b {
		r.Add(f)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	if string(data[0:4]) != "RIFF" || binary.LittleEndian.Uint16(data[22:24]) != 2 || binary.LittleEndian.Uint32(data[24:28]) != 8000 {
		t.Fatal("header")
	}
	n := int(binary.LittleEndian.Uint32(data[40:44])) / 4
	if n != len(data[44:])/4 || n < 8000 {
		t.Fatalf("%d samples, %d bytes", n, len(data)-44)
	}
	s := func(i, ch int) int16 { return int16(binary.LittleEndian.Uint16(data[44+4*i+2*ch:])) }
	if s(100, 0) != 100 || s(100, 1) != 0 || s(4000+10, 1) != -200 || s(4000+1700, 1) != 0 || s(4000+20*FrameSamples+10, 1) != -200 {
		t.Fatalf("placement: %d %d %d %d %d", s(100, 0), s(100, 1), s(4010, 1), s(5700, 1), s(4000+20*FrameSamples+10, 1))
	}
	// the length limit
	r2, _ := NewWAVRecorder(filepath.Join(t.TempDir(), "s.wav"), time.Second)
	for _, f := range frames(0, 0, r2.start, 100, 1) {
		r2.Add(f)
	}
	if err := r2.Close(); err != ErrRecordFull || r2.Seconds() != 1 {
		t.Fatalf("%v %v", err, r2.Seconds())
	}
}
