package media

import "testing"

func fr(v int16) []int16 {
	f := make([]int16, FrameSamples)
	for i := range f {
		f[i] = v
	}
	return f
}

func hd(i int, ssrc uint32) Header {
	return Header{PT: 0, Seq: uint16(i), Timestamp: 1000 + uint32(i)*160, SSRC: ssrc}
}

func popAll(j *Jitter, n int) (vals []int16, kinds []PopKind) {
	for i := 0; i < n; i++ {
		f, k := j.Pop()
		kinds = append(kinds, k)
		if f != nil {
			vals = append(vals, f[0])
		} else {
			vals = append(vals, -1)
		}
	}
	return
}

// req: JIT-001, JIT-006
func TestJitterOrderAndPrefill(t *testing.T) {
	j := NewJitter(JitterConfig{Depth: 3, Min: 3})
	for i := 0; i < 2; i++ {
		j.Push(hd(i, 1), fr(int16(i+10)))
	}
	if _, k := j.Pop(); k != PopWait {
		t.Fatal("played before the buffer was deep enough")
	}
	for i := 2; i < 20; i++ {
		j.Push(hd(i, 1), fr(int16(i+10)))
	}
	vals, kinds := popAll(j, 20)
	for i := 0; i < 20; i++ {
		if kinds[i] != PopFrame || vals[i] != int16(i+10) {
			t.Fatalf("tick %d: %v %d", i, kinds[i], vals[i])
		}
	}
}

// req: JIT-002
func TestJitterReorder(t *testing.T) {
	j := NewJitter(JitterConfig{Depth: 3, Min: 3})
	for _, i := range []int{1, 0, 3, 2, 5, 4} {
		j.Push(hd(i, 1), fr(int16(i)))
	}
	vals, _ := popAll(j, 6)
	for i, v := range vals {
		if v != int16(i) {
			t.Fatalf("order %v", vals)
		}
	}
}

// req: JIT-003, JIT-004
func TestJitterDuplicateAndLate(t *testing.T) {
	j := NewJitter(JitterConfig{Depth: 2, Min: 2})
	j.Push(hd(0, 1), fr(0))
	j.Push(hd(1, 1), fr(1))
	j.Push(hd(1, 1), fr(1))
	if s := j.Stats(); s.Duplicates != 1 {
		t.Fatalf("dups %d", s.Duplicates)
	}
	popAll(j, 2)
	j.Push(hd(0, 1), fr(0)) // played already
	if s := j.Stats(); s.Late != 1 {
		t.Fatalf("late %d", s.Late)
	}
	if _, k := j.Pop(); k == PopFrame {
		t.Fatal("late frame was played")
	}
}

// req: JIT-005
func TestJitterConceal(t *testing.T) {
	j := NewJitter(JitterConfig{Depth: 2, Min: 2})
	j.Push(hd(0, 1), fr(100))
	j.Push(hd(1, 1), fr(100))
	j.Push(hd(4, 1), fr(7)) // 2 and 3 are missing
	j.Push(hd(5, 1), fr(8))
	vals, kinds := popAll(j, 6)
	want := []PopKind{PopFrame, PopFrame, PopConceal, PopConceal, PopFrame, PopFrame}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("kinds %v", kinds)
		}
	}
	if vals[2] != 50 || vals[3] != 0 { // first repeat at half level, the next silence
		t.Fatalf("concealment %v", vals)
	}
	if j.Stats().Concealed != 2 {
		t.Fatal("counter")
	}
}

// req: JIT-007
func TestJitterOverflow(t *testing.T) {
	j := NewJitter(JitterConfig{Depth: 2, Min: 2, Cap: 5})
	for i := 0; i < 8; i++ {
		j.Push(hd(i, 1), fr(int16(i)))
	}
	s := j.Stats()
	if s.Overflow != 3 {
		t.Fatalf("overflow %d", s.Overflow)
	}
	f, k := j.Pop()
	if k != PopFrame || f[0] != 3 {
		t.Fatalf("oldest kept: %v %v", k, f[0])
	}
}

// req: JIT-008, RTP-010
func TestJitterResets(t *testing.T) {
	j := NewJitter(JitterConfig{Depth: 2, Min: 2})
	j.Push(hd(0, 1), fr(1))
	j.Push(hd(1, 1), fr(2))
	popAll(j, 1)
	j.Push(hd(2, 9), fr(3)) // another SSRC
	if s := j.Stats(); s.Resets != 1 {
		t.Fatalf("resets %d", s.Resets)
	}
	if _, k := j.Pop(); k != PopWait {
		t.Fatal("must fill up again")
	}
	j.Push(hd(3, 9), fr(4))
	j.Push(hd(500, 9), fr(5)) // far jump
	if s := j.Stats(); s.Resets != 2 {
		t.Fatalf("resets %d", s.Resets)
	}
}

// req: JIT-009
func TestJitterAdapts(t *testing.T) {
	j := NewJitter(JitterConfig{Depth: 2, Min: 2, Max: 6})
	i := 0
	push := func(n int) {
		for k := 0; k < n; k++ {
			j.Push(hd(i, 1), fr(1))
			i++
		}
	}
	push(2)
	// every other frame is missing: a few concealments push the depth up
	for tick := 0; tick < 30; tick++ {
		if tick%2 == 0 {
			push(1)
		} else {
			i++
		}
		j.Pop()
	}
	if j.Stats().Depth <= 2 {
		t.Fatalf("depth did not grow: %d", j.Stats().Depth)
	}
	d := j.Stats().Depth
	// a long clean run brings it back down
	for tick := 0; tick < 700; tick++ {
		push(1)
		j.Pop()
	}
	if j.Stats().Depth >= d {
		t.Fatalf("depth did not shrink: %d -> %d", d, j.Stats().Depth)
	}
}

// req: JIT-010
func TestJitterEstimate(t *testing.T) {
	var e JitterEst
	// packets every 160 units, the third one arrives 32 late, the fourth on time again
	arr := []uint32{0, 160, 352, 480}
	ts := []uint32{0, 160, 320, 480}
	for i := range arr {
		e.Update(arr[i], ts[i])
	}
	// D: 0, 0, +32, -32 -> J = 0, 0, 2, 2+(32-2)/16 = 3.875
	if e.J < 3.87 || e.J > 3.88 {
		t.Fatalf("J = %v", e.J)
	}
}

// req: JIT-008, JIT-007
// The defaults and the edge of the jump rule: a gap of exactly Jump frames is
// still the same stream, one more starts a new one.
func TestJitterDefaultsAndJumpEdge(t *testing.T) {
	j := NewJitter(JitterConfig{})
	if j.cfg.Min != 2 || j.cfg.Max != 10 || j.cfg.Cap != 50 || j.cfg.Jump != 100 || j.depth != 2 {
		t.Fatalf("defaults %+v depth %d", j.cfg, j.depth)
	}
	j.Push(hd(0, 1), fr(1))
	j.Push(hd(1, 1), fr(2))
	popAll(j, 1)
	// the next frame to play is number 1; 1+100 is exactly Jump away
	j.Push(hd(101, 1), fr(3))
	if s := j.Stats(); s.Resets != 0 {
		t.Fatalf("a gap of Jump frames reset the buffer (%d)", s.Resets)
	}
	j.Push(hd(103, 1), fr(4)) // more than Jump away from the next frame
	if s := j.Stats(); s.Resets != 1 {
		t.Fatalf("a gap beyond Jump did not reset (%d)", s.Resets)
	}
}
