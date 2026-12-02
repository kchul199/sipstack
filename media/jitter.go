package media

import "sync"

// JitterConfig sets up a jitter buffer. Zero fields take the defaults.
type JitterConfig struct {
	Depth int // starting depth in 20 ms frames (default Min)
	Min   int // default 2
	Max   int // default 10
	Cap   int // most frames kept (default 50, JIT-007)
	Jump  int // frames of gap that mean a new stream (default 100, JIT-008)
}

// PopKind says what Pop returned.
type PopKind uint8

const (
	PopWait    PopKind = iota // nothing to play now (filling up, or drained)
	PopFrame                  // a real frame
	PopConceal                // a made-up frame for a missing one (JIT-005)
)

// JitterStats counts what the buffer did.
type JitterStats struct {
	Pushed, Played, Concealed, Late, Duplicates, Overflow, Resets uint64
	Depth                                                         int
}

// Jitter reorders and delays received audio so it can be played at a steady
// 20 ms pace. Frames are numbered by RTP timestamp / 160, which also handles
// packets that carry more than one frame. It is safe for one pusher and one
// popper on different goroutines.
type Jitter struct {
	mu      sync.Mutex
	cfg     JitterConfig
	depth   int
	ssrc    uint32
	known   bool
	playing bool
	nextTS  uint32 // timestamp of the next frame to play
	nextAbs int64  // its absolute number
	buf     map[int64][]int16
	last    []int16 // last played real frame, for concealment
	conc    int     // concealed frames in a row
	win     [50]bool
	winPos  int
	quiet   int // ticks since the last concealment
	hold    int // ticks to wait after the depth grew
	st      JitterStats
}

// NewJitter makes a buffer.
func NewJitter(c JitterConfig) *Jitter {
	if c.Min <= 0 {
		c.Min = 2
	}
	if c.Max < c.Min {
		c.Max = 10
		if c.Max < c.Min {
			c.Max = c.Min
		}
	}
	if c.Depth < c.Min {
		c.Depth = c.Min
	}
	if c.Depth > c.Max {
		c.Depth = c.Max
	}
	if c.Cap <= 0 {
		c.Cap = 50
	}
	if c.Jump <= 0 {
		c.Jump = 100
	}
	return &Jitter{cfg: c, depth: c.Depth, buf: map[int64][]int16{}}
}

// Stats returns a copy of the counters.
func (j *Jitter) Stats() JitterStats {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.st
	s.Depth = j.depth
	return s
}

func (j *Jitter) reset() {
	for k := range j.buf {
		delete(j.buf, k)
	}
	j.playing, j.conc, j.hold = false, 0, 0
	j.st.Resets++
}

// Push adds the frames of one packet. pcm holds a whole number of 160-sample
// frames; they are copied.
func (j *Jitter) Push(h Header, pcm []int16) {
	n := len(pcm) / FrameSamples
	if n == 0 {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.known || h.SSRC != j.ssrc {
		if j.known {
			j.reset()
		}
		j.known, j.ssrc = true, h.SSRC
		j.nextTS, j.nextAbs, j.playing = h.Timestamp, 0, false
	}
	if !j.playing && len(j.buf) == 0 {
		j.nextTS, j.nextAbs = h.Timestamp, 0
	}
	d := int64(int32(h.Timestamp-j.nextTS)) / FrameSamples
	if d > int64(j.cfg.Jump) || d < -int64(j.cfg.Jump) {
		j.reset()
		j.nextTS, j.nextAbs, d = h.Timestamp, 0, 0
	}
	if h.Marker && j.playing && len(j.buf) == 0 && d > 0 { // a new talk spurt after silence
		j.nextTS, d = h.Timestamp, 0
	}
	for i := 0; i < n; i++ {
		abs := j.nextAbs + d + int64(i)
		j.st.Pushed++
		if j.playing && abs < j.nextAbs {
			j.st.Late++
			continue
		}
		if _, dup := j.buf[abs]; dup {
			j.st.Duplicates++
			continue
		}
		f := make([]int16, FrameSamples)
		copy(f, pcm[i*FrameSamples:(i+1)*FrameSamples])
		j.buf[abs] = f
	}
	for len(j.buf) > j.cfg.Cap { // drop the oldest (JIT-007)
		lo := int64(1<<62 - 1)
		for k := range j.buf {
			if k < lo {
				lo = k
			}
		}
		delete(j.buf, lo)
		j.st.Overflow++
		if j.playing && lo >= j.nextAbs {
			j.nextAbs, j.nextTS = lo+1, j.nextTS+FrameSamples*uint32(lo+1-j.nextAbs)
		}
	}
}

func (j *Jitter) lowest() (int64, bool) {
	lo, ok := int64(0), false
	for k := range j.buf {
		if !ok || k < lo {
			lo, ok = k, true
		}
	}
	return lo, ok
}

// Pop is called once per 20 ms. It returns the next frame, a concealment
// frame, or PopWait while the buffer fills (JIT-001, JIT-005, JIT-006).
func (j *Jitter) Pop() ([]int16, PopKind) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.playing {
		if len(j.buf) < j.depth {
			return nil, PopWait
		}
		lo, _ := j.lowest()
		j.nextTS += FrameSamples * uint32(lo-j.nextAbs)
		j.nextAbs, j.playing = lo, true
	}
	if j.hold > 0 { // the depth grew: wait one tick so the buffer deepens
		j.hold--
		return nil, PopWait
	}
	if f, ok := j.buf[j.nextAbs]; ok {
		delete(j.buf, j.nextAbs)
		j.advance()
		j.last = f
		j.conc = 0
		j.mark(false)
		j.st.Played++
		return f, PopFrame
	}
	if len(j.buf) == 0 && j.conc >= 5 { // drained: stop and fill up again
		j.playing = false
		return nil, PopWait
	}
	// the frame is missing (JIT-005)
	j.advance()
	f := make([]int16, FrameSamples)
	if j.conc == 0 && j.last != nil {
		for i, v := range j.last {
			f[i] = v / 2
		}
	}
	j.conc++
	j.mark(true)
	j.st.Concealed++
	return f, PopConceal
}

func (j *Jitter) advance() {
	j.nextAbs++
	j.nextTS += FrameSamples
}

// mark feeds the depth adaptation (JIT-009).
func (j *Jitter) mark(missed bool) {
	j.win[j.winPos] = missed
	j.winPos = (j.winPos + 1) % len(j.win)
	if missed {
		j.quiet = 0
		n := 0
		for _, m := range j.win {
			if m {
				n++
			}
		}
		if n >= 3 && j.depth < j.cfg.Max {
			j.depth++
			j.hold++
			j.win = [50]bool{}
		}
		return
	}
	j.quiet++
	if j.quiet >= 500 && j.depth > j.cfg.Min {
		j.depth--
		j.quiet = 0
		if lo, ok := j.lowest(); ok && len(j.buf) > j.depth { // shed one frame
			delete(j.buf, lo)
			if lo == j.nextAbs {
				j.advance()
			}
		}
	}
}

// JitterEst is the interarrival jitter of RFC 3550 §6.4.1 (JIT-010).
type JitterEst struct {
	J       float64 // in RTP timestamp units
	started bool
	prevArr uint32
	prevTS  uint32
}

// Update takes the arrival time in RTP clock units and the packet's timestamp.
func (e *JitterEst) Update(arrival, ts uint32) {
	if !e.started {
		e.started, e.prevArr, e.prevTS = true, arrival, ts
		return
	}
	d := float64(int32((arrival - e.prevArr) - (ts - e.prevTS)))
	if d < 0 {
		d = -d
	}
	e.J += (d - e.J) / 16
	e.prevArr, e.prevTS = arrival, ts
}
