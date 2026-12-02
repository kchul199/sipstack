package shard

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"sipstack/internal/clock"
)

// req: MAT-09, SHD-002
func TestBranchFormat(t *testing.T) {
	for _, id := range []int{0, 1, 15, 16, 255, 4095} {
		b := NewBranch(id)
		if !strings.HasPrefix(b, MagicCookie) {
			t.Fatalf("%q lacks the magic cookie", b)
		}
		for _, c := range b {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.') {
				t.Fatalf("%q has a character outside the token set", b)
			}
		}
		got, ok := ShardOf(b)
		if !ok || got != id {
			t.Fatalf("ShardOf(%q) = %d, %v; want %d", b, got, ok, id)
		}
	}
	for _, bad := range []string{"", "z9hG4bK", "z9hG4bK.abc", "z9hG4bKzz.abc", "abc123", "z9hG4bK123456789.x", "z9hG4bK-1.x"} {
		if _, ok := ShardOf(bad); ok {
			t.Errorf("ShardOf(%q) accepted", bad)
		}
	}
}

// req: MAT-10
func TestBranchUnique(t *testing.T) {
	seen := make(map[string]struct{}, 200000)
	for i := 0; i < 200000; i++ {
		b := NewBranch(i % 8)
		if _, dup := seen[b]; dup {
			t.Fatalf("duplicate branch %q", b)
		}
		seen[b] = struct{}{}
	}
}

// req: SHD-001
func TestIndexDistribution(t *testing.T) {
	const n, ids = 8, 100000
	if Index("abc@host", n) != Index("abc@host", n) { //nolint:staticcheck // the hash must be stable: same input twice
		t.Fatal("not deterministic")
	}
	counts := make([]int, n)
	for i := 0; i < ids; i++ {
		counts[Index(fmt.Sprintf("%016x@pc%d.example.com", uint64(i)*2654435761, i%97), n)]++
	}
	avg := ids / n
	for s, c := range counts {
		if c < avg*95/100 || c > avg*105/100 {
			t.Errorf("shard %d got %d, average %d (limit ±5%%)", s, c, avg)
		}
	}
}

func newFakeWheel() (*clock.Fake, *Wheel, time.Time) {
	t0 := time.Unix(1_700_000_000, 0)
	c := clock.NewFake(t0)
	return c, NewWheel(c, 10*time.Millisecond, 64), t0
}

// req: TMR-004, TMR-005
func TestWheelFiresOnlyWhenAdvanced(t *testing.T) {
	c, w, _ := newFakeWheel()
	var fired []time.Duration
	start := c.Now()
	w.AfterFunc(35*time.Millisecond, func() { fired = append(fired, c.Now().Sub(start)) })
	for i := 0; i < 5; i++ {
		w.Advance() // the clock did not move
	}
	if len(fired) != 0 {
		t.Fatal("fired without the clock moving")
	}
	for i := 0; i < 10; i++ {
		c.Advance(10 * time.Millisecond)
		w.Advance()
	}
	if len(fired) != 1 || fired[0] < 35*time.Millisecond || fired[0] > 35*time.Millisecond+10*time.Millisecond {
		t.Fatalf("fired at %v, want within one tick after 35ms", fired)
	}
}

// req: TMR-006
func TestWheelBigJumpFiresInOrder(t *testing.T) {
	c, w, _ := newFakeWheel()
	var order []int
	deadlines := []int{900, 30, 5000, 120, 31, 700}
	for i, d := range deadlines {
		i := i
		w.AfterFunc(time.Duration(d)*time.Millisecond, func() { order = append(order, i) })
	}
	c.Advance(10 * time.Second)
	w.Advance()
	want := []int{1, 4, 3, 5, 0, 2}
	if fmt.Sprint(order) != fmt.Sprint(want) {
		t.Fatalf("order %v, want %v", order, want)
	}
	if w.Active() != 0 {
		t.Fatalf("active %d", w.Active())
	}
}

// req: TMR-006
func TestWheelChainedTimersAfterJump(t *testing.T) {
	c, w, t0 := newFakeWheel()
	var at []time.Duration
	var arm func()
	arm = func() {
		at = append(at, w.virt.Sub(t0))
		if len(at) < 4 {
			w.AfterFunc(100*time.Millisecond, arm)
		}
	}
	w.AfterFunc(100*time.Millisecond, arm)
	c.Advance(time.Second)
	w.Advance()
	if fmt.Sprint(at) != "[100ms 200ms 300ms 400ms]" {
		t.Fatalf("chained timers drifted: %v", at)
	}
}

func TestWheelStop(t *testing.T) {
	c, w, _ := newFakeWheel()
	n := 0
	tm := w.AfterFunc(50*time.Millisecond, func() { n++ })
	if !tm.Stop() || tm.Stop() || w.Active() != 0 {
		t.Fatal("Stop must succeed once and leave no timer behind")
	}
	c.Advance(time.Second)
	w.Advance()
	if n != 0 {
		t.Fatal("stopped timer fired")
	}
}

// req: TMR-011
func TestWheelReportsLag(t *testing.T) {
	c, w, _ := newFakeWheel()
	var lags []time.Duration
	w.Observe = func(d time.Duration) { lags = append(lags, d) }
	w.AfterFunc(20*time.Millisecond, func() {})
	c.Advance(120 * time.Millisecond) // the loop was 100ms late
	w.Advance()
	if len(lags) != 1 || lags[0] < 90*time.Millisecond || lags[0] > 110*time.Millisecond {
		t.Fatalf("lags %v", lags)
	}
}

// req: TMR-008
// Stop must cost the same however many timers are active. Stopping 20000
// timers with 1,000 and with 300,000 others active takes about the same time;
// a scan of the wheel would make the second run about 300 times slower, so the
// loose bound of 25 times cannot flake on a slow machine. The stopped
// callbacks never run and the active count returns to the background number.
func TestWheelStopCostDoesNotGrowWithTimers(t *testing.T) {
	measure := func(background int) time.Duration {
		c := clock.NewFake(time.Unix(0, 0))
		w := NewWheel(c, 10*time.Millisecond, 4096)
		for i := 0; i < background; i++ {
			w.AfterFunc(time.Duration(i%30000)*time.Millisecond+time.Second, func() {})
		}
		const k = 20000
		fired := 0
		ts := make([]Timer, k)
		for i := range ts {
			ts[i] = w.AfterFunc(time.Duration(i%5000+100)*time.Millisecond, func() { fired++ })
		}
		var best time.Duration
		start := time.Now()
		for _, tm := range ts {
			if !tm.Stop() {
				t.Fatal("Stop of an active timer returned false")
			}
		}
		best = time.Since(start)
		if w.Active() != background {
			t.Fatalf("active %d want %d", w.Active(), background)
		}
		c.Advance(10 * time.Second)
		w.Advance()
		if fired != 0 {
			t.Fatalf("%d stopped timers fired", fired)
		}
		return best
	}
	small, large := time.Duration(1<<63-1), time.Duration(1<<63-1)
	for i := 0; i < 3; i++ { // best of three on each side
		if d := measure(1_000); d < small {
			small = d
		}
		if d := measure(300_000); d < large {
			large = d
		}
	}
	if small <= 0 {
		small = time.Microsecond
	}
	if large > 25*small {
		t.Fatalf("Stop of 20000 timers: %v with 1k active, %v with 300k active", small, large)
	}
}

// req: TMR-008
func BenchmarkWheelStop(b *testing.B) {
	for _, n := range []int{1_000, 100_000, 1_000_000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			c := clock.NewFake(time.Unix(0, 0))
			w := NewWheel(c, 10*time.Millisecond, 4096)
			for i := 0; i < n; i++ {
				w.AfterFunc(time.Duration(i%30000)*time.Millisecond+time.Second, func() {})
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				t := w.AfterFunc(5*time.Second, func() {})
				t.Stop()
			}
		})
	}
}

// req: MAT-13, SHD-008
func TestLoopRunsEventsOnOneGoroutine(t *testing.T) {
	l := NewLoop(0, clock.Real{}, 5*time.Millisecond, 100000)
	l.Start()
	defer l.Stop()
	counter := 0 // touched only inside events: -race proves single-goroutine access
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				l.Post(func() { counter++ })
			}
		}()
	}
	wg.Wait()
	done := make(chan int)
	l.Post(func() { done <- counter })
	if got := <-done; got != 8000 {
		t.Fatalf("counter %d", got)
	}
}

// req: MAT-14, FLT-001
func TestLoopSurvivesPanic(t *testing.T) {
	l := NewLoop(3, clock.Real{}, 5*time.Millisecond, 16)
	var gotShard int
	l.OnPanic = func(s int, v any) { gotShard = s }
	l.Start()
	defer l.Stop()
	l.Post(func() { panic("boom") })
	ok := make(chan bool)
	l.Post(func() { ok <- true })
	select {
	case <-ok:
	case <-time.After(time.Second):
		t.Fatal("shard stopped after a panic")
	}
	if l.Panics.Load() != 1 || gotShard != 3 {
		t.Fatalf("panics %d shard %d", l.Panics.Load(), gotShard)
	}
}

// req: TPT-013
func TestLoopDropsWhenFull(t *testing.T) {
	l := NewLoop(0, clock.Real{}, 5*time.Millisecond, 2)
	// loop not started: nothing drains
	if !l.Post(func() {}) || !l.Post(func() {}) || l.Post(func() {}) { //nolint:staticcheck // two posts fit, the third does not
		t.Fatal("queue of 2 must take 2 and refuse the third")
	}
	if l.Dropped.Load() != 1 {
		t.Fatalf("dropped %d", l.Dropped.Load())
	}
}

// req: TMR-010
func TestTickBeatsFullQueue(t *testing.T) {
	l := NewLoop(0, clock.Real{}, 5*time.Millisecond, 8)
	var mu sync.Mutex
	var order []string
	note := func(s string) { mu.Lock(); order = append(order, s); mu.Unlock() }
	l.Start()
	defer l.Stop()
	ready := make(chan struct{})
	l.Post(func() {
		l.Wheel().AfterFunc(10*time.Millisecond, func() { note("timer") })
		close(ready)
	})
	<-ready
	for i := 0; i < 6; i++ {
		l.Post(func() { time.Sleep(15 * time.Millisecond); note("event") })
	}
	// wait until the timer and all six events have run (a loaded machine is slow, not wrong)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(order)
		mu.Unlock()
		if n >= 7 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	idx := -1
	for i, s := range order {
		if s == "timer" {
			idx = i
		}
	}
	if idx < 0 || idx > 2 {
		t.Fatalf("timer ran after %d queued events: %v", idx, order)
	}
}

// req: TMR-012
func TestIdleLoopDoesNotTick(t *testing.T) {
	l := NewLoop(0, clock.Real{}, 5*time.Millisecond, 8)
	l.Start()
	defer l.Stop()
	time.Sleep(60 * time.Millisecond)
	if n := l.Ticks.Load(); n != 0 {
		t.Fatalf("%d ticks while idle", n)
	}
	fired := make(chan struct{})
	l.Post(func() { l.Wheel().AfterFunc(10*time.Millisecond, func() { close(fired) }) })
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("ticks did not resume")
	}
	time.Sleep(60 * time.Millisecond)
	n := l.Ticks.Load()
	time.Sleep(60 * time.Millisecond)
	if l.Ticks.Load() != n || n == 0 {
		t.Fatalf("ticks continue after the last timer fired: %d -> %d", n, l.Ticks.Load())
	}
}

// req: TMR-013
// With a steady load of timers the lateness p99 stays within one tick.
func TestWheel_TickLagP99(t *testing.T) {
	clk := clock.NewFake(time.Unix(1, 0))
	w := NewWheel(clk, 10*time.Millisecond, 0)
	var lags []time.Duration
	w.Observe = func(d time.Duration) { lags = append(lags, d) }
	for i := 0; i < 5000; i++ {
		w.AfterFunc(time.Duration(1+i%3000)*time.Millisecond, func() {})
	}
	for i := 0; i < 400; i++ {
		clk.Advance(10 * time.Millisecond)
		w.Advance()
	}
	if len(lags) != 5000 {
		t.Fatalf("fired %d", len(lags))
	}
	sort.Slice(lags, func(i, j int) bool { return lags[i] < lags[j] })
	if p99 := lags[len(lags)*99/100]; p99 > 10*time.Millisecond {
		t.Fatalf("p99 lag %v", p99)
	}
}

// req: OPS-007
func TestIndex_SeedChangesPlacement(t *testing.T) {
	saved := seed
	defer func() { seed = saved }()
	ids := make([]string, 200)
	for i := range ids {
		ids[i] = "call-" + strconv.Itoa(i) + "@example.com"
	}
	seed = 1
	first := make([]int, len(ids))
	for i, id := range ids {
		first[i] = Index(id, 8)
		if Index(id, 8) != first[i] {
			t.Fatal("same seed, same Call-ID must give the same shard")
		}
	}
	seed = 0x9e3779b9
	moved := 0
	for i, id := range ids {
		if Index(id, 8) != first[i] {
			moved++
		}
	}
	if moved < len(ids)/2 {
		t.Fatalf("only %d of %d Call-IDs moved with another seed", moved, len(ids))
	}
	if saved == 0 {
		t.Log("process seed is zero (1 in 2^32)")
	}
}
