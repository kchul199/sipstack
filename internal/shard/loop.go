package shard

import (
	"sync"
	"sync/atomic"
	"time"

	"sipstack/internal/clock"
)

// Loop is one shard: a single goroutine that runs queued events and drives
// its timer wheel. All state of the shard is touched only from this
// goroutine, so it needs no locks (design chapter 11).
type Loop struct {
	ID    int
	clk   clock.Clock
	wheel *Wheel
	q     chan func()
	stop  chan struct{}
	wg    sync.WaitGroup

	Dropped atomic.Uint64 // events refused because the queue was full
	Panics  atomic.Uint64 // events that panicked and were discarded (MAT-14)
	Ticks   atomic.Uint64 // wheel advances run by the loop; 0 while idle (TMR-012)
	OnPanic func(shard int, v any)
}

// NewLoop creates a shard with a queue of queueLen events.
func NewLoop(id int, clk clock.Clock, tick time.Duration, queueLen int) *Loop {
	if queueLen <= 0 {
		queueLen = 4096
	}
	l := &Loop{ID: id, clk: clk, wheel: NewWheel(clk, tick, 0), q: make(chan func(), queueLen), stop: make(chan struct{})}
	l.wheel.OnPanic = l.reportPanic
	return l
}

// Wheel returns the shard's timer wheel. Only the shard goroutine may use it
// once the loop runs.
func (l *Loop) Wheel() *Wheel { return l.wheel }

// Post queues fn without blocking. It reports false (and counts a drop) when
// the queue is full.
func (l *Loop) Post(fn func()) bool {
	select {
	case l.q <- fn:
		return true
	default:
		l.Dropped.Add(1)
		return false
	}
}

// QueueLen is the number of events waiting (SHD-010).
func (l *Loop) QueueLen() int { return len(l.q) }

// Start runs the loop goroutine.
func (l *Loop) Start() {
	l.wg.Add(1)
	go l.run()
}

// Stop ends the loop and waits for it. Queued events are discarded.
func (l *Loop) Stop() {
	select {
	case <-l.stop:
	default:
		close(l.stop)
	}
	l.wg.Wait()
}

func (l *Loop) reportPanic(v any) {
	l.Panics.Add(1)
	if l.OnPanic != nil {
		l.OnPanic(l.ID, v)
	}
}

func (l *Loop) safely(fn func()) {
	defer func() {
		if v := recover(); v != nil {
			l.reportPanic(v)
		}
	}()
	fn()
}

func (l *Loop) run() {
	defer l.wg.Done()
	var tm *time.Timer
	var tc <-chan time.Time
	arm := func() {
		if tc == nil && l.wheel.Active() > 0 { // no ticks while idle (TMR-012)
			tm = time.NewTimer(l.wheel.Tick())
			tc = tm.C
		}
	}
	tick := func() {
		tc = nil
		l.Ticks.Add(1)
		l.safely(l.wheel.Advance)
		arm()
	}
	defer func() {
		if tm != nil {
			tm.Stop()
		}
	}()
	for {
		// ticks first, so a full event queue cannot delay timers (TMR-010)
		select {
		case <-tc:
			tick()
			continue
		default:
		}
		select {
		case <-l.stop:
			return
		case <-tc:
			tick()
		case fn := <-l.q:
			l.safely(fn)
			arm()
		}
	}
}
