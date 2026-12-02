package shard

import (
	"sort"
	"time"

	"sipstack/internal/clock"
)

// Timer is a pending timer. Stop reports whether it was still pending.
type Timer interface{ Stop() bool }

// Scheduler is what the transaction layer needs from a timer facility.
type Scheduler interface {
	AfterFunc(d time.Duration, fn func()) Timer
}

type entry struct {
	w          *Wheel
	deadline   time.Time
	dt         int64 // absolute tick at which the entry fires
	fn         func()
	prev, next *entry
	slot       int
	active     bool
}

// Stop cancels the timer in O(1).
func (e *entry) Stop() bool {
	if !e.active {
		return false
	}
	e.w.unlink(e)
	return true
}

// Wheel is a hashed timer wheel driven by a Clock. It is not safe for
// concurrent use: one wheel belongs to one shard goroutine. Timers fire only
// from Advance (TMR-005); a timer fires at the first tick boundary at or
// after its deadline, so it is never early and at most one tick late
// (TMR-004).
type Wheel struct {
	clk     clock.Clock
	start   time.Time
	tick    time.Duration
	slots   []*entry // sentinel heads of circular lists
	cur     int64    // last processed tick
	active  int
	virt    time.Time // tick time while Advance runs: timers set by callbacks count from here
	inAdv   bool
	Observe func(lag time.Duration) // optional: lateness of every fired timer (TMR-011)
	OnPanic func(v any)             // optional: called when a timer callback panics; without it the panic is swallowed
}

// NewWheel creates a wheel with the given tick (default 10ms) and slot count (default 512).
func NewWheel(clk clock.Clock, tick time.Duration, slots int) *Wheel {
	if tick <= 0 {
		tick = 10 * time.Millisecond
	}
	if slots <= 0 {
		slots = 512
	}
	w := &Wheel{clk: clk, start: clk.Now(), tick: tick, slots: make([]*entry, slots)}
	for i := range w.slots {
		s := &entry{}
		s.prev, s.next = s, s
		w.slots[i] = s
	}
	return w
}

// Tick is the tick interval.
func (w *Wheel) Tick() time.Duration { return w.tick }

// Active is the number of pending timers.
func (w *Wheel) Active() int { return w.active }

// AfterFunc schedules fn to run d after the clock's current time.
func (w *Wheel) AfterFunc(d time.Duration, fn func()) Timer {
	if d < 0 {
		d = 0
	}
	base := w.clk.Now()
	if w.inAdv {
		base = w.virt
	}
	dl := base.Add(d)
	dt := int64((dl.Sub(w.start) + w.tick - 1) / w.tick) // ceil
	if dt <= w.cur {
		dt = w.cur + 1
	}
	e := &entry{w: w, deadline: dl, dt: dt, fn: fn, slot: int(dt % int64(len(w.slots))), active: true}
	head := w.slots[e.slot]
	e.prev, e.next = head.prev, head
	head.prev.next = e
	head.prev = e
	w.active++
	return e
}

func (w *Wheel) unlink(e *entry) {
	e.prev.next = e.next
	e.next.prev = e.prev
	e.prev, e.next, e.active = nil, nil, false
	w.active--
}

// Advance fires every timer whose tick has been reached by the clock, in
// expiry order (TMR-006). Timers added by callbacks fire in the same call if
// they are already due.
func (w *Wheel) Advance() {
	now := w.clk.Now()
	target := int64(now.Sub(w.start) / w.tick)
	w.inAdv = true
	defer func() { w.inAdv = false }()
	for w.cur < target {
		if w.active == 0 {
			w.cur = target // idle: nothing to scan (TMR-012)
			return
		}
		w.cur++
		w.virt = w.start.Add(time.Duration(w.cur) * w.tick)
		head := w.slots[int(w.cur%int64(len(w.slots)))]
		var due []*entry
		for e := head.next; e != head; e = e.next {
			if e.dt == w.cur {
				due = append(due, e)
			}
		}
		if len(due) == 0 {
			continue
		}
		for _, e := range due {
			w.unlink(e)
		}
		sort.SliceStable(due, func(i, j int) bool { return due[i].deadline.Before(due[j].deadline) })
		for _, e := range due {
			if w.Observe != nil {
				w.Observe(now.Sub(w.virt))
			}
			w.fire(e.fn)
		}
	}
}

// fire runs one timer callback. A panic in it is reported through OnPanic and
// does not stop the other timers of the same tick (FLT-001, FLT-002).
func (w *Wheel) fire(fn func()) {
	defer func() {
		if v := recover(); v != nil && w.OnPanic != nil {
			w.OnPanic(v)
		}
	}()
	fn()
}
