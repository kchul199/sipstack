package transaction

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"sipstack/internal/clock"
	"sipstack/transport"
)

// FaultConfig sets how the Stack reacts to events that panic (FLT-003..005).
// Zero values switch each reaction off.
type FaultConfig struct {
	// BlockAfter consecutive panics from one source address block it for BlockFor.
	BlockAfter int
	BlockFor   time.Duration
	// ShutdownAfter panics within ShutdownWindow call OnFatal once.
	ShutdownAfter  int
	ShutdownWindow time.Duration
	OnFatal        func()
	// Log gets one line per panic: message hash and source, never the message body (FLT-004).
	Log func(line string)
}

type faults struct {
	cfg FaultConfig
	clk clock.Clock

	mu      sync.Mutex
	streak  map[netip.Addr]int
	blockTo map[netip.Addr]time.Time
	times   []time.Time
	fatal   bool
}

func newFaults(cfg FaultConfig, clk clock.Clock) *faults {
	return &faults{cfg: cfg, clk: clk, streak: map[netip.Addr]int{}, blockTo: map[netip.Addr]time.Time{}}
}

func (f *faults) blocked(a netip.Addr) bool {
	if f.cfg.BlockAfter <= 0 {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	until, ok := f.blockTo[a]
	if !ok {
		return false
	}
	if f.clk.Now().Before(until) {
		return true
	}
	delete(f.blockTo, a)
	return false
}

// ok ends a source's streak of panics.
func (f *faults) ok(a netip.Addr) {
	if f.cfg.BlockAfter <= 0 {
		return
	}
	f.mu.Lock()
	delete(f.streak, a)
	f.mu.Unlock()
}

// maxTracked bounds the per-source maps: spoofed sources must not grow them
// without limit (security review X-06).
const maxTracked = 10000

func (f *faults) panicked(in transport.Inbound, v any) {
	if f.cfg.Log != nil {
		h := fnv.New64a()
		h.Write(in.Msg.Bytes())
		f.cfg.Log(fmt.Sprintf("event panic: msg=%016x src=%s value=%s stack=%s",
			h.Sum64(), in.Src.Remote, clip(fmt.Sprint(v), 200), frames(debug.Stack())))
	}
	now := f.clk.Now()
	f.mu.Lock()
	if f.cfg.BlockAfter > 0 {
		a := in.Src.Remote.Addr()
		if len(f.streak) >= maxTracked || len(f.blockTo) >= maxTracked {
			f.sweep(now)
		}
		if len(f.streak) < maxTracked && len(f.blockTo) < maxTracked {
			f.streak[a]++
			if f.streak[a] >= f.cfg.BlockAfter {
				f.blockTo[a] = now.Add(f.cfg.BlockFor)
				delete(f.streak, a)
			}
		}
	}
	fire := f.window(now)
	f.mu.Unlock()
	if fire != nil {
		fire()
	}
}

// timerPanic counts a panic of a timer callback for the shutdown window.
func (f *faults) timerPanic() {
	f.mu.Lock()
	fire := f.window(f.clk.Now())
	f.mu.Unlock()
	if fire != nil {
		fire()
	}
}

// sweep drops expired blocks and, if the maps are still full, forgets all streaks.
func (f *faults) sweep(now time.Time) {
	for a, until := range f.blockTo {
		if !now.Before(until) {
			delete(f.blockTo, a)
		}
	}
	if len(f.streak) >= maxTracked {
		f.streak = map[netip.Addr]int{}
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// frames reduces a goroutine stack to the first few "file:line" entries on one line.
func frames(st []byte) string {
	var out []string
	for _, ln := range strings.Split(string(st), "\n") {
		if t := strings.TrimSpace(ln); strings.Contains(t, ".go:") {
			if i := strings.Index(t, " +0x"); i > 0 {
				t = t[:i]
			}
			out = append(out, t)
			if len(out) == 8 {
				break
			}
		}
	}
	return strings.Join(out, " <- ")
}

// window records a panic and returns OnFatal when ShutdownAfter panics fell
// into ShutdownWindow (once). Call it with f.mu held.
func (f *faults) window(now time.Time) func() {
	var fire func()
	if f.cfg.ShutdownAfter > 0 && !f.fatal {
		f.times = append(f.times, now)
		keep := f.times[:0]
		for _, t := range f.times {
			if now.Sub(t) <= f.cfg.ShutdownWindow {
				keep = append(keep, t)
			}
		}
		f.times = keep
		if len(f.times) >= f.cfg.ShutdownAfter {
			f.fatal = true
			fire = f.cfg.OnFatal
		}
	}
	return fire
}
