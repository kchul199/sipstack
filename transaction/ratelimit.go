package transaction

import (
	"net/netip"
	"sync"
	"time"

	"sipstack/internal/clock"
)

// SourceLimit limits how fast one source address may send messages (request
// amplification, security review X-03). A zero Rate switches it off. Trusted
// peers that legitimately send at a high rate (the PBX or SBC next to us) go
// into Exempt.
type SourceLimit struct {
	Rate   float64        // messages per second per source address
	Burst  int            // bucket size; default 2*Rate
	Exempt []netip.Prefix // never limited
}

// maxLimited bounds the number of tracked sources; spoofed sources must not
// grow the table without limit.
const maxLimited = 10000

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	cfg SourceLimit
	clk clock.Clock

	mu       sync.Mutex
	src      map[netip.Addr]*bucket
	overflow bucket // shared by all sources that do not fit the table
	lastGC   time.Time
}

func newLimiter(cfg SourceLimit, clk clock.Clock) *limiter {
	if cfg.Rate <= 0 {
		return nil
	}
	if cfg.Burst <= 0 {
		cfg.Burst = int(2*cfg.Rate) + 1
	}
	return &limiter{cfg: cfg, clk: clk, src: map[netip.Addr]*bucket{}}
}

// allow reports whether a message from a may pass.
func (l *limiter) allow(a netip.Addr) bool {
	if l == nil {
		return true
	}
	a = a.Unmap()
	for _, p := range l.cfg.Exempt {
		if p.Contains(a) {
			return true
		}
	}
	now := l.clk.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.src[a]
	if b == nil {
		if len(l.src) >= maxLimited {
			l.gc(now)
		}
		if len(l.src) >= maxLimited {
			return l.take(&l.overflow, now)
		}
		b = &bucket{tokens: float64(l.cfg.Burst), last: now}
		l.src[a] = b
	}
	return l.take(b, now)
}

func (l *limiter) take(b *bucket, now time.Time) bool {
	if b.last.IsZero() {
		b.tokens, b.last = float64(l.cfg.Burst), now
	}
	b.tokens += now.Sub(b.last).Seconds() * l.cfg.Rate
	if max := float64(l.cfg.Burst); b.tokens > max {
		b.tokens = max
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// gc drops sources whose bucket has refilled: they hold no state worth keeping.
func (l *limiter) gc(now time.Time) {
	if now.Sub(l.lastGC) < time.Second {
		return
	}
	l.lastGC = now
	for a, b := range l.src {
		if b.tokens+now.Sub(b.last).Seconds()*l.cfg.Rate >= float64(l.cfg.Burst) {
			delete(l.src, a)
		}
	}
}

func (l *limiter) tracked() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.src)
}
