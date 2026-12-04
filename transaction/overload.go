package transaction

import (
	"net/netip"
	"time"
)

// LightMethods are the requests a busy shard refuses first (OVL-002): they
// start no call, and their senders try again on their own.
var LightMethods = []string{"OPTIONS", "REGISTER", "SUBSCRIBE", "PUBLISH", "MESSAGE"}

// shedGate decides, on its shard's goroutine, whether a new out-of-dialog
// request is refused for load (OVL-001..003). The shard starts refusing when
// its queue reaches high and stops only below low, so a queue that swings
// around one mark does not flap (OVL-003). Light methods are refused from
// their own, lower mark whatever the state (OVL-002).
type shedGate struct {
	high, low, light int
	on               bool
	Turns            uint64 // times the shard started refusing
}

func (g *shedGate) refuse(method string, queue int) bool {
	switch {
	case g.on && queue < g.low:
		g.on = false
	case !g.on && queue >= g.high:
		g.on = true
		g.Turns++
	}
	if g.on {
		return true
	}
	if queue >= g.light {
		for _, m := range LightMethods {
			if m == method {
				return true
			}
		}
	}
	return false
}

// refuseLimit bounds the 503s one shard sends to one source per second
// (OVL-006): past it a refused request gets no answer at all, so a flood is
// not answered message for message. The table holds at most limitSources
// sources a second; one more source in a full second is not answered either.
type refuseLimit struct {
	rate int
	sec  int64
	n    map[netip.Addr]int
}

const limitSources = 4096

func (l *refuseLimit) allow(src netip.Addr, now time.Time) bool {
	if l.rate <= 0 {
		return true
	}
	if s := now.Unix(); s != l.sec || l.n == nil {
		l.sec, l.n = s, make(map[netip.Addr]int)
	}
	c, ok := l.n[src]
	if !ok && len(l.n) >= limitSources {
		return false
	}
	l.n[src] = c + 1
	return c < l.rate
}
