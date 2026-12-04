package b2b

import (
	"testing"
	"time"
)

// GET /media: each process with its link state, our legs on it, and what
// its last poll said (calls, drain, RTT).
// req: ADM-007
func TestMediaInfo(t *testing.T) {
	a, b := &MediaNode{Name: "m1", up: true, busy: 4}, &MediaNode{Name: "m2"}
	a.bot.Store("ok")
	a.last.Store(nodeStat{calls: 3, draining: true, rtt: 1500 * time.Microsecond, at: time.Unix(0, 0)})
	p := &MediaPool{Nodes: []*MediaNode{a, b}}
	m := p.Media()
	if len(m) != 2 || !m[0].Up || m[0].Legs != 4 || m[0].Calls != 3 || !m[0].Draining || m[0].RTTMs != 1.5 || m[0].Bot != "ok" || m[0].PolledAt != "1970-01-01T00:00:00Z" {
		t.Fatalf("m1 %+v", m[0])
	}
	if m[1].Up || m[1].PolledAt != "" {
		t.Fatalf("m2 %+v", m[1])
	}
}
