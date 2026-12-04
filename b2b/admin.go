package b2b

// The management API's view of calls (M5 F6): list them and end one.

import (
	"time"

	"sipstack/cdr"
	"sipstack/obs"
)

// ReasonAdmin is the Reason of our BYE when an operator ends a call (RFC 3326, ADM-004).
const ReasonAdmin = `SIP;cause=200;text="admin"`

// CallInfo is one call in GET /calls (ADM-003). Numbers are masked.
type CallInfo struct {
	ID    string    `json:"id"`
	Start time.Time `json:"start"`
	State string    `json:"state"` // ringing, answered, transfer, ending
	Trunk string    `json:"trunk,omitempty"`
	Legs  int       `json:"legs"`
	Bot   bool      `json:"bot"`
	From  string    `json:"from,omitempty"`
	To    string    `json:"to,omitempty"`
}

// Calls lists this shard's calls; done runs on the shard.
func (b *B2B) Calls(done func([]CallInfo)) {
	b.onShard(func() {
		out := make([]CallInfo, 0, len(b.st))
		for _, st := range b.st {
			if st.ended {
				continue
			}
			id, _ := st.a.Req.CallID()
			ci := CallInfo{ID: id, Start: st.start.UTC(), State: "ringing", Legs: 1, Bot: st.bot}
			switch {
			case st.farewell:
				ci.State = "ending"
			case st.bridging():
				ci.State = "transfer"
			case st.answered():
				ci.State = "answered"
			}
			if st.b != nil || st.bDlg != nil {
				ci.Legs = 2
			}
			if st.trunk != nil {
				ci.Trunk = st.trunk.Name
			}
			if f, err := st.a.Req.From(); err == nil {
				ci.From = obs.DefaultMasker.Mask(f.URI.User)
			}
			if t, err := st.a.Req.To(); err == nil {
				ci.To = obs.DefaultMasker.Mask(t.URI.User)
			}
			out = append(out, ci)
		}
		done(out)
	})
}

// EndCall ends the call whose caller leg has callID with BYE (Reason
// admin) on both legs, or rejects it when not answered yet, and reports
// whether there was such a call. The record's cause is admin (ADM-004,
// CDR-012). Post it on the call's shard.
func (b *B2B) EndCall(callID string) bool {
	p, _ := b.Table.Find(callID)
	if p == nil {
		return false
	}
	st := b.st[p]
	if st == nil || st.ended || p.A == nil || p.A.CallID != callID {
		return false
	}
	st.cause = cdr.Admin
	if st.aDlg != nil {
		st.aDlg.ByeReason = ReasonAdmin
	}
	if st.bDlg != nil {
		st.bDlg.ByeReason = ReasonAdmin
	}
	b.hangupBoth(st, "admin")
	return true
}

// MediaInfo is one media process in GET /media (ADM-007).
type MediaInfo struct {
	Name     string  `json:"name"`
	Up       bool    `json:"up"`
	Legs     int     `json:"legs"`          // legs we hold on it
	Calls    int     `json:"calls"`         // its own count at the last poll
	Draining bool    `json:"draining"`      // at the last poll
	Bot      string  `json:"bot,omitempty"` // its bot engine: ok, down, none
	RTTMs    float64 `json:"rtt_ms"`        // of the last poll
	PolledAt string  `json:"polled_at,omitempty"`
}

// Media reports every media process (ADM-007).
func (p *MediaPool) Media() []MediaInfo {
	p.mu.Lock()
	out := make([]MediaInfo, len(p.Nodes))
	for i, n := range p.Nodes {
		out[i] = MediaInfo{Name: n.Name, Up: n.up && !n.Down.Load(), Legs: n.busy}
	}
	p.mu.Unlock()
	for i, n := range p.Nodes {
		out[i].Bot, _ = n.bot.Load().(string)
		if s, ok := n.last.Load().(nodeStat); ok {
			out[i].Calls, out[i].Draining = s.calls, s.draining
			out[i].RTTMs = float64(s.rtt.Microseconds()) / 1000
			out[i].PolledAt = s.at.UTC().Format(time.RFC3339)
		}
	}
	return out
}
