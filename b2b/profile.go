package b2b

// Vendor profiles on the B leg (M5 F10, CMP-003, CMP-005, CMP-006): what
// the trunk's equipment expects about 100rel, the calling identity and the
// session timer.

import (
	"strings"
	"time"

	"sipstack/sbc"
	"sipstack/syntax"
	"sipstack/ua"
)

// applyProfile sets the B leg's INVITE for the trunk's profile.
func applyProfile(o *ua.InviteOpts, p *sbc.Profile, a *syntax.Message) {
	switch p.Rel100 {
	case "require":
		o.Reliable = true
		o.Headers = append(o.Headers, [2]string{"Require", "100rel"})
	case "supported":
		o.Reliable = true
	}
	if p.SessionExpires > 0 {
		o.SessionExpires = time.Duration(p.SessionExpires) * time.Second
		o.MinSE = time.Duration(p.MinSE) * time.Second
		o.Refresher = p.Refresher
	}
	id := callerOf(a)
	switch p.CallerID {
	case "from": // the From alone: no asserted identity crosses
		o.Headers = without(o.Headers, "P-Asserted-Identity")
	case "pai+rpid":
		if id != "" {
			party := ";party=calling;screen=yes;privacy=off"
			if v, _ := a.Headers.Get("Privacy"); strings.Contains(strings.ToLower(v), "id") {
				party = ";party=calling;screen=yes;privacy=full"
			}
			o.Headers = append(o.Headers, [2]string{"Remote-Party-ID", "<" + id + ">" + party})
		}
		fallthrough
	case "pai": // the caller's PAI crosses as it came (Pass), only to trusted next hops (PAI-006)
	}
}

// callerOf is the caller's identity: its asserted one (it reached us from
// a trusted peer, or was removed) or its From URI.
func callerOf(a *syntax.Message) string {
	if v, ok := a.Headers.Get("P-Asserted-Identity"); ok {
		if na, err := syntax.ParseNameAddr(v); err == nil {
			return na.URI.String()
		}
	}
	if f, err := a.From(); err == nil {
		return f.URI.String()
	}
	return ""
}

func without(hs [][2]string, name string) [][2]string {
	out := hs[:0]
	for _, h := range hs {
		if !strings.EqualFold(h[0], name) {
			out = append(out, h)
		}
	}
	return out
}

func has(hs [][2]string, name string) bool {
	for _, h := range hs {
		if strings.EqualFold(h[0], name) {
			return true
		}
	}
	return false
}
