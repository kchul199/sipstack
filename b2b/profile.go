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
	switch p.CallerID {
	case "from": // the From alone: no asserted identity crosses
		o.Headers = without(o.Headers, "P-Asserted-Identity")
	case "pai+rpid":
		// only an identity asserted to us (a PAI from a trusted peer: ua
		// removes the others) is asserted on; never the From, which the
		// caller picks, and never for a caller who asked for privacy (rfc
		// review R4, design review D5). ua removes it before an untrusted hop.
		if id := assertedOf(a); id != "" && !privateID(a) {
			o.Headers = append(o.Headers, [2]string{"Remote-Party-ID", "<" + id + ">;party=calling;screen=yes;privacy=off"})
		}
		fallthrough
	case "pai": // the caller's PAI crosses as it came (Pass), only to trusted next hops (PAI-006)
	}
}

// assertedOf is the caller's asserted identity, "" without one.
func assertedOf(a *syntax.Message) string {
	if v, ok := a.Headers.Get("P-Asserted-Identity"); ok {
		if na, err := syntax.ParseNameAddr(v); err == nil {
			return na.URI.String()
		}
	}
	return ""
}

// privateID reports whether the caller asked for its identity to be hidden
// (Privacy: id, RFC 3325 §7).
func privateID(a *syntax.Message) bool {
	for _, v := range a.Headers.Values("Privacy") {
		for _, t := range strings.Split(v, ";") {
			if strings.EqualFold(strings.TrimSpace(t), "id") {
				return true
			}
		}
	}
	return false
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
