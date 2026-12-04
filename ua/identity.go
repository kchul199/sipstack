package ua

import (
	"log/slog"
	"net/netip"
	"strings"
	"sync/atomic"

	"sipstack/syntax"
)

// Caller identity: P-Asserted-Identity and Privacy (RFC 3325, RFC 3323).

// IDSource says where a CallerID came from.
type IDSource int

const (
	IDNone   IDSource = iota // neither PAI nor a From user part
	IDPAITel                 // tel URI in a trusted P-Asserted-Identity
	IDPAISIP                 // user part of a sip/sips URI in a trusted P-Asserted-Identity
	IDFrom                   // user part of the From URI
)

func (s IDSource) String() string {
	return [...]string{"none", "pai-tel", "pai-sip", "from"}[s]
}

// CallerID is the calling party as the application should see it (PAI-002).
type CallerID struct {
	Number string // tel subscriber number or SIP user part, "" if none
	Source IDSource
	// Restricted is set when the caller asked for privacy (Privacy: id, user
	// or header). The number is still given to the application, which must
	// not display or log it (PAI-004).
	Restricted bool
}

// LogValue keeps the number out of logs whatever the handler (PAI-004,
// docs/log-sanitizing.md): only the source, length and restriction appear.
func (c CallerID) LogValue() slog.Value {
	return slog.GroupValue(slog.String("source", c.Source.String()), slog.Int("digits", len(c.Number)), slog.Bool("restricted", c.Restricted))
}

// String is LogValue as text, so %v and %s do not print the number either.
func (c CallerID) String() string {
	return "caller(" + c.Source.String() + ", restricted=" + boolStr(c.Restricted) + ")"
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// PAIIgnored counts P-Asserted-Identity headers not used: malformed, two of
// one kind, or from a peer outside TrustedPeers (PAI-001, PAI-003).
var PAIIgnored atomic.Uint64

// PAIStripped counts PAI headers removed from requests to peers outside the
// trust domain (PAI-006).
var PAIStripped atomic.Uint64

// AssertedIdentity reads P-Asserted-Identity: at most one sip/sips URI and one
// tel URI (RFC 3325 §9.1, PAI-001). ok is false when the header is absent or
// unusable; unusable headers are counted in PAIIgnored.
func AssertedIdentity(m *syntax.Message) (sip, tel syntax.URI, ok bool) {
	vals := m.Headers.Values("P-Asserted-Identity")
	if len(vals) == 0 {
		return sip, tel, false
	}
	if len(vals) > 2 {
		PAIIgnored.Add(1)
		return syntax.URI{}, syntax.URI{}, false
	}
	for _, v := range vals {
		n, err := syntax.ParseNameAddr(v)
		if err != nil {
			PAIIgnored.Add(1)
			return syntax.URI{}, syntax.URI{}, false
		}
		switch n.URI.Scheme {
		case "sip", "sips":
			if !sip.IsZero() {
				PAIIgnored.Add(1)
				return syntax.URI{}, syntax.URI{}, false
			}
			sip = n.URI
		case "tel":
			if !tel.IsZero() {
				PAIIgnored.Add(1)
				return syntax.URI{}, syntax.URI{}, false
			}
			tel = n.URI
		default:
			PAIIgnored.Add(1)
			return syntax.URI{}, syntax.URI{}, false
		}
	}
	return sip, tel, true
}

// PrivacyValues returns the priv-values of the Privacy header in lower case
// (RFC 3323 §4.2: values separated by ";").
func PrivacyValues(m *syntax.Message) []string {
	var out []string
	for _, line := range m.Headers.Lines("Privacy") {
		for _, v := range strings.Split(line, ";") {
			if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

func restricted(m *syntax.Message) bool {
	for _, v := range PrivacyValues(m) {
		switch v {
		case "id", "user", "header":
			return true
		}
	}
	return false
}

// CallerIDOf picks the caller of request m (PAI-002, PAI-003): a tel PAI,
// else a sip PAI user part, both only when trusted is true; else the From
// user part. Anonymous From users are returned as "".
func CallerIDOf(m *syntax.Message, trusted bool) CallerID {
	c := CallerID{Restricted: restricted(m)}
	if m.Headers.Count("P-Asserted-Identity") > 0 {
		if !trusted {
			PAIIgnored.Add(1)
		} else if sip, tel, ok := AssertedIdentity(m); ok {
			if !tel.IsZero() && tel.User != "" {
				c.Number, c.Source = tel.User, IDPAITel
				return c
			}
			if sip.User != "" {
				c.Number, c.Source = sip.User, IDPAISIP
				return c
			}
		}
	}
	if f, err := m.From(); err == nil && f.URI.User != "" && !strings.EqualFold(f.URI.User, "anonymous") {
		c.Number, c.Source = f.URI.User, IDFrom
	}
	return c
}

// CallerID returns the caller of an incoming call. PAI is used only when the
// request came from a peer in ServerConfig.TrustedPeers; an empty list trusts
// nobody (PAI-003).
func (c *Call) CallerID() CallerID {
	return CallerIDOf(c.Req, c.srv.trusted(c.tx))
}

// AnonymousFrom is the From URI for a caller who withholds identity
// (RFC 3323 §4.1.1.3).
const AnonymousFrom = "sip:anonymous@anonymous.invalid"

// Identity holds what an outgoing INVITE says about us (PAI-005).
type Identity struct {
	// PAI is the asserted identity URI, e.g. "tel:+8215880000" or a sip URI.
	// It is sent only when the next hop is in UACConfig.TrustedPeers (PAI-006).
	PAI string
	// Hide asks the network to withhold our identity: Privacy: id and an
	// anonymous From display name and URI.
	Hide bool
}

// trustedHop reports whether addr is inside one of the prefixes.
func trustedHop(addr netip.AddrPort, list []netip.Prefix) bool {
	ip := addr.Addr().Unmap()
	for _, p := range list {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// StripPAI removes P-Asserted-Identity from m when next is outside the trust
// domain (RFC 3325 §5, PAI-006). B2BUA and proxy code call it on every
// request and response they send.
// Remote-Party-ID, the older form some trunks read, is an asserted identity
// too and goes the same way (design review D5).
func StripPAI(m *syntax.Message, next netip.AddrPort, trusted []netip.Prefix) {
	if m.Headers.Count("P-Asserted-Identity")+m.Headers.Count("Remote-Party-ID") == 0 || trustedHop(next, trusted) {
		return
	}
	m.Headers.Del("P-Asserted-Identity")
	m.Headers.Del("Remote-Party-ID")
	PAIStripped.Add(1)
}
