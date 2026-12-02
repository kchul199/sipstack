package ua

import (
	"errors"
	"strings"
	"sync/atomic"

	"sipstack/syntax"
	"sipstack/transaction"
)

// Replaces is a parsed Replaces header (RFC 3891 §6.1). ToTag and FromTag
// are as the recipient sees them: ToTag is the recipient's own tag.
type Replaces struct {
	CallID    string
	ToTag     string
	FromTag   string
	EarlyOnly bool
}

// ErrReplaces is a Replaces header we cannot use.
var ErrReplaces = errors.New("ua: bad Replaces")

// ParseReplaces reads a Replaces header value (RFR-017).
func ParseReplaces(v string) (Replaces, error) {
	var r Replaces
	parts := strings.Split(v, ";")
	r.CallID = strings.TrimSpace(parts[0])
	if r.CallID == "" || strings.ContainsAny(r.CallID, " \t,") {
		return r, ErrReplaces
	}
	seenTo, seenFrom := false, false
	for _, p := range parts[1:] {
		k, val, _ := strings.Cut(strings.TrimSpace(p), "=")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "to-tag":
			r.ToTag, seenTo = strings.TrimSpace(val), true
		case "from-tag":
			r.FromTag, seenFrom = strings.TrimSpace(val), true
		case "early-only":
			r.EarlyOnly = true
		}
	}
	if !seenTo || !seenFrom || r.ToTag == "" || r.FromTag == "" {
		return r, ErrReplaces
	}
	return r, nil
}

// String writes the header value.
func (r Replaces) String() string {
	s := r.CallID + ";to-tag=" + r.ToTag + ";from-tag=" + r.FromTag
	if r.EarlyOnly {
		s += ";early-only"
	}
	return s
}

// ReplacesFor is the Replaces value that lets the peer of our dialog d take
// the call over: tags as the peer sees them (RFC 3891 §3, attended transfer).
func ReplacesFor(d *Dialog) Replaces {
	return Replaces{CallID: d.ID.CallID, ToTag: d.ID.RemoteTag, FromTag: d.ID.LocalTag}
}

// uriEscape escapes a header value for a URI header (RFC 3261 §19.1.1,
// hvalue: unreserved and a few marks stay as they are).
func uriEscape(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-_.!~*'()[]/?:+$", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

// WithReplaces is target with a Replaces URI header for the Refer-To of an
// attended transfer (RFR-016, RFC 3891 §5, RFC 3515 §2.1).
func WithReplaces(target string, r Replaces) string {
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return target + sep + "Replaces=" + uriEscape(r.String())
}

// ReplacesHandler is implemented by an application that takes INVITEs
// with Replaces (RFR-020). OnReplaces is the policy hook: true lets the
// INVITE go on to OnInvite (with Call.Replaces set), false answers 403.
// Without it Replaces is not supported: the header is ignored, and
// Require: replaces gets 420.
type ReplacesHandler interface {
	OnReplaces(c *Call, target DialogInfo) bool
}

// ReplacesStats counts Replaces handling.
var ReplacesStats struct {
	In, Bad, NoDialog, Ended, EarlyOnly, Refused, Accepted, Ends atomic.Uint64
}

// Replaces returns the dialog this call replaces, if any; after Accept the
// stack ends it (RFR-019).
func (c *Call) Replaces() (Replaces, DialogInfo, bool) {
	if c.repl == nil {
		return Replaces{}, DialogInfo{}, false
	}
	return c.repl.r, c.repl.info, true
}

type replState struct {
	r    Replaces
	info DialogInfo
}

// onReplaces checks an initial INVITE's Replaces header (RFR-017, RFR-018)
// on a lookup to the target dialog's shard; then the policy hook and the
// app get the call. It reports whether it took the INVITE over.
func (s *Server) onReplaces(tx transaction.ServerTx, req *syntax.Message, c *Call) bool {
	rh, ok := s.app.(ReplacesHandler)
	vals := req.Headers.Values("Replaces")
	if !ok || len(vals) == 0 {
		return false
	}
	ReplacesStats.In.Add(1)
	r, err := ParseReplaces(vals[0])
	if err != nil || len(vals) > 1 {
		ReplacesStats.Bad.Add(1)
		s.finishEarly(c, 400)
		return true
	}
	callID, _ := req.CallID()
	c.lookup = true
	done := func(info DialogInfo) {
		c.lookup = false
		if c.final { // cancelled meanwhile: 487 is out
			return
		}
		switch {
		case !info.Found && info.Ended:
			ReplacesStats.Ended.Add(1)
			s.finishEarly(c, 603)
		case !info.Found, !info.UAC && info.State != Confirmed && info.State != Accepted:
			ReplacesStats.NoDialog.Add(1) // none, or an early dialog we received (§3)
			s.finishEarly(c, 481)
		case r.EarlyOnly && info.State != Early:
			ReplacesStats.EarlyOnly.Add(1)
			s.finishEarly(c, 486)
		case !rh.OnReplaces(c, info):
			ReplacesStats.Refused.Add(1)
			s.finishEarly(c, 403)
		default:
			ReplacesStats.Accepted.Add(1)
			c.repl = &replState{r: r, info: info}
			s.app.OnInvite(c)
		}
	}
	if s.xs == nil { // one shard: the dialog is here
		done(s.dialogInfo(r.CallID, r.ToTag, r.FromTag))
		return true
	}
	if err := s.xs.Lookup(callID, r.CallID, r.ToTag, r.FromTag, done); err != nil {
		s.finishEarly(c, 503)
	}
	return true
}

// finishEarly rejects an INVITE the app has not seen.
func (s *Server) finishEarly(c *Call, code int) {
	_ = c.Reject(code)
}

// endReplaced ends the dialog an accepted call replaced (RFR-019): BYE for a
// confirmed one, CANCEL for an early one of ours.
func (s *Server) endReplaced(c *Call) {
	if c.repl == nil {
		return
	}
	ReplacesStats.Ends.Add(1)
	r := c.repl.r
	if s.xs == nil {
		s.endDialog(r.CallID, r.ToTag, r.FromTag)
		return
	}
	_ = s.xs.End(r.CallID, r.ToTag, r.FromTag)
}
