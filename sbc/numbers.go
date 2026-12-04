package sbc

import (
	"sipstack/syntax"
)

// Change is one translated number (SBC-014): the field, and the user part
// before and after. The caller masks them before they reach a log or a CDR.
type Change struct {
	Field, Before, After string
}

// Direction of a translation (SBC-013).
const (
	In  = "in"
	Out = "out"
)

// Translate applies the trunk's number rules for dir to m: for each field
// the first rule whose pattern matches the user part replaces it (SBC-010,
// SBC-011). A result that is not a safe SIP user part, or longer than 32
// characters, is not applied and is counted (SBC-012).
func (e *Engine) Translate(t *Trunk, dir string, m *syntax.Message) []Change {
	if t == nil {
		return nil
	}
	rules := t.NumbersIn
	if dir == Out {
		rules = t.NumbersOut
	}
	if len(rules) == 0 {
		return nil
	}
	var out []Change
	for _, field := range []string{"ruri", "from", "to", "pai"} {
		user, set := fieldUser(m, field)
		if set == nil {
			continue
		}
		for i, r := range rules {
			if r.Field != field || !r.Match.MatchString(user) {
				continue
			}
			nu := r.Match.ReplaceAllString(user, r.Replace)
			if !SafeUser(nu) {
				e.inc("number_refused|" + t.Name)
				break
			}
			set(nu)
			e.inc(ruleKey(t.Name, dir, i))
			out = append(out, Change{Field: field, Before: user, After: nu})
			break // first matching rule only
		}
	}
	return out
}

// SafeUser reports whether s may stand as a SIP user part as is: digits,
// letters, '+', '-', '.', '_', '*', '#' and nothing longer than 32
// (RFC 3261 §25.1 unreserved and the dial characters, SBC-012).
func SafeUser(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c == '+' || c == '-' || c == '.' || c == '_' || c == '*' || c == '#':
		default:
			return false
		}
	}
	return true
}

// fieldUser gives the user part of a field of m and a setter that rewrites
// it; set is nil when the field is absent or has no user part.
func fieldUser(m *syntax.Message, field string) (string, func(string)) {
	switch field {
	case "ruri":
		if !m.IsRequest || m.RequestURI.User == "" {
			return "", nil
		}
		return m.RequestURI.User, func(u string) { m.RequestURI.User = u }
	case "from", "to", "pai":
		hdr := map[string]string{"from": "From", "to": "To", "pai": "P-Asserted-Identity"}[field]
		v, ok := m.Headers.Get(hdr)
		if !ok {
			return "", nil
		}
		na, err := syntax.ParseNameAddr(v)
		if err != nil || na.URI.User == "" {
			return "", nil
		}
		return na.URI.User, func(u string) {
			na.URI.User = u
			m.Headers.Set(hdr, na.String())
		}
	}
	return "", nil
}
