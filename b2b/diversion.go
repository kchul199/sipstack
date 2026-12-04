package b2b

import (
	"strings"

	"sipstack/syntax"
)

// diversionOf is where a diverted call was first headed and why (VBG-028):
// the last Diversion entry (RFC 5806: the newest comes first) with its
// reason, else the first History-Info entry (RFC 7044: the original
// Request-URI) with its cause URI parameter (RFC 4458) when there are two
// or more entries. "" when the call was not diverted.
func diversionOf(m *syntax.Message) (from, why string) {
	var div []syntax.NameAddr
	for _, v := range m.Headers.Values("Diversion") {
		for _, part := range splitList(v) {
			if na, err := syntax.ParseNameAddr(part); err == nil {
				div = append(div, na)
			}
		}
	}
	if n := len(div); n > 0 {
		last := div[n-1]
		return last.URI.User, paramOf(last.Params, "reason")
	}
	var hi []syntax.NameAddr
	for _, v := range m.Headers.Values("History-Info") {
		for _, part := range splitList(v) {
			if na, err := syntax.ParseNameAddr(part); err == nil {
				hi = append(hi, na)
			}
		}
	}
	if len(hi) < 2 {
		return "", ""
	}
	if p, ok := hi[1].URI.Param("cause"); ok { // the cause sits on the entry the diversion made
		why = p.Value
	}
	return hi[0].URI.User, why
}

func paramOf(ps []syntax.Param, name string) string {
	for _, p := range ps {
		if strings.EqualFold(p.Name, name) {
			return strings.Trim(p.Value, `"`)
		}
	}
	return ""
}

// splitList splits a header value at commas outside <> and quotes.
func splitList(v string) []string {
	var out []string
	depth, q, start := 0, false, 0
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '"':
			q = !q
		case c == '<' && !q:
			depth++
		case c == '>' && !q && depth > 0:
			depth--
		case c == ',' && !q && depth == 0:
			out = append(out, strings.TrimSpace(v[start:i]))
			start = i + 1
		}
	}
	if s := strings.TrimSpace(v[start:]); s != "" {
		out = append(out, s)
	}
	return out
}
