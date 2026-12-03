package sbc

import (
	"sipstack/syntax"
)

// NormalizeIn applies the trunk's inbound header policy to a received
// request: with an allow list only those (and the mandatory ones) stay,
// with a strip list those go. It returns how many header lines it removed
// and counts them (SBC-006, SBC-009).
func (e *Engine) NormalizeIn(t *Trunk, m *syntax.Message) int {
	if t == nil || (t.InAllow == nil && t.InStrip == nil) {
		return 0
	}
	n := 0
	for _, name := range names(m) {
		c := canon(name)
		if mandatory[c] {
			continue
		}
		if (t.InAllow != nil && !t.InAllow[c]) || t.InStrip[c] {
			n += m.Headers.Del(name)
		}
	}
	e.add("stripped|"+t.Name, uint64(n))
	return n
}

// StripOut removes the trunk's outbound strip list from a message we send
// (SBC-007) and applies its User-Agent rule (SBC-008): absent keeps the
// header, "" removes it, any other value replaces it. Server in responses
// follows the same rule.
func (e *Engine) StripOut(t *Trunk, m *syntax.Message) int {
	if t == nil {
		return 0
	}
	n := 0
	for _, name := range names(m) {
		if t.OutStrip[canon(name)] {
			n += m.Headers.Del(name)
		}
	}
	n += e.userAgent(t, m)
	e.add("stripped|"+t.Name, uint64(n))
	return n
}

// StripOutPairs filters header pairs a B2BUA is about to put on a request
// (the B leg's passed headers, SBC-007).
func (e *Engine) StripOutPairs(t *Trunk, hs [][2]string) [][2]string {
	if t == nil || len(t.OutStrip) == 0 {
		return hs
	}
	out := hs[:0:0]
	n := 0
	for _, h := range hs {
		if t.OutStrip[canon(h[0])] {
			n++
			continue
		}
		out = append(out, h)
	}
	e.add("stripped|"+t.Name, uint64(n))
	return out
}

func (e *Engine) userAgent(t *Trunk, m *syntax.Message) int {
	if t.UserAgent == nil {
		return 0
	}
	hdr := "User-Agent"
	if !m.IsRequest {
		hdr = "Server"
	}
	if *t.UserAgent == "" {
		return m.Headers.Del(hdr)
	}
	m.Headers.Set(hdr, *t.UserAgent)
	return 0
}

// names lists the distinct header names of m in order.
func names(m *syntax.Message) []string {
	seen := map[string]bool{}
	var out []string
	for i := 0; i < m.Headers.Len(); i++ {
		n := m.Headers.At(i).Name
		if c := canon(n); !seen[c] {
			seen[c] = true
			out = append(out, n)
		}
	}
	return out
}
