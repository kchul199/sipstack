package syntax

import (
	"strings"
)

// compactForms maps the one-letter header names of RFC 3261 §7.3.3 to their full names (SYN-008).
var compactForms = map[byte]string{
	'i': "Call-ID", 'm': "Contact", 'e': "Content-Encoding", 'c': "Content-Type", 'f': "From",
	'l': "Content-Length", 's': "Subject", 'k': "Supported", 't': "To", 'v': "Via",
	// registered by extension RFCs (IANA SIP header field registry)
	'o': "Event", 'u': "Allow-Events", 'r': "Refer-To", 'b': "Referred-By", 'x': "Session-Expires",
	'a': "Accept-Contact", 'j': "Reject-Contact", 'd': "Request-Disposition", 'y': "Identity", 'n': "Identity-Info",
}

var knownNames = func() map[string]string {
	names := []string{
		"Via", "From", "To", "Call-ID", "CSeq", "Contact", "Max-Forwards", "Route", "Record-Route",
		"Content-Type", "Content-Length", "Content-Encoding", "Content-Disposition", "Content-Language",
		"Expires", "Min-Expires", "Allow", "Supported", "Require", "Unsupported", "Authorization",
		"WWW-Authenticate", "Proxy-Authorization", "Proxy-Authenticate", "Proxy-Require", "Authentication-Info",
		"User-Agent", "Server", "Retry-After", "Accept", "Accept-Encoding", "Accept-Language", "Alert-Info",
		"Call-Info", "Date", "Error-Info", "In-Reply-To", "MIME-Version", "Organization", "Priority",
		"Accept-Contact", "Reject-Contact", "Request-Disposition", "Identity", "Identity-Info",
		"Reply-To", "Subject", "Timestamp", "Warning", "Allow-Events", "Event", "Subscription-State",
		"Session-Expires", "Min-SE", "RSeq", "RAck", "Refer-To", "Referred-By", "Replaces",
		"P-Asserted-Identity", "P-Preferred-Identity", "Privacy", "Path", "Service-Route", "Reason",
	}
	m := make(map[string]string, len(names))
	for _, n := range names {
		m[strings.ToLower(n)] = n
	}
	return m
}()

// CanonicalName returns the canonical form of a header name: compact forms are
// expanded and well-known names get their usual capitalization. Unknown names
// are returned unchanged.
func CanonicalName(name string) string {
	if len(name) == 1 {
		if full, ok := compactForms[name[0]|0x20]; ok {
			return full
		}
	}
	if full, ok := knownNames[strings.ToLower(name)]; ok {
		return full
	}
	return name
}

// Header is one header line. Name is canonical. Value is unfolded and trimmed.
type Header struct {
	Name  string
	Value string
	raw   []byte // original bytes of the line(s) without the final CRLF; nil once modified
}

// Raw returns the original bytes of an unmodified parsed header, or nil.
func (h Header) Raw() []byte { return h.raw }

// Headers is an ordered list of header lines. Unknown headers are kept.
// All mutation goes through its methods so cached values can be invalidated.
type Headers struct {
	list []Header
	gen  uint64
}

// Len is the number of header lines.
func (h *Headers) Len() int { return len(h.list) }

// At returns the i-th header line.
func (h *Headers) At(i int) Header { return h.list[i] }

// All returns a copy of the header lines in order (SYN-009).
func (h *Headers) All() []Header { return append([]Header(nil), h.list...) }

func (h *Headers) match(i int, cn string) bool { return strings.EqualFold(h.list[i].Name, cn) }

// Get returns the first value of the named header (any case, compact forms accepted).
func (h *Headers) Get(name string) (string, bool) {
	cn := CanonicalName(name)
	for i := range h.list {
		if h.match(i, cn) {
			return h.list[i].Value, true
		}
	}
	return "", false
}

// Lines returns the values of every line of the named header, in order, without comma splitting.
func (h *Headers) Lines(name string) []string {
	cn := CanonicalName(name)
	var out []string
	for i := range h.list {
		if h.match(i, cn) {
			out = append(out, h.list[i].Value)
		}
	}
	return out
}

// Values returns every value of the named header across all its lines, with
// comma-separated lists split (SYN-010). Commas inside quotes or angle
// brackets do not separate values.
func (h *Headers) Values(name string) []string {
	var out []string
	for _, line := range h.Lines(name) {
		out = append(out, splitList(line)...)
	}
	return out
}

// Count is the number of lines with the given name.
func (h *Headers) Count(name string) int {
	cn := CanonicalName(name)
	n := 0
	for i := range h.list {
		if h.match(i, cn) {
			n++
		}
	}
	return n
}

// Add appends a header line.
func (h *Headers) Add(name, value string) {
	h.list = append(h.list, Header{Name: CanonicalName(name), Value: value})
	h.gen++
}

// Prepend inserts a header line at the top (used for Via and Record-Route).
func (h *Headers) Prepend(name, value string) {
	h.list = append([]Header{{Name: CanonicalName(name), Value: value}}, h.list...)
	h.gen++
}

// Cost: Set, Del, Prepend and the lookups walk or copy the header list, so
// they are O(n) in the number of header lines. SIP messages have well under
// 30 (and Limits.MaxHeaders caps them), so this is deliberate: a list keeps
// header order and duplicates exactly, which routing depends on. Do not call
// them in per-byte loops; build a message once and send it.
//
// Set replaces the first line with this name and removes the others; it adds
// the header at the end if none exists.
func (h *Headers) Set(name, value string) {
	cn := CanonicalName(name)
	first := -1
	out := h.list[:0:0]
	for i := range h.list {
		if h.match(i, cn) {
			if first >= 0 {
				continue
			}
			first = len(out)
			out = append(out, Header{Name: cn, Value: value})
			continue
		}
		out = append(out, h.list[i])
	}
	if first < 0 {
		out = append(out, Header{Name: cn, Value: value})
	}
	h.list = out
	h.gen++
}

// Del removes all lines with the given name and returns how many were removed.
func (h *Headers) Del(name string) int {
	cn := CanonicalName(name)
	out := h.list[:0:0]
	n := 0
	for i := range h.list {
		if h.match(i, cn) {
			n++
			continue
		}
		out = append(out, h.list[i])
	}
	if n > 0 {
		h.list = out
		h.gen++
	}
	return n
}

func (h *Headers) clone() Headers {
	c := Headers{gen: h.gen, list: make([]Header, len(h.list))}
	for i, x := range h.list {
		c.list[i] = Header{Name: x.Name, Value: x.Value, raw: append([]byte(nil), x.raw...)}
		if x.raw == nil {
			c.list[i].raw = nil
		}
	}
	return c
}

// splitList splits a header value at top-level commas. Commas inside a quoted
// string or inside <...> are not separators. Empty items are dropped.
func splitList(s string) []string {
	var out []string
	start, depth, inQuote := 0, 0, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQuote:
			if c == '\\' && i+1 < len(s) {
				i++
			} else if c == '"' {
				inQuote = false
			}
		case c == '"':
			inQuote = true
		case c == '<':
			depth++
		case c == '>':
			if depth > 0 {
				depth--
			}
		case c == ',' && depth == 0:
			if v := strings.TrimSpace(s[start:i]); v != "" {
				out = append(out, v)
			}
			start = i + 1
		}
	}
	if v := strings.TrimSpace(s[start:]); v != "" {
		out = append(out, v)
	}
	return out
}

// RemoveFirst removes the first value of the first line with this name (a
// proxy's own Via on a response, its own Route on a request) and returns it.
// A line left without values goes away.
func (h *Headers) RemoveFirst(name string) (string, bool) {
	cn := CanonicalName(name)
	for i := range h.list {
		if !h.match(i, cn) {
			continue
		}
		parts := splitList(h.list[i].Value)
		if len(parts) == 0 {
			continue
		}
		first := parts[0]
		if len(parts) == 1 {
			h.list = append(h.list[:i:i], h.list[i+1:]...)
		} else {
			h.list[i].Value = strings.Join(parts[1:], ", ")
			h.list[i].raw = nil
		}
		h.gen++
		return first, true
	}
	return "", false
}

// SetValues replaces every line with this name by one line per value, where
// the first line was (or at the end); no values removes the header. A proxy
// rewrites the Route set with it (RFC 3261 §16.4, §16.6).
func (h *Headers) SetValues(name string, vals []string) {
	cn := CanonicalName(name)
	at := -1
	out := h.list[:0:0]
	for i := range h.list {
		if h.match(i, cn) {
			if at < 0 {
				at = len(out)
			}
			continue
		}
		out = append(out, h.list[i])
	}
	if at < 0 {
		at = len(out)
	}
	add := make([]Header, 0, len(vals))
	for _, v := range vals {
		add = append(add, Header{Name: cn, Value: v})
	}
	h.list = append(out[:at:at], append(add, out[at:]...)...)
	h.gen++
}
