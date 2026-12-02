package syntax

import (
	"strconv"
	"strings"
)

// ---- generic header parameters ----

// parseHeaderParams parses ";a=b ; c ; d=\"x;y\"" (a leading ';' is required unless s is empty).
func parseHeaderParams(hdr, s string) ([]Param, error) {
	var out []Param
	s = strings.TrimSpace(s)
	for len(s) > 0 {
		if s[0] != ';' {
			return nil, herr(ErrBadHeaderValue, hdr, "expected ';' before parameter, got %q", s)
		}
		s = strings.TrimLeft(s[1:], " \t")
		// parameter name
		i := 0
		for i < len(s) && isTokenChar(s[i]) {
			i++
		}
		if i == 0 {
			return nil, herr(ErrBadHeaderValue, hdr, "empty parameter name")
		}
		p := Param{Name: s[:i]}
		s = strings.TrimLeft(s[i:], " \t")
		if len(s) > 0 && s[0] == '=' {
			s = strings.TrimLeft(s[1:], " \t")
			val, rest, err := readParamValue(hdr, s)
			if err != nil {
				return nil, err
			}
			p.Value, p.HasValue = val, true
			s = strings.TrimLeft(rest, " \t")
		}
		out = append(out, p)
	}
	return out, nil
}

// readParamValue reads a token, host (with IPv6 brackets) or quoted string.
// Quoted strings keep their quotes and escapes in the returned value.
func readParamValue(hdr, s string) (val, rest string, err error) {
	if s == "" {
		return "", "", herr(ErrBadHeaderValue, hdr, "missing parameter value")
	}
	if s[0] == '"' {
		i := 1
		for i < len(s) {
			if s[i] == '\\' && i+1 < len(s) {
				i += 2
				continue
			}
			if s[i] == '"' {
				return s[:i+1], s[i+1:], nil
			}
			i++
		}
		return "", "", herr(ErrBadHeaderValue, hdr, "unterminated quoted string")
	}
	i := 0
	for i < len(s) && s[i] != ';' && s[i] != ' ' && s[i] != '\t' && s[i] != ',' {
		i++
	}
	if i == 0 {
		return "", "", herr(ErrBadHeaderValue, hdr, "missing parameter value")
	}
	return s[:i], s[i:], nil
}

func paramLookup(ps []Param, name string) (Param, bool) { return findParam(ps, name) }

// ---- Via ----

// Via is one parsed Via value (RFC 3261 §20.42).
type Via struct {
	Protocol  string // "SIP"
	Version   string // "2.0"
	Transport string // upper-cased: UDP, TCP, TLS, WS, WSS, SCTP
	Host      string // without brackets for IPv6
	IPv6      bool
	Port      int // 0 = absent
	Params    []Param
}

// Branch returns the branch parameter.
func (v Via) Branch() string { p, _ := paramLookup(v.Params, "branch"); return p.Value }

// Received returns the received parameter.
func (v Via) Received() string { p, _ := paramLookup(v.Params, "received"); return p.Value }

// Maddr returns the maddr parameter.
func (v Via) Maddr() string { p, _ := paramLookup(v.Params, "maddr"); return p.Value }

// TTL returns the ttl parameter and whether it was present and valid.
func (v Via) TTL() (int, bool) {
	p, ok := paramLookup(v.Params, "ttl")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(p.Value)
	return n, err == nil && n >= 0 && n <= 255
}

// Rport reports the rport parameter (RFC 3581): present says the parameter
// exists; port is its value or 0 when it has none (SYN-042).
func (v Via) Rport() (present bool, port int) {
	p, ok := paramLookup(v.Params, "rport")
	if !ok {
		return false, 0
	}
	if !p.HasValue {
		return true, 0
	}
	n, err := strconv.Atoi(p.Value)
	if err != nil || n < 0 || n > 65535 {
		return true, 0
	}
	return true, n
}

// String serializes the Via value.
func (v Via) String() string {
	var b strings.Builder
	b.WriteString(v.Protocol + "/" + v.Version + "/" + v.Transport + " ")
	if v.IPv6 {
		b.WriteString("[" + v.Host + "]")
	} else {
		b.WriteString(v.Host)
	}
	if v.Port != 0 {
		b.WriteString(":" + strconv.Itoa(v.Port))
	}
	for _, p := range v.Params {
		b.WriteString(";" + p.Name)
		if p.HasValue {
			b.WriteString("=" + p.Value)
		}
	}
	return b.String()
}

func parseVia(s string) (Via, error) {
	const h = "Via"
	var v Via
	i := 0
	skip := func() {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
	}
	tok := func() string {
		st := i
		for i < len(s) && isTokenChar(s[i]) {
			i++
		}
		return s[st:i]
	}
	slash := func() bool {
		skip()
		if i < len(s) && s[i] == '/' {
			i++
			skip()
			return true
		}
		return false
	}
	skip()
	if v.Protocol = tok(); v.Protocol == "" || !slash() {
		return v, herr(ErrBadHeaderValue, h, "bad sent-protocol")
	}
	if v.Version = tok(); v.Version == "" || !slash() {
		return v, herr(ErrBadHeaderValue, h, "bad sent-protocol")
	}
	if v.Transport = strings.ToUpper(tok()); v.Transport == "" {
		return v, herr(ErrBadHeaderValue, h, "missing transport")
	}
	if i >= len(s) || (s[i] != ' ' && s[i] != '\t') {
		return v, herr(ErrBadHeaderValue, h, "missing sent-by")
	}
	skip()
	// sent-by: host[:port] up to ';' or whitespace
	st := i
	if i < len(s) && s[i] == '[' {
		end := strings.IndexByte(s[i:], ']')
		if end < 0 {
			return v, herr(ErrBadHeaderValue, h, "unclosed '[' in sent-by")
		}
		i += end + 1
	}
	for i < len(s) && s[i] != ';' && s[i] != ' ' && s[i] != '\t' {
		i++
	}
	host, port, kind, err := splitHostPort(s[st:i])
	if err != nil {
		return v, herr(ErrBadHeaderValue, h, "invalid sent-by %q", s[st:i])
	}
	v.Host, v.Port, v.IPv6 = host, port, kind == HostIPv6
	ps, err := parseHeaderParams(h, s[i:])
	if err != nil {
		return v, err
	}
	v.Params = ps
	return v, nil
}

// ---- name-addr (From, To, Contact, Route, ...) ----

// NameAddr is a name-addr or addr-spec header value with its header parameters.
type NameAddr struct {
	DisplayName string // unquoted and unescaped
	URI         URI
	Params      []Param // header parameters (tag, q, expires, ...)
	Star        bool    // Contact: * (SYN-046)
}

// Tag returns the tag parameter, or "" if absent (SYN-045).
func (n NameAddr) Tag() string { p, _ := paramLookup(n.Params, "tag"); return p.Value }

// Q returns the q parameter.
func (n NameAddr) Q() (float64, bool) {
	p, ok := paramLookup(n.Params, "q")
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(p.Value, 64)
	return f, err == nil && f >= 0 && f <= 1
}

// Expires returns the expires parameter in seconds.
func (n NameAddr) Expires() (int, bool) {
	p, ok := paramLookup(n.Params, "expires")
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseUint(p.Value, 10, 32)
	return int(v), err == nil
}

// String serializes in name-addr form (always with angle brackets).
func (n NameAddr) String() string {
	if n.Star {
		return "*"
	}
	var b strings.Builder
	if n.DisplayName != "" {
		b.WriteString(quote(n.DisplayName))
		b.WriteByte(' ')
	}
	b.WriteString("<" + n.URI.String() + ">")
	for _, p := range n.Params {
		b.WriteString(";" + p.Name)
		if p.HasValue {
			b.WriteString("=" + p.Value)
		}
	}
	return b.String()
}

func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		if s[i] == '"' || s[i] == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
	return b.String()
}

func parseNameAddr(hdr, s string, allowStar bool) (NameAddr, error) {
	var n NameAddr
	s = strings.TrimSpace(s)
	if s == "" {
		return n, herr(ErrBadHeaderValue, hdr, "empty value")
	}
	if s == "*" {
		if !allowStar {
			return n, herr(ErrBadHeaderValue, hdr, "unexpected '*'")
		}
		n.Star = true
		return n, nil
	}
	var uriText, rest string
	switch {
	case s[0] == '"':
		// quoted display name
		i := 1
		var name strings.Builder
		closed := false
		for i < len(s) {
			if s[i] == '\\' && i+1 < len(s) {
				name.WriteByte(s[i+1])
				i += 2
				continue
			}
			if s[i] == '"' {
				closed = true
				i++
				break
			}
			name.WriteByte(s[i])
			i++
		}
		if !closed {
			return n, herr(ErrBadHeaderValue, hdr, "unterminated display name")
		}
		n.DisplayName = name.String()
		after := strings.TrimLeft(s[i:], " \t")
		if after == "" || after[0] != '<' {
			return n, herr(ErrBadHeaderValue, hdr, "expected '<' after display name")
		}
		end := strings.IndexByte(after, '>')
		if end < 0 {
			return n, herr(ErrBadHeaderValue, hdr, "missing '>'")
		}
		uriText, rest = after[1:end], after[end+1:]
	case strings.IndexByte(s, '<') >= 0:
		lt := strings.IndexByte(s, '<')
		name := strings.TrimSpace(s[:lt])
		for _, w := range strings.Fields(name) {
			if !isToken(w) {
				return n, herr(ErrBadHeaderValue, hdr, "invalid display name %q", name)
			}
		}
		n.DisplayName = strings.Join(strings.Fields(name), " ")
		end := strings.IndexByte(s[lt:], '>')
		if end < 0 {
			return n, herr(ErrBadHeaderValue, hdr, "missing '>'")
		}
		uriText, rest = s[lt+1:lt+end], s[lt+end+1:]
	default:
		// addr-spec: parameters after the URI belong to the header, not the URI.
		if semi := strings.IndexByte(s, ';'); semi >= 0 {
			uriText, rest = s[:semi], s[semi:]
		} else {
			uriText = s
		}
		uriText = strings.TrimSpace(uriText)
	}
	u, err := ParseURI(strings.TrimSpace(uriText))
	if err != nil {
		// A well-formed URI of another scheme (http:, isbn:, ...) in a header is
		// not an error for the parser (RFC 4475 §3.3.4); keep it opaque.
		if pe, ok := err.(*ParseError); ok && pe.Code == ErrUnsupportedScheme {
			t := strings.TrimSpace(uriText)
			c := strings.IndexByte(t, ':')
			u = URI{Scheme: strings.ToLower(t[:c]), Opaque: t[c+1:]}
		} else {
			return n, herr(ErrBadHeaderValue, hdr, "invalid URI: %v", err)
		}
	}
	n.URI = u
	ps, err := parseHeaderParams(hdr, rest)
	if err != nil {
		return n, err
	}
	n.Params = ps
	return n, nil
}

// ---- CSeq ----

// CSeq is a parsed CSeq header.
type CSeq struct {
	Num    uint32
	Method Method
}

func parseCSeq(s string) (CSeq, error) {
	f := strings.Fields(s)
	if len(f) != 2 {
		return CSeq{}, herr(ErrBadHeaderValue, "CSeq", "expected \"number method\"")
	}
	n, ok := parseDigits(f[0], 10)
	if !ok || n > 1<<32-1 { // D-8: RFC 4475 scalarlg uses 4294967295
		return CSeq{}, herr(ErrBadHeaderValue, "CSeq", "sequence number %q out of range", f[0])
	}
	if !isToken(f[1]) {
		return CSeq{}, herr(ErrBadHeaderValue, "CSeq", "invalid method %q", f[1])
	}
	return CSeq{Num: uint32(n), Method: Method(f[1])}, nil
}

func parseDigits(s string, maxLen int) (uint64, bool) {
	if s == "" || len(s) > maxLen {
		return 0, false
	}
	var n uint64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + uint64(s[i]-'0')
	}
	return n, true
}

// ---- Content-Type ----

// ContentType is a parsed Content-Type value.
type ContentType struct {
	Type    string // lower case
	Subtype string // lower case
	Params  []Param
}

// MediaType returns "type/subtype".
func (c ContentType) MediaType() string { return c.Type + "/" + c.Subtype }

func parseContentType(s string) (ContentType, error) {
	const h = "Content-Type"
	var c ContentType
	main, rest := s, ""
	if i := strings.IndexByte(s, ';'); i >= 0 {
		main, rest = s[:i], s[i:]
	}
	main = strings.TrimSpace(main)
	slash := strings.IndexByte(main, '/')
	if slash <= 0 {
		return c, herr(ErrBadHeaderValue, h, "expected type/subtype")
	}
	t, st := strings.TrimSpace(main[:slash]), strings.TrimSpace(main[slash+1:])
	if !isToken(t) || !isToken(st) {
		return c, herr(ErrBadHeaderValue, h, "invalid media type")
	}
	c.Type, c.Subtype = strings.ToLower(t), strings.ToLower(st)
	ps, err := parseHeaderParams(h, rest)
	if err != nil {
		return c, err
	}
	c.Params = ps
	return c, nil
}

// ParseNameAddr parses one name-addr or addr-spec value, such as a Route or
// Record-Route entry.
func ParseNameAddr(s string) (NameAddr, error) { return parseNameAddr("Route", s, false) }
