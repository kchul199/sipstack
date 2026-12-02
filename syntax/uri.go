package syntax

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Param is one ";name=value" parameter. HasValue distinguishes ";lr" from ";lr=".
type Param struct {
	Name     string
	Value    string
	HasValue bool
}

// HostKind says what kind of host a URI carries.
type HostKind int

const (
	HostDomain HostKind = iota
	HostIPv4
	HostIPv6
)

// URI is a sip, sips or tel URI (RFC 3261 §19.1, RFC 3966).
//
// User, Password, parameter values and header values are kept in their raw
// (still percent-escaped) form so the URI serializes exactly as received.
// Use the Decoded helpers to get unescaped text.
//
// Port 0 means "no port". An explicit port 0 is rejected as invalid.
// A user part containing an unescaped '?' is not supported.
type URI struct {
	Scheme      string // lower case: "sip", "sips", "tel"
	User        string // for tel: the subscriber number
	Password    string
	HasPassword bool
	Host        string // without brackets for IPv6
	HostKind    HostKind
	Port        int
	Params      []Param
	Headers     []Param
	Opaque      string // unsupported scheme (absoluteURI): the raw text after "scheme:"; other fields are empty
}

// IsZero reports whether u is the zero URI.
func (u URI) IsZero() bool { return u.Scheme == "" }

// ParseURI parses a SIP, SIPS or TEL URI.
func ParseURI(s string) (URI, error) {
	var u URI
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return u, perr(ErrBadRequestURI, 0, "no scheme in URI")
	}
	scheme := strings.ToLower(s[:colon])
	rest := s[colon+1:]
	switch scheme {
	case "sip", "sips":
		u.Scheme = scheme
		return parseSIPURI(u, rest)
	case "tel":
		u.Scheme = scheme
		return parseTelURI(u, rest)
	}
	if validScheme(s[:colon]) && rest != "" && !strings.ContainsAny(rest, " \t\r\n<>\"") {
		return u, perr(ErrUnsupportedScheme, 0, "unsupported URI scheme %q", s[:colon])
	}
	return u, perr(ErrBadRequestURI, 0, "invalid URI scheme %q", s[:colon])
}

// validScheme checks RFC 3261 §25 scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
func validScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return s != ""
}

func parseTelURI(u URI, rest string) (URI, error) {
	number := rest
	if i := strings.IndexByte(rest, ';'); i >= 0 {
		number = rest[:i]
		ps, err := parseURIParams(rest[i:])
		if err != nil {
			return URI{}, err
		}
		u.Params = ps
	}
	if number == "" {
		return URI{}, perr(ErrBadRequestURI, 0, "empty tel number")
	}
	for i := 0; i < len(number); i++ {
		c := number[i]
		ok := c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.' || c == '(' || c == ')' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '*' || c == '#'
		if !ok {
			return URI{}, perr(ErrBadRequestURI, 0, "invalid character %q in tel number", c)
		}
	}
	u.User = number
	return u, nil
}

func parseSIPURI(u URI, rest string) (URI, error) {
	// Split off headers first, but only after the userinfo '@' if there is one.
	// RFC 3261 §25: user = 1*( unreserved / escaped / user-unreserved ), and
	// user-unreserved includes "?", "/", ";" and ",", so the first '@' ends the
	// userinfo even when a '?' comes before it (RFC 4475 "intmeth").
	at := strings.IndexByte(rest, '@')
	var hostpart string
	if at >= 0 {
		userinfo := rest[:at]
		hostpart = rest[at+1:]
		user, pass, hasPass := userinfo, "", false
		if c := strings.IndexByte(userinfo, ':'); c >= 0 {
			user, pass, hasPass = userinfo[:c], userinfo[c+1:], true
		}
		if user == "" {
			return URI{}, perr(ErrBadRequestURI, 0, "empty user part before '@'")
		}
		if !validEscapedText(user) || !validEscapedText(pass) {
			return URI{}, perr(ErrBadRequestURI, 0, "invalid user or password")
		}
		u.User, u.Password, u.HasPassword = user, pass, hasPass
	} else {
		hostpart = rest
	}
	// headers
	if h := strings.IndexByte(hostpart, '?'); h >= 0 {
		hs, err := parseURIHeaders(hostpart[h+1:])
		if err != nil {
			return URI{}, err
		}
		u.Headers = hs
		hostpart = hostpart[:h]
	}
	// params
	hostport := hostpart
	if p := strings.IndexByte(hostpart, ';'); p >= 0 {
		hostport = hostpart[:p]
		ps, err := parseURIParams(hostpart[p:])
		if err != nil {
			return URI{}, err
		}
		u.Params = ps
	}
	host, port, kind, err := splitHostPort(hostport)
	if err != nil {
		return URI{}, err
	}
	u.Host, u.Port, u.HostKind = host, port, kind
	return u, nil
}

// splitHostPort parses "host", "host:port", "[v6]" or "[v6]:port".
func splitHostPort(hp string) (host string, port int, kind HostKind, err error) {
	if hp == "" {
		return "", 0, 0, perr(ErrBadRequestURI, 0, "empty host")
	}
	var portStr string
	if hp[0] == '[' {
		end := strings.IndexByte(hp, ']')
		if end < 0 {
			return "", 0, 0, perr(ErrBadRequestURI, 0, "unclosed '[' in host")
		}
		host = hp[1:end]
		// RFC 3261's ABNF allows "2001:db8:::192.0.2.1"; RFC 5118 §4.10 says to
		// tolerate it. Read it as "::" before the IPv4 tail.
		if i := strings.Index(host, ":::"); i >= 0 && isIPv4(host[i+3:]) {
			host = host[:i] + "::" + host[i+3:]
		}
		a, perrv := netip.ParseAddr(host)
		if perrv != nil || !a.Is6() || a.Zone() != "" {
			return "", 0, 0, perr(ErrBadRequestURI, 0, "invalid IPv6 address %q", host)
		}
		kind = HostIPv6
		tail := hp[end+1:]
		if tail != "" {
			if tail[0] != ':' {
				return "", 0, 0, perr(ErrBadRequestURI, 0, "unexpected text after IPv6 host")
			}
			portStr = tail[1:]
			if portStr == "" {
				return "", 0, 0, perr(ErrBadRequestURI, 0, "empty port")
			}
		}
	} else {
		host = hp
		if c := strings.IndexByte(hp, ':'); c >= 0 {
			host, portStr = hp[:c], hp[c+1:]
			if portStr == "" {
				return "", 0, 0, perr(ErrBadRequestURI, 0, "empty port")
			}
		}
		if host == "" {
			return "", 0, 0, perr(ErrBadRequestURI, 0, "empty host")
		}
		if isIPv4(host) {
			kind = HostIPv4
		} else if validDomain(host) {
			kind = HostDomain
		} else {
			return "", 0, 0, perr(ErrBadRequestURI, 0, "invalid host %q", host)
		}
	}
	if portStr != "" {
		if len(portStr) > 5 {
			return "", 0, 0, perr(ErrBadRequestURI, 0, "invalid port")
		}
		n := 0
		for i := 0; i < len(portStr); i++ {
			c := portStr[i]
			if c < '0' || c > '9' {
				return "", 0, 0, perr(ErrBadRequestURI, 0, "port is not a number")
			}
			n = n*10 + int(c-'0')
		}
		if n < 1 || n > 65535 {
			return "", 0, 0, perr(ErrBadRequestURI, 0, "port out of range")
		}
		port = n
	}
	return host, port, kind, nil
}

func isIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

func validDomain(s string) bool {
	if len(s) > 255 || s == "" {
		return false
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// validEscapedText checks that every '%' starts a valid %HH escape and that
// no control, space or forbidden characters appear.
func validEscapedText(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '%':
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return false
			}
			i += 2
		case c <= ' ' || c == 0x7f || c == '<' || c == '>' || c == '"' || c == '\\' || c == '^' || c == '`' || c == '{' || c == '}' || c == '|' || c == '[' || c == ']':
			return false
		}
	}
	return true
}

// validParamText is validEscapedText for URI parameters and URI headers:
// RFC 3261 §25 param-unreserved and hnv-unreserved allow "[" and "]".
func validParamText(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '%':
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return false
			}
			i += 2
		case c == '[' || c == ']':
		case c <= ' ' || c == 0x7f || c == '<' || c == '>' || c == '"' || c == '\\' || c == '^' || c == '`' || c == '{' || c == '}' || c == '|':
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// parseURIParams parses ";a=b;c;d=e" (leading ';' required).
func parseURIParams(s string) ([]Param, error) {
	var out []Param
	for len(s) > 0 {
		if s[0] != ';' {
			return nil, perr(ErrBadRequestURI, 0, "expected ';' in URI parameters")
		}
		s = s[1:]
		end := strings.IndexByte(s, ';')
		item := s
		if end >= 0 {
			item, s = s[:end], s[end:]
		} else {
			s = ""
		}
		if item == "" {
			return nil, perr(ErrBadRequestURI, 0, "empty URI parameter")
		}
		var p Param
		if eq := strings.IndexByte(item, '='); eq >= 0 {
			p = Param{Name: item[:eq], Value: item[eq+1:], HasValue: true}
		} else {
			p = Param{Name: item}
		}
		if p.Name == "" || !validParamText(p.Name) || !validParamText(p.Value) {
			return nil, perr(ErrBadRequestURI, 0, "invalid URI parameter %q", item)
		}
		out = append(out, p)
	}
	return out, nil
}

// parseURIHeaders parses "a=b&c=d".
func parseURIHeaders(s string) ([]Param, error) {
	if s == "" {
		return nil, perr(ErrBadRequestURI, 0, "empty URI header list")
	}
	var out []Param
	for _, item := range strings.Split(s, "&") {
		eq := strings.IndexByte(item, '=')
		if eq <= 0 {
			return nil, perr(ErrBadRequestURI, 0, "invalid URI header %q", item)
		}
		p := Param{Name: item[:eq], Value: item[eq+1:], HasValue: true}
		if !validParamText(p.Name) || !validParamText(p.Value) {
			return nil, perr(ErrBadRequestURI, 0, "invalid URI header %q", item)
		}
		out = append(out, p)
	}
	return out, nil
}

// Param returns the URI parameter with the given name (case-insensitive).
func (u URI) Param(name string) (Param, bool) {
	for _, p := range u.Params {
		if strings.EqualFold(p.Name, name) {
			return p, true
		}
	}
	return Param{}, false
}

// HasParam reports whether the URI has the named parameter, with or without value.
func (u URI) HasParam(name string) bool { _, ok := u.Param(name); return ok }

// UserDecoded returns the percent-decoded user part.
func (u URI) UserDecoded() string { return unescape(u.User) }

// PasswordDecoded returns the percent-decoded password.
func (u URI) PasswordDecoded() string { return unescape(u.Password) }

func unescape(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
			continue
		}
		b = append(b, s[i])
	}
	return string(b)
}

// String serializes the URI. Parsing the result gives an Equal URI (URI-015).
func (u URI) String() string {
	var b strings.Builder
	b.WriteString(u.Scheme)
	b.WriteByte(':')
	if u.Opaque != "" {
		b.WriteString(u.Opaque)
		return b.String()
	}
	if u.Scheme == "tel" {
		b.WriteString(u.User)
	} else {
		if u.User != "" {
			b.WriteString(u.User)
			if u.HasPassword {
				b.WriteByte(':')
				b.WriteString(u.Password)
			}
			b.WriteByte('@')
		}
		if u.HostKind == HostIPv6 {
			b.WriteByte('[')
			b.WriteString(u.Host)
			b.WriteByte(']')
		} else {
			b.WriteString(u.Host)
		}
		if u.Port != 0 {
			b.WriteByte(':')
			b.WriteString(strconv.Itoa(u.Port))
		}
	}
	for _, p := range u.Params {
		b.WriteByte(';')
		b.WriteString(p.Name)
		if p.HasValue {
			b.WriteByte('=')
			b.WriteString(p.Value)
		}
	}
	for i, h := range u.Headers {
		if i == 0 {
			b.WriteByte('?')
		} else {
			b.WriteByte('&')
		}
		b.WriteString(h.Name)
		b.WriteByte('=')
		b.WriteString(h.Value)
	}
	return b.String()
}

// Clone returns a deep copy.
func (u URI) Clone() URI {
	u.Params = append([]Param(nil), u.Params...)
	u.Headers = append([]Param(nil), u.Headers...)
	return u
}

// ---- comparison (RFC 3261 §19.1.4) ----

const reservedChars = ";/?:@&=+$,"

// normEscapes decodes %HH escapes whose character is not reserved, and
// upper-cases the hex digits of the escapes that stay (URI-011).
func normEscapes(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			c := unhex(s[i+1])<<4 | unhex(s[i+2])
			if strings.IndexByte(reservedChars, c) >= 0 || c < 0x20 || c >= 0x7f {
				b.WriteByte('%')
				b.WriteString(strings.ToUpper(s[i+1 : i+3]))
			} else {
				b.WriteByte(c)
			}
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func eqFoldEsc(a, b string) bool { return strings.EqualFold(normEscapes(a), normEscapes(b)) }

// Equal implements the URI comparison rules of RFC 3261 §19.1.4.
func (u URI) Equal(v URI) bool {
	if u.Scheme != v.Scheme {
		return false
	}
	if u.Opaque != "" || v.Opaque != "" {
		return u.Opaque == v.Opaque
	}
	if u.Scheme == "tel" {
		return normTel(u.User) == normTel(v.User) && paramsEqual(u.Params, v.Params)
	}
	if normEscapes(u.User) != normEscapes(v.User) || u.HasPassword != v.HasPassword || normEscapes(u.Password) != normEscapes(v.Password) {
		return false
	}
	if !hostEqual(u, v) || u.Port != v.Port {
		return false
	}
	if !paramsEqual(u.Params, v.Params) {
		return false
	}
	// URI headers: present in one => must be present and equal in the other (URI-014).
	return headersEqual(u.Headers, v.Headers)
}

// hostEqual compares hosts. IP literals are equal when they are the same
// address, whatever the spelling (RFC 5954 §4.2); names compare without case.
func hostEqual(u, v URI) bool {
	if u.HostKind == v.HostKind && u.HostKind != HostDomain {
		a, e1 := netip.ParseAddr(u.Host)
		b, e2 := netip.ParseAddr(v.Host)
		if e1 == nil && e2 == nil {
			return a == b
		}
	}
	return strings.EqualFold(u.Host, v.Host)
}

func headersEqual(a, b []Param) bool {
	if len(a) != len(b) {
		return false
	}
	norm := func(ps []Param) []string {
		out := make([]string, len(ps))
		for i, p := range ps {
			out[i] = strings.ToLower(p.Name) + "=" + strings.ToLower(normEscapes(p.Value))
		}
		sort.Strings(out)
		return out
	}
	x, y := norm(a), norm(b)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func normTel(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' || c == '.' || c == '(' || c == ')' {
			continue
		}
		b.WriteByte(c)
	}
	return strings.ToLower(b.String())
}

func paramsEqual(a, b []Param) bool {
	for _, name := range []string{"user", "ttl", "method", "maddr"} {
		pa, oka := findParam(a, name)
		pb, okb := findParam(b, name)
		if oka != okb {
			return false
		}
		if oka && !eqFoldEsc(pa.Value, pb.Value) {
			return false
		}
	}
	// other parameters: compared only when present in both (URI-013).
	// Only the first occurrence of a repeated name counts, so the result is symmetric.
	for i, p := range a {
		if isSpecialParam(p.Name) || seenBefore(a, i) {
			continue
		}
		if q, ok := findParam(b, p.Name); ok && !eqFoldEsc(p.Value, q.Value) {
			return false
		}
	}
	return true
}

func seenBefore(ps []Param, i int) bool {
	for j := 0; j < i; j++ {
		if strings.EqualFold(ps[j].Name, ps[i].Name) {
			return true
		}
	}
	return false
}

func isSpecialParam(n string) bool {
	switch strings.ToLower(n) {
	case "user", "ttl", "method", "maddr":
		return true
	}
	return false
}

func findParam(ps []Param, name string) (Param, bool) {
	for _, p := range ps {
		if strings.EqualFold(p.Name, name) {
			return p, true
		}
	}
	return Param{}, false
}
