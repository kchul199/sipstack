package syntax

import (
	"strconv"
	"strings"
)

// Message is one SIP request or response. ParseMessage copies its input, so a
// Message never aliases the caller's buffer.
type Message struct {
	IsRequest  bool
	Method     Method // request only
	RequestURI URI    // request only
	StatusCode int    // response only
	Reason     string // response only
	Headers    Headers
	Body       []byte

	cache valueCache
	// parses counts value parses; tests use it to verify caching (SYN-052).
	parses int
}

type cached[T any] struct {
	ok  bool
	val T
	err error
}

type valueCache struct {
	gen         uint64
	via         cached[[]Via]
	from, to    cached[NameAddr]
	callID      cached[string]
	cseq        cached[CSeq]
	contact     cached[[]NameAddr]
	maxFwd      cached[int]
	contentType cached[ContentType]
}

func (m *Message) sync() {
	if m.cache.gen != m.Headers.gen {
		m.cache = valueCache{gen: m.Headers.gen}
	}
}

func getCached[T any](m *Message, slot *cached[T], parse func() (T, error)) (T, error) {
	m.sync()
	if !slot.ok {
		m.parses++
		slot.val, slot.err = parse()
		slot.ok = true
	}
	return slot.val, slot.err
}

// Via returns every Via value in order, across all Via lines (SYN-040..043).
func (m *Message) Via() ([]Via, error) {
	return getCached(m, &m.cache.via, func() ([]Via, error) {
		vals := m.Headers.Values("Via")
		if len(vals) == 0 {
			return nil, herr(ErrMissingHeader, "Via", "no Via header")
		}
		out := make([]Via, 0, len(vals))
		for _, s := range vals {
			v, err := parseVia(s)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	})
}

func (m *Message) nameAddr(slot *cached[NameAddr], hdr string) (NameAddr, error) {
	return getCached(m, slot, func() (NameAddr, error) {
		lines := m.Headers.Lines(hdr)
		if len(lines) == 0 {
			return NameAddr{}, herr(ErrMissingHeader, hdr, "no %s header", hdr)
		}
		if len(lines) > 1 {
			return NameAddr{}, herr(ErrBadHeaderValue, hdr, "multiple %s headers", hdr)
		}
		return parseNameAddr(hdr, lines[0], false)
	})
}

// From returns the parsed From header.
func (m *Message) From() (NameAddr, error) { return m.nameAddr(&m.cache.from, "From") }

// To returns the parsed To header.
func (m *Message) To() (NameAddr, error) { return m.nameAddr(&m.cache.to, "To") }

// CallID returns the Call-ID value, with or without '@' (SYN-049).
func (m *Message) CallID() (string, error) {
	return getCached(m, &m.cache.callID, func() (string, error) {
		lines := m.Headers.Lines("Call-ID")
		if len(lines) == 0 {
			return "", herr(ErrMissingHeader, "Call-ID", "no Call-ID header")
		}
		v := lines[0]
		if len(lines) > 1 || !validCallID(v) {
			return "", herr(ErrBadHeaderValue, "Call-ID", "invalid Call-ID")
		}
		return v, nil
	})
}

// validCallID checks RFC 3261 §25: callid = word [ "@" word ], where word
// allows alphanum and - . ! % * _ + ` \' ~ ( ) < > : \\ " / [ ] ? { }.
func validCallID(s string) bool {
	at := strings.IndexByte(s, '@')
	if at >= 0 {
		return validWord(s[:at]) && validWord(s[at+1:])
	}
	return validWord(s)
}

func validWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if strings.IndexByte("-.!%*_+`'~()<>:\\\"/[]?{}", c) < 0 {
			return false
		}
	}
	return true
}

// CSeq returns the parsed CSeq header.
func (m *Message) CSeq() (CSeq, error) {
	return getCached(m, &m.cache.cseq, func() (CSeq, error) {
		lines := m.Headers.Lines("CSeq")
		if len(lines) == 0 {
			return CSeq{}, herr(ErrMissingHeader, "CSeq", "no CSeq header")
		}
		if len(lines) > 1 {
			return CSeq{}, herr(ErrBadHeaderValue, "CSeq", "multiple CSeq headers")
		}
		return parseCSeq(lines[0])
	})
}

// Contact returns all Contact values; a lone "*" gives one NameAddr with Star set.
func (m *Message) Contact() ([]NameAddr, error) {
	return getCached(m, &m.cache.contact, func() ([]NameAddr, error) {
		vals := m.Headers.Values("Contact")
		if len(vals) == 0 {
			return nil, herr(ErrMissingHeader, "Contact", "no Contact header")
		}
		out := make([]NameAddr, 0, len(vals))
		for _, s := range vals {
			n, err := parseNameAddr("Contact", s, true)
			if err != nil {
				return nil, err
			}
			out = append(out, n)
		}
		return out, nil
	})
}

// MaxForwards returns the Max-Forwards value (SYN-050).
func (m *Message) MaxForwards() (int, error) {
	return getCached(m, &m.cache.maxFwd, func() (int, error) {
		lines := m.Headers.Lines("Max-Forwards")
		if len(lines) == 0 {
			return 0, herr(ErrMissingHeader, "Max-Forwards", "no Max-Forwards header")
		}
		n, ok := parseDigits(trimLeadingZeros(strings.TrimSpace(lines[0])), 3) // "0068" is valid (RFC 4475 §3.1.1.1)
		if !ok || len(lines) > 1 || n > 255 {
			return 0, herr(ErrBadHeaderValue, "Max-Forwards", "invalid value %q", lines[0])
		}
		return int(n), nil
	})
}

// ContentType returns the parsed Content-Type header (SYN-051).
func (m *Message) ContentType() (ContentType, error) {
	return getCached(m, &m.cache.contentType, func() (ContentType, error) {
		lines := m.Headers.Lines("Content-Type")
		if len(lines) == 0 {
			return ContentType{}, herr(ErrMissingHeader, "Content-Type", "no Content-Type header")
		}
		if len(lines) > 1 {
			return ContentType{}, herr(ErrBadHeaderValue, "Content-Type", "multiple Content-Type headers")
		}
		return parseContentType(lines[0])
	})
}

// ContentLength returns the declared Content-Length, if the header is present.
func (m *Message) ContentLength() (n int, present bool, err error) {
	lines := m.Headers.Lines("Content-Length")
	if len(lines) == 0 {
		return 0, false, nil
	}
	v, ok := parseDigits(strings.TrimSpace(lines[0]), 9)
	if !ok {
		return 0, true, herr(ErrBadContentLength, "Content-Length", "invalid value %q", lines[0])
	}
	for _, l := range lines[1:] {
		if w, ok := parseDigits(strings.TrimSpace(l), 9); !ok || w != v {
			return 0, true, herr(ErrBadContentLength, "Content-Length", "conflicting Content-Length values")
		}
	}
	return int(v), true, nil
}

// ---- parsing ----

// parseHead parses the start line and the header block of one datagram. It
// returns the message without body, the copied input, the offset of the first
// start-line byte (pos), the offset where the body starts, and a pending
// header-level error found in the start line (bad version, unsupported
// scheme). lim must already have its defaults.
func parseHead(b []byte, lim Limits) (m *Message, s string, pos, bodyStart int, verErr *ParseError, err error) {
	if len(b) == 0 {
		return nil, "", 0, 0, nil, perr(ErrMalformed, 0, "empty message")
	}
	if len(b) > lim.MaxMessageSize {
		return nil, "", 0, 0, nil, perr(ErrMessageTooLarge, lim.MaxMessageSize, "message is %d bytes, limit %d", len(b), lim.MaxMessageSize)
	}
	s = string(b) // the one copy of the input; everything below slices s

	// RFC 3261 §7.5: ignore CRLFs before the start line.
	pos = 0
	for strings.HasPrefix(s[pos:], "\r\n") {
		pos += 2
	}
	if pos >= len(s) {
		return nil, "", 0, 0, nil, perr(ErrMalformed, pos, "no start line")
	}
	end := strings.Index(s[pos:], "\r\n\r\n")
	if end < 0 {
		return nil, "", 0, 0, nil, perr(ErrMalformed, len(s), "no empty line ending the header block")
	}
	headEnd := pos + end + 2 // just after the CRLF of the last header line
	bodyStart = pos + end + 4

	m = &Message{}

	// start line
	lineEnd := strings.Index(s[pos:headEnd], "\r\n")
	startLine := s[pos : pos+lineEnd]
	if len(startLine) > lim.MaxHeaderLine {
		return nil, "", 0, 0, nil, perr(ErrLineTooLong, pos, "start line is %d bytes", len(startLine))
	}
	if strings.ContainsAny(startLine, "\r\n\x00") {
		return nil, "", 0, 0, nil, perr(ErrMalformed, pos, "control character in start line")
	}
	verErr, err = parseStartLine(m, startLine, pos)
	if err != nil {
		return nil, "", 0, 0, nil, err
	}

	// header lines
	cur := pos + lineEnd + 2
	count := 0
	var fold *strings.Builder
	flushFold := func() {
		if fold != nil {
			m.Headers.list[len(m.Headers.list)-1].Value = fold.String()
			fold = nil
		}
	}
	for cur < headEnd {
		le := strings.Index(s[cur:headEnd], "\r\n")
		line := s[cur : cur+le]
		off := cur
		cur += le + 2
		if len(line) > lim.MaxHeaderLine {
			return nil, "", 0, 0, nil, perr(ErrLineTooLong, off, "header line is %d bytes", len(line))
		}
		// NUL is allowed only as the character of a quoted-pair ("\\" NUL, RFC 3261 §25,
		// RFC 4475 "intmeth"); any other NUL is a framing error.
		if strings.ContainsAny(line, "\r\n") || hasBareNUL(line) {
			return nil, "", 0, 0, nil, perr(ErrMalformed, off, "bare CR, LF or NUL in header line")
		}
		if line[0] == ' ' || line[0] == '\t' {
			// continuation of the previous header (SYN-007)
			if len(m.Headers.list) == 0 {
				return nil, "", 0, 0, nil, perr(ErrBadHeader, off, "continuation line before any header")
			}
			h := &m.Headers.list[len(m.Headers.list)-1]
			if len(h.raw)+2+len(line) > lim.MaxHeaderLine {
				return nil, "", 0, 0, nil, perr(ErrLineTooLong, off, "folded header exceeds %d bytes", lim.MaxHeaderLine)
			}
			cont := strings.TrimSpace(line)
			if cont != "" {
				// collect the pieces and join once; repeated string concatenation
				// would copy the growing value for every folded line
				if fold == nil {
					fold = &strings.Builder{}
					fold.WriteString(h.Value)
				}
				if fold.Len() > 0 {
					fold.WriteByte(' ')
				}
				fold.WriteString(cont)
			}
			h.raw = append(h.raw, "\r\n"...)
			h.raw = append(h.raw, line...)
			continue
		}
		flushFold()
		count++
		if count > lim.MaxHeaders {
			return nil, "", 0, 0, nil, perr(ErrTooManyHeaders, off, "more than %d headers", lim.MaxHeaders)
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return nil, "", 0, 0, nil, perr(ErrBadHeader, off, "header line without a name and colon")
		}
		name := strings.TrimRight(line[:colon], " \t") // SYN-005: space before the colon is allowed
		if !isToken(name) {
			return nil, "", 0, 0, nil, perr(ErrBadHeader, off, "invalid header name %q", name)
		}
		m.Headers.list = append(m.Headers.list, Header{
			Name:  CanonicalName(name),
			Value: strings.TrimSpace(line[colon+1:]),
			raw:   []byte(line),
		})
	}
	flushFold()
	m.Headers.gen = 1
	return m, s, pos, bodyStart, verErr, nil
}

// ParseMessage parses one datagram (RFC 3261 §18.3). The input is copied.
//
// On a header-level error (missing or invalid mandatory header, bad version)
// it returns the partly parsed message together with the error, so the caller
// can still read the Via headers to build a 400 response; see Dispose.
// On structural errors the returned message is nil.
func ParseMessage(b []byte, lim Limits) (*Message, error) {
	lim = lim.withDefaults()
	m, s, pos, bodyStart, verErr, err := parseHead(b, lim)
	if err != nil {
		return nil, err
	}

	// body (SYN-013..016)
	data := s[bodyStart:]
	cl, hasCL, clErr := m.ContentLength()
	if clErr != nil {
		return nil, perr(ErrBadContentLength, pos, "%s", clErr.(*ParseError).Reason)
	}
	switch {
	case !hasCL:
		if len(data) > lim.MaxBody {
			return nil, perr(ErrBodyTooLarge, bodyStart, "body is %d bytes, limit %d", len(data), lim.MaxBody)
		}
		m.Body = []byte(data)
	case cl > lim.MaxBody:
		return nil, perr(ErrBodyTooLarge, bodyStart, "Content-Length %d exceeds limit %d", cl, lim.MaxBody)
	case len(data) < cl:
		herrPartial := perr(ErrTruncatedBody, len(s), "datagram has %d body bytes, Content-Length says %d", len(data), cl)
		m.Body = []byte(data)
		return m, herrPartial
	default:
		m.Body = []byte(data[:cl])
	}

	// header-level checks
	if verErr != nil {
		return m, verErr
	}
	if err := m.validateMandatory(lim); err != nil {
		return m, err
	}
	return m, nil
}

func parseStartLine(m *Message, line string, off int) (verErr *ParseError, err error) {
	if len(line) >= 4 && strings.EqualFold(line[:4], "SIP/") {
		// status line: SIP-Version SP Status-Code SP Reason-Phrase
		sp := strings.IndexByte(line, ' ')
		if sp < 0 {
			return nil, perr(ErrBadStartLine, off, "status line without status code")
		}
		version := line[:sp]
		rest := line[sp+1:]
		codeStr, reason := rest, ""
		if sp2 := strings.IndexByte(rest, ' '); sp2 >= 0 {
			codeStr, reason = rest[:sp2], rest[sp2+1:]
		}
		if len(codeStr) != 3 {
			return nil, perr(ErrBadStatus, off+sp+1, "status code %q is not 3 digits", codeStr)
		}
		n, ok := parseDigits(codeStr, 3)
		if !ok || n < 100 || n > 699 {
			return nil, perr(ErrBadStatus, off+sp+1, "status code %q out of range", codeStr)
		}
		m.StatusCode, m.Reason = int(n), reason
		if version != "SIP/2.0" && !strings.EqualFold(version, "SIP/2.0") {
			verErr = perr(ErrBadVersion, off, "unsupported version %q", version)
		}
		return verErr, nil
	}
	// request line: Method SP Request-URI SP SIP-Version
	parts := strings.Split(line, " ")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, perr(ErrBadStartLine, off, "request line must be \"Method SP Request-URI SP SIP/2.0\"")
	}
	if !isToken(parts[0]) {
		return nil, perr(ErrBadStartLine, off, "invalid method %q", parts[0])
	}
	m.IsRequest = true
	m.Method = Method(parts[0])
	u, uerr := ParseURI(parts[1])
	if uerr != nil {
		pe := uerr.(*ParseError)
		if pe.Code != ErrUnsupportedScheme {
			return nil, perr(ErrBadRequestURI, off+len(parts[0])+1, "%s", pe.Reason)
		}
		// Well-formed absoluteURI we do not handle: keep it opaque and answer 416 later.
		colon := strings.IndexByte(parts[1], ':')
		u = URI{Scheme: strings.ToLower(parts[1][:colon]), Opaque: parts[1][colon+1:]}
		verErr = perr(ErrUnsupportedScheme, off+len(parts[0])+1, "%s", pe.Reason)
	}
	m.RequestURI = u
	if !strings.EqualFold(parts[2], "SIP/2.0") {
		verErr = perr(ErrBadVersion, off+len(parts[0])+len(parts[1])+2, "unsupported version %q", parts[2])
	}
	return verErr, nil
}

// validateMandatory checks the mandatory headers once, at parse time. Their
// parsed values stay in the cache. Optional headers are only parsed on access (SYN-053).
func (m *Message) validateMandatory(lim Limits) error {
	via, err := m.Via()
	if err != nil {
		return err
	}
	if len(via) > lim.MaxViaHops {
		return herr(ErrTooManyVia, "Via", "%d Via values, limit %d", len(via), lim.MaxViaHops)
	}
	if _, err := m.From(); err != nil {
		return err
	}
	if _, err := m.To(); err != nil {
		return err
	}
	if _, err := m.CallID(); err != nil {
		return err
	}
	cs, err := m.CSeq()
	if err != nil {
		return err
	}
	if m.IsRequest {
		// A missing Max-Forwards is not a parse error: a proxy adds 70 (RFC 3261
		// §16.6 step 3) and RFC 4475 §3.1.1.7 lists such requests as valid.
		if _, err := m.MaxForwards(); err != nil && !isMissing(err) {
			return err
		}
		if cs.Method != m.Method {
			return herr(ErrCSeqMethodMismatch, "CSeq", "CSeq method %s differs from request method %s", cs.Method, m.Method)
		}
	}
	return nil
}

// ---- serialization ----

// AppendTo serializes the message onto dst. Headers appear in their stored
// order; unmodified parsed headers keep their original bytes (SYN-061). The
// Content-Length header is set to the body length (SYN-060); it is added at
// the end if the message has none.
func (m *Message) AppendTo(dst []byte) []byte {
	if m.IsRequest {
		dst = append(dst, m.Method...)
		dst = append(dst, ' ')
		dst = append(dst, m.RequestURI.String()...)
		dst = append(dst, " SIP/2.0\r\n"...)
	} else {
		dst = append(dst, "SIP/2.0 "...)
		dst = strconv.AppendInt(dst, int64(m.StatusCode), 10)
		dst = append(dst, ' ')
		dst = append(dst, m.Reason...)
		dst = append(dst, "\r\n"...)
	}
	want := strconv.Itoa(len(m.Body))
	wroteCL := false
	for _, h := range m.Headers.list {
		if h.Name == "Content-Length" {
			if wroteCL {
				continue // duplicate lines collapse into one
			}
			wroteCL = true
			if h.raw != nil && strings.TrimSpace(h.Value) == want {
				dst = append(dst, h.raw...)
			} else {
				dst = append(dst, "Content-Length: "...)
				dst = append(dst, want...)
			}
			dst = append(dst, "\r\n"...)
			continue
		}
		if h.raw != nil {
			dst = append(dst, h.raw...)
		} else {
			dst = append(dst, h.Name...)
			dst = append(dst, ": "...)
			dst = append(dst, h.Value...)
		}
		dst = append(dst, "\r\n"...)
	}
	if !wroteCL {
		dst = append(dst, "Content-Length: "...)
		dst = append(dst, want...)
		dst = append(dst, "\r\n"...)
	}
	dst = append(dst, "\r\n"...)
	return append(dst, m.Body...)
}

// Bytes returns the serialized message.
func (m *Message) Bytes() []byte { return m.AppendTo(nil) }

// Clone returns a deep copy that shares nothing with m (SYN-064).
func (m *Message) Clone() *Message {
	c := &Message{
		IsRequest: m.IsRequest, Method: m.Method, RequestURI: m.RequestURI.Clone(),
		StatusCode: m.StatusCode, Reason: m.Reason,
		Headers: m.Headers.clone(),
		Body:    append([]byte(nil), m.Body...),
	}
	return c
}

// trimLeadingZeros drops leading '0' characters but keeps at least one digit.
func trimLeadingZeros(s string) string {
	for len(s) > 1 && s[0] == '0' {
		s = s[1:]
	}
	return s
}

func isMissing(err error) bool {
	pe, ok := err.(*ParseError)
	return ok && pe.Code == ErrMissingHeader
}

// hasBareNUL reports a NUL byte that is not preceded by a backslash.
func hasBareNUL(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == 0 && (i == 0 || s[i-1] != '\\') {
			return true
		}
	}
	return false
}
