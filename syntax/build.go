package syntax

import (
	"strconv"
	"strings"
)

var reasonPhrases = map[int]string{
	100: "Trying", 180: "Ringing", 181: "Call Is Being Forwarded", 182: "Queued", 183: "Session Progress",
	200: "OK", 202: "Accepted", 300: "Multiple Choices", 301: "Moved Permanently", 302: "Moved Temporarily",
	305: "Use Proxy", 380: "Alternative Service", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
	404: "Not Found", 405: "Method Not Allowed", 406: "Not Acceptable", 407: "Proxy Authentication Required",
	408: "Request Timeout", 413: "Request Entity Too Large", 415: "Unsupported Media Type",
	416: "Unsupported URI Scheme", 420: "Bad Extension", 421: "Extension Required", 423: "Interval Too Brief",
	480: "Temporarily Unavailable", 481: "Call/Transaction Does Not Exist", 482: "Loop Detected",
	483: "Too Many Hops", 484: "Address Incomplete", 485: "Ambiguous", 486: "Busy Here",
	487: "Request Terminated", 488: "Not Acceptable Here", 491: "Request Pending", 493: "Undecipherable",
	500: "Server Internal Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable",
	504: "Server Time-out", 505: "Version Not Supported", 513: "Message Too Large",
	600: "Busy Everywhere", 603: "Decline", 604: "Does Not Exist Anywhere", 606: "Not Acceptable",
}

// ReasonPhrase returns the default reason phrase of a status code.
func ReasonPhrase(code int) string {
	if s, ok := reasonPhrases[code]; ok {
		return s
	}
	switch {
	case code < 200:
		return "Provisional"
	case code < 300:
		return "Success"
	case code < 400:
		return "Redirection"
	case code < 500:
		return "Client Error"
	case code < 600:
		return "Server Error"
	}
	return "Global Failure"
}

// NewResponse builds a response to req following RFC 3261 §8.2.6.2: Via
// (all values, same order), From, To, Call-ID and CSeq are copied. Reason ""
// selects the default phrase. The caller adds a To tag for non-100 responses.
func NewResponse(req *Message, code int, reason string) *Message {
	if reason == "" {
		reason = ReasonPhrase(code)
	}
	r := &Message{StatusCode: code, Reason: reason}
	for _, h := range req.Headers.list {
		switch h.Name {
		case "Via", "From", "To", "Call-ID", "CSeq":
			r.Headers.Add(h.Name, h.Value)
		}
	}
	return r
}

// EnsureToTag adds ";tag=tag" to the To header unless it already has a tag.
func (m *Message) EnsureToTag(tag string) {
	to, ok := m.Headers.Get("To")
	if !ok {
		return
	}
	if na, err := m.To(); err == nil && na.Tag() != "" {
		return
	}
	m.Headers.Set("To", to+";tag="+tag)
}

// NewACKForNon2xx builds the ACK for a 3xx-6xx response to an INVITE
// (RFC 3261 §17.1.1.3): same Request-URI, Call-ID, From, top Via and CSeq
// number as the INVITE, the To of the response, CSeq method ACK, and the
// Route headers of the INVITE.
func NewACKForNon2xx(inv, resp *Message) (*Message, error) {
	vias, err := inv.Via()
	if err != nil {
		return nil, err
	}
	cs, err := inv.CSeq()
	if err != nil {
		return nil, err
	}
	ack := &Message{IsRequest: true, Method: "ACK", RequestURI: inv.RequestURI.Clone()}
	ack.Headers.Add("Via", vias[0].String())
	ack.Headers.Add("Max-Forwards", "70")
	for _, r := range inv.Headers.Lines("Route") {
		ack.Headers.Add("Route", r)
	}
	from, _ := inv.Headers.Get("From")
	to, ok := resp.Headers.Get("To")
	if !ok {
		to, _ = inv.Headers.Get("To")
	}
	callID, _ := inv.Headers.Get("Call-ID")
	ack.Headers.Add("From", from)
	ack.Headers.Add("To", to)
	ack.Headers.Add("Call-ID", callID)
	ack.Headers.Add("CSeq", strconv.FormatUint(uint64(cs.Num), 10)+" ACK")
	return ack, nil
}

// NewCANCEL builds the CANCEL for a request (RFC 3261 §9.1): same Request-URI,
// Call-ID, To, From, top Via and CSeq number as inv, CSeq method CANCEL, the
// Route headers of inv, no body.
func NewCANCEL(inv *Message) (*Message, error) {
	vias, err := inv.Via()
	if err != nil {
		return nil, err
	}
	if len(vias) == 0 {
		return nil, perr(ErrBadHeaderValue, 0, "CANCEL needs a Via")
	}
	cs, err := inv.CSeq()
	if err != nil {
		return nil, err
	}
	c := &Message{IsRequest: true, Method: "CANCEL", RequestURI: inv.RequestURI.Clone()}
	c.Headers.Add("Via", vias[0].String())
	c.Headers.Add("Max-Forwards", "70")
	for _, r := range inv.Headers.Lines("Route") {
		c.Headers.Add("Route", r)
	}
	for _, h := range []string{"From", "To", "Call-ID"} {
		v, _ := inv.Headers.Get(h)
		c.Headers.Add(h, v)
	}
	c.Headers.Add("CSeq", strconv.FormatUint(uint64(cs.Num), 10)+" CANCEL")
	return c, nil
}

// ReplaceTopVia replaces the first Via value with v, keeping the others.
func (m *Message) ReplaceTopVia(v Via) bool {
	for i := range m.Headers.list {
		if m.Headers.list[i].Name != "Via" {
			continue
		}
		parts := splitList(m.Headers.list[i].Value)
		if len(parts) == 0 {
			return false
		}
		parts[0] = v.String()
		m.Headers.list[i].Value = strings.Join(parts, ", ")
		m.Headers.list[i].raw = nil
		m.Headers.gen++
		return true
	}
	return false
}
