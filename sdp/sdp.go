// Package sdp reads and writes Session Description Protocol bodies (RFC 8866)
// as far as audio calls need them. It does no I/O and knows nothing of SIP.
// Lines it does not interpret are kept and written back in place (SDP-013).
package sdp

import (
	"fmt"
	"strings"
)

// Limits bound what Parse accepts (SDP-015).
type Limits struct {
	MaxSize, MaxLines, MaxMedia, MaxFormats int
	// StrictOrder rejects lines out of RFC 8866 order inside a section
	// (SDP-004). By default such bodies are accepted and counted in
	// OrderTolerated (SDP-019, D-25).
	StrictOrder bool
}

// DefaultLimits are 16 KiB, 256 lines, 8 media sections, 32 formats each.
func DefaultLimits() Limits {
	return Limits{MaxSize: 16 << 10, MaxLines: 256, MaxMedia: 8, MaxFormats: 32}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxSize <= 0 {
		l.MaxSize = d.MaxSize
	}
	if l.MaxLines <= 0 {
		l.MaxLines = d.MaxLines
	}
	if l.MaxMedia <= 0 {
		l.MaxMedia = d.MaxMedia
	}
	if l.MaxFormats <= 0 {
		l.MaxFormats = d.MaxFormats
	}
	return l
}

// ErrorCode names why a body was refused.
type ErrorCode int

const (
	ErrTooLarge ErrorCode = iota + 1 // over MaxSize
	ErrLimit                         // lines, media or formats over the limit
	ErrSyntax                        // a line is not "<type>=<value>" or its value is malformed
	ErrVersion                       // v= is not 0
	ErrMissing                       // v=, o=, s= or t= absent
	ErrOrder                         // fields out of order
	ErrConn                          // c= malformed or address does not fit its type
	ErrMedia                         // m= malformed
	ErrAttr                          // a= value malformed (rtpmap, ptime, maxptime)
)

func (c ErrorCode) String() string {
	return [...]string{"?", "too large", "limit", "syntax", "version", "missing", "order", "connection", "media", "attribute"}[c]
}

// Error is a parse failure. Line is 1-based, 0 when it concerns the whole body.
type Error struct {
	Code ErrorCode
	Line int
	Msg  string
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("sdp: %s at line %d: %s", e.Code, e.Line, e.Msg)
	}
	return fmt.Sprintf("sdp: %s: %s", e.Code, e.Msg)
}

// Direction is the media flow attribute (RFC 8866 §6.7).
type Direction uint8

const (
	SendRecv Direction = iota // the default when no attribute is given
	SendOnly
	RecvOnly
	Inactive
)

func (d Direction) String() string {
	return [...]string{"sendrecv", "sendonly", "recvonly", "inactive"}[d]
}

// Origin is the o= line.
type Origin struct {
	User              string
	ID, Version       uint64
	NetType, AddrType string
	Addr              string
}

// Conn is a c= line. Suffix keeps a "/ttl" or "/count" part, which is read and
// otherwise ignored.
type Conn struct {
	NetType, AddrType string
	Addr              string
	Suffix            string
}

// Attr is an a= line: "a=name:value" or the flag "a=name".
type Attr struct {
	Name, Value string
	HasValue    bool
}

// Extra is a line the package keeps without interpreting (i=, u=, e=, p=, r=, z=).
type Extra struct {
	Type  byte
	Value string
}

// Session is a whole SDP body.
type Session struct {
	Origin    Origin
	Name      string
	Extra     []Extra // i= u= e= p= before c=
	Conn      *Conn
	Bandwidth []string // b= values
	Times     []string // t= values ("0 0")
	Repeat    []Extra  // r= and z= lines after t=
	Key       string   // k= value, "" if none
	Attrs     []Attr
	Media     []Media
}

// Media is an m= section.
type Media struct {
	Type      string // audio, video, ...
	Port      int
	PortCount int // 0 when the m= line has no "/n"
	Proto     string
	Formats   []string
	Info      string // i=
	Conn      *Conn
	Bandwidth []string
	Key       string
	Attrs     []Attr
}

// Rejected reports a stream refused by port 0 (SDP-008, RFC 3264 §6).
func (m *Media) Rejected() bool { return m.Port == 0 }

// attr returns the first attribute with the name.
func attrFind(as []Attr, name string) (Attr, bool) {
	for _, a := range as {
		if a.Name == name {
			return a, true
		}
	}
	return Attr{}, false
}

// Direction is the flow of m: its own attribute, else the session's, else sendrecv (SDP-011).
func (s *Session) Direction(m *Media) Direction {
	if d, ok := dirOf(m.Attrs); ok {
		return d
	}
	if d, ok := dirOf(s.Attrs); ok {
		return d
	}
	return SendRecv
}

func dirOf(as []Attr) (Direction, bool) {
	for _, a := range as {
		switch a.Name {
		case "sendrecv":
			return SendRecv, true
		case "sendonly":
			return SendOnly, true
		case "recvonly":
			return RecvOnly, true
		case "inactive":
			return Inactive, true
		}
	}
	return SendRecv, false
}

// ConnOf is the connection of m: its own c= line, else the session's (SDP-005).
func (s *Session) ConnOf(m *Media) *Conn {
	if m.Conn != nil {
		return m.Conn
	}
	return s.Conn
}

// Ptime is a=ptime of m in milliseconds, or 0 when absent (SDP-012).
func (m *Media) Ptime() int { return intAttr(m.Attrs, "ptime") }

// RTCP reads a=rtcp of m (RFC 3605): the port, and the address when the
// attribute names one ("53020 IN IP4 192.0.2.1"). ok is false when it is absent
// or unreadable; then RTCP uses the RTP port + 1.
func (m *Media) RTCP() (port int, addr string, ok bool) {
	a, found := attrFind(m.Attrs, "rtcp")
	if !found {
		return 0, "", false
	}
	f := strings.Fields(a.Value)
	if len(f) == 0 {
		return 0, "", false
	}
	p, good := atoiPos(f[0])
	if !good || p <= 0 || p > 65535 {
		return 0, "", false
	}
	if len(f) >= 4 && f[1] == "IN" && (f[2] == "IP4" || f[2] == "IP6") {
		return p, f[3], true
	}
	return p, "", true
}

// Maxptime is a=maxptime of m in milliseconds, or 0 when absent.
func (m *Media) Maxptime() int { return intAttr(m.Attrs, "maxptime") }

func intAttr(as []Attr, name string) int {
	if a, ok := attrFind(as, name); ok {
		n := 0
		for _, c := range a.Value {
			n = n*10 + int(c-'0') // Parse has checked the digits
		}
		return n
	}
	return 0
}

// Codec is one payload type of a media section.
type Codec struct {
	PT       int
	Name     string
	Clock    int
	Channels int // 1 unless rtpmap says otherwise
	Fmtp     string
}

var static = map[int]Codec{
	0:  {PT: 0, Name: "PCMU", Clock: 8000, Channels: 1},
	3:  {PT: 3, Name: "GSM", Clock: 8000, Channels: 1},
	8:  {PT: 8, Name: "PCMA", Clock: 8000, Channels: 1},
	9:  {PT: 9, Name: "G722", Clock: 8000, Channels: 1}, // RFC 3551: clock is 8000 although the sample rate is 16000
	18: {PT: 18, Name: "G729", Clock: 8000, Channels: 1},
}

// Codecs lists the formats of m in m= order with their rtpmap and fmtp (SDP-009, SDP-010).
// A format without rtpmap that is not a known static type has an empty Name.
func (m *Media) Codecs() []Codec {
	out := make([]Codec, 0, len(m.Formats))
	for _, f := range m.Formats {
		pt, ok := atoiPT(f)
		if !ok {
			continue
		}
		c, known := static[pt]
		if !known {
			c = Codec{PT: pt, Channels: 1}
		}
		for _, a := range m.Attrs {
			if !a.HasValue {
				continue
			}
			switch a.Name {
			case "rtpmap":
				if p, name, clock, ch, ok := splitRtpmap(a.Value); ok && p == pt {
					c.Name, c.Clock, c.Channels = name, clock, ch
				}
			case "fmtp":
				if p, rest, ok := splitPT(a.Value); ok && p == pt {
					c.Fmtp = rest
				}
			}
		}
		out = append(out, c)
	}
	return out
}

func atoiPT(s string) (int, bool) {
	if s == "" || len(s) > 3 {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n <= 127
}

func splitPT(v string) (pt int, rest string, ok bool) {
	i := strings.IndexByte(v, ' ')
	if i < 0 {
		return 0, "", false
	}
	pt, ok = atoiPT(v[:i])
	return pt, strings.TrimSpace(v[i+1:]), ok
}

// splitRtpmap reads "<pt> <name>/<clock>[/<channels>]".
func splitRtpmap(v string) (pt int, name string, clock, channels int, ok bool) {
	pt, rest, ok := splitPT(v)
	if !ok {
		return
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "" {
		return 0, "", 0, 0, false
	}
	clock, ok = atoiPos(parts[1])
	if !ok {
		return 0, "", 0, 0, false
	}
	channels = 1
	if len(parts) == 3 {
		if channels, ok = atoiPos(parts[2]); !ok {
			return 0, "", 0, 0, false
		}
	}
	return pt, parts[0], clock, channels, true
}

func atoiPos(s string) (int, bool) {
	if s == "" || len(s) > 9 {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n > 0
}

// Hold reports whether m is on hold: connection address 0.0.0.0 (or ::) or a
// direction of sendonly or inactive (SDP-017, RFC 6337 §5.3).
func (s *Session) Hold(m *Media) bool {
	if c := s.ConnOf(m); c != nil && (c.Addr == "0.0.0.0" || c.Addr == "::") {
		return true
	}
	d := s.Direction(m)
	return d == SendOnly || d == Inactive
}

// OnHold is true when the session has at least one live stream and all of them are on hold.
func (s *Session) OnHold() bool {
	live := 0
	for i := range s.Media {
		m := &s.Media[i]
		if m.Rejected() {
			continue
		}
		live++
		if !s.Hold(m) {
			return false
		}
	}
	return live > 0
}
