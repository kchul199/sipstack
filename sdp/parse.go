package sdp

import (
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
)

// OrderTolerated counts bodies that had lines out of RFC 8866 order inside a
// section and were accepted anyway (SDP-019).
var OrderTolerated atomic.Uint64

// Parse reads an SDP body. LF and CRLF line ends are both accepted (SDP-002).
func Parse(b []byte, lim Limits) (*Session, error) {
	lim = lim.withDefaults()
	if len(b) > lim.MaxSize {
		return nil, &Error{Code: ErrTooLarge, Msg: "body over " + strconv.Itoa(lim.MaxSize) + " bytes"}
	}
	text := string(b)
	lines := strings.Split(text, "\n")
	for len(lines) > 0 && strings.TrimRight(lines[len(lines)-1], "\r") == "" {
		lines = lines[:len(lines)-1] // trailing end of line(s)
	}
	if len(lines) > lim.MaxLines {
		return nil, &Error{Code: ErrLimit, Msg: "more than " + strconv.Itoa(lim.MaxLines) + " lines"}
	}
	p := parser{lim: lim}
	for i, ln := range lines {
		ln = strings.TrimSuffix(ln, "\r")
		if len(ln) < 2 || ln[1] != '=' {
			return nil, &Error{Code: ErrSyntax, Line: i + 1, Msg: "not <type>=<value>"}
		}
		if strings.ContainsAny(ln, "\x00\r") {
			return nil, &Error{Code: ErrSyntax, Line: i + 1, Msg: "control character"}
		}
		if err := p.line(i+1, ln[0], ln[2:]); err != nil {
			return nil, err
		}
	}
	return p.finish()
}

type parser struct {
	lim  Limits
	s    Session
	seen struct{ v, o, s, t bool }
	rank int  // order rank of the last line in the current section
	med  bool // inside a media section
	cur  *Media
	// disorder is set when a line came out of order and was tolerated.
	disorder bool
}

// Session-level order: v o s i u e p c b t r z k a, then m. Repeats of one type
// are allowed; t, r, z may interleave as in t r t r z.
var sessRank = map[byte]int{'v': 0, 'o': 1, 's': 2, 'i': 3, 'u': 4, 'e': 5, 'p': 6, 'c': 7, 'b': 8, 't': 9, 'r': 9, 'z': 10, 'k': 11, 'a': 12}
var mediaRank = map[byte]int{'i': 1, 'c': 2, 'b': 3, 'k': 4, 'a': 5}

func (p *parser) line(n int, typ byte, val string) error {
	if typ == 'm' {
		return p.media(n, val)
	}
	if err := p.order(n, typ); err != nil {
		return err
	}
	var err *Error
	switch typ {
	case 'v':
		if val != "0" {
			err = &Error{Code: ErrVersion, Msg: "v=" + val}
		} else {
			p.seen.v = true
		}
	case 'o':
		var o Origin
		if o, err = parseOrigin(val); err == nil {
			p.s.Origin, p.seen.o = o, true
		}
	case 's':
		p.s.Name, p.seen.s = val, true
	case 't':
		if f := strings.Fields(val); len(f) != 2 || !digits(f[0]) || !digits(f[1]) {
			err = &Error{Code: ErrSyntax, Msg: "t= needs two numbers"}
		} else {
			p.s.Times, p.seen.t = append(p.s.Times, val), true
		}
	case 'u', 'e', 'p':
		p.s.Extra = append(p.s.Extra, Extra{typ, val})
	case 'r', 'z':
		p.s.Repeat = append(p.s.Repeat, Extra{typ, val})
	default: // c b k i a: session or media level
		err = p.either(typ, val)
	}
	if err != nil {
		err.Line = n
		return err
	}
	return nil
}

// media opens a new m= section.
func (p *parser) media(n int, val string) error {
	if len(p.s.Media) >= p.lim.MaxMedia {
		return &Error{Code: ErrLimit, Line: n, Msg: "more media sections than " + strconv.Itoa(p.lim.MaxMedia)}
	}
	m, err := parseMedia(val, p.lim)
	if err != nil {
		err.Line = n
		return err
	}
	p.s.Media = append(p.s.Media, m)
	p.cur = &p.s.Media[len(p.s.Media)-1]
	p.med, p.rank = true, 0
	return nil
}

// order checks that typ may appear here (RFC 4566 §5 line order).
func (p *parser) order(n int, typ byte) error {
	fail := func(c ErrorCode, msg string) error { return &Error{Code: c, Line: n, Msg: msg} }
	rank, ok := sessRank[typ]
	if p.med {
		rank, ok = mediaRank[typ]
	}
	switch {
	case !ok && p.med:
		return fail(ErrOrder, "line type "+string(typ)+"= not allowed in a media section")
	case !ok:
		return fail(ErrSyntax, "unknown line type "+string(typ))
	case rank >= p.rank:
		p.rank = rank
	case p.lim.StrictOrder:
		return fail(ErrOrder, string(typ)+"= out of order")
	default:
		p.disorder = true
	}
	if !p.med && !p.seen.v && typ != 'v' {
		return fail(ErrMissing, "v= must come first")
	}
	if typ == 'v' && p.seen.v {
		return fail(ErrOrder, "second v= line")
	}
	return nil
}

// either stores a line that may sit at session or media level.
func (p *parser) either(typ byte, val string) *Error {
	switch typ {
	case 'c':
		c, err := parseConn(val)
		if err != nil {
			return err
		}
		if p.med {
			p.cur.Conn = c
		} else {
			p.s.Conn = c
		}
	case 'b':
		if p.med {
			p.cur.Bandwidth = append(p.cur.Bandwidth, val)
		} else {
			p.s.Bandwidth = append(p.s.Bandwidth, val)
		}
	case 'k':
		if p.med {
			p.cur.Key = val
		} else {
			p.s.Key = val
		}
	case 'i':
		if p.med {
			p.cur.Info = val
		} else {
			p.s.Extra = append(p.s.Extra, Extra{'i', val})
		}
	case 'a':
		a, err := parseAttr(val)
		if err != nil {
			return err
		}
		if p.med {
			p.cur.Attrs = append(p.cur.Attrs, a)
		} else {
			p.s.Attrs = append(p.s.Attrs, a)
		}
	}
	return nil
}

func (p *parser) finish() (*Session, error) {
	switch {
	case !p.seen.v:
		return nil, &Error{Code: ErrMissing, Msg: "no v= line"}
	case !p.seen.o:
		return nil, &Error{Code: ErrMissing, Msg: "no o= line"}
	case !p.seen.s:
		return nil, &Error{Code: ErrMissing, Msg: "no s= line"}
	case !p.seen.t:
		return nil, &Error{Code: ErrMissing, Msg: "no t= line"}
	}
	if p.disorder {
		OrderTolerated.Add(1)
	}
	s := p.s
	return &s, nil
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseOrigin(v string) (Origin, *Error) {
	f := strings.Fields(v)
	if len(f) != 6 {
		return Origin{}, &Error{Code: ErrSyntax, Msg: "o= needs six fields"}
	}
	id, err1 := strconv.ParseUint(f[1], 10, 64)
	ver, err2 := strconv.ParseUint(f[2], 10, 64)
	if err1 != nil || err2 != nil || !digits(f[1]) || !digits(f[2]) {
		return Origin{}, &Error{Code: ErrSyntax, Msg: "o= session id and version must be unsigned 64-bit numbers"}
	}
	if f[3] != "IN" || (f[4] != "IP4" && f[4] != "IP6") {
		return Origin{}, &Error{Code: ErrSyntax, Msg: "o= network or address type"}
	}
	return Origin{User: f[0], ID: id, Version: ver, NetType: f[3], AddrType: f[4], Addr: f[5]}, nil
}

func parseConn(v string) (*Conn, *Error) {
	f := strings.Fields(v)
	if len(f) != 3 {
		return nil, &Error{Code: ErrConn, Msg: "c= needs three fields"}
	}
	if f[0] != "IN" || (f[1] != "IP4" && f[1] != "IP6") {
		return nil, &Error{Code: ErrConn, Msg: "c= network or address type"}
	}
	addr, suffix := f[2], ""
	if i := strings.IndexByte(addr, '/'); i >= 0 {
		addr, suffix = addr[:i], addr[i:]
	}
	if ip, err := netip.ParseAddr(addr); err == nil {
		if (f[1] == "IP4") != ip.Is4() {
			return nil, &Error{Code: ErrConn, Msg: "address " + addr + " does not fit " + f[1]}
		}
	} else if f[1] == "IP6" || !validHost(addr) { // a host name is allowed for IP4 only
		return nil, &Error{Code: ErrConn, Msg: "bad address"}
	}
	return &Conn{NetType: f[0], AddrType: f[1], Addr: addr, Suffix: suffix}, nil
}

func validHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.':
		default:
			return false
		}
	}
	return true
}

func parseMedia(v string, lim Limits) (Media, *Error) {
	f := strings.Fields(v)
	if len(f) < 4 {
		return Media{}, &Error{Code: ErrMedia, Msg: "m= needs media, port, protocol and a format"}
	}
	m := Media{Type: f[0], Proto: f[2], Formats: append([]string(nil), f[3:]...)}
	portS := f[1]
	if i := strings.IndexByte(portS, '/'); i >= 0 {
		cnt, ok := atoiPos(portS[i+1:])
		if !ok {
			return Media{}, &Error{Code: ErrMedia, Msg: "port count"}
		}
		m.PortCount, portS = cnt, portS[:i]
	}
	if !digits(portS) || len(portS) > 5 {
		return Media{}, &Error{Code: ErrMedia, Msg: "port"}
	}
	port, _ := strconv.Atoi(portS)
	if port > 65535 {
		return Media{}, &Error{Code: ErrMedia, Msg: "port over 65535"}
	}
	m.Port = port
	if len(m.Formats) > lim.MaxFormats {
		return Media{}, &Error{Code: ErrLimit, Msg: "more formats than " + strconv.Itoa(lim.MaxFormats)}
	}
	if strings.HasPrefix(m.Proto, "RTP/") {
		for _, fm := range m.Formats {
			if _, ok := atoiPT(fm); !ok {
				return Media{}, &Error{Code: ErrMedia, Msg: "RTP format " + fm + " is not a payload type"}
			}
		}
	}
	return m, nil
}

func parseAttr(v string) (Attr, *Error) {
	name, val, has := strings.Cut(v, ":")
	a := Attr{Name: name, Value: val, HasValue: has}
	if name == "" {
		return Attr{}, &Error{Code: ErrSyntax, Msg: "empty attribute name"}
	}
	switch name {
	case "rtpmap":
		if _, _, _, _, ok := splitRtpmap(val); !ok {
			return Attr{}, &Error{Code: ErrAttr, Msg: "rtpmap " + val}
		}
	case "ptime", "maxptime":
		if n, ok := atoiPos(val); !ok || n <= 0 {
			return Attr{}, &Error{Code: ErrAttr, Msg: name + " must be a positive number"}
		}
	}
	return a, nil
}
