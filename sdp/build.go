package sdp

import (
	"strconv"
	"strings"
)

// Bytes writes the session with CRLF line ends, ending with CRLF (SDP-002).
func (s *Session) Bytes() []byte {
	var b strings.Builder
	w := func(t byte, v string) { b.WriteByte(t); b.WriteByte('='); b.WriteString(v); b.WriteString("\r\n") }
	w('v', "0")
	o := s.Origin
	w('o', o.User+" "+strconv.FormatUint(o.ID, 10)+" "+strconv.FormatUint(o.Version, 10)+" "+o.NetType+" "+o.AddrType+" "+o.Addr)
	w('s', s.Name)
	for _, e := range s.Extra {
		w(e.Type, e.Value)
	}
	if s.Conn != nil {
		w('c', connString(s.Conn))
	}
	for _, v := range s.Bandwidth {
		w('b', v)
	}
	for _, v := range s.Times {
		w('t', v)
	}
	for _, e := range s.Repeat {
		w(e.Type, e.Value)
	}
	if s.Key != "" {
		w('k', s.Key)
	}
	writeAttrs(w, s.Attrs)
	for i := range s.Media {
		m := &s.Media[i]
		port := strconv.Itoa(m.Port)
		if m.PortCount > 0 {
			port += "/" + strconv.Itoa(m.PortCount)
		}
		w('m', m.Type+" "+port+" "+m.Proto+" "+strings.Join(m.Formats, " "))
		if m.Info != "" {
			w('i', m.Info)
		}
		if m.Conn != nil {
			w('c', connString(m.Conn))
		}
		for _, v := range m.Bandwidth {
			w('b', v)
		}
		if m.Key != "" {
			w('k', m.Key)
		}
		writeAttrs(w, m.Attrs)
	}
	return []byte(b.String())
}

func connString(c *Conn) string { return c.NetType + " " + c.AddrType + " " + c.Addr + c.Suffix }

func writeAttrs(w func(byte, string), as []Attr) {
	for _, a := range as {
		if a.HasValue {
			w('a', a.Name+":"+a.Value)
		} else {
			w('a', a.Name)
		}
	}
}
