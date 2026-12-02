package resolve

import (
	"encoding/binary"
	"strings"
)

// encode writes a response for tests: no compression unless a record name is
// "@ptr", which is written as a pointer to the question name.
func encode(m *Message) []byte {
	b := make([]byte, headerLen)
	binary.BigEndian.PutUint16(b, m.ID)
	f := uint16(0x8000 | 0x0100 | 0x0080)
	if m.Truncated {
		f |= 0x0200
	}
	f |= uint16(m.RCode)
	binary.BigEndian.PutUint16(b[2:], f)
	binary.BigEndian.PutUint16(b[4:], 1)
	binary.BigEndian.PutUint16(b[6:], uint16(len(m.Answers)))
	binary.BigEndian.PutUint16(b[8:], uint16(len(m.Authority)))
	binary.BigEndian.PutUint16(b[10:], uint16(len(m.Additional)))
	b, _ = appendName(b, m.Question.Name)
	b = binary.BigEndian.AppendUint16(b, uint16(m.Question.Type))
	b = binary.BigEndian.AppendUint16(b, classIN)
	for _, sec := range [][]RR{m.Answers, m.Authority, m.Additional} {
		for _, rr := range sec {
			b = appendRR(b, rr)
		}
	}
	return b
}

func name(b []byte, n string) []byte {
	if n == "@ptr" {
		return append(b, 0xc0, headerLen)
	}
	out, _ := appendName(b, n)
	return out
}

func appendRR(b []byte, rr RR) []byte {
	b = name(b, rr.Name)
	b = binary.BigEndian.AppendUint16(b, uint16(rr.Type))
	b = binary.BigEndian.AppendUint16(b, classIN)
	b = binary.BigEndian.AppendUint32(b, rr.TTL)
	var rd []byte
	switch rr.Type {
	case TypeA:
		a := rr.Addr.As4()
		rd = a[:]
	case TypeAAAA:
		a := rr.Addr.As16()
		rd = a[:]
	case TypeCNAME:
		rd = name(nil, rr.Target)
	case TypeSRV:
		rd = binary.BigEndian.AppendUint16(rd, rr.Priority)
		rd = binary.BigEndian.AppendUint16(rd, rr.Weight)
		rd = binary.BigEndian.AppendUint16(rd, rr.Port)
		rd = name(rd, rr.Target)
	case TypeNAPTR:
		rd = binary.BigEndian.AppendUint16(rd, rr.Order)
		rd = binary.BigEndian.AppendUint16(rd, rr.Preference)
		for _, s := range []string{rr.Flags, rr.Service, rr.Regexp} {
			rd = append(rd, byte(len(s)))
			rd = append(rd, s...)
		}
		rd = name(rd, rr.Target)
	case TypeSOA:
		rd = name(rd, "ns."+strings.TrimPrefix(rr.Name, "."))
		rd = name(rd, "admin."+rr.Name)
		for i := 0; i < 4; i++ {
			rd = binary.BigEndian.AppendUint32(rd, 1)
		}
		rd = binary.BigEndian.AppendUint32(rd, rr.Minimum)
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(rd)))
	return append(b, rd...)
}
