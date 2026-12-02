// Package resolve finds where a SIP request goes (RFC 3263 §4): NAPTR, SRV
// and A/AAAA lookups with its own DNS codec and client, a TTL cache, and a
// worker pool so that no shard goroutine ever waits for DNS (RSV-001..024).
// It uses the standard library only.
package resolve

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

// Type is a DNS record type.
type Type uint16

// Record types used by RFC 3263.
const (
	TypeA     Type = 1
	TypeNS    Type = 2
	TypeCNAME Type = 5
	TypeSOA   Type = 6
	TypeAAAA  Type = 28
	TypeSRV   Type = 33
	TypeNAPTR Type = 35
)

// Response codes.
const (
	RCodeOK       = 0
	RCodeFormErr  = 1
	RCodeServFail = 2
	RCodeNXDomain = 3
	RCodeRefused  = 5
)

const (
	classIN      = 1
	maxName      = 255 // RFC 1035 §2.3.4
	maxLabel     = 63
	maxPointers  = 16 // compression pointers followed in one name
	maxRecords   = 128
	headerLen    = 12
	maxUDPLen    = 512
	maxTCPLen    = 65535
	maxCharStr   = 255
	maxCNAMEHops = 8 // RSV-024
)

// ErrFormat is returned for a message that is not valid DNS.
var ErrFormat = errors.New("resolve: malformed DNS message")

// Question is the question section entry.
type Question struct {
	Name  string // lower case, no trailing dot
	Type  Type
	Class uint16
}

// RR is one resource record. Only the fields of its type are set.
type RR struct {
	Name  string
	Type  Type
	Class uint16
	TTL   uint32

	Addr netip.Addr // A, AAAA

	Target string // CNAME, SRV target, NAPTR replacement ("" for the root ".")

	Priority, Weight, Port uint16 // SRV

	Order, Preference      uint16 // NAPTR
	Flags, Service, Regexp string // NAPTR

	Minimum uint32 // SOA minimum (negative caching, RFC 2308 §5)
}

// Message is a parsed DNS message.
type Message struct {
	ID                             uint16
	Response, Truncated            bool
	RCode                          int
	Question                       Question
	Answers, Authority, Additional []RR
}

// canonical lower-cases a name and drops the trailing dot.
func canonical(name string) string {
	return strings.TrimSuffix(strings.ToLower(name), ".")
}

// BuildQuery writes a standard query with RD set for name and t (RSV-013).
func BuildQuery(id uint16, name string, t Type) ([]byte, error) {
	b := make([]byte, headerLen, headerLen+len(name)+6)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)
	b, err := appendName(b, name)
	if err != nil {
		return nil, err
	}
	b = binary.BigEndian.AppendUint16(b, uint16(t))
	b = binary.BigEndian.AppendUint16(b, classIN)
	return b, nil
}

func appendName(b []byte, name string) ([]byte, error) {
	name = canonical(name)
	if len(name) > maxName-2 {
		return nil, ErrFormat
	}
	if name != "" {
		for _, l := range strings.Split(name, ".") {
			if l == "" || len(l) > maxLabel {
				return nil, ErrFormat
			}
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
	}
	return append(b, 0), nil
}

// Parse reads a DNS message. Every length and pointer is checked; a message
// that does not hold together is ErrFormat (RSV-013).
func Parse(b []byte) (*Message, error) {
	if len(b) < headerLen || len(b) > maxTCPLen {
		return nil, ErrFormat
	}
	m := &Message{ID: binary.BigEndian.Uint16(b)}
	flags := binary.BigEndian.Uint16(b[2:])
	m.Response = flags&0x8000 != 0
	m.Truncated = flags&0x0200 != 0
	m.RCode = int(flags & 0x000f)
	qd := int(binary.BigEndian.Uint16(b[4:]))
	an := int(binary.BigEndian.Uint16(b[6:]))
	ns := int(binary.BigEndian.Uint16(b[8:]))
	ar := int(binary.BigEndian.Uint16(b[10:]))
	if qd > 1 || an+ns+ar > maxRecords {
		return nil, ErrFormat
	}
	off := headerLen
	if qd == 1 {
		name, n, err := readName(b, off)
		if err != nil || n+4 > len(b) {
			return nil, ErrFormat
		}
		m.Question = Question{Name: name, Type: Type(binary.BigEndian.Uint16(b[n:])), Class: binary.BigEndian.Uint16(b[n+2:])}
		off = n + 4
	}
	var err error
	for _, sec := range []struct {
		n   int
		out *[]RR
	}{{an, &m.Answers}, {ns, &m.Authority}, {ar, &m.Additional}} {
		for i := 0; i < sec.n; i++ {
			var rr RR
			if rr, off, err = readRR(b, off); err != nil {
				return nil, err
			}
			*sec.out = append(*sec.out, rr)
		}
	}
	return m, nil
}

// readName reads a possibly compressed name at off and returns it with the
// offset after it in the original (uncompressed) position.
func readName(b []byte, off int) (string, int, error) {
	var sb strings.Builder
	end, hops, pos := -1, 0, off
	for {
		if pos >= len(b) {
			return "", 0, ErrFormat
		}
		l := int(b[pos])
		switch {
		case l == 0:
			if end < 0 {
				end = pos + 1
			}
			return canonical(sb.String()), end, nil
		case l&0xc0 == 0xc0:
			if pos+1 >= len(b) || hops >= maxPointers {
				return "", 0, ErrFormat
			}
			ptr := int(binary.BigEndian.Uint16(b[pos:]) & 0x3fff)
			if ptr >= pos { // pointers go backwards only: no loops
				return "", 0, ErrFormat
			}
			if end < 0 {
				end = pos + 2
			}
			hops++
			pos = ptr
		case l&0xc0 != 0:
			return "", 0, ErrFormat
		default:
			if pos+1+l > len(b) {
				return "", 0, ErrFormat
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			sb.Write(b[pos+1 : pos+1+l])
			if sb.Len() > maxName {
				return "", 0, ErrFormat
			}
			pos += 1 + l
		}
	}
}

func readRR(b []byte, off int) (RR, int, error) {
	var rr RR
	name, n, err := readName(b, off)
	if err != nil || n+10 > len(b) {
		return rr, 0, ErrFormat
	}
	rr.Name = name
	rr.Type = Type(binary.BigEndian.Uint16(b[n:]))
	rr.Class = binary.BigEndian.Uint16(b[n+2:])
	rr.TTL = binary.BigEndian.Uint32(b[n+4:])
	rdl := int(binary.BigEndian.Uint16(b[n+8:]))
	start := n + 10
	end := start + rdl
	if end > len(b) {
		return rr, 0, ErrFormat
	}
	rd := b[start:end]
	switch rr.Type {
	case TypeA:
		if rdl != 4 {
			return rr, 0, ErrFormat
		}
		rr.Addr = netip.AddrFrom4([4]byte(rd))
	case TypeAAAA:
		if rdl != 16 {
			return rr, 0, ErrFormat
		}
		rr.Addr = netip.AddrFrom16([16]byte(rd))
	case TypeCNAME:
		if rr.Target, err = nameIn(b, start, end); err != nil {
			return rr, 0, err
		}
	case TypeSRV:
		if rdl < 7 {
			return rr, 0, ErrFormat
		}
		rr.Priority = binary.BigEndian.Uint16(rd)
		rr.Weight = binary.BigEndian.Uint16(rd[2:])
		rr.Port = binary.BigEndian.Uint16(rd[4:])
		if rr.Target, err = nameIn(b, start+6, end); err != nil {
			return rr, 0, err
		}
	case TypeNAPTR:
		if rdl < 7 {
			return rr, 0, ErrFormat
		}
		rr.Order = binary.BigEndian.Uint16(rd)
		rr.Preference = binary.BigEndian.Uint16(rd[2:])
		p := start + 4
		for _, dst := range []*string{&rr.Flags, &rr.Service, &rr.Regexp} {
			if p >= end || p+1+int(b[p]) > end {
				return rr, 0, ErrFormat
			}
			*dst = strings.ToLower(string(b[p+1 : p+1+int(b[p])]))
			p += 1 + int(b[p])
		}
		if rr.Target, err = nameIn(b, p, end); err != nil {
			return rr, 0, err
		}
	case TypeSOA:
		_, p, err := readName(b, start)
		if err != nil || p > end {
			return rr, 0, ErrFormat
		}
		if _, p, err = readName(b, p); err != nil || p+20 != end {
			return rr, 0, ErrFormat
		}
		rr.Minimum = binary.BigEndian.Uint32(b[p+16:])
	}
	return rr, end, nil
}

// nameIn reads a name that must end inside [start, end).
func nameIn(b []byte, start, end int) (string, error) {
	name, n, err := readName(b, start)
	if err != nil || n > end {
		return "", ErrFormat
	}
	return name, nil
}
