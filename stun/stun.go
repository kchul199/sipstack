// Package stun reads and writes STUN messages (RFC 8489) for ICE-lite
// connectivity checks (RFC 8445, M5 F9): the header, attributes,
// XOR-MAPPED-ADDRESS, short-term MESSAGE-INTEGRITY and FINGERPRINT. It is
// what a lite agent needs to answer Binding requests; it sends none of its
// own.
package stun

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 8489 §14.5: MESSAGE-INTEGRITY is HMAC-SHA1
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/netip"
)

// Message classes and the Binding method (RFC 8489 §5, §18.2).
const (
	BindingRequest  = 0x0001
	BindingSuccess  = 0x0101
	BindingError    = 0x0111
	BindingIndicate = 0x0011

	MagicCookie = 0x2112A442
	headerLen   = 20
	fingerXOR   = 0x5354554E
)

// Attribute types (RFC 8489 §18.3, RFC 8445 §16.1).
const (
	AttrMappedAddress    = 0x0001
	AttrUsername         = 0x0006
	AttrMessageIntegrity = 0x0008
	AttrErrorCode        = 0x0009
	AttrUnknownAttrs     = 0x000A
	AttrXORMapped        = 0x0020
	AttrPriority         = 0x0024
	AttrUseCandidate     = 0x0025
	AttrSoftware         = 0x8022
	AttrFingerprint      = 0x8028
	AttrICEControlled    = 0x8029
	AttrICEControlling   = 0x802A
)

// Errors.
var (
	ErrNotSTUN    = errors.New("stun: not a STUN message")
	ErrBadLength  = errors.New("stun: length does not match")
	ErrFinger     = errors.New("stun: FINGERPRINT does not match")
	ErrIntegrity  = errors.New("stun: MESSAGE-INTEGRITY does not match")
	ErrNoIntegrty = errors.New("stun: no MESSAGE-INTEGRITY")
)

// Attr is one attribute as it was on the wire.
type Attr struct {
	Type  uint16
	Value []byte
	off   int // offset of the attribute's header in the message
}

// Message is a parsed STUN message.
type Message struct {
	Type  uint16
	TxID  [12]byte
	Attrs []Attr
	raw   []byte
}

// IsSTUN reports whether b looks like STUN by its first byte and cookie
// (RFC 7983 §7: 0..3; ICE-016).
func IsSTUN(b []byte) bool {
	return len(b) >= headerLen && b[0] < 4 && binary.BigEndian.Uint32(b[4:8]) == MagicCookie
}

// Parse reads a message. The length field must match what follows and be
// a multiple of 4; attributes must fit (ICE-001).
func Parse(b []byte) (*Message, error) {
	if !IsSTUN(b) || b[0]&0xc0 != 0 {
		return nil, ErrNotSTUN
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if n%4 != 0 || headerLen+n != len(b) {
		return nil, ErrBadLength
	}
	m := &Message{Type: binary.BigEndian.Uint16(b[0:2]), raw: b}
	copy(m.TxID[:], b[8:20])
	for off := headerLen; off < len(b); {
		if off+4 > len(b) {
			return nil, ErrBadLength
		}
		t, l := binary.BigEndian.Uint16(b[off:]), int(binary.BigEndian.Uint16(b[off+2:]))
		end := off + 4 + l
		if end > len(b) {
			return nil, ErrBadLength
		}
		m.Attrs = append(m.Attrs, Attr{Type: t, Value: b[off+4 : end], off: off})
		off = end + (4-l%4)%4
		if off > len(b) {
			return nil, ErrBadLength
		}
	}
	return m, nil
}

// Get returns the first attribute of type t.
func (m *Message) Get(t uint16) ([]byte, bool) {
	for _, a := range m.Attrs {
		if a.Type == t {
			return a.Value, true
		}
	}
	return nil, false
}

// Has reports whether the message carries attribute t.
func (m *Message) Has(t uint16) bool { _, ok := m.Get(t); return ok }

// Unknown lists comprehension-required attributes (0x0000..0x7FFF) that
// are not in known (ICE-005).
func (m *Message) Unknown(known ...uint16) []uint16 {
	var out []uint16
next:
	for _, a := range m.Attrs {
		if a.Type >= 0x8000 {
			continue
		}
		for _, k := range known {
			if a.Type == k {
				continue next
			}
		}
		out = append(out, a.Type)
	}
	return out
}

// CheckFingerprint verifies FINGERPRINT when present; it must be the last
// attribute (ICE-004). ok is false when there is none.
func (m *Message) CheckFingerprint() (ok bool, err error) {
	n := len(m.Attrs)
	for i, a := range m.Attrs {
		if a.Type != AttrFingerprint {
			continue
		}
		if i != n-1 || len(a.Value) != 4 {
			return true, ErrFinger
		}
		if binary.BigEndian.Uint32(a.Value) != fingerprint(m.raw[:a.off], a.off+8) {
			return true, ErrFinger
		}
		return true, nil
	}
	return false, nil
}

// CheckIntegrity verifies MESSAGE-INTEGRITY with a short-term key (the
// ICE password; ICE-003). Only FINGERPRINT may follow it.
func (m *Message) CheckIntegrity(key []byte) error {
	for i, a := range m.Attrs {
		if a.Type != AttrMessageIntegrity {
			continue
		}
		if len(a.Value) != 20 {
			return ErrIntegrity
		}
		for _, b := range m.Attrs[i+1:] {
			if b.Type != AttrFingerprint {
				return ErrIntegrity
			}
		}
		if !hmac.Equal(a.Value, integrity(m.raw[:a.off], a.off+24, key)) {
			return ErrIntegrity
		}
		return nil
	}
	return ErrNoIntegrty
}

// fingerprint is CRC-32 of msg with its length field set to total-20.
func fingerprint(msg []byte, total int) uint32 {
	h := crc32.NewIEEE()
	var hd [4]byte
	copy(hd[:], msg[:4])
	binary.BigEndian.PutUint16(hd[2:], uint16(total-headerLen))
	_, _ = h.Write(hd[:])
	_, _ = h.Write(msg[4:])
	return h.Sum32() ^ fingerXOR
}

// integrity is HMAC-SHA1 of msg with its length field set to total-20.
func integrity(msg []byte, total int, key []byte) []byte {
	h := hmac.New(sha1.New, key)
	var hd [4]byte
	copy(hd[:], msg[:4])
	binary.BigEndian.PutUint16(hd[2:], uint16(total-headerLen))
	_, _ = h.Write(hd[:])
	_, _ = h.Write(msg[4:])
	return h.Sum(nil)
}

// Builder writes a message.
type Builder struct{ b []byte }

// New starts a message of type t with transaction ID tx.
func New(t uint16, tx [12]byte) *Builder {
	b := make([]byte, headerLen, 128)
	binary.BigEndian.PutUint16(b[0:], t)
	binary.BigEndian.PutUint32(b[4:], MagicCookie)
	copy(b[8:], tx[:])
	return &Builder{b: b}
}

// Add appends an attribute, padded to 4 bytes.
func (w *Builder) Add(t uint16, v []byte) *Builder {
	w.b = binary.BigEndian.AppendUint16(w.b, t)
	w.b = binary.BigEndian.AppendUint16(w.b, uint16(len(v)))
	w.b = append(w.b, v...)
	for len(w.b)%4 != 0 {
		w.b = append(w.b, 0)
	}
	w.setLen()
	return w
}

// XORMapped appends XOR-MAPPED-ADDRESS for a (ICE-002).
func (w *Builder) XORMapped(a netip.AddrPort) *Builder {
	tx := w.b[8:20]
	port := a.Port() ^ uint16(MagicCookie>>16)
	ip := a.Addr().Unmap()
	if ip.Is4() {
		v := []byte{0, 1, byte(port >> 8), byte(port)}
		b4 := ip.As4()
		x := binary.BigEndian.Uint32(b4[:]) ^ MagicCookie
		return w.Add(AttrXORMapped, binary.BigEndian.AppendUint32(v, x))
	}
	b16 := ip.As16()
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[:], MagicCookie)
	copy(mask[4:], tx)
	v := []byte{0, 2, byte(port >> 8), byte(port)}
	for i := range b16 {
		v = append(v, b16[i]^mask[i])
	}
	return w.Add(AttrXORMapped, v)
}

// ErrorCode appends ERROR-CODE.
func (w *Builder) ErrorCode(code int, reason string) *Builder {
	v := []byte{0, 0, byte(code / 100), byte(code % 100)}
	return w.Add(AttrErrorCode, append(v, reason...))
}

// Integrity appends MESSAGE-INTEGRITY with key.
func (w *Builder) Integrity(key []byte) *Builder {
	mac := integrity(w.b, len(w.b)+24, key)
	return w.Add(AttrMessageIntegrity, mac)
}

// Fingerprint appends FINGERPRINT; it must come last.
func (w *Builder) Fingerprint() *Builder {
	f := fingerprint(w.b, len(w.b)+8)
	return w.Add(AttrFingerprint, binary.BigEndian.AppendUint32(nil, f))
}

// Bytes is the message.
func (w *Builder) Bytes() []byte { return w.b }

func (w *Builder) setLen() { binary.BigEndian.PutUint16(w.b[2:], uint16(len(w.b)-headerLen)) }

// XORMappedAddr decodes an XOR-MAPPED-ADDRESS value of a message with tx.
func XORMappedAddr(v []byte, tx [12]byte) (netip.AddrPort, bool) {
	if len(v) < 8 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(v[2:]) ^ uint16(MagicCookie>>16)
	switch v[1] {
	case 1:
		x := binary.BigEndian.Uint32(v[4:8]) ^ MagicCookie
		var b4 [4]byte
		binary.BigEndian.PutUint32(b4[:], x)
		return netip.AddrPortFrom(netip.AddrFrom4(b4), port), true
	case 2:
		if len(v) < 20 {
			return netip.AddrPort{}, false
		}
		var mask, b16 [16]byte
		binary.BigEndian.PutUint32(mask[:], MagicCookie)
		copy(mask[4:], tx[:])
		for i := range b16 {
			b16[i] = v[4+i] ^ mask[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom16(b16), port), true
	}
	return netip.AddrPort{}, false
}
