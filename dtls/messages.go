package dtls

import (
	"encoding/binary"
	"errors"
)

// Handshake message types (RFC 5246 §7.4, RFC 6347 §4.3.2).
const (
	hsHelloRequest       = 0
	hsClientHello        = 1
	hsServerHello        = 2
	hsHelloVerifyRequest = 3
	hsCertificate        = 11
	hsServerKeyExchange  = 12
	hsCertificateRequest = 13
	hsServerHelloDone    = 14
	hsCertificateVerify  = 15
	hsClientKeyExchange  = 16
	hsFinished           = 20
)

const hsHdr = 12 // type, length, message_seq, fragment_offset, fragment_length

// Values on the wire.
const (
	suiteECDHEECDSAAES128GCM = 0xc02b
	scsvRenegotiation        = 0x00ff // RFC 5746 §3.3
	groupX25519              = 29
	groupP256                = 23
	sigECDSAP256SHA256       = 0x0403
	certTypeECDSASign        = 64
	curveNamed               = 3

	extRenegotiationInfo = 0xff01
	extSupportedGroups   = 10
	extPointFormats      = 11
	extSignatureAlgs     = 13
	extUseSRTP           = 14
	extEMS               = 23
)

var errDecode = errors.New("dtls: decode error")

// rd reads a message body; any short read sets bad.
type rd struct {
	b   []byte
	bad bool
}

func (r *rd) take(n int) []byte {
	if r.bad || n < 0 || len(r.b) < n {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *rd) u8() byte {
	if v := r.take(1); v != nil {
		return v[0]
	}
	return 0
}

func (r *rd) u16() uint16 {
	if v := r.take(2); v != nil {
		return binary.BigEndian.Uint16(v)
	}
	return 0
}

func (r *rd) u24() int {
	if v := r.take(3); v != nil {
		return int(v[0])<<16 | int(v[1])<<8 | int(v[2])
	}
	return 0
}

func (r *rd) vec8() []byte  { return r.take(int(r.u8())) }
func (r *rd) vec16() []byte { return r.take(int(r.u16())) }
func (r *rd) vec24() []byte { return r.take(r.u24()) }

func (r *rd) u16s(b []byte) []uint16 {
	if len(b)%2 != 0 {
		r.bad = true
		return nil
	}
	out := make([]uint16, 0, len(b)/2)
	for i := 0; i < len(b); i += 2 {
		out = append(out, binary.BigEndian.Uint16(b[i:]))
	}
	return out
}

func put16(b []byte, v uint16) []byte { return append(b, byte(v>>8), byte(v)) }
func put24(b []byte, v int) []byte    { return append(b, byte(v>>16), byte(v>>8), byte(v)) }

// with8, with16, with24 append a length-prefixed vector built by fn.
func with8(b []byte, fn func([]byte) []byte) []byte {
	i := len(b)
	b = fn(append(b, 0))
	b[i] = byte(len(b) - i - 1)
	return b
}

func with16(b []byte, fn func([]byte) []byte) []byte {
	i := len(b)
	b = fn(append(b, 0, 0))
	binary.BigEndian.PutUint16(b[i:], uint16(len(b)-i-2))
	return b
}

func with24(b []byte, fn func([]byte) []byte) []byte {
	i := len(b)
	b = fn(append(b, 0, 0, 0))
	n := len(b) - i - 3
	b[i], b[i+1], b[i+2] = byte(n>>16), byte(n>>8), byte(n)
	return b
}

// exts are the hello extensions we read (DTL-005, DTL-013).
type exts struct {
	groups       []uint16
	sigAlgs      []uint16
	srtp         []uint16
	srtpMKI      []byte
	ems          bool
	reneg        bool
	renegData    []byte
	pointFormats []byte
	hasPoints    bool
}

func parseExts(b []byte) (exts, error) {
	var e exts
	if len(b) == 0 {
		return e, nil
	}
	r := rd{b: b}
	list := rd{b: r.vec16()}
	if r.bad || len(r.b) != 0 {
		return e, errDecode
	}
	seen := map[uint16]bool{}
	for len(list.b) > 0 && !list.bad {
		typ := list.u16()
		body := rd{b: list.vec16()}
		if list.bad || seen[typ] { // a repeated extension is illegal (RFC 5246 §7.4.1.4)
			return e, errDecode
		}
		seen[typ] = true
		e.read(typ, &body)
		if body.bad {
			return e, errDecode
		}
	}
	if list.bad {
		return e, errDecode
	}
	return e, nil
}

func (e *exts) read(typ uint16, body *rd) {
	switch typ {
	case extSupportedGroups:
		e.groups = body.u16s(body.vec16())
	case extSignatureAlgs:
		e.sigAlgs = body.u16s(body.vec16())
	case extUseSRTP:
		e.srtp = body.u16s(body.vec16())
		e.srtpMKI = body.vec8()
	case extEMS:
		e.ems = true
	case extRenegotiationInfo:
		e.reneg = true
		e.renegData = body.vec8()
	case extPointFormats:
		e.pointFormats, e.hasPoints = body.vec8(), true
	default:
		return // unknown: ignored (RFC 5246 §7.4.1.4)
	}
	if len(body.b) != 0 {
		body.bad = true
	}
}

type clientHello struct {
	random    [32]byte
	sessionID []byte
	cookie    []byte
	suites    []uint16
	comps     []byte
	ext       exts
}

func parseClientHello(b []byte) (*clientHello, error) {
	r := rd{b: b}
	if v := r.u16(); !r.bad && (v>>8 != 0xfe || v > verDTLS12) { // DTLS 1.2 (fefd) or newer, which is smaller on the wire
		return nil, errVersion
	}
	m := &clientHello{}
	copy(m.random[:], r.take(32))
	m.sessionID = r.vec8()
	m.cookie = r.vec8()
	m.suites = r.u16s(r.vec16())
	m.comps = r.vec8()
	if r.bad || len(m.sessionID) > 32 {
		return nil, errDecode
	}
	var err error
	if m.ext, err = parseExts(r.b); err != nil {
		return nil, err
	}
	return m, nil
}

var errVersion = errors.New("dtls: protocol version")

func (m *clientHello) marshal(ourExt []byte) []byte {
	b := put16(nil, verDTLS12)
	b = append(b, m.random[:]...)
	b = append(b, 0) // no session ID: no resumption (DTL-013)
	b = with8(b, func(b []byte) []byte { return append(b, m.cookie...) })
	b = with16(b, func(b []byte) []byte {
		return put16(b, suiteECDHEECDSAAES128GCM) // the empty renegotiation_info extension says it; not the SCSV too (RFC 5746 §3.3)
	})
	b = append(b, 1, 0) // null compression only
	return with16(b, func(b []byte) []byte { return append(b, ourExt...) })
}

type serverHello struct {
	random [32]byte
	suite  uint16
	comp   byte
	ext    exts
}

func parseServerHello(b []byte) (*serverHello, error) {
	r := rd{b: b}
	if v := r.u16(); !r.bad && v != verDTLS12 {
		return nil, errVersion
	}
	m := &serverHello{}
	copy(m.random[:], r.take(32))
	r.vec8() // session ID: we never resume
	m.suite = r.u16()
	m.comp = r.u8()
	if r.bad {
		return nil, errDecode
	}
	var err error
	if m.ext, err = parseExts(r.b); err != nil {
		return nil, err
	}
	return m, nil
}

// appendExt appends one extension.
func appendExt(b []byte, typ uint16, fn func([]byte) []byte) []byte {
	return with16(put16(b, typ), fn)
}

func srtpExt(b []byte, profiles []uint16) []byte {
	return appendExt(b, extUseSRTP, func(b []byte) []byte {
		b = with16(b, func(b []byte) []byte {
			for _, p := range profiles {
				b = put16(b, p)
			}
			return b
		})
		return append(b, 0) // empty MKI (DTL-005)
	})
}

// clientExts are our ClientHello extensions (DTL-004, DTL-005, DTL-013).
func clientExts(profiles []uint16) []byte {
	var b []byte
	b = appendExt(b, extSupportedGroups, func(b []byte) []byte {
		return with16(b, func(b []byte) []byte { return put16(put16(b, groupX25519), groupP256) })
	})
	b = appendExt(b, extPointFormats, func(b []byte) []byte { return append(b, 1, 0) })
	b = appendExt(b, extSignatureAlgs, func(b []byte) []byte {
		return with16(b, func(b []byte) []byte { return put16(b, sigECDSAP256SHA256) })
	})
	b = srtpExt(b, profiles)
	b = appendExt(b, extEMS, func(b []byte) []byte { return b })
	return appendExt(b, extRenegotiationInfo, func(b []byte) []byte { return append(b, 0) })
}

// helloAnswer is what our ServerHello answers: extensions are sent only
// when the client sent them (RFC 5246 §7.4.1.4, RFC 5746 §3.6).
type helloAnswer struct {
	ems, reneg, points bool
}

func marshalServerHello(random []byte, profile uint16, a helloAnswer) []byte {
	b := put16(nil, verDTLS12)
	b = append(b, random...)
	b = append(b, 0) // no session ID
	b = put16(b, suiteECDHEECDSAAES128GCM)
	b = append(b, 0)
	return with16(b, func(b []byte) []byte {
		if a.reneg {
			b = appendExt(b, extRenegotiationInfo, func(b []byte) []byte { return append(b, 0) })
		}
		if a.points {
			b = appendExt(b, extPointFormats, func(b []byte) []byte { return append(b, 1, 0) })
		}
		b = srtpExt(b, []uint16{profile})
		if a.ems {
			b = appendExt(b, extEMS, func(b []byte) []byte { return b })
		}
		return b
	})
}

func marshalHelloVerify(cookie []byte) []byte {
	b := put16(nil, 0xfeff) // DTLS 1.0 whatever is negotiated (RFC 6347 §4.2.1 SHOULD)
	return with8(b, func(b []byte) []byte { return append(b, cookie...) })
}

func marshalCertificate(der []byte) []byte {
	return with24(nil, func(b []byte) []byte {
		return with24(b, func(b []byte) []byte { return append(b, der...) })
	})
}

// parseCertificate returns the leaf certificate (the first).
func parseCertificate(b []byte) ([]byte, error) {
	r := rd{b: b}
	list := rd{b: r.vec24()}
	leaf := list.vec24()
	if r.bad || list.bad || len(r.b) != 0 || len(leaf) == 0 {
		return nil, errDecode
	}
	return leaf, nil
}

// ecParams is ServerKeyExchange's ServerECDHParams.
func ecParams(group uint16, pub []byte) []byte {
	b := put16([]byte{curveNamed}, group)
	return with8(b, func(b []byte) []byte { return append(b, pub...) })
}

type serverKeyExchange struct {
	params []byte // curve_type through the public key, as signed
	group  uint16
	pub    []byte
	alg    uint16
	sig    []byte
}

func parseServerKeyExchange(b []byte) (*serverKeyExchange, error) {
	r := rd{b: b}
	m := &serverKeyExchange{}
	if r.u8() != curveNamed {
		return nil, errDecode
	}
	m.group = r.u16()
	m.pub = r.vec8()
	if r.bad {
		return nil, errDecode
	}
	m.params = b[:len(b)-len(r.b)]
	m.alg = r.u16()
	m.sig = r.vec16()
	if r.bad || len(r.b) != 0 {
		return nil, errDecode
	}
	return m, nil
}

func marshalSigned(prefix []byte, sig []byte) []byte {
	b := put16(append([]byte(nil), prefix...), sigECDSAP256SHA256)
	return with16(b, func(b []byte) []byte { return append(b, sig...) })
}

// parseSigned reads a DigitallySigned (CertificateVerify).
func parseSigned(b []byte) (uint16, []byte, error) {
	r := rd{b: b}
	alg := r.u16()
	sig := r.vec16()
	if r.bad || len(r.b) != 0 {
		return 0, nil, errDecode
	}
	return alg, sig, nil
}

func marshalCertificateRequest() []byte {
	b := with8(nil, func(b []byte) []byte { return append(b, certTypeECDSASign) })
	b = with16(b, func(b []byte) []byte { return put16(b, sigECDSAP256SHA256) })
	return put16(b, 0) // no certificate authorities: self-signed, checked by fingerprint
}

func parseCertificateRequest(b []byte) error {
	r := rd{b: b}
	types := r.vec8()
	algs := r.u16s(r.vec16())
	r.vec16()
	if r.bad || len(r.b) != 0 {
		return errDecode
	}
	if !hasByte(types, certTypeECDSASign) || !has16(algs, sigECDSAP256SHA256) {
		return errNoCommon
	}
	return nil
}

func hasByte(l []byte, v byte) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func has16(l []uint16, v uint16) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

var errNoCommon = errors.New("dtls: no common parameters")
