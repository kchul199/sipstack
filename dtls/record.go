package dtls

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
)

// Record content types (RFC 5246 §6.2.1).
const (
	ctChangeCipherSpec = 20
	ctAlert            = 21
	ctHandshake        = 22
	ctAppData          = 23
)

const (
	recHdr      = 13     // type, version, epoch, sequence (48 bits), length (RFC 6347 §4.1)
	verDTLS12   = 0xfefd // DTLS 1.2 on the wire
	maxSeq      = 1<<48 - 1
	gcmExplicit = 8  // explicit nonce (RFC 5288 §3)
	gcmTag      = 16 // AES-GCM tag
	maxRecord   = 1<<14 + 2048
)

var errRecord = errors.New("dtls: bad record")

// record is one DTLS record; body is the fragment as it is on the wire.
type record struct {
	typ   byte
	epoch uint16
	seq   uint64
	body  []byte
}

// parseRecords splits a datagram into records (RFC 6347 §4.1.1: a datagram
// may carry several). A truncated or foreign trailing record ends the list
// with an error; the records before it are still returned.
func parseRecords(b []byte) ([]record, error) {
	var out []record
	for len(b) > 0 {
		if len(b) < recHdr {
			return out, errRecord
		}
		if b[1] != 0xfe { // DTLS 1.0 (feff) or 1.2 (fefd)
			return out, errRecord
		}
		n := int(binary.BigEndian.Uint16(b[11:13]))
		if n > maxRecord || len(b) < recHdr+n {
			return out, errRecord
		}
		seq := uint64(binary.BigEndian.Uint16(b[5:7]))<<32 | uint64(binary.BigEndian.Uint32(b[7:11]))
		out = append(out, record{typ: b[0], epoch: binary.BigEndian.Uint16(b[3:5]), seq: seq, body: b[recHdr : recHdr+n]})
		b = b[recHdr+n:]
	}
	return out, nil
}

func putHeader(dst []byte, typ byte, epoch uint16, seq uint64, n int) []byte {
	var h [recHdr]byte
	h[0] = typ
	binary.BigEndian.PutUint16(h[1:3], verDTLS12)
	binary.BigEndian.PutUint16(h[3:5], epoch)
	binary.BigEndian.PutUint16(h[5:7], uint16(seq>>32))
	binary.BigEndian.PutUint32(h[7:11], uint32(seq))
	binary.BigEndian.PutUint16(h[11:13], uint16(n))
	return append(dst, h[:]...)
}

// appendPlain appends an epoch-0 record.
func appendPlain(dst []byte, typ byte, seq uint64, body []byte) []byte {
	return append(putHeader(dst, typ, 0, seq, len(body)), body...)
}

// gcmState protects one direction of epoch 1 (RFC 5288, RFC 6347 §4.1.2.1).
type gcmState struct {
	aead cipher.AEAD
	salt [4]byte
}

func newGCM(key, salt []byte) (*gcmState, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	g := &gcmState{aead: a}
	copy(g.salt[:], salt)
	return g, nil
}

// aad is seq_num (epoch and sequence), type, version, length (RFC 5246
// §6.2.3.3 with the DTLS sequence number of RFC 6347 §4.1.2.1).
func aad(typ byte, epoch uint16, seq uint64, n int) [13]byte {
	var a [13]byte
	binary.BigEndian.PutUint64(a[0:8], uint64(epoch)<<48|seq)
	a[8] = typ
	binary.BigEndian.PutUint16(a[9:11], verDTLS12)
	binary.BigEndian.PutUint16(a[11:13], uint16(n))
	return a
}

// seal appends a protected record. The explicit nonce is epoch and
// sequence, unique per key.
func (g *gcmState) seal(dst []byte, typ byte, epoch uint16, seq uint64, plain []byte) []byte {
	dst = putHeader(dst, typ, epoch, seq, gcmExplicit+len(plain)+gcmTag)
	var nonce [12]byte
	copy(nonce[:4], g.salt[:])
	binary.BigEndian.PutUint64(nonce[4:], uint64(epoch)<<48|seq)
	dst = append(dst, nonce[4:]...)
	a := aad(typ, epoch, seq, len(plain))
	return g.aead.Seal(dst, nonce[:], plain, a[:])
}

// open authenticates and decrypts a record of this epoch.
func (g *gcmState) open(r record) ([]byte, error) {
	if len(r.body) < gcmExplicit+gcmTag {
		return nil, errRecord
	}
	var nonce [12]byte
	copy(nonce[:4], g.salt[:])
	copy(nonce[4:], r.body[:gcmExplicit])
	ct := r.body[gcmExplicit:]
	a := aad(r.typ, r.epoch, r.seq, len(ct)-gcmTag)
	return g.aead.Open(nil, nonce[:], ct, a[:])
}

// window is the anti-replay window of an epoch (RFC 6347 §4.1.2.6, 64
// records, DTL-021).
type window struct {
	top  uint64
	bits uint64
	seen bool
}

// ok reports whether seq is new and not older than the window.
func (w *window) ok(seq uint64) bool {
	if !w.seen || seq > w.top {
		return true
	}
	d := w.top - seq
	return d < 64 && w.bits&(1<<d) == 0
}

// mark records seq; call it only after the record authenticated.
func (w *window) mark(seq uint64) {
	switch {
	case !w.seen:
		w.top, w.bits, w.seen = seq, 1, true
	case seq > w.top:
		if d := seq - w.top; d < 64 {
			w.bits = w.bits<<d | 1
		} else {
			w.bits = 1
		}
		w.top = seq
	default:
		w.bits |= 1 << (w.top - seq)
	}
}

// Kind is what a packet on a media port is (RFC 7983 §7, DTL-007).
type Kind uint8

const (
	KindOther Kind = iota // drop and count
	KindSTUN
	KindDTLS
	KindRTP // RTP or RTCP
)

// Classify sorts a datagram on a media port by its first byte.
func Classify(b []byte) Kind {
	if len(b) == 0 {
		return KindOther
	}
	switch c := b[0]; {
	case c <= 3:
		return KindSTUN
	case c >= 20 && c <= 63:
		return KindDTLS
	case c >= 128 && c <= 191:
		return KindRTP
	}
	return KindOther
}
