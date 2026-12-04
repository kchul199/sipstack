// Package srtp protects and unprotects RTP and RTCP (RFC 3711) with the two
// SDES suites of RFC 4568: AES_CM_128_HMAC_SHA1_80 and _32. Standard library
// only, no allocation per packet (SRT-009).
//
// A Context is one direction of one master key: the sender's own key for
// Protect, the peer's key for Unprotect (RFC 4568 §6.1: each side's
// a=crypto carries the key it sends with). It tracks the rollover counter
// and replay window of every SSRC it sees, up to MaxStreams.
//
// A Context is not safe for concurrent use: the media session calls it from
// its receive goroutine (Unprotect) and its send goroutine (Protect) on two
// different Contexts.
package srtp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 3711 §4.2.1: HMAC-SHA1 is the SRTP authentication transform
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"strings"
)

// Suite is an SDES crypto suite (RFC 4568 §6.2).
type Suite uint8

const (
	// AESCM128HMACSHA180 is AES_CM_128_HMAC_SHA1_80: 80-bit SRTP tag.
	AESCM128HMACSHA180 Suite = iota + 1
	// AESCM128HMACSHA132 is AES_CM_128_HMAC_SHA1_32: 32-bit SRTP tag; SRTCP
	// still uses 80 bits (RFC 4568 §6.2.2).
	AESCM128HMACSHA132
)

// Sizes of the master key and salt (RFC 3711 §8.2, RFC 4568 §6.2).
const (
	KeyLen    = 16
	SaltLen   = 14
	MasterLen = KeyLen + SaltLen
	authLen   = 20 // HMAC-SHA1 key (n_a = 160)
	rtcpTag   = 10
)

// ParseSuite reads a suite name as it appears in a=crypto.
func ParseSuite(s string) (Suite, bool) {
	switch strings.ToUpper(s) {
	case "AES_CM_128_HMAC_SHA1_80":
		return AESCM128HMACSHA180, true
	case "AES_CM_128_HMAC_SHA1_32":
		return AESCM128HMACSHA132, true
	}
	return 0, false
}

func (s Suite) String() string {
	switch s {
	case AESCM128HMACSHA180:
		return "AES_CM_128_HMAC_SHA1_80"
	case AESCM128HMACSHA132:
		return "AES_CM_128_HMAC_SHA1_32"
	}
	return "unknown"
}

// TagLen is the SRTP authentication tag length in bytes.
func (s Suite) TagLen() int {
	if s == AESCM128HMACSHA132 {
		return 4
	}
	return 10
}

// Errors of Unprotect. Every one leaves the context unchanged (SRT-006).
var (
	ErrShort       = errors.New("srtp: packet too short")
	ErrAuth        = errors.New("srtp: authentication failed")
	ErrReplay      = errors.New("srtp: replayed or too old")
	ErrKeyLimit    = errors.New("srtp: master key used up")
	ErrTooManySSRC = errors.New("srtp: too many SSRCs")
	errMaster      = errors.New("srtp: master key and salt must be 30 bytes")
	errSuite       = errors.New("srtp: unknown suite")
)

// Limits of one master key (RFC 3711 §9.2) and of the state kept.
const (
	MaxRTP     = uint64(1) << 48
	MaxRTCP    = uint64(1) << 31
	MaxStreams = 16
	window     = 128 // replay window (RFC 3711 §3.3.2 asks for at least 64)
)

// keys are the session keys of one of RTP and RTCP.
type keys struct {
	block cipher.Block
	salt  [SaltLen]byte
	mac   hash.Hash
}

// Context is the crypto context of one direction under one master key.
type Context struct {
	suite Suite
	rtp   keys
	rtcp  keys

	streams map[uint32]*stream

	// RTP and RTCP packets protected or accepted under this key, against
	// the limits of RFC 3711 §9.2 (SRT-008).
	usedRTP, usedRTCP uint64
	// LimitRTP and LimitRTCP are the key's limits; default MaxRTP and
	// MaxRTCP (smaller in tests).
	LimitRTP, LimitRTCP uint64
	// WarnAt is the share of a limit at which OnWarn runs once (default
	// 0.9): signalling should then re-key.
	WarnAt float64
	OnWarn func()
	warned bool

	// scratch, so a packet costs no allocation
	iv, ks [aes.BlockSize]byte
	sum    [sha1.Size]byte
	roc    [4]byte
}

// stream is the state of one SSRC.
type stream struct {
	// RTP: rollover counter, highest sequence number, replay window
	roc     uint32
	sl      uint16
	init    bool
	top     uint64 // highest accepted index (ROC<<16 | SEQ)
	seen    [window / 64]uint64
	rtcpTop uint32 // highest accepted SRTCP index
	rtcpWin [window / 64]uint64
	rtcpOK  bool
	// sender side SRTCP index
	rtcpNext uint32
}

// New makes the context of master (key || salt, 30 bytes) for suite.
func New(suite Suite, master []byte) (*Context, error) {
	if suite != AESCM128HMACSHA180 && suite != AESCM128HMACSHA132 {
		return nil, errSuite
	}
	if len(master) != MasterLen {
		return nil, errMaster
	}
	c := &Context{suite: suite, streams: map[uint32]*stream{}}
	var err error
	if c.rtp, err = derive(master, 0); err != nil {
		return nil, err
	}
	if c.rtcp, err = derive(master, 3); err != nil {
		return nil, err
	}
	return c, nil
}

// Suite is the context's suite.
func (c *Context) Suite() Suite { return c.suite }

// derive makes the session keys from labels base (encryption), base+1
// (authentication) and base+2 (salt): 0..2 for SRTP, 3..5 for SRTCP, with
// key_derivation_rate 0 (RFC 3711 §4.3.1, SRT-001).
func derive(master []byte, base byte) (keys, error) {
	mk, ms := master[:KeyLen], master[KeyLen:]
	b, err := aes.NewCipher(mk)
	if err != nil {
		return keys{}, err
	}
	var k keys
	ek := prf(b, ms, base, KeyLen)
	ak := prf(b, ms, base+1, authLen)
	copy(k.salt[:], prf(b, ms, base+2, SaltLen))
	if k.block, err = aes.NewCipher(ek); err != nil {
		return keys{}, err
	}
	k.mac = hmac.New(sha1.New, ak)
	return k, nil
}

// prf is the AES-CM key derivation PRF: the key stream of IV =
// (master_salt XOR label<<48) * 2^16 (RFC 3711 §4.3.1, §4.3.3).
func prf(b cipher.Block, salt []byte, label byte, n int) []byte {
	var iv [aes.BlockSize]byte
	copy(iv[:], salt)
	iv[7] ^= label // key_id = label || r, r = 0 with kdr 0: the label sits 48 bits up
	out := make([]byte, 0, n+aes.BlockSize)
	var blk [aes.BlockSize]byte
	for i := uint16(0); len(out) < n; i++ {
		binary.BigEndian.PutUint16(iv[14:], i)
		b.Encrypt(blk[:], iv[:])
		out = append(out, blk[:]...)
	}
	return out[:n]
}

// xorStream XORs buf with the AES-CM key stream of salt, ssrc and index
// (RFC 3711 §4.1.1, SRT-002). index is 48 bits for SRTP, 31 for SRTCP.
func (c *Context) xorStream(k *keys, ssrc uint32, index uint64, buf []byte) {
	iv := &c.iv
	copy(iv[:SaltLen], k.salt[:])
	iv[14], iv[15] = 0, 0
	var s [4]byte
	binary.BigEndian.PutUint32(s[:], ssrc)
	for i := 0; i < 4; i++ {
		iv[4+i] ^= s[i]
	}
	for i := 0; i < 6; i++ {
		iv[8+i] ^= byte(index >> (40 - 8*uint(i)))
	}
	for off, ctr := 0, uint16(0); off < len(buf); ctr++ {
		binary.BigEndian.PutUint16(iv[14:], ctr)
		k.block.Encrypt(c.ks[:], iv[:])
		n := subtle.XORBytes(buf[off:], buf[off:], c.ks[:])
		off += n
	}
}

// tag computes the HMAC of parts into c.sum.
func (c *Context) tag(k *keys, parts ...[]byte) []byte {
	k.mac.Reset()
	for _, p := range parts {
		k.mac.Write(p) //nolint:errcheck // hash writes do not fail
	}
	return k.mac.Sum(c.sum[:0])
}

// peek is the receive state of ssrc without creating it: a new SSRC gets a
// fresh state that keep stores only once a packet of it authenticated, so
// forged packets cannot fill the table (SRT-006).
func (c *Context) peek(ssrc uint32) (*stream, bool) {
	if s, ok := c.streams[ssrc]; ok {
		return s, true
	}
	return &stream{}, false
}

// keep stores the state of a new SSRC whose packet authenticated.
func (c *Context) keep(ssrc uint32, s *stream, known bool) error {
	if known {
		return nil
	}
	if len(c.streams) >= MaxStreams {
		return ErrTooManySSRC
	}
	c.streams[ssrc] = s
	return nil
}

func (c *Context) stream(ssrc uint32) (*stream, error) {
	if s, ok := c.streams[ssrc]; ok {
		return s, nil
	}
	if len(c.streams) >= MaxStreams {
		return nil, ErrTooManySSRC
	}
	s := &stream{}
	c.streams[ssrc] = s
	return s, nil
}

func (c *Context) limits() (uint64, uint64) {
	r, t := c.LimitRTP, c.LimitRTCP
	if r == 0 {
		r = MaxRTP
	}
	if t == 0 {
		t = MaxRTCP
	}
	return r, t
}

// use counts one packet against the key's limit and runs OnWarn once at
// WarnAt of it (SRT-008).
func (c *Context) use(rtcp bool) error {
	lr, lt := c.limits()
	used, limit := &c.usedRTP, lr
	if rtcp {
		used, limit = &c.usedRTCP, lt
	}
	if *used >= limit {
		return ErrKeyLimit
	}
	*used++
	w := c.WarnAt
	if w <= 0 || w > 1 {
		w = 0.9
	}
	if !c.warned && float64(*used) >= w*float64(limit) {
		c.warned = true
		if c.OnWarn != nil {
			c.OnWarn()
		}
	}
	return nil
}

// Used reports the packets used under this key so far.
func (c *Context) Used() (rtp, rtcp uint64) { return c.usedRTP, c.usedRTCP }
