package sdp

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
)

// SDES (RFC 4568): a=crypto lines carry the key each side sends SRTP with.
// This package reads and writes them and picks one in an answer; it does
// not know the cipher (package srtp does).

// SRTPPolicy says whether a leg uses SRTP (SRT-013, SRT-014).
type SRTPPolicy uint8

const (
	// SRTPOff: RTP/AVP only; an RTP/SAVP offer is refused.
	SRTPOff SRTPPolicy = iota
	// SRTPOptional: we offer RTP/AVP, and answer an RTP/SAVP offer with SRTP.
	SRTPOptional
	// SRTPRequired: we offer RTP/SAVP, and refuse anything without SRTP (488).
	SRTPRequired
)

// ParseSRTPPolicy reads "off", "optional" or "required".
func ParseSRTPPolicy(s string) (SRTPPolicy, bool) {
	switch s {
	case "off", "":
		return SRTPOff, true
	case "optional":
		return SRTPOptional, true
	case "required":
		return SRTPRequired, true
	}
	return 0, false
}

func (p SRTPPolicy) String() string {
	return [...]string{"off", "optional", "required"}[p]
}

// SRTPSuites are the suites we offer and accept, in our order of preference
// (RFC 4568 §6.2).
var SRTPSuites = []string{"AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32"}

// SRTPKeyLen is the master key and salt length of both suites.
const SRTPKeyLen = 30

// ErrNoCrypto: the offer has no a=crypto we can use while SRTP is required,
// or SRTP while it is off (488).
var ErrNoCrypto = errors.New("sdp: no acceptable SRTP crypto")

// Crypto is one a=crypto line with one key (RFC 4568 §9.1).
type Crypto struct {
	Tag      int
	Suite    string
	Key      []byte // master key || salt
	Lifetime string // as written, "" if absent
	MKI      string // "value:length", "" if absent
	Params   string // session parameters, kept as written
}

// ParseCrypto reads the value of a=crypto. A line with more than one key
// (several inline: separated by ';') is refused (SRT-017).
func ParseCrypto(v string) (Crypto, error) {
	f := strings.Fields(v)
	if len(f) < 3 {
		return Crypto{}, errors.New("sdp: a=crypto needs tag, suite and key")
	}
	tag, err := strconv.Atoi(f[0])
	if err != nil || tag < 0 || tag > 999999999 {
		return Crypto{}, errors.New("sdp: bad a=crypto tag")
	}
	c := Crypto{Tag: tag, Suite: f[1], Params: strings.Join(f[3:], " ")}
	if strings.Contains(f[2], ";") {
		return Crypto{}, errors.New("sdp: a=crypto with more than one key")
	}
	kp, ok := strings.CutPrefix(f[2], "inline:")
	if !ok {
		return Crypto{}, errors.New("sdp: a=crypto key method is not inline")
	}
	parts := strings.Split(kp, "|")
	if len(parts) > 3 {
		return Crypto{}, errors.New("sdp: bad a=crypto key parameters")
	}
	if c.Key, err = base64.StdEncoding.DecodeString(parts[0]); err != nil {
		if c.Key, err = base64.RawStdEncoding.DecodeString(parts[0]); err != nil {
			return Crypto{}, errors.New("sdp: a=crypto key is not base64")
		}
	}
	for _, p := range parts[1:] {
		if strings.Contains(p, ":") {
			c.MKI = p
		} else {
			c.Lifetime = p
		}
	}
	return c, nil
}

// String is the value of the a=crypto line. The key is in it: never log it
// (obs masks a=crypto, SRT-019).
func (c Crypto) String() string {
	v := strconv.Itoa(c.Tag) + " " + c.Suite + " inline:" + base64.StdEncoding.EncodeToString(c.Key)
	if c.Lifetime != "" {
		v += "|" + c.Lifetime
	}
	if c.MKI != "" {
		v += "|" + c.MKI
	}
	if c.Params != "" {
		v += " " + c.Params
	}
	return v
}

func (c Crypto) attr() Attr { return Attr{Name: "crypto", Value: c.String(), HasValue: true} }

// usable reports whether we can take c: a suite we know, a key of the right
// length, no MKI, a lifetime that is not shorter than a call needs, and no
// session parameters (UNENCRYPTED_SRTP and the like change the transform,
// RFC 4568 §6.3). A line with an MKI puts an MKI field in every packet
// (RFC 3711 §3.1); our transform has none, so such a line is skipped and
// the offer's next line, or none, is used.
func (c Crypto) usable() bool {
	known := false
	for _, s := range SRTPSuites {
		known = known || strings.EqualFold(s, c.Suite)
	}
	return known && len(c.Key) == SRTPKeyLen && c.Params == "" && c.MKI == "" && lifetimeOK(c.Lifetime)
}

// lifetimeOK accepts no lifetime, or one of at least 2^31 packets (written
// as 2^n or as a number): a shorter key would need re-keying in the call.
func lifetimeOK(l string) bool {
	if l == "" {
		return true
	}
	if n, ok := strings.CutPrefix(l, "2^"); ok {
		e, err := strconv.Atoi(n)
		return err == nil && e >= 31 && e <= 48
	}
	v, err := strconv.ParseUint(l, 10, 64)
	return err == nil && v >= 1<<31
}

// Cryptos are the a=crypto lines of m that parse (others are skipped).
func (m *Media) Cryptos() []Crypto {
	var out []Crypto
	for _, a := range m.Attrs {
		if a.Name != "crypto" {
			continue
		}
		if c, err := ParseCrypto(a.Value); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// pickCrypto is the first usable line of the offer, in the offer's order
// (RFC 4568 §7.1.2: the answerer picks one of the offered).
func pickCrypto(m *Media) (Crypto, bool) {
	for _, c := range m.Cryptos() {
		if c.usable() {
			return c, true
		}
	}
	return Crypto{}, false
}

// SRTP is the negotiated SDES result of a description pair: suite, our key
// (in local) and the peer's (in remote) for the first live audio stream.
type SRTP struct {
	Suite  string
	Tx, Rx []byte
}

// SRTPOf finds the crypto both descriptions agree on: a line of remote with
// the tag and suite of one of local's (SRT-011, SRT-012). ok is false when
// the stream is plain RTP/AVP; err is ErrNoCrypto when it is RTP/SAVP on one
// side and nothing matches.
func SRTPOf(local, remote *Session) (SRTP, bool, error) {
	lm, rm := firstLive(local), firstLive(remote)
	if lm == nil || rm == nil {
		return SRTP{}, false, nil
	}
	if lm.Proto != "RTP/SAVP" && rm.Proto != "RTP/SAVP" {
		return SRTP{}, false, nil
	}
	ls := lm.Cryptos()
	for _, r := range rm.Cryptos() {
		if !r.usable() {
			continue
		}
		for _, l := range ls {
			if l.Tag == r.Tag && strings.EqualFold(l.Suite, r.Suite) && len(l.Key) == SRTPKeyLen {
				return SRTP{Suite: strings.ToUpper(r.Suite), Tx: l.Key, Rx: r.Key}, true, nil
			}
		}
	}
	return SRTP{}, false, ErrNoCrypto
}

// ReKey is a copy of our last description local with key in place of ours
// in every a=crypto line of its audio stream: the same m= lines, direction
// and suites, for a re-keying re-offer (RFC 3264 §8, RFC 4568 §7.1.4,
// SRT-026). ok is false when local has no SDES audio stream.
func ReKey(local *Session, key []byte) (*Session, bool) {
	if local == nil {
		return nil, false
	}
	out := local.Clone()
	m := firstLive(out)
	if m == nil || m.Type != "audio" || m.Proto != "RTP/SAVP" {
		return nil, false
	}
	n := 0
	for i, a := range m.Attrs {
		if a.Name != "crypto" {
			continue
		}
		cr, err := ParseCrypto(a.Value)
		if err != nil {
			continue
		}
		cr.Key = append([]byte(nil), key...)
		m.Attrs[i] = cr.attr()
		n++
	}
	return out, n > 0
}
