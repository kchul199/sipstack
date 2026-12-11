// Package dtls is the DTLS 1.2 handshake and record layer that DTLS-SRTP
// needs (RFC 6347, RFC 5764): one cipher suite,
// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, X25519 and P-256, ECDSA P-256
// certificates checked by their SDP fingerprint (RFC 8122), use_srtp and
// the EXTRACTOR-dtls_srtp exporter. Standard library only (D-22, D-50).
//
// A Conn has no socket and no goroutine. The media session feeds it the
// datagrams it demultiplexed (Classify) and calls Timeout when NextTimeout
// passes; Conn returns the datagrams to send. When Done, SRTP gives the
// keys. A Conn is not safe for concurrent use.
package dtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"hash"
	"math/big"
	"strings"
	"time"
)

// prf is the TLS 1.2 PRF with SHA-256 (RFC 5246 §5).
func prf(secret []byte, label string, seed []byte, n int) []byte {
	ls := make([]byte, 0, len(label)+len(seed))
	ls = append(append(ls, label...), seed...)
	out := make([]byte, 0, n+sha256.Size)
	mac := hmac.New(sha256.New, secret)
	a := ls
	for len(out) < n {
		mac.Reset()
		mac.Write(a)
		a = mac.Sum(nil)
		mac.Reset()
		mac.Write(a)
		mac.Write(ls)
		out = mac.Sum(out)
	}
	return out[:n]
}

// Certificate is our self-signed ECDSA P-256 certificate (DTL-008). Key
// never leaves the process: it is not marshalled, logged or sent on mctl.
type Certificate struct {
	DER      []byte
	Key      *ecdsa.PrivateKey
	NotAfter time.Time // the end of its validity, for the expiry metric (ops review V4)
}

// String leaves the key out.
func (c *Certificate) String() string { return "dtls-cert(" + c.Fingerprint().String() + ")" }

// NewCertificate makes a self-signed certificate valid for d (DTL-008: 30
// days, a random serial; one per media process, D-57 ④).
func NewCertificate(d time.Duration) (*Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "sipstack"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(d),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &Certificate{DER: der, Key: key, NotAfter: tpl.NotAfter}, nil
}

// Fingerprint is a=fingerprint (RFC 8122 §5): a hash name and its value.
type Fingerprint struct {
	Hash  string // "sha-256", "sha-384" or "sha-512"
	Value []byte
}

// Fingerprint is the sha-256 fingerprint of the certificate.
func (c *Certificate) Fingerprint() Fingerprint {
	s := sha256.Sum256(c.DER)
	return Fingerprint{Hash: "sha-256", Value: s[:]}
}

// String is the SDP form: "sha-256 AB:CD:...".
func (f Fingerprint) String() string {
	h := strings.ToUpper(hex.EncodeToString(f.Value))
	var b strings.Builder
	b.WriteString(f.Hash)
	b.WriteByte(' ')
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// ErrFingerprintSyntax is a malformed a=fingerprint value.
var ErrFingerprintSyntax = errors.New("dtls: bad fingerprint")

// ParseFingerprint reads "sha-256 AB:CD:..." (RFC 8122 §5). The hash name is
// case-insensitive; a hash we cannot check is kept (Match skips it).
func ParseFingerprint(s string) (Fingerprint, error) {
	name, val, ok := strings.Cut(strings.TrimSpace(s), " ")
	if !ok {
		return Fingerprint{}, ErrFingerprintSyntax
	}
	val = strings.TrimSpace(val)
	parts := strings.Split(val, ":")
	out := make([]byte, 0, len(parts))
	for _, p := range parts {
		if len(p) != 2 {
			return Fingerprint{}, ErrFingerprintSyntax
		}
		b, err := hex.DecodeString(p)
		if err != nil {
			return Fingerprint{}, ErrFingerprintSyntax
		}
		out = append(out, b[0])
	}
	return Fingerprint{Hash: strings.ToLower(name), Value: out}, nil
}

func hashOf(name string) hash.Hash {
	switch name {
	case "sha-256":
		return sha256.New()
	case "sha-384":
		return sha512.New384()
	case "sha-512":
		return sha512.New()
	}
	return nil
}

// hashRank orders the hashes we know, strongest last.
var hashRank = map[string]int{"sha-256": 1, "sha-384": 2, "sha-512": 3}

// Match reports whether der matches one of fps (DTL-002). Only the
// fingerprints with the strongest hash we know count (RFC 8122 §5.1: the
// set of our most preferred hash out of those offered); with no hash we
// know there is no match.
func Match(der []byte, fps []Fingerprint) bool {
	best := 0
	for _, f := range fps {
		best = max(best, hashRank[f.Hash])
	}
	for _, f := range fps {
		h := hashOf(f.Hash)
		if h == nil || hashRank[f.Hash] != best {
			continue
		}
		h.Write(der)
		if hmac.Equal(h.Sum(nil), f.Value) {
			return true
		}
	}
	return false
}
