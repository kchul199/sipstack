package sbc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
)

// Sealer hides a proxy's inner route set in a token it can read back
// (SBC-017): AES-128-GCM under a key made at start, so a token from before a
// restart, or one changed on the way, does not open (SBC-018).
type Sealer struct{ aead cipher.AEAD }

// ErrToken: a hiding token that does not open (forged, changed, or from
// before a restart).
var ErrToken = errors.New("sbc: bad topology token")

// NewSealer makes a sealer with a fresh random key.
func NewSealer() (*Sealer, error) {
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: a}, nil
}

// Seal turns values into a token that is a SIP URI parameter value
// (base64url without padding: token characters only).
func (s *Sealer) Seal(values []string) string {
	plain, _ := json.Marshal(values)
	nonce := make([]byte, s.aead.NonceSize())
	_, _ = rand.Read(nonce)
	out := s.aead.Seal(nonce, nonce, plain, nil)
	return base64.RawURLEncoding.EncodeToString(out)
}

// Open reads a token back.
func (s *Sealer) Open(tok string) ([]string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(raw) < s.aead.NonceSize()+s.aead.Overhead() || len(raw) > 8192 {
		return nil, ErrToken
	}
	n := s.aead.NonceSize()
	plain, err := s.aead.Open(nil, raw[:n], raw[n:], nil)
	if err != nil {
		return nil, ErrToken
	}
	var v []string
	if json.Unmarshal(plain, &v) != nil {
		return nil, ErrToken
	}
	return v, nil
}

// HiddenHeaders are removed from what a hiding proxy forwards: they can
// carry inner host names and versions (SBC-019).
var HiddenHeaders = []string{"Warning", "Error-Info", "Server", "User-Agent", "Organization", "Call-Info"}
