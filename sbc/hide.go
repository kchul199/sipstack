package sbc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
)

// Sealer hides a proxy's inner route set in a token it can read back
// (SBC-017): AES-GCM, so a token changed on the way does not open. The key
// is random per process, or read from a key file the nodes share (D-45,
// SBC-018): a file may hold a new and an old key; tokens are sealed with
// the new one and open with either, so a key can be replaced without
// breaking dialogs in progress.
type Sealer struct{ keys atomic.Pointer[sealKeys] }

type sealKeys struct{ cur, old cipher.AEAD }

// ErrToken: a hiding token that does not open (forged, changed, or sealed
// with a key we no longer have).
var ErrToken = errors.New("sbc: bad topology token")

// NewSealer makes a sealer with a fresh random key.
func NewSealer() (*Sealer, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	s := &Sealer{}
	s.keys.Store(&sealKeys{cur: a})
	return s, nil
}

// LoadSealer reads a key file (LoadKeys) into a new sealer.
func LoadSealer(path string) (*Sealer, error) {
	s := &Sealer{}
	if err := s.Reload(path); err != nil {
		return nil, err
	}
	return s, nil
}

// Reload reads the key file again (SIGHUP, POST /reload). On an error the
// keys in use stay.
func (s *Sealer) Reload(path string) error {
	k, err := LoadKeys(path)
	if err != nil {
		return err
	}
	s.keys.Store(k)
	return nil
}

// LoadKeys reads a key file: one or two lines of 64 hex digits (32-byte
// keys), the new key first, then the old one; # lines are comments. The
// file must not be readable by group or others (0600).
func LoadKeys(path string) (*sealKeys, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("sbc: hide key: %w", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("sbc: hide key %s: mode %o, want 0600 (the key opens every hidden route)", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the key file
	if err != nil {
		return nil, fmt.Errorf("sbc: hide key: %w", err)
	}
	var keys []cipher.AEAD
	for i, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		raw, err := hex.DecodeString(ln)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("sbc: hide key %s line %d: want 64 hex digits", path, i+1)
		}
		a, err := gcm(raw)
		if err != nil {
			return nil, err
		}
		keys = append(keys, a)
	}
	switch len(keys) {
	case 1:
		return &sealKeys{cur: keys[0]}, nil
	case 2:
		return &sealKeys{cur: keys[0], old: keys[1]}, nil
	}
	return nil, fmt.Errorf("sbc: hide key %s: want one or two keys, have %d", path, len(keys))
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Seal turns values into a token that is a SIP URI parameter value
// (base64url without padding: token characters only).
func (s *Sealer) Seal(values []string) string {
	a := s.keys.Load().cur
	plain, _ := json.Marshal(values)
	nonce := make([]byte, a.NonceSize())
	_, _ = rand.Read(nonce)
	out := a.Seal(nonce, nonce, plain, nil)
	return base64.RawURLEncoding.EncodeToString(out)
}

// Open reads a token back.
func (s *Sealer) Open(tok string) ([]string, error) {
	k := s.keys.Load()
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(raw) < k.cur.NonceSize()+k.cur.Overhead() || len(raw) > 8192 {
		return nil, ErrToken
	}
	n := k.cur.NonceSize()
	plain, err := k.cur.Open(nil, raw[:n], raw[n:], nil)
	if err != nil && k.old != nil {
		plain, err = k.old.Open(nil, raw[:n], raw[n:], nil) // sealed before the key was replaced
	}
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
