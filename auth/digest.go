// Package auth is the client side of SIP Digest authentication (RFC 3261
// §22, RFC 7616, RFC 8760). It has no dependency on the other packages: it
// parses a challenge, computes the response and keeps the nonce count.
package auth

import (
	"crypto/md5" //nolint:gosec // RFC 2617/8760 Digest MD5 is what peers use; SHA-256 is offered too
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"
)

// CredentialProvider gives the secret for a realm and user (AUT-008).
// ok is false when there is none; the caller then fails without resending.
type CredentialProvider interface {
	Lookup(realm, user string) (secret string, ok bool)
}

// Static is a CredentialProvider with one user and secret for every realm.
type Static struct{ User, Secret string }

// Lookup implements CredentialProvider.
func (s Static) Lookup(realm, user string) (string, bool) {
	if user == s.User {
		return s.Secret, true
	}
	return "", false
}

// Challenge is a parsed WWW-Authenticate or Proxy-Authenticate value (AUT-001).
type Challenge struct {
	Realm, Nonce, Opaque string
	Algorithm            string   // as sent; "MD5" when absent
	QOP                  []string // offered qop values, empty when absent
	Stale                bool
	Domain               string
}

// ErrNotDigest is returned for a challenge that is not Digest.
var ErrNotDigest = errors.New("auth: not a Digest challenge")

// ParseChallenge parses `Digest realm="x", nonce="y", ...` (AUT-001).
func ParseChallenge(v string) (Challenge, error) {
	v = strings.TrimSpace(v)
	if len(v) < 7 || !strings.EqualFold(v[:6], "Digest") || (v[6] != ' ' && v[6] != '\t') {
		return Challenge{}, ErrNotDigest
	}
	params, err := parseParams(v[7:])
	if err != nil {
		return Challenge{}, err
	}
	c := Challenge{Algorithm: "MD5"}
	for k, val := range params {
		switch k {
		case "realm":
			c.Realm = val
		case "nonce":
			c.Nonce = val
		case "opaque":
			c.Opaque = val
		case "algorithm":
			c.Algorithm = val
		case "domain":
			c.Domain = val
		case "stale":
			c.Stale = strings.EqualFold(val, "true")
		case "qop":
			for _, q := range strings.Split(val, ",") {
				if q = strings.TrimSpace(q); q != "" {
					c.QOP = append(c.QOP, strings.ToLower(q))
				}
			}
		}
	}
	if c.Nonce == "" {
		return Challenge{}, errors.New("auth: challenge has no nonce")
	}
	return c, nil
}

// parseParams reads name=value pairs; values are tokens or quoted strings
// with backslash escapes. Names are lower-cased. A repeated name is an error.
func parseParams(s string) (map[string]string, error) {
	out := map[string]string{}
	i := 0
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == ',') {
			i++
		}
		if i >= len(s) {
			return out, nil
		}
		j := i
		for j < len(s) && s[j] != '=' && s[j] != ',' && s[j] != ' ' {
			j++
		}
		name := strings.ToLower(s[i:j])
		for j < len(s) && s[j] == ' ' {
			j++
		}
		if j >= len(s) || s[j] != '=' || name == "" {
			return nil, errors.New("auth: bad parameter list")
		}
		j++
		for j < len(s) && s[j] == ' ' {
			j++
		}
		var val string
		if j < len(s) && s[j] == '"' {
			j++
			var b strings.Builder
			closed := false
			for j < len(s) {
				if s[j] == '\\' && j+1 < len(s) {
					b.WriteByte(s[j+1])
					j += 2
					continue
				}
				if s[j] == '"' {
					closed = true
					j++
					break
				}
				b.WriteByte(s[j])
				j++
			}
			if !closed {
				return nil, errors.New("auth: unterminated quoted string")
			}
			val = b.String()
		} else {
			k := j
			for k < len(s) && s[k] != ',' && s[k] != ' ' && s[k] != '\t' {
				k++
			}
			val = s[j:k]
			j = k
		}
		if _, dup := out[name]; dup {
			return nil, errors.New("auth: repeated parameter " + name)
		}
		out[name] = val
		i = j
	}
}

// algo describes one supported algorithm.
type algo struct {
	name string
	h    func() hash.Hash
	sess bool
}

func lookupAlgo(name string) (algo, bool) {
	n := strings.ToUpper(name)
	sess := strings.HasSuffix(n, "-SESS")
	n = strings.TrimSuffix(n, "-SESS")
	switch n {
	case "MD5":
		return algo{n, md5.New, sess}, true
	case "SHA-256":
		return algo{n, sha256.New, sess}, true
	case "SHA-512-256":
		return algo{n, sha512.New512_256, sess}, true
	}
	return algo{}, false
}

// Supported tells if the algorithm of a challenge can be answered.
func Supported(name string) bool { _, ok := lookupAlgo(name); return ok }

// Preference orders challenges: the stronger algorithm first (RFC 8760).
func Preference(name string) int {
	a, ok := lookupAlgo(name)
	switch {
	case !ok:
		return -1
	case a.name == "SHA-512-256":
		return 3
	case a.name == "SHA-256":
		return 2
	}
	return 1
}

func (a algo) hex(s string) string {
	h := a.h()
	h.Write([]byte(s))
	return hex.EncodeToString(h.Sum(nil))
}

// Response computes the digest response value (AUT-002..004, RFC 7616 §3.4.1).
// qop is "auth" or "" (RFC 2069 style). Only qop=auth is supported.
func Response(algorithm, user, realm, secret, method, uri, nonce, nc, cnonce, qop string) (string, error) {
	a, ok := lookupAlgo(algorithm)
	if !ok {
		return "", fmt.Errorf("auth: unsupported algorithm %q", algorithm)
	}
	ha1 := a.hex(user + ":" + realm + ":" + secret)
	if a.sess {
		ha1 = a.hex(ha1 + ":" + nonce + ":" + cnonce)
	}
	ha2 := a.hex(method + ":" + uri)
	if qop == "" {
		return a.hex(ha1 + ":" + nonce + ":" + ha2), nil
	}
	return a.hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2), nil
}

// Session is the client state for one realm and nonce: it counts nc and makes
// cnonces (AUT-005). It is not safe for concurrent use; the UAC owns one per
// call on its shard goroutine.
type Session struct {
	User, Secret string
	Challenge    Challenge
	nc           uint32
	// Rand makes the cnonce; nil uses crypto/rand. Tests replace it.
	Rand func() string
}

// ErrNoQOP is returned when the challenge offers qop values but not "auth".
var ErrNoQOP = errors.New("auth: only qop=auth is supported")

// NewSession starts a session for a challenge. A different nonce starts nc over.
func NewSession(user, secret string, c Challenge) *Session {
	return &Session{User: user, Secret: secret, Challenge: c}
}

// Update switches to a new challenge (stale=true: AUT-007). nc restarts when the nonce changes.
func (s *Session) Update(c Challenge) {
	if c.Nonce != s.Challenge.Nonce {
		s.nc = 0
	}
	s.Challenge = c
}

func (s *Session) cnonce() string {
	if s.Rand != nil {
		return s.Rand()
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "0000000000000000"
	}
	return hex.EncodeToString(b)
}

// Authorization builds the header value for a request (AUT-005, AUT-006).
// uri is the Request-URI as it is written on the start line.
func (s *Session) Authorization(method, uri string) (string, error) {
	c := s.Challenge
	qop := ""
	if len(c.QOP) > 0 {
		for _, q := range c.QOP {
			if q == "auth" {
				qop = "auth"
			}
		}
		if qop == "" {
			return "", ErrNoQOP
		}
	}
	nc, cnonce := "", ""
	if qop != "" {
		s.nc++
		nc = fmt.Sprintf("%08x", s.nc)
		cnonce = s.cnonce()
	} else if a, ok := lookupAlgo(c.Algorithm); ok && a.sess {
		cnonce = s.cnonce()
	}
	resp, err := Response(c.Algorithm, s.User, c.Realm, s.Secret, method, uri, c.Nonce, nc, cnonce, qop)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(`Digest username="` + quote(s.User) + `", realm="` + quote(c.Realm) + `", nonce="` + quote(c.Nonce) + `", uri="` + quote(uri) + `", response="` + resp + `", algorithm=` + c.Algorithm)
	if qop != "" {
		b.WriteString(", qop=auth, nc=" + nc + `, cnonce="` + cnonce + `"`)
	} else if cnonce != "" {
		b.WriteString(`, cnonce="` + cnonce + `"`)
	}
	if c.Opaque != "" {
		b.WriteString(`, opaque="` + quote(c.Opaque) + `"`)
	}
	return b.String(), nil
}

func quote(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}
