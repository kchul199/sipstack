package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Verifier is the server side of Digest authentication. Nonces are HMACs, so
// issuing and checking one needs no stored state (AUT-011). The per-account
// failure counters are atomic and shared by every shard (AUT-016). A Verifier
// is safe for concurrent use.
type Verifier struct {
	Realm     string
	Algorithm string // default MD5
	Proxy     bool   // challenge with 407 and Proxy-Authenticate
	Creds     CredentialProvider
	// Secret is the HMAC key of the nonces; at least 16 bytes.
	Secret []byte
	// NonceTTL is how long a nonce is accepted (default 5 minutes, AUT-012).
	NonceTTL time.Duration
	// FailThreshold failures of one account call OnRateLimit once and start the
	// backoff (AUT-014, AUT-017). 0 turns both off.
	FailThreshold int
	// Backoff is how long an account is refused after reaching the threshold.
	Backoff     time.Duration
	OnRateLimit func(user string)
	// NCWindow bounds how many nonces keep a nonce-count; 0 turns the nc check
	// off (AUT-015, proposal in docs/decisions.md).
	NCWindow int
	// MaxAccounts bounds the failure table (default 100000).
	MaxAccounts int
	Now         func() time.Time

	Stats VerifierStats

	mu   sync.Mutex // guards ncs only
	ncs  map[string]uint32
	acct sync.Map // user -> *account
	nacc atomic.Int64
}

// VerifierStats are the counters of a Verifier.
type VerifierStats struct {
	Challenged, Failed, Stale, Backoff, Replayed, OK atomic.Uint64
}

type account struct {
	fails atomic.Int64
	until atomic.Int64 // unix nanos
	last  atomic.Int64 // time of the last failure
}

// sweep drops accounts that are out of backoff and have been quiet for a
// while, so the table recovers after an attack (S4).
func (v *Verifier) sweep() {
	now := v.now().UnixNano()
	quiet := (10 * time.Minute).Nanoseconds()
	v.acct.Range(func(k, x any) bool {
		a := x.(*account)
		if a.until.Load() < now && now-a.last.Load() > quiet {
			if _, loaded := v.acct.LoadAndDelete(k); loaded {
				v.nacc.Add(-1)
			}
		}
		return true
	})
}

// Result is the outcome of Check.
type Result struct {
	OK   bool
	User string
	// Code is the status to answer when !OK: 401, 407 (challenge) or 403 (backoff).
	Code int
	// Header and Value are the challenge header to add to that answer.
	Header, Value string
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Verifier) algo() string {
	if v.Algorithm == "" {
		return "MD5"
	}
	return v.Algorithm
}

func (v *Verifier) ttl() time.Duration {
	if v.NonceTTL <= 0 {
		return 5 * time.Minute
	}
	return v.NonceTTL
}

// nonce is base64url(unix seconds) "." hex(HMAC(secret, seconds | client)).
func (v *Verifier) nonce(ts int64, client string) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(ts))
	m := hmac.New(sha256.New, v.Secret)
	m.Write(b[:])
	m.Write([]byte(client))
	return base64.RawURLEncoding.EncodeToString(b[:]) + "." + hex.EncodeToString(m.Sum(nil)[:16])
}

// checkNonce tells if n was made by us for client, and when.
func (v *Verifier) checkNonce(n, client string) (ts int64, ok bool) {
	i := strings.IndexByte(n, '.')
	if i < 0 {
		return 0, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(n[:i])
	if err != nil || len(raw) != 8 {
		return 0, false
	}
	ts = int64(binary.BigEndian.Uint64(raw))
	want := v.nonce(ts, client)
	return ts, subtle.ConstantTimeCompare([]byte(want), []byte(n)) == 1
}

func (v *Verifier) challenge(client string, stale bool) Result {
	v.Stats.Challenged.Add(1)
	val := fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=%s, qop="auth"`,
		quote(v.Realm), v.nonce(v.now().Unix(), client), v.algo())
	if stale {
		val += ", stale=true"
		v.Stats.Stale.Add(1)
	}
	r := Result{Code: 401, Header: "WWW-Authenticate", Value: val}
	if v.Proxy {
		r.Code, r.Header = 407, "Proxy-Authenticate"
	}
	return r
}

// dummy is hashed when the user does not exist, so both failures cost the same (AUT-019).
const dummy = "0123456789abcdef"

// Check verifies the credentials in header (the Authorization or
// Proxy-Authorization value, "" if none) for a request. client identifies the
// sender (its source address) and is bound into the nonce.
func (v *Verifier) Check(method, header, client string) Result {
	return v.CheckURI(method, header, client, nil)
}

// CheckURI is Check that also requires the digest uri parameter to be accepted
// by uriOK, normally "equals the request's Request-URI" (RFC 7616 §3.4.6;
// security review S8). A response computed for another URI is refused as a bad
// response, so a captured one cannot be replayed on another resource.
func (v *Verifier) CheckURI(method, header, client string, uriOK func(uri string) bool) Result {
	if len(v.Secret) < 16 { // a weak nonce key makes every nonce forgeable: fail closed (security S13)
		return Result{Code: 500}
	}
	if header == "" { // AUT-010
		return v.challenge(client, false)
	}
	fail := func() Result { return v.challenge(client, false) }
	if len(header) < 7 || !strings.EqualFold(header[:6], "Digest") {
		return fail()
	}
	p, err := parseParams(header[7:])
	if err != nil {
		return fail()
	}
	user := p["username"]
	key := acctKey(user, client)
	if a := v.account(key); a != nil && a.until.Load() > v.now().UnixNano() { // AUT-017
		v.Stats.Backoff.Add(1)
		return Result{Code: 403, User: user}
	}
	ts, ok := v.checkNonce(p["nonce"], client)
	if !ok { // forged or for another client (AUT-011); not counted, or anyone could lock out a user (S3)
		v.Stats.Failed.Add(1)
		return fail()
	}
	if v.now().Sub(time.Unix(ts, 0)) > v.ttl() { // AUT-012
		return v.challenge(client, true)
	}
	secret, found := v.Creds.Lookup(v.Realm, user)
	if !found {
		secret = dummy
	}
	qop := p["qop"]
	want, err := Response(v.algo(), user, v.Realm, secret, method, p["uri"], p["nonce"], p["nc"], p["cnonce"], qop)
	good := err == nil && found && p["realm"] == v.Realm && (uriOK == nil || uriOK(p["uri"])) &&
		subtle.ConstantTimeCompare([]byte(strings.ToLower(p["response"])), []byte(want)) == 1 && // AUT-020
		qop == "auth" // qop is required: without it there is no nc/cnonce protection (S8)
	if !good { // AUT-013, AUT-018: unknown user and wrong password look the same
		v.failure(key, user)
		return fail()
	}
	if v.NCWindow > 0 && !v.freshNC(p["nonce"], p["nc"]) { // AUT-015
		v.Stats.Replayed.Add(1)
		return fail()
	}
	if a := v.account(key); a != nil {
		a.fails.Store(0)
	}
	v.Stats.OK.Add(1)
	return Result{OK: true, User: user}
}

// acctKey bounds the failure counters to one user seen from one client, so a
// stranger's failures cannot lock the real user out (S3), and caps the key size (S4).
func acctKey(user, client string) string {
	if len(user) > 128 {
		user = user[:128]
	}
	if len(client) > 64 {
		client = client[:64]
	}
	return user + "\x00" + client
}

func (v *Verifier) account(user string) *account {
	if x, ok := v.acct.Load(user); ok {
		return x.(*account)
	}
	return nil
}

// failure counts a failed attempt and, at the threshold, starts the backoff.
func (v *Verifier) failure(key, user string) {
	v.Stats.Failed.Add(1)
	if v.FailThreshold <= 0 || user == "" {
		return
	}
	a := v.account(key)
	if a == nil {
		max := v.MaxAccounts
		if max <= 0 {
			max = 100000
		}
		if v.nacc.Load() >= int64(max) {
			v.sweep()
			if v.nacc.Load() >= int64(max) {
				return
			}
		}
		x, loaded := v.acct.LoadOrStore(key, &account{})
		if !loaded {
			v.nacc.Add(1)
		}
		a = x.(*account)
	}
	a.last.Store(v.now().UnixNano())
	if a.fails.Add(1) == int64(v.FailThreshold) {
		a.until.Store(v.now().Add(v.Backoff).UnixNano())
		if v.OnRateLimit != nil {
			v.OnRateLimit(user)
		}
		a.fails.Store(0) // count again after the backoff
	}
}

// freshNC accepts an nc only if it is higher than the last one seen for the nonce.
func (v *Verifier) freshNC(nonce, nc string) bool {
	n, err := strconv.ParseUint(nc, 16, 32)
	if err != nil || n == 0 {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.ncs == nil {
		v.ncs = map[string]uint32{}
	}
	if last, ok := v.ncs[nonce]; ok && uint32(n) <= last {
		return false
	}
	if _, ok := v.ncs[nonce]; !ok && len(v.ncs) >= v.NCWindow { // full: drop the entries of expired nonces
		for k := range v.ncs {
			if ts, ok := v.checkNonceTime(k); !ok || v.now().Sub(ts) > v.ttl() {
				delete(v.ncs, k)
			}
		}
		if len(v.ncs) >= v.NCWindow {
			return false // table full of live nonces: refuse rather than forget
		}
	}
	v.ncs[nonce] = uint32(n)
	return true
}

func (v *Verifier) checkNonceTime(n string) (time.Time, bool) {
	i := strings.IndexByte(n, '.')
	if i < 0 {
		return time.Time{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(n[:i])
	if err != nil || len(raw) != 8 {
		return time.Time{}, false
	}
	return time.Unix(int64(binary.BigEndian.Uint64(raw)), 0), true
}
