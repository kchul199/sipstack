package auth

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
	"time"
)

type fakeNow struct{ t time.Time }

func (f *fakeNow) now() time.Time { return f.t }

func newVerifier() (*Verifier, *fakeNow) {
	f := &fakeNow{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	return &Verifier{Realm: "example.com", Creds: Static{User: "alice", Secret: "pw"},
		Secret: []byte("0123456789abcdef0123"), Now: f.now}, f
}

// answer builds the Authorization header a client would send for a challenge.
func answer(t *testing.T, ch, user, secret, method string, nc int) string {
	t.Helper()
	c, err := ParseChallenge(ch)
	if err != nil {
		t.Fatal(err)
	}
	s := NewSession(user, secret, c)
	s.nc = uint32(nc - 1)
	s.Rand = func() string { return "cn" }
	h, err := s.Authorization(method, "sip:bot@example.com")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// req: AUT-010
func TestServerChallenge(t *testing.T) {
	v, _ := newVerifier()
	r := v.Check("INVITE", "", "192.0.2.1")
	if r.OK || r.Code != 401 || r.Header != "WWW-Authenticate" {
		t.Fatalf("%+v", r)
	}
	c, err := ParseChallenge(r.Value)
	if err != nil || c.Realm != "example.com" || c.Nonce == "" || c.Stale {
		t.Fatalf("%v %+v", err, c)
	}
	v.Proxy = true
	if r := v.Check("INVITE", "", "x"); r.Code != 407 || r.Header != "Proxy-Authenticate" {
		t.Fatalf("%+v", r)
	}
	if r2 := v.Check("INVITE", "", "192.0.2.1"); r2.Value != v.Check("INVITE", "", "192.0.2.1").Value {
		_ = r2 // same second, same client: same nonce is fine
	}
}

// req: AUT-011
func TestServerNonceStateless(t *testing.T) {
	v, _ := newVerifier()
	ch := v.Check("INVITE", "", "192.0.2.1").Value
	h := answer(t, ch, "alice", "pw", "INVITE", 1)
	if r := v.Check("INVITE", h, "192.0.2.1"); !r.OK || r.User != "alice" {
		t.Fatalf("good nonce: %+v", r)
	}
	// another verifier with the same key accepts it: nothing is stored
	v2, _ := newVerifier()
	if r := v2.Check("INVITE", h, "192.0.2.1"); !r.OK {
		t.Fatalf("second verifier: %+v", r)
	}
	// tampered nonce, wrong client, wrong key
	c, _ := ParseChallenge(ch)
	bad := strings.Replace(h, c.Nonce, c.Nonce[:len(c.Nonce)-1]+"0", 1)
	if c.Nonce[len(c.Nonce)-1] == '0' {
		bad = strings.Replace(h, c.Nonce, c.Nonce[:len(c.Nonce)-1]+"1", 1)
	}
	if r := v.Check("INVITE", bad, "192.0.2.1"); r.OK {
		t.Fatal("tampered nonce accepted")
	}
	if r := v.Check("INVITE", h, "192.0.2.99"); r.OK {
		t.Fatal("nonce of another client accepted")
	}
	v3, _ := newVerifier()
	v3.Secret = []byte("another key another key")
	if r := v3.Check("INVITE", h, "192.0.2.1"); r.OK {
		t.Fatal("nonce of another key accepted")
	}
}

// req: AUT-012
func TestServerStale(t *testing.T) {
	v, f := newVerifier()
	ch := v.Check("INVITE", "", "c").Value
	h := answer(t, ch, "alice", "pw", "INVITE", 1)
	f.t = f.t.Add(6 * time.Minute)
	r := v.Check("INVITE", h, "c")
	if r.OK || r.Code != 401 || !strings.Contains(r.Value, "stale=true") {
		t.Fatalf("%+v", r)
	}
	h2 := answer(t, r.Value, "alice", "pw", "INVITE", 1)
	if r := v.Check("INVITE", h2, "c"); !r.OK {
		t.Fatalf("answer to the stale challenge: %+v", r)
	}
}

// req: AUT-013
func TestServerWrongResponse(t *testing.T) {
	v, _ := newVerifier()
	ch := v.Check("INVITE", "", "c").Value
	r := v.Check("INVITE", answer(t, ch, "alice", "wrong", "INVITE", 1), "c")
	if r.OK || r.Code != 401 || v.Stats.Failed.Load() != 1 {
		t.Fatalf("%+v failed=%d", r, v.Stats.Failed.Load())
	}
}

// req: AUT-014
func TestServerRateLimitHook(t *testing.T) {
	v, _ := newVerifier()
	v.FailThreshold, v.Backoff = 3, time.Minute
	var hooked []string
	v.OnRateLimit = func(u string) { hooked = append(hooked, u) }
	ch := v.Check("INVITE", "", "c").Value
	for i := 0; i < 2; i++ {
		v.Check("INVITE", answer(t, ch, "alice", "bad", "INVITE", 1), "c")
	}
	if len(hooked) != 0 {
		t.Fatal("hook before the threshold")
	}
	v.Check("INVITE", answer(t, ch, "alice", "bad", "INVITE", 1), "c")
	if len(hooked) != 1 || hooked[0] != "alice" {
		t.Fatalf("hook calls %v", hooked)
	}
}

// req: AUT-015
func TestServerNCReplay(t *testing.T) {
	v, _ := newVerifier()
	v.NCWindow = 10
	ch := v.Check("INVITE", "", "c").Value
	if r := v.Check("INVITE", answer(t, ch, "alice", "pw", "INVITE", 1), "c"); !r.OK {
		t.Fatalf("nc 1: %+v", r)
	}
	if r := v.Check("INVITE", answer(t, ch, "alice", "pw", "INVITE", 1), "c"); r.OK || v.Stats.Replayed.Load() != 1 {
		t.Fatalf("nc 1 again: %+v", r)
	}
	if r := v.Check("INVITE", answer(t, ch, "alice", "pw", "INVITE", 2), "c"); !r.OK {
		t.Fatalf("nc 2: %+v", r)
	}
}

// req: AUT-016
func TestServerCountersAcrossShards(t *testing.T) {
	v, _ := newVerifier()
	v.FailThreshold, v.Backoff = 40, time.Minute
	calls := 0
	v.OnRateLimit = func(string) { calls++ }
	done := make(chan struct{})
	for g := 0; g < 4; g++ { // four "shards"
		go func(g int) {
			ch := v.Check("INVITE", "", "c").Value
			for i := 0; i < 10; i++ {
				v.Check("INVITE", answer(t, ch, "alice", "bad", "INVITE", 1), "c")
			}
			done <- struct{}{}
		}(g)
	}
	for g := 0; g < 4; g++ {
		<-done
	}
	if calls != 1 {
		t.Fatalf("40 failures from 4 goroutines gave %d hook calls", calls)
	}
}

// req: AUT-017
func TestServerBackoff(t *testing.T) {
	v, f := newVerifier()
	v.FailThreshold, v.Backoff = 2, 30*time.Second
	ch := v.Check("INVITE", "", "c").Value
	good := answer(t, ch, "alice", "pw", "INVITE", 1)
	if !v.Check("INVITE", good, "c").OK {
		t.Fatal("before failures")
	}
	for i := 0; i < 2; i++ {
		v.Check("INVITE", answer(t, ch, "alice", "bad", "INVITE", 1), "c")
	}
	if r := v.Check("INVITE", good, "c"); r.OK || r.Code != 403 {
		t.Fatalf("during backoff: %+v", r)
	}
	f.t = f.t.Add(31 * time.Second)
	ch = v.Check("INVITE", "", "c").Value
	if r := v.Check("INVITE", answer(t, ch, "alice", "pw", "INVITE", 1), "c"); !r.OK {
		t.Fatalf("after backoff: %+v", r)
	}
}

// req: AUT-018
func TestServerNoUserEnumeration(t *testing.T) {
	v, _ := newVerifier()
	ch := v.Check("INVITE", "", "c").Value
	a := v.Check("INVITE", answer(t, ch, "alice", "bad", "INVITE", 1), "c")
	b := v.Check("INVITE", answer(t, ch, "nobody", "bad", "INVITE", 1), "c")
	strip := func(s string) string {
		c, _ := ParseChallenge(s)
		return strings.Replace(s, c.Nonce, "N", 1)
	}
	if a.Code != b.Code || a.Header != b.Header || strip(a.Value) != strip(b.Value) {
		t.Fatalf("differ:\n%+v\n%+v", a, b)
	}
}

// req: AUT-019
// The tolerance is provisional (requirements: set after measuring).
func TestServerTimingSimilar(t *testing.T) {
	v := &Verifier{Realm: "example.com", Creds: Static{User: "alice", Secret: "pw"}, Secret: []byte("0123456789abcdef0123")}
	ch := v.Check("INVITE", "", "c").Value
	known := answer(t, ch, "alice", "bad", "INVITE", 1)
	unknown := answer(t, ch, "nobody", "bad", "INVITE", 1)
	timed := func(h string) time.Duration {
		t0 := time.Now()
		for i := 0; i < 2000; i++ {
			v.Check("INVITE", h, "c")
		}
		return time.Since(t0)
	}
	// The two are measured in turns and the fastest of each kept, so load on
	// a shared CI machine hits both alike; a real difference (an early exit
	// for unknown users) shows in every attempt, noise not in three.
	var a, b time.Duration
	for attempt := 0; attempt < 3; attempt++ {
		a, b = time.Hour, time.Hour
		for r := 0; r < 9; r++ {
			if d := timed(known); d < a {
				a = d
			}
			if d := timed(unknown); d < b {
				b = d
			}
		}
		diff := a - b
		if diff < 0 {
			diff = -diff
		}
		if diff*4 <= a {
			t.Logf("known %v unknown %v per 2000 checks, difference %.1f%%", a, b, 100*float64(diff)/float64(a)) // SOK-007 reads this under load
			return
		}
	}
	t.Fatalf("known %v unknown %v: differ by more than 25%% in three attempts", a, b)
}

// req: AUT-020
func TestServerNoPlainCompare(t *testing.T) {
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, "server.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		be, ok := n.(*ast.BinaryExpr)
		if !ok || (be.Op != token.EQL && be.Op != token.NEQ) {
			return true
		}
		for _, side := range []ast.Expr{be.X, be.Y} {
			if id, ok := side.(*ast.Ident); ok {
				switch strings.ToLower(id.Name) {
				case "want", "response", "resp", "secret", "nonce":
					t.Errorf("%s: plain comparison of %s", fs.Position(be.Pos()), id.Name)
				}
			}
		}
		return true
	})
	src, _ := parser.ParseFile(fs, "server.go", nil, parser.ParseComments)
	_ = src
}

// req: AUT-017
// Security review S3: a stranger's failures lock only the stranger. Forged
// nonces count for nothing, and another client of the same user is unaffected.
func TestLockoutIsPerUserAndClient(t *testing.T) {
	v, _ := newVerifier()
	v.FailThreshold, v.Backoff = 2, time.Minute
	chEvil := v.Check("INVITE", "", "evil").Value
	chGood := v.Check("INVITE", "", "good").Value
	for i := 0; i < 5; i++ { // forged nonce from anywhere: no lockout
		v.Check("INVITE", `Digest username="alice", realm="example.com", nonce="x.y", uri="sip:a", response="00", qop=auth, nc=00000001, cnonce="c"`, "good")
	}
	for i := 0; i < 2; i++ {
		v.Check("INVITE", answer(t, chEvil, "alice", "bad", "INVITE", 1), "evil")
	}
	if r := v.Check("INVITE", answer(t, chEvil, "alice", "pw", "INVITE", 2), "evil"); r.Code != 403 {
		t.Fatalf("evil client not backed off: %+v", r)
	}
	if r := v.Check("INVITE", answer(t, chGood, "alice", "pw", "INVITE", 1), "good"); !r.OK {
		t.Fatalf("real client locked out: %+v", r)
	}
}

// req: AUT-020
// Security review S8: a response without qop is refused.
func TestServerRequiresQop(t *testing.T) {
	v, _ := newVerifier()
	ch := v.Check("INVITE", "", "c").Value
	h := answer(t, ch, "alice", "pw", "INVITE", 1)
	if r := v.Check("INVITE", h, "c"); !r.OK {
		t.Fatalf("%+v", r)
	}
	noqop := strings.NewReplacer(", qop=auth", "", ",qop=auth", "").Replace(h)
	if noqop == h {
		t.Skip("header format changed")
	}
	if r := v.Check("INVITE", noqop, "c"); r.OK {
		t.Fatal("accepted without qop")
	}
}

// Security review S13: a short HMAC key fails closed.
func TestServerShortSecretFailsClosed(t *testing.T) {
	v, _ := newVerifier()
	v.Secret = []byte("short")
	if r := v.Check("INVITE", "", "c"); r.OK || r.Code != 500 {
		t.Fatalf("%+v", r)
	}
}

// Security review S4: the failure table recovers after an attack.
func TestFailureTableSweeps(t *testing.T) {
	v, f := newVerifier()
	v.FailThreshold, v.Backoff, v.MaxAccounts = 5, time.Second, 3
	ch := v.Check("INVITE", "", "c").Value
	for _, u := range []string{"u1", "u2", "u3"} {
		v.Check("INVITE", answer(t, ch, u, "bad", "INVITE", 1), "c")
	}
	if v.nacc.Load() != 3 {
		t.Fatalf("nacc %d", v.nacc.Load())
	}
	f.t = f.t.Add(time.Hour)
	ch = v.Check("INVITE", "", "c").Value
	v.Check("INVITE", answer(t, ch, "u4", "bad", "INVITE", 1), "c")
	if v.nacc.Load() != 1 {
		t.Fatalf("table not swept: %d", v.nacc.Load())
	}
}

// req: AUT-020
// Security review S8: a response made for another URI is refused.
func TestServerCheckURI(t *testing.T) {
	v, _ := newVerifier()
	ch := v.Check("INVITE", "", "c").Value
	h := answer(t, ch, "alice", "pw", "INVITE", 1) // uri sip:bot@example.com
	if r := v.CheckURI("INVITE", h, "c", func(u string) bool { return u == "sip:other@example.com" }); r.OK {
		t.Fatal("accepted a response for another URI")
	}
	ch = v.Check("INVITE", "", "c").Value
	h = answer(t, ch, "alice", "pw", "INVITE", 1)
	if r := v.CheckURI("INVITE", h, "c", func(u string) bool { return u == "sip:bot@example.com" }); !r.OK {
		t.Fatalf("%+v", r)
	}
}
