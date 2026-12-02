package auth

import (
	"crypto/sha512"
	"encoding/hex"
	"strings"
	"testing"
)

// RFC 7616 §3.9.1 example inputs.
const (
	exUser   = "Mufasa"
	exRealm  = "http-auth@example.org"
	exSecret = "Circle of Life"
	exURI    = "/dir/index.html"
	exNonce  = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"
	exCnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"
)

// req: AUT-001
func TestParseChallenge(t *testing.T) {
	c, err := ParseChallenge(`Digest realm="example.org", nonce="abc\"d", opaque="op", algorithm=SHA-256, qop="auth,auth-int", stale=TRUE`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Realm != "example.org" || c.Nonce != `abc"d` || c.Opaque != "op" || c.Algorithm != "SHA-256" || !c.Stale ||
		len(c.QOP) != 2 || c.QOP[0] != "auth" || c.QOP[1] != "auth-int" {
		t.Fatalf("%+v", c)
	}
	c, _ = ParseChallenge(`digest realm="r", nonce="n"`)
	if c.Algorithm != "MD5" || c.Stale || len(c.QOP) != 0 {
		t.Fatalf("defaults %+v", c)
	}
	for _, bad := range []string{`Basic realm="x"`, `Digest realm="x"`, `Digest realm="x, nonce="y"`, `Digest realm=x, realm=y, nonce=n`, `Digest =x, nonce=n`} {
		if _, err := ParseChallenge(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// req: AUT-002
func TestResponseMD5(t *testing.T) {
	got, _ := Response("MD5", exUser, exRealm, exSecret, "GET", exURI, exNonce, "00000001", exCnonce, "auth")
	if got != "8ca523f5e9506fed4657c9700eebdbec" {
		t.Fatalf("got %s", got)
	}
}

// req: AUT-003
func TestResponseSHA256(t *testing.T) {
	got, _ := Response("SHA-256", exUser, exRealm, exSecret, "GET", exURI, exNonce, "00000001", exCnonce, "auth")
	if got != "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1" {
		t.Fatalf("got %s", got)
	}
}

// req: AUT-004
// Checks the formula against an independent SHA-512/256 computation with the
// Mufasa input. The published vector is RFC 7616 §3.9.2 (user "Jäsøn Doe",
// realm api@example.org); it is not used here because its exact values could
// not be copied from the RFC text in this environment (open item, AUT-004).
func TestResponseSHA512_256(t *testing.T) {
	h := func(s string) string { x := sha512.Sum512_256([]byte(s)); return hex.EncodeToString(x[:]) }
	want := h(h(exUser+":"+exRealm+":"+exSecret) + ":" + exNonce + ":00000001:" + exCnonce + ":auth:" + h("GET:"+exURI))
	got, _ := Response("SHA-512-256", exUser, exRealm, exSecret, "GET", exURI, exNonce, "00000001", exCnonce, "auth")
	if got != want || len(got) != 64 {
		t.Fatalf("got %s want %s", got, want)
	}
	if _, err := Response("SHA3", "u", "r", "s", "GET", "/", "n", "", "", ""); err == nil {
		t.Fatal("unknown algorithm accepted")
	}
}

// req: AUT-005, AUT-006
func TestAuthorizationFields(t *testing.T) {
	c := Challenge{Realm: exRealm, Nonce: exNonce, Opaque: "opq", Algorithm: "SHA-256", QOP: []string{"auth"}}
	s := NewSession(exUser, exSecret, c)
	s.Rand = func() string { return exCnonce }
	v1, err := s.Authorization("GET", exURI)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{`username="Mufasa"`, `realm="` + exRealm + `"`, `nonce="` + exNonce + `"`, `uri="` + exURI + `"`,
		`response="753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"`, `algorithm=SHA-256`, `qop=auth`, `nc=00000001`, `cnonce="` + exCnonce + `"`, `opaque="opq"`} {
		if !strings.Contains(v1, f) {
			t.Errorf("missing %s in %s", f, v1)
		}
	}
	v2, _ := s.Authorization("GET", exURI)
	if !strings.Contains(v2, "nc=00000002") {
		t.Fatalf("second: %s", v2)
	}
	s.Update(Challenge{Realm: exRealm, Nonce: "newnonce", Algorithm: "SHA-256", QOP: []string{"auth"}})
	v3, _ := s.Authorization("GET", exURI)
	if !strings.Contains(v3, "nc=00000001") || !strings.Contains(v3, `nonce="newnonce"`) {
		t.Fatalf("new nonce restarts nc: %s", v3)
	}
	// no qop: no nc, no cnonce
	v4, _ := NewSession("u", "p", Challenge{Realm: "r", Nonce: "n", Algorithm: "MD5"}).Authorization("INVITE", "sip:a@b.example")
	if strings.Contains(v4, "nc=") || strings.Contains(v4, "cnonce") || strings.Contains(v4, "qop") {
		t.Fatalf("rfc2069 style: %s", v4)
	}
	if _, err := NewSession("u", "p", Challenge{Realm: "r", Nonce: "n", Algorithm: "MD5", QOP: []string{"auth-int"}}).Authorization("INVITE", "sip:a@b.example"); err != ErrNoQOP {
		t.Fatalf("auth-int only: %v", err)
	}
}

func TestPreference(t *testing.T) {
	if !(Preference("SHA-512-256") > Preference("SHA-256") && Preference("SHA-256") > Preference("MD5") && Preference("MD5") > Preference("X")) {
		t.Fatal("order")
	}
}
