package syntax

import "testing"

func u(t *testing.T, s string) URI {
	t.Helper()
	got, err := ParseURI(s)
	if err != nil {
		t.Fatalf("ParseURI(%q): %v", s, err)
	}
	return got
}

// req: URI-001
func TestURI001_Scheme(t *testing.T) {
	a, b := u(t, "SIP:alice@atlanta.com"), u(t, "sip:alice@atlanta.com")
	if a.Scheme != "sip" || !a.Equal(b) {
		t.Fatalf("%+v", a)
	}
	if u(t, "SIPS:a@b").Scheme != "sips" {
		t.Fatal("sips")
	}
	for _, bad := range []string{"http://x", "alice@atlanta.com", ":x", "sip", ""} {
		if _, err := ParseURI(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

// req: URI-002
func TestURI002_UserPassword(t *testing.T) {
	x := u(t, "sip:alice:secret@atlanta.com")
	if x.User != "alice" || x.Password != "secret" || !x.HasPassword || x.Host != "atlanta.com" {
		t.Fatalf("%+v", x)
	}
	y := u(t, "sip:atlanta.com")
	if y.User != "" || y.HasPassword || y.Host != "atlanta.com" {
		t.Fatalf("%+v", y)
	}
	z := u(t, "sip:alice;day=tuesday@atlanta.com") // ';' inside the user part (RFC 3261 §19.1.1)
	if z.User != "alice;day=tuesday" || z.Host != "atlanta.com" || len(z.Params) != 0 {
		t.Fatalf("%+v", z)
	}
	if w := u(t, "sip:+1-212-555-1212:1234@gateway.com;user=phone"); w.User != "+1-212-555-1212" || w.Password != "1234" || !w.HasParam("user") {
		t.Fatalf("%+v", w)
	}
}

// req: URI-003
func TestURI003_Host(t *testing.T) {
	cases := map[string]HostKind{"sip:a@example.com": HostDomain, "sip:a@192.0.2.4": HostIPv4, "sip:a@[2001:db8::10]": HostIPv6, "sip:host_1.example-x.org": HostDomain}
	for in, kind := range cases {
		if got := u(t, in); got.HostKind != kind {
			t.Errorf("%s: kind %v", in, got.HostKind)
		}
	}
	if x := u(t, "sip:a@[2001:db8::10]:5070"); x.Host != "2001:db8::10" || x.Port != 5070 {
		t.Fatalf("%+v", x)
	}
	// 999.1.1.1 is not an IPv4 address; it is accepted only as a domain-shaped name
	if x := u(t, "sip:a@999.1.1.1"); x.HostKind != HostDomain {
		t.Fatalf("%+v", x)
	}
}

// req: URI-004
func TestURI004_Port(t *testing.T) {
	if x := u(t, "sip:a@b:5060"); x.Port != 5060 {
		t.Fatal(x.Port)
	}
	if x := u(t, "sip:a@b"); x.Port != 0 {
		t.Fatal(x.Port)
	}
	if x := u(t, "sip:a@b:65535"); x.Port != 65535 {
		t.Fatal(x.Port)
	}
	for _, bad := range []string{"sip:a@b:0", "sip:a@b:65536", "sip:a@b:", "sip:a@b:12a", "sip:a@b:-1", "sip:a@b:123456"} {
		if _, err := ParseURI(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

// req: URI-005
func TestURI005_Params(t *testing.T) {
	x := u(t, "sip:alice@atlanta.com;transport=tcp;lr;user=phone;ttl=15;maddr=239.255.255.1;method=INVITE")
	for _, n := range []string{"transport", "lr", "user", "ttl", "maddr", "method"} {
		if !x.HasParam(n) {
			t.Errorf("missing %s", n)
		}
	}
	if p, _ := x.Param("lr"); p.HasValue {
		t.Fatal("lr has no value")
	}
	if p, _ := x.Param("TRANSPORT"); p.Value != "tcp" {
		t.Fatal("name lookup must be case-insensitive")
	}
	if p, _ := u(t, "sip:a@b;x=").Param("x"); !p.HasValue || p.Value != "" {
		t.Fatal("empty value must differ from no value")
	}
}

// req: URI-006
func TestURI006_Headers(t *testing.T) {
	x := u(t, "sip:alice@atlanta.com?subject=project%20x&priority=urgent")
	if len(x.Headers) != 2 || x.Headers[0].Name != "subject" || x.Headers[0].Value != "project%20x" || x.Headers[1].Value != "urgent" {
		t.Fatalf("%+v", x.Headers)
	}
	if x := u(t, "sip:a@b;lr?Replaces=abc%40x%3Bto-tag%3D1"); len(x.Headers) != 1 || !x.HasParam("lr") {
		t.Fatalf("%+v", x)
	}
	// '@' is not allowed unescaped in a header value; by the grammar the text
	// before it is the user part, "?" being a user character (RFC 4475 "intmeth").
	if x := u(t, "sip:atlanta.com?Replaces=a@b"); x.User != "atlanta.com?Replaces=a" || x.Host != "b" || len(x.Headers) != 0 {
		t.Fatalf("%+v", x)
	}
}

// req: URI-007
func TestURI007_Escapes(t *testing.T) {
	if x := u(t, "sip:%61lice@atlanta.com"); x.UserDecoded() != "alice" || x.User != "%61lice" {
		t.Fatalf("%+v", x)
	}
	if x := u(t, "sip:a%40b@host"); x.UserDecoded() != "a@b" {
		t.Fatal(x.UserDecoded())
	}
	for _, bad := range []string{"sip:%6@h", "sip:%zz@h", "sip:a%@h", "sip:a@h;x=%g1"} {
		if _, err := ParseURI(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

// req: URI-008
func TestURI008_Tel(t *testing.T) {
	x := u(t, "tel:+358-555-1234567;postd=pp22;phone-context=example.com")
	if x.Scheme != "tel" || x.User != "+358-555-1234567" || !x.HasParam("postd") || !x.HasParam("phone-context") {
		t.Fatalf("%+v", x)
	}
	if !u(t, "tel:+1-212-555-0100").Equal(u(t, "tel:+12125550100")) {
		t.Fatal("visual separators must be ignored")
	}
	if _, err := ParseURI("tel:"); err == nil {
		t.Fatal("empty tel accepted")
	}
	if got := x.String(); got != "tel:+358-555-1234567;postd=pp22;phone-context=example.com" {
		t.Fatal(got)
	}
}

// req: URI-009
func TestURI009_Invalid(t *testing.T) {
	for _, bad := range []string{
		"sip:", "sip:@host", "sip:alice@", "sip:alice@:5060", "sip:a@[::1", "sip:a@[::1]x", "sip:a@[1.2.3.4]", "sip:a@[fe80::1%eth0]",
		"sip:a@b c", "sip:a b@host", "sip:a@b;", "sip:a@b;;lr", "sip:a@b?", "sip:a@b?x", "sip:a@b?=v", "sip:a@-bad.com", "sip:a@bad-.com", "sip:a@b..c",
		"sip:a@b<c>", "sip:a@b;x=\"q\"",
	} {
		if _, err := ParseURI(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

// req: URI-010
func TestURI010_EqualCase(t *testing.T) {
	eq := [][2]string{
		{"sip:%61lice@atlanta.com;transport=TCP", "sip:alice@AtLanTa.CoM;Transport=tcp"},
		{"SIP:alice@atlanta.com", "sip:alice@ATLANTA.COM"},
	}
	for _, p := range eq {
		if !u(t, p[0]).Equal(u(t, p[1])) {
			t.Errorf("%q != %q", p[0], p[1])
		}
	}
	ne := [][2]string{
		{"sip:alice@atlanta.com", "sip:ALICE@atlanta.com"},       // user is case-sensitive
		{"sip:alice:Pw@atlanta.com", "sip:alice:pw@atlanta.com"}, // password too
		{"sip:alice@atlanta.com", "sips:alice@atlanta.com"},      // scheme
		{"sip:alice@atlanta.com", "sip:alice@atlanta.com:5060"},  // omitted port != explicit default
		{"sip:alice@atlanta.com", "sip:bob@atlanta.com"},
		{"sip:alice:x@atlanta.com", "sip:alice@atlanta.com"},
	}
	for _, p := range ne {
		if u(t, p[0]).Equal(u(t, p[1])) {
			t.Errorf("%q == %q", p[0], p[1])
		}
	}
}

// req: URI-011
func TestURI011_EqualEscapes(t *testing.T) {
	if !u(t, "sip:%61lice@atlanta.com").Equal(u(t, "sip:alice@atlanta.com")) {
		t.Fatal("%61 != a")
	}
	if !u(t, "sip:a%2fb@h").Equal(u(t, "sip:a%2Fb@h")) {
		t.Fatal("hex case")
	}
	if u(t, "sip:a%2fb@h").Equal(u(t, "sip:a/b@h")) { // '/' is reserved: the escape is not the same thing
		t.Fatal("reserved escape equated with the literal")
	}
	// RFC 3261 §19.1.4 example: %40 stays an escape
	if !u(t, "sip:biloxi.com?to=sip:bob%40biloxi.com").Equal(u(t, "sip:biloxi.com?to=sip:bob%40biloxi.com")) {
		t.Fatal("same escapes")
	}
}

// req: URI-012
func TestURI012_OneSidedParams(t *testing.T) {
	for _, p := range []string{"user=phone", "ttl=5", "method=INVITE", "maddr=1.2.3.4"} {
		if u(t, "sip:a@b;"+p).Equal(u(t, "sip:a@b")) || u(t, "sip:a@b").Equal(u(t, "sip:a@b;"+p)) {
			t.Errorf("%s on one side only must differ", p)
		}
		if !u(t, "sip:a@b;"+p).Equal(u(t, "sip:a@b;"+p)) {
			t.Errorf("%s on both sides must match", p)
		}
	}
	if u(t, "sip:a@b;user=phone").Equal(u(t, "sip:a@b;user=ip")) {
		t.Fatal("different values")
	}
}

// req: URI-013
func TestURI013_OtherParams(t *testing.T) {
	// RFC 3261 §19.1.4 examples
	if !u(t, "sip:carol@chicago.com").Equal(u(t, "sip:carol@chicago.com;newparam=5")) {
		t.Fatal("newparam on one side is ignored")
	}
	if !u(t, "sip:carol@chicago.com;security=on").Equal(u(t, "sip:carol@chicago.com;newparam=5")) {
		t.Fatal("different unknown params on each side")
	}
	if !u(t, "sip:biloxi.com;transport=tcp;method=REGISTER?to=sip:bob%40biloxi.com").Equal(u(t, "sip:biloxi.com;method=REGISTER;transport=tcp?to=sip:bob%40biloxi.com")) {
		t.Fatal("parameter order")
	}
	if u(t, "sip:carol@chicago.com;security=on").Equal(u(t, "sip:carol@chicago.com;security=off")) {
		t.Fatal("same param, different value")
	}
	if !u(t, "sip:carol@chicago.com;lr").Equal(u(t, "sip:carol@chicago.com;lr")) {
		t.Fatal("lr")
	}
}

// req: URI-014
func TestURI014_HeadersEqual(t *testing.T) {
	if !u(t, "sip:alice@atlanta.com?subject=project%20x&priority=urgent").Equal(u(t, "sip:alice@atlanta.com?priority=urgent&subject=project%20x")) {
		t.Fatal("header order")
	}
	if u(t, "sip:alice@atlanta.com?subject=a").Equal(u(t, "sip:alice@atlanta.com")) {
		t.Fatal("header on one side only must differ")
	}
	if u(t, "sip:alice@atlanta.com?subject=a").Equal(u(t, "sip:alice@atlanta.com?subject=b")) {
		t.Fatal("different header values")
	}
	if !u(t, "sip:alice@atlanta.com?Subject=A").Equal(u(t, "sip:alice@atlanta.com?subject=a")) {
		t.Fatal("header name case")
	}
}

// req: URI-015
func TestURI015_StringRoundtrip(t *testing.T) {
	for _, in := range []string{
		"sip:alice@atlanta.com", "sips:alice:pw@[2001:db8::1]:5061;transport=tls;lr?subject=x%20y&a=b", "sip:atlanta.com", "tel:+1-212-555-0100;phone-context=x",
		"sip:%61lice@host.example;x=;y", "sip:alice;day=tuesday@atlanta.com", "sip:a@192.0.2.1:5060",
	} {
		x := u(t, in)
		y := u(t, x.String())
		if !x.Equal(y) || x.String() != y.String() {
			t.Errorf("%q -> %q", in, x.String())
		}
	}
}

// Regression found by fuzzing: repeated parameter names must not break reflexivity or symmetry.
func TestURIEqualRepeatedParams(t *testing.T) {
	a, b := u(t, "sip:0;0=0;0"), u(t, "sip:0;0;0=0")
	if !a.Equal(a) || !b.Equal(b) || a.Equal(b) != b.Equal(a) {
		t.Fatal("Equal must be reflexive and symmetric")
	}
	h1, h2 := u(t, "sip:h?a=1&a=2"), u(t, "sip:h?a=1&a=1")
	if h1.Equal(h2) || h2.Equal(h1) || !h1.Equal(h1) {
		t.Fatal("repeated URI headers")
	}
}
