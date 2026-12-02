package syntax

import (
	"strings"
	"testing"
)

func viaOf(t *testing.T, v string) Via {
	t.Helper()
	got, err := parseVia(v)
	if err != nil {
		t.Fatalf("parseVia(%q): %v", v, err)
	}
	return got
}

// req: SYN-040
func TestSYN040_ViaFields(t *testing.T) {
	v := viaOf(t, "SIP/2.0/UDP pc33.atlanta.com:5070;branch=z9hG4bK1")
	if v.Protocol != "SIP" || v.Version != "2.0" || v.Transport != "UDP" || v.Host != "pc33.atlanta.com" || v.Port != 5070 {
		t.Fatalf("%+v", v)
	}
	v = viaOf(t, "SIP / 2.0 / tcp  host ;branch=z9hG4bK1") // whitespace around slashes, lower-case transport
	if v.Transport != "TCP" || v.Host != "host" || v.Port != 0 {
		t.Fatalf("%+v", v)
	}
	for _, bad := range []string{"", "SIP/2.0", "SIP/2.0/UDP", "SIP/2.0/UDP ", "SIP/2.0/UDP host:xx", "SIP/2.0/UDP [::1", "SIP/2.0/UDP host:99999", "UDP host"} {
		if _, err := parseVia(bad); err == nil {
			t.Errorf("parseVia(%q) should fail", bad)
		}
	}
}

// req: SYN-041
func TestSYN041_ViaParams(t *testing.T) {
	v := viaOf(t, "SIP/2.0/UDP h;branch=z9hG4bKabc;received=192.0.2.1;maddr=224.2.0.1;ttl=16")
	if v.Branch() != "z9hG4bKabc" || v.Received() != "192.0.2.1" || v.Maddr() != "224.2.0.1" {
		t.Fatalf("%+v", v)
	}
	if ttl, ok := v.TTL(); !ok || ttl != 16 {
		t.Fatalf("ttl %d %v", ttl, ok)
	}
	if _, ok := viaOf(t, "SIP/2.0/UDP h;ttl=300").TTL(); ok {
		t.Fatal("ttl 300 accepted")
	}
	if got := viaOf(t, "SIP/2.0/UDP h;BRANCH=z9hG4bKx").Branch(); got != "z9hG4bKx" {
		t.Fatalf("param name must be case-insensitive: %q", got)
	}
}

// req: SYN-042
func TestSYN042_Rport(t *testing.T) {
	if p, n := viaOf(t, "SIP/2.0/UDP h;rport;branch=z9hG4bK1").Rport(); !p || n != 0 {
		t.Fatalf("valueless: %v %d", p, n)
	}
	if p, n := viaOf(t, "SIP/2.0/UDP h;rport=5062").Rport(); !p || n != 5062 {
		t.Fatalf("valued: %v %d", p, n)
	}
	if p, _ := viaOf(t, "SIP/2.0/UDP h").Rport(); p {
		t.Fatal("absent reported present")
	}
}

// req: SYN-043
func TestSYN043_ViaIPv6(t *testing.T) {
	v := viaOf(t, "SIP/2.0/UDP [2001:db8::9:1]:5070;branch=z9hG4bK1")
	if !v.IPv6 || v.Host != "2001:db8::9:1" || v.Port != 5070 {
		t.Fatalf("%+v", v)
	}
	if v := viaOf(t, "SIP/2.0/TCP [::1]"); v.Host != "::1" || v.Port != 0 {
		t.Fatalf("%+v", v)
	}
	if s := viaOf(t, "SIP/2.0/UDP [::1]:5060;rport").String(); s != "SIP/2.0/UDP [::1]:5060;rport" {
		t.Fatal(s)
	}
}

func na(t *testing.T, v string) NameAddr {
	t.Helper()
	got, err := parseNameAddr("From", v, true)
	if err != nil {
		t.Fatalf("%q: %v", v, err)
	}
	return got
}

// req: SYN-044
func TestSYN044_NameAddr(t *testing.T) {
	a := na(t, `"Bob \"B\" Smith" <sip:bob@biloxi.com>`)
	b := na(t, `Bob Smith <sip:bob@biloxi.com>`)
	c := na(t, `sip:bob@biloxi.com`)
	d := na(t, `<sip:bob@biloxi.com>`)
	if a.DisplayName != `Bob "B" Smith` || b.DisplayName != "Bob Smith" || c.DisplayName != "" {
		t.Fatalf("%q %q %q", a.DisplayName, b.DisplayName, c.DisplayName)
	}
	for _, x := range []NameAddr{a, b, c, d} {
		if !x.URI.Equal(a.URI) {
			t.Fatalf("URI differs: %v", x.URI)
		}
	}
	// addr-spec: ";tag" belongs to the header, not the URI
	e := na(t, "sip:alice@atlanta.com;tag=99")
	if len(e.URI.Params) != 0 || e.Tag() != "99" {
		t.Fatalf("%+v", e)
	}
	// name-addr: ";lr" inside <> belongs to the URI
	f := na(t, "<sip:p.example.com;lr>;q=0.5")
	if !f.URI.HasParam("lr") || len(f.Params) != 1 {
		t.Fatalf("%+v", f)
	}
	for _, bad := range []string{``, `"unterminated <sip:a@b>`, `<sip:a@b`, `Bob <>`, `Bob "x" <sip:a@b>`, `<sip:a@b>;`, `<sip:a@b>garbage`} {
		if _, err := parseNameAddr("From", bad, false); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
	if s := a.String(); !strings.Contains(s, `"Bob \"B\" Smith" <sip:bob@biloxi.com>`) {
		t.Fatal(s)
	}
}

// req: SYN-045
func TestSYN045_Tag(t *testing.T) {
	m := mustParse(t, invite("", ""))
	f, _ := m.From()
	to, _ := m.To()
	if f.Tag() != "1928301774" || to.Tag() != "" {
		t.Fatalf("from=%q to=%q", f.Tag(), to.Tag())
	}
}

// req: SYN-046
func TestSYN046_ContactStar(t *testing.T) {
	m := mustParse(t, invite("Contact: *\r\nExpires: 0\r\n", ""))
	c, err := m.Contact()
	if err != nil || len(c) != 1 || !c[0].Star {
		t.Fatalf("%+v %v", c, err)
	}
	m = mustParse(t, invite("Contact: <sip:a@b>\r\n", ""))
	if c, _ := m.Contact(); c[0].Star {
		t.Fatal("star set on a normal contact")
	}
	if _, err := parseNameAddr("From", "*", false); err == nil {
		t.Fatal("'*' accepted in From")
	}
}

// req: SYN-047
func TestSYN047_ContactParams(t *testing.T) {
	c := na(t, "<sip:a@b>;q=0.7;expires=3600")
	if q, ok := c.Q(); !ok || q != 0.7 {
		t.Fatalf("q %v %v", q, ok)
	}
	if e, ok := c.Expires(); !ok || e != 3600 {
		t.Fatalf("expires %v %v", e, ok)
	}
	if _, ok := na(t, "<sip:a@b>;q=2").Q(); ok {
		t.Fatal("q=2 accepted")
	}
	if _, ok := na(t, "<sip:a@b>").Expires(); ok {
		t.Fatal("absent expires reported present")
	}
}

// req: SYN-048, OPS-008
func TestSYN048_CSeq(t *testing.T) {
	cs, err := parseCSeq("4294967295 INVITE")
	if err != nil || cs.Num != 4294967295 || cs.Method != INVITE {
		t.Fatalf("%+v %v", cs, err)
	}
	for _, bad := range []string{"4294967296 INVITE", "-1 INVITE", "1", "x INVITE", "1 INVITE extra", "99999999999 INVITE", "1 IN VITE", ""} {
		if _, err := parseCSeq(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
	if cs, err := parseCSeq("0 REGISTER"); err != nil || cs.Num != 0 {
		t.Fatalf("%+v %v", cs, err)
	}
}

// req: SYN-049
func TestSYN049_CallID(t *testing.T) {
	for _, id := range []string{"abc@host", "abcdef0123", "a.b-c_d!%*+`'~@x"} {
		m := mustParse(t, strings.Replace(invite("", ""), "a84b4c76e66710@pc33.atlanta.com", id, 1))
		if got, err := m.CallID(); err != nil || got != id {
			t.Errorf("%q: got %q %v", id, got, err)
		}
	}
}

// req: SYN-050
func TestSYN050_MaxForwards(t *testing.T) {
	for in, want := range map[string]int{"0": 0, "70": 70, "255": 255} {
		m := mustParse(t, strings.Replace(invite("", ""), "Max-Forwards: 70", "Max-Forwards: "+in, 1))
		if got, err := m.MaxForwards(); err != nil || got != want {
			t.Errorf("%s: %d %v", in, got, err)
		}
	}
	for _, bad := range []string{"256", "-1", "abc", "", "7 0"} {
		_, err := ParseMessage([]byte(strings.Replace(invite("", ""), "Max-Forwards: 70", "Max-Forwards: "+bad, 1)), Limits{})
		if err == nil {
			t.Errorf("Max-Forwards %q should fail", bad)
		}
	}
}

// req: SYN-051
func TestSYN051_ContentHeaders(t *testing.T) {
	m := mustParse(t, invite("Content-Type: Application/SDP ; charset=utf-8\r\nContent-Length: 2\r\n", "ab"))
	ct, err := m.ContentType()
	if err != nil || ct.MediaType() != "application/sdp" || len(ct.Params) != 1 || ct.Params[0].Value != "utf-8" {
		t.Fatalf("%+v %v", ct, err)
	}
	if n, ok, err := m.ContentLength(); n != 2 || !ok || err != nil {
		t.Fatalf("%d %v %v", n, ok, err)
	}
	m = mustParse(t, invite("Content-Type: nonsense\r\n", ""))
	if _, err := m.ContentType(); err == nil {
		t.Fatal("bad Content-Type accepted")
	}
}

// req: SYN-052
func TestSYN052_Cache(t *testing.T) {
	m := mustParse(t, invite("Contact: <sip:a@b>\r\n", ""))
	_, _ = m.Contact()
	before := m.parses
	for i := 0; i < 5; i++ {
		_, _ = m.Contact()
		_, _ = m.Via()
		_, _ = m.CSeq()
	}
	if m.parses != before {
		t.Fatalf("reparsed: %d -> %d", before, m.parses)
	}
	// changing a header invalidates the cache
	m.Headers.Set("CSeq", "7 INVITE")
	cs, _ := m.CSeq()
	if cs.Num != 7 || m.parses == before {
		t.Fatalf("stale cache: %+v", cs)
	}
}

// req: SYN-053
func TestSYN053_OptionalHeaderErrors(t *testing.T) {
	m := mustParse(t, invite("Contact: <sip:broken\r\nContent-Type: nonsense\r\n", "")) // parses; only access fails
	if _, err := m.Contact(); err == nil {
		t.Fatal("Contact should fail on access")
	}
	if _, err := m.ContentType(); err == nil {
		t.Fatal("Content-Type should fail on access")
	}
	if _, err := m.Via(); err != nil {
		t.Fatalf("other headers must be unaffected: %v", err)
	}
	if v, err := m.CallID(); err != nil || v == "" {
		t.Fatal(err)
	}
}
