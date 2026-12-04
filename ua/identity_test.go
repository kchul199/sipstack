package ua

import (
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"sipstack/syntax"
)

func reqWith(t *testing.T, extra string) *syntax.Message {
	t.Helper()
	return mk(t, "INVITE", "id1", "ft", "", "1", extra)
}

// req: PAI-001
func TestAssertedIdentityForms(t *testing.T) {
	m := reqWith(t, "P-Asserted-Identity: \"User A\" <sip:+15550001@example.com;user=phone>, <tel:+15550001>\r\n")
	sip, tel, ok := AssertedIdentity(m)
	if !ok || sip.User != "+15550001" || tel.User != "+15550001" {
		t.Fatalf("two forms: ok=%v sip=%q tel=%q", ok, sip.User, tel.User)
	}
	m = reqWith(t, "P-Asserted-Identity: <sip:a@example.com>\r\nP-Asserted-Identity: <tel:+15550002>\r\n")
	if _, tel, ok := AssertedIdentity(m); !ok || tel.User != "+15550002" {
		t.Fatalf("two header lines: %v %q", ok, tel.User)
	}
	for i, bad := range []string{
		"P-Asserted-Identity: <tel:+1>, <tel:+2>\r\n",                // two tel
		"P-Asserted-Identity: <sip:a@x.com>, <sips:b@x.com>\r\n",     // two sip kinds
		"P-Asserted-Identity: <sip:a@x.com>, <tel:+1>, <tel:+2>\r\n", // three
		"P-Asserted-Identity: <mailto:a@x.com>\r\n",                  // other scheme
		"P-Asserted-Identity: <<<\r\n",                               // malformed
	} {
		before := PAIIgnored.Load()
		if _, _, ok := AssertedIdentity(reqWith(t, bad)); ok {
			t.Errorf("case %d accepted", i)
		}
		if PAIIgnored.Load() != before+1 {
			t.Errorf("case %d not counted", i)
		}
	}
}

// req: PAI-002
func TestCallerIDPriority(t *testing.T) {
	both := "P-Asserted-Identity: <sip:+15550010@example.com>, <tel:+15550011>\r\n"
	if c := CallerIDOf(reqWith(t, both), true); c.Number != "+15550011" || c.Source != IDPAITel {
		t.Errorf("tel first: %+v", c)
	}
	if c := CallerIDOf(reqWith(t, "P-Asserted-Identity: <sip:+15550012@example.com>\r\n"), true); c.Number != "+15550012" || c.Source != IDPAISIP {
		t.Errorf("sip: %+v", c)
	}
	if c := CallerIDOf(reqWith(t, ""), true); c.Number != "alice" || c.Source != IDFrom {
		t.Errorf("from: %+v", c)
	}
	m := parse(t, "INVITE sip:bot@198.51.100.5 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.10;branch=z9hG4bKan\r\n"+
		"From: \"Anonymous\" <sip:anonymous@anonymous.invalid>;tag=1\r\nTo: <sip:bot@example.com>\r\nCall-ID: an\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
	if c := CallerIDOf(m, true); c.Number != "" || c.Source != IDNone {
		t.Errorf("anonymous: %+v", c)
	}
}

// req: PAI-003
func TestCallerIDUntrusted(t *testing.T) {
	m := reqWith(t, "P-Asserted-Identity: <tel:+15550020>\r\n")
	before := PAIIgnored.Load()
	if c := CallerIDOf(m, false); c.Source != IDFrom || c.Number != "alice" {
		t.Errorf("untrusted PAI used: %+v", c)
	}
	if PAIIgnored.Load() != before+1 {
		t.Error("untrusted PAI not counted")
	}
	// through the server: the fake peer is 192.0.2.10
	a := &app{}
	for _, tc := range []struct {
		list []netip.Prefix
		want IDSource
	}{
		{nil, IDFrom}, // empty list trusts nobody
		{[]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, IDFrom},
		{[]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, IDPAITel},
	} {
		_, s := newServer(t, a, ServerConfig{TrustedPeers: tc.list})
		c := &Call{Req: m, srv: s, tx: &fakeTx{req: m}}
		if got := c.CallerID().Source; got != tc.want {
			t.Errorf("trusted %v: source %v, want %v", tc.list, got, tc.want)
		}
	}
}

// req: PAI-004
func TestCallerIDPrivacyAndLogs(t *testing.T) {
	for v, want := range map[string]bool{"id": true, "user; critical": true, "header": true, "none": false, "session": false} {
		c := CallerIDOf(reqWith(t, "Privacy: "+v+"\r\nP-Asserted-Identity: <tel:+15550030>\r\n"), true)
		if c.Restricted != want {
			t.Errorf("Privacy %q: restricted %v", v, c.Restricted)
		}
		if c.Number != "+15550030" {
			t.Errorf("Privacy %q: number withheld from the app", v)
		}
	}
	c := CallerID{Number: "+15550031", Source: IDPAITel, Restricted: true}
	var b strings.Builder
	slog.New(slog.NewTextHandler(&b, nil)).Info("call", "caller", c)
	if strings.Contains(b.String(), "5550031") || strings.Contains(c.String(), "5550031") {
		t.Fatalf("number in log: %s / %s", b.String(), c)
	}
	if !strings.Contains(b.String(), "pai-tel") {
		t.Fatalf("log lacks the source: %s", b.String())
	}
}

// req: PAI-005, PAI-006
func TestOutgoingIdentity(t *testing.T) {
	send := func(trusted []netip.Prefix, id Identity, hdrs [][2]string) *syntax.Message {
		cl := &fakeClient{}
		u := NewUAC(UACConfig{Contact: "sip:bot@198.51.100.5:5060", TrustedPeers: trusted}, nil)
		d := NewDialer(fullClient{cl, poster{}}, []*UAC{u})
		if _, err := d.Invite(InviteOpts{Target: "sip:bob@example.com", From: "sip:+15550040@example.com", To: "sip:bob@example.com", NextHop: nextHop, Identity: id, Headers: hdrs}, &uacApp{}); err != nil {
			t.Fatal(err)
		}
		return cl.invites[0].req
	}
	hop := []netip.Prefix{netip.PrefixFrom(nextHop.Addr(), 32)}
	r := send(hop, Identity{PAI: "tel:+15550040", Hide: true}, nil)
	if v, _ := r.Headers.Get("P-Asserted-Identity"); v != "<tel:+15550040>" {
		t.Errorf("PAI %q", v)
	}
	if v, _ := r.Headers.Get("Privacy"); v != "id" {
		t.Errorf("Privacy %q", v)
	}
	f, _ := r.From()
	if f.URI.String() != AnonymousFrom || f.DisplayName != "Anonymous" || f.Tag() == "" {
		t.Errorf("From %q %q", f.DisplayName, f.URI.String())
	}
	// PAI-006: an untrusted next hop gets no PAI, from Identity or from Headers
	before := PAIStripped.Load()
	r = send(nil, Identity{PAI: "tel:+15550040"}, [][2]string{{"P-Asserted-Identity", "<tel:+15550041>"}})
	if r.Headers.Count("P-Asserted-Identity") != 0 {
		t.Error("PAI sent to an untrusted next hop")
	}
	if PAIStripped.Load() != before+1 {
		t.Error("strip not counted")
	}
	if f, _ := r.From(); f.URI.User != "+15550040" {
		t.Errorf("From changed without Hide: %q", f.URI.User)
	}
}

// req: PAI-006
func TestStripPAI(t *testing.T) {
	trust := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	m := reqWith(t, "P-Asserted-Identity: <tel:+15550050>\r\n")
	StripPAI(m, netip.MustParseAddrPort("10.1.2.3:5060"), trust)
	if m.Headers.Count("P-Asserted-Identity") != 1 {
		t.Fatal("stripped toward a trusted hop")
	}
	StripPAI(m, netip.MustParseAddrPort("192.0.2.1:5060"), trust)
	if m.Headers.Count("P-Asserted-Identity") != 0 {
		t.Fatal("kept toward an untrusted hop")
	}
	// Remote-Party-ID is an assertion too (design review D5)
	m = reqWith(t, "Remote-Party-ID: <tel:+15550050>;party=calling;screen=yes\r\n")
	StripPAI(m, netip.MustParseAddrPort("192.0.2.1:5060"), trust)
	if m.Headers.Count("Remote-Party-ID") != 0 {
		t.Fatal("RPID kept toward an untrusted hop")
	}
}

// A sips: request gets a sips: Contact; a TLS Contact in the transport=tls
// form loses that parameter in sips (D-47, RFC 5630 §3.2.2).
// req: TLS-018
func TestSipsContact(t *testing.T) {
	for in, want := range map[string]string{
		"sip:vbgw@192.0.2.1:5061;transport=tls": "sips:vbgw@192.0.2.1:5061",
		"sip:vbgw@192.0.2.1:5061":               "sips:vbgw@192.0.2.1:5061",
		"sips:vbgw@192.0.2.1:5061":              "sips:vbgw@192.0.2.1:5061",
	} {
		if got := sipsContact(in); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
}
