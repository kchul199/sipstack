package syntax

import "testing"

// Regression tests for the RFC review of the syntax package (findings R1-R5).

// req: SYN-030, UAS-013
// R1: a well-formed Request-URI with a scheme we do not handle is not a
// structural error. The framing stays intact, so the answer is 416 and a
// stream connection is kept.
func TestR1_UnsupportedSchemeIs416(t *testing.T) {
	s := "INVITE http://example.com/x SIP/2.0\r\n" + baseHeaders + "\r\n"
	m, err := ParseMessage([]byte(s), Limits{})
	pe := wantCode(t, s, Limits{}, ErrUnsupportedScheme)
	if pe.Status() != 416 || pe.Code.Structural() {
		t.Fatalf("status %d structural %v", pe.Status(), pe.Code.Structural())
	}
	if m == nil || m.RequestURI.Scheme != "http" || m.RequestURI.String() != "http://example.com/x" {
		t.Fatalf("partial message lost the URI: %+v", m)
	}
	if got := Dispose(err, m, Stream); got.Respond != 416 || got.Close {
		t.Errorf("stream: %+v", got)
	}
	if got := Dispose(err, m, Datagram); got.Respond != 416 {
		t.Errorf("datagram with readable Via: %+v", got)
	}
	// still malformed: no scheme, or characters that cannot be an absoluteURI
	for _, bad := range []string{"INVITE nonsense SIP/2.0\r\n", "INVITE 1ttp://x SIP/2.0\r\n", "INVITE http: SIP/2.0\r\n"} {
		wantCode(t, bad+baseHeaders+"\r\n", Limits{}, ErrBadRequestURI)
	}
}

// req: URI-009
// R2: "[" and "]" are legal in URI parameter and header values (RFC 3261 §25).
func TestR2_BracketsInParams(t *testing.T) {
	for _, in := range []string{
		"sip:u@h;maddr=[2001:db8::1]",
		"sip:u@h;x=[a]",
		"sip:u@h?Subject=[x]",
	} {
		u, err := ParseURI(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if u.String() != in {
			t.Errorf("round trip %q -> %q", in, u.String())
		}
	}
	if _, err := ParseURI("sip:[a]@h"); err == nil {
		t.Error("brackets are still invalid in the user part")
	}
}

// req: SYN-049
// R3: Call-ID is word ["@" word]; the word alphabet includes < > " [ ] { } ? / :
func TestR3_CallIDWordAlphabet(t *testing.T) {
	ok := []string{"a84b4c76e66710@pc33.atlanta.com", "<a>b", `x"y`, "a[1]{2}?/:b", "a@b", "intmeth~1"}
	for _, id := range ok {
		s := "INVITE sip:bob@biloxi.com SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\nMax-Forwards: 70\r\nTo: <sip:bob@biloxi.com>\r\nFrom: <sip:alice@atlanta.com>;tag=1\r\nCall-ID: " + id + "\r\nCSeq: 1 INVITE\r\n\r\n"
		m, err := ParseMessage([]byte(s), Limits{})
		if err != nil {
			t.Errorf("%q: %v", id, err)
			continue
		}
		if got, _ := m.CallID(); got != id {
			t.Errorf("got %q want %q", got, id)
		}
	}
	for _, id := range []string{"a b", "a,b", "a;b", "a@b@c", "@b", "a@", "a=b", "a#b"} {
		s := "INVITE sip:bob@biloxi.com SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\nMax-Forwards: 70\r\nTo: <sip:bob@biloxi.com>\r\nFrom: <sip:alice@atlanta.com>;tag=1\r\nCall-ID: " + id + "\r\nCSeq: 1 INVITE\r\n\r\n"
		wantCode(t, s, Limits{}, ErrBadHeaderValue)
	}
}

// req: URI-010
// R4: RFC 5954 §4.2 - IPv6 hosts are equal when they are the same address, in any spelling.
func TestR4_IPv6HostComparison(t *testing.T) {
	pairs := []struct {
		a, b string
		want bool
	}{
		{"sip:[2001:db8::9:1]", "sip:[2001:db8:0:0:0:0:9:1]", true},
		{"sip:[2001:DB8::9:1]", "sip:[2001:db8::9:1]", true},
		{"sip:[::ffff:1.2.3.4]", "sip:[::ffff:102:304]", true},
		{"sip:[2001:db8::9:1]", "sip:[2001:db8::9:2]", false},
		{"sip:1.2.3.4", "sip:[::ffff:1.2.3.4]", false}, // different host kinds
		{"sip:Example.COM", "sip:example.com", true},
	}
	for _, p := range pairs {
		ua, err1 := ParseURI(p.a)
		ub, err2 := ParseURI(p.b)
		if err1 != nil || err2 != nil {
			t.Fatalf("%v %v", err1, err2)
		}
		if ua.Equal(ub) != p.want || ub.Equal(ua) != p.want {
			t.Errorf("%s vs %s: want %v", p.a, p.b, p.want)
		}
	}
}

// req: SYN-008
// R5: extension RFCs register more compact forms; all of them must be accepted.
func TestR5_ExtensionCompactForms(t *testing.T) {
	want := map[string]string{
		"o": "Event", "u": "Allow-Events", "r": "Refer-To", "b": "Referred-By", "x": "Session-Expires",
		"a": "Accept-Contact", "j": "Reject-Contact", "d": "Request-Disposition", "y": "Identity", "n": "Identity-Info",
		"O": "Event", "X": "Session-Expires",
	}
	for short, full := range want {
		if got := CanonicalName(short); got != full {
			t.Errorf("%s -> %q, want %q", short, got, full)
		}
	}
	m := mustParse(t, invite("r: <sip:carol@chicago.com>\r\nx: 1800;refresher=uac\r\n", ""))
	if v, ok := m.Headers.Get("Refer-To"); !ok || v != "<sip:carol@chicago.com>" {
		t.Errorf("Refer-To via compact form: %q %v", v, ok)
	}
}
