package sbc

import (
	"net/netip"
	"testing"
	"time"

	"sipstack/syntax"
)

// FuzzSBCRules feeds rule files and topology tokens: Parse never panics,
// rules it accepts run admission, header and number rules on a request
// without panicking, a number rule never puts an unsafe user part in a
// message, and a token that is not ours never opens.
// req: SBC-027
func FuzzSBCRules(f *testing.F) {
	f.Add([]byte(`{"trunks":[{"name":"a","sources":["10.0.0.0/8"],"max_calls":2,"cps":1,
	  "headers_in":{"strip":["X-A"],"set":{"X-B":"1"}},"numbers_in":[{"field":"ruri","match":"^0(\\d+)$","replace":"+82$1"}],
	  "numbers_out":[{"field":"from","match":"^(.*)$","replace":"$1;x"}],"block_from":["^999"],"codecs":["PCMU"]}]}`), "tok")
	f.Add([]byte(`{"trunks":[]}`), "")
	f.Add([]byte(`{`), "AAAA")
	seal, err := NewSealer()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, js []byte, tok string) {
		if _, err := seal.Open(tok); err == nil {
			t.Fatalf("a token we did not seal opened: %q", tok)
		}
		r, err := Parse(js)
		if err != nil {
			return
		}
		e := New(r)
		m, err := syntax.ParseMessage([]byte("INVITE sip:0212345678@10.0.0.2 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.9;branch=z9hG4bKf\r\n"+
			"From: <sip:0101234@x>;tag=a\r\nTo: <sip:bob@y>\r\nCall-ID: f@x\r\nCSeq: 1 INVITE\r\nX-A: 1\r\nUser-Agent: u\r\n"+
			"P-Asserted-Identity: <sip:0101234@x>\r\nContent-Length: 0\r\n\r\n"), syntax.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		d := e.Admit(netip.MustParseAddr("10.1.2.3"), "", "0101234", time.Unix(0, 0))
		if d.Release != nil {
			defer d.Release()
		}
		for _, tr := range r.Trunks {
			e.NormalizeIn(tr, m)
			e.Translate(tr, In, m)
			e.Translate(tr, Out, m)
			e.StripOut(tr, m)
		}
		if !SafeUser(m.RequestURI.User) {
			t.Fatalf("unsafe user part: %q", m.RequestURI.User)
		}
		if _, err := syntax.ParseMessage(m.Bytes(), syntax.Limits{}); err != nil {
			t.Fatalf("rules left a message that does not parse: %v\n%s", err, m.Bytes())
		}
	})
}
