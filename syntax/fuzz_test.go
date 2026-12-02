package syntax

import (
	"bytes"
	"testing"
)

var seedMessages = []string{
	invite("Contact: <sip:alice@pc33.atlanta.com>\r\nContent-Type: application/sdp\r\nContent-Length: 4\r\n", "v=0\r\n"),
	"SIP/2.0 200 OK\r\n" + baseHeaders + "Contact: <sip:bob@192.0.2.4>\r\nl: 0\r\n\r\n",
	invite("Subject: I know you're there,\r\n  pick up the phone\r\nRoute: <sip:p1;lr>, <sip:p2;lr>\r\n", ""),
	"REGISTER sip:registrar.example.com SIP/2.0\r\nv: SIP/2.0/UDP [2001:db8::1]:5060;branch=z9hG4bKx;rport\r\nMax-Forwards: 70\r\nt: <sip:a@b>\r\nf: <sip:a@b>;tag=1\r\ni: x\r\nCSeq: 1 REGISTER\r\nm: *\r\nExpires: 0\r\n\r\n",
	"\r\n\r\n" + invite("", ""),
	"INVITE sip:a@b SIP/2.0\r\n\r\n",
	"SIP/2.0 999 x\r\n\r\n",
}

// req: SYN-066, SYN-067, SYN-063, SYN-073
func FuzzParseMessage(f *testing.F) {
	for _, s := range seedMessages {
		f.Add([]byte(s))
	}
	for _, b := range vectorFiles(f) { // all RFC 4475 and RFC 5118 messages
		f.Add(b)
	}
	lim := Limits{MaxMessageSize: 4096, MaxHeaderLine: 512, MaxHeaders: 32, MaxBody: 1024, MaxViaHops: 8}
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := ParseMessage(data, lim) // must not panic
		if m == nil {
			if err == nil {
				t.Fatal("nil message without error")
			}
			return
		}
		// every accessor must be safe, whatever the outcome
		_, _ = m.Via()
		_, _ = m.From()
		_, _ = m.To()
		_, _ = m.CallID()
		_, _ = m.CSeq()
		_, _ = m.Contact()
		_, _ = m.MaxForwards()
		_, _ = m.ContentType()
		_, _, _ = m.ContentLength()
		_ = Dispose(err, m, Datagram)
		_ = Dispose(err, m, Stream)
		if err != nil {
			return
		}
		// bounded memory: nothing larger than the limits survives
		if len(m.Body) > lim.MaxBody || m.Headers.Len() > lim.MaxHeaders {
			t.Fatalf("limits exceeded: body %d headers %d", len(m.Body), m.Headers.Len())
		}
		// round trip: parse -> AppendTo -> parse gives the same message (SYN-063)
		out := m.Bytes()
		m2, err := ParseMessage(out, Limits{MaxMessageSize: 1 << 20, MaxHeaderLine: 1 << 20, MaxHeaders: 1 << 10, MaxBody: 1 << 20, MaxViaHops: 1 << 10})
		if err != nil {
			t.Fatalf("reparse failed: %v\nfirst:  %q\nsecond: %q", err, data, out)
		}
		if !sameMessage(m, m2) {
			t.Fatalf("round trip differs\nfirst:  %q\nsecond: %q", data, out)
		}
		if !bytes.Equal(m2.Bytes(), out) {
			t.Fatalf("serialization not stable: %q vs %q", m2.Bytes(), out)
		}
		c := m.Clone()
		if !bytes.Equal(c.Bytes(), out) {
			t.Fatal("clone differs")
		}
	})
}

// req: URI-016, URI-009, URI-015
func FuzzParseURI(f *testing.F) {
	for _, s := range []string{
		"sip:alice@atlanta.com", "sips:a:b@[2001:db8::1]:5061;transport=tls;lr?x=y&z=w", "tel:+1-212;phone-context=x", "sip:%61@h;p=%41", "sip:a@b?c=d@e", "sip:", "sip:a@[", "sip:;@h",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		x, err := ParseURI(s)
		if err != nil {
			return
		}
		y, err := ParseURI(x.String())
		if err != nil {
			t.Fatalf("serialized URI does not parse: %q -> %q: %v", s, x.String(), err)
		}
		if !x.Equal(y) {
			t.Fatalf("not equal after round trip: %q -> %q", s, x.String())
		}
		if !x.Equal(x) {
			t.Fatalf("not reflexive: %q", s)
		}
		if x.Port < 0 || x.Port > 65535 {
			t.Fatal("port")
		}
		_ = x.UserDecoded()
	})
}

// req: SYN-066 (header value parsers)
func FuzzHeaderValues(f *testing.F) {
	for _, s := range []string{`SIP/2.0/UDP h:5060;branch=z9hG4bK1;rport`, `"A, B" <sip:a@b>;tag=1`, `1 INVITE`, `application/sdp;charset=x`, `*`, `<sip:a@b;lr>, <sip:c@d>`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = parseVia(s)
		_, _ = parseNameAddr("Contact", s, true)
		_, _ = parseCSeq(s)
		_, _ = parseContentType(s)
		_, _ = parseHeaderParams("X", s)
		for _, part := range splitList(s) {
			if part == "" {
				t.Fatal("empty list item")
			}
		}
	})
}
