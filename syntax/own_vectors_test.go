package syntax

import "testing"

// Hand-written torture-style cases. They are NOT the RFC 4475 / RFC 5118 vectors
// (SYN-068..073 stay open until their copy terms are settled); they cover the same
// kinds of trouble: odd but legal syntax that must parse, and broken input that must not.
func TestOwnTorture(t *testing.T) {
	crlf := func(s string) string {
		out := make([]byte, 0, len(s)+16)
		for i := 0; i < len(s); i++ {
			if s[i] == '\n' {
				out = append(out, '\r')
			}
			out = append(out, s[i])
		}
		return string(out)
	}
	const tail = "Max-Forwards: 68\nTo: <sip:u2@example.com>\nFrom: <sip:u1@example.com>;tag=1\nCall-ID: c1\nCSeq: 1 INVITE\n\n"
	valid := map[string]string{
		"mixed-case header names":   "INVITE sip:u2@example.com SIP/2.0\nvIa: SIP/2.0/UDP h;branch=z9hG4bK1\n" + tail,
		"space before colon":        "INVITE sip:u2@example.com SIP/2.0\nVia : SIP/2.0/UDP h;branch=z9hG4bK1\n" + tail,
		"tab after colon":           "INVITE sip:u2@example.com SIP/2.0\nVia:\tSIP/2.0/UDP h;branch=z9hG4bK1\n" + tail,
		"folded Via":                "INVITE sip:u2@example.com SIP/2.0\nVia: SIP/2.0/UDP\n  h;branch=z9hG4bK1\n" + tail,
		"IPv6 Via":                  "INVITE sip:u2@example.com SIP/2.0\nVia: SIP/2.0/TCP [2001:db8::1]:5060;branch=z9hG4bK1\n" + tail,
		"two Vias in one line":      "INVITE sip:u2@example.com SIP/2.0\nVia: SIP/2.0/UDP a;branch=z9hG4bK1,SIP/2.0/UDP b;branch=z9hG4bK2\n" + tail,
		"unknown method and header": "FOO sip:u2@example.com SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\nX-Unknown: !@#$\nMax-Forwards: 1\nTo: <sip:u2@example.com>\nFrom: <sip:u1@example.com>;tag=1\nCall-ID: c1\nCSeq: 1 FOO\n\n",
		"escaped user":              "INVITE sip:%75%32@example.com SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\n" + tail,
		"tel Request-URI":           "INVITE tel:+12125550100 SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\n" + tail,
		"display name with comma":   "INVITE sip:u2@example.com SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\nContact: \"A, B\" <sip:c@h>;q=0.1,<sip:d@h>\n" + tail,
		"empty reason phrase":       "SIP/2.0 200 \nVia: SIP/2.0/UDP h;branch=z9hG4bK1\nTo: <sip:u2@example.com>\nFrom: <sip:u1@example.com>;tag=1\nCall-ID: c1\nCSeq: 1 INVITE\n\n",
		"zero Max-Forwards":         "OPTIONS sip:u2@example.com SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\nMax-Forwards: 0\nTo: <sip:u2@example.com>\nFrom: <sip:u1@example.com>;tag=1\nCall-ID: c1\nCSeq: 1 OPTIONS\n\n",
		"long but legal Call-ID":    "INVITE sip:u2@example.com SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\nMax-Forwards: 1\nTo: <sip:u2@example.com>\nFrom: <sip:u1@example.com>;tag=1\nCall-ID: " + repeat("x", 2000) + "\nCSeq: 1 INVITE\n\n",
	}
	for name, in := range valid {
		if _, err := ParseMessage([]byte(crlf(in)), Limits{}); err != nil {
			t.Errorf("%s: should parse: %v", name, err)
		}
	}
	invalid := map[string]struct {
		in   string
		code ErrorCode
	}{
		"no colon":               {"INVITE sip:u2@example.com SIP/2.0\nVia SIP/2.0/UDP h\n" + tail, ErrBadHeader},
		"space in header name":   {"INVITE sip:u2@example.com SIP/2.0\nV ia: SIP/2.0/UDP h;branch=z9hG4bK1\n" + tail, ErrBadHeader},
		"Via without sent-by":    {"INVITE sip:u2@example.com SIP/2.0\nVia: SIP/2.0/UDP\n" + tail, ErrBadHeaderValue},
		"Via bad port":           {"INVITE sip:u2@example.com SIP/2.0\nVia: SIP/2.0/UDP h:70000;branch=z9hG4bK1\n" + tail, ErrBadHeaderValue},
		"two CSeq headers":       {"INVITE sip:u2@example.com SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\nCSeq: 1 INVITE\n" + tail, ErrBadHeaderValue},
		"CSeq 2^32":              {"INVITE sip:u2@example.com SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\nMax-Forwards: 1\nTo: <sip:u2@example.com>\nFrom: <sip:u1@example.com>;tag=1\nCall-ID: c1\nCSeq: 4294967296 INVITE\n\n", ErrBadHeaderValue},
		"unterminated quote":     {"INVITE sip:u2@example.com SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\nMax-Forwards: 1\nTo: \"Bob <sip:u2@example.com>\nFrom: <sip:u1@example.com>;tag=1\nCall-ID: c1\nCSeq: 1 INVITE\n\n", ErrBadHeaderValue},
		"Request-URI with space": {"INVITE sip:u2@exam ple.com SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\n" + tail, ErrBadStartLine},
		"http Request-URI":       {"INVITE http://example.com/ SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\n" + tail, ErrUnsupportedScheme},
		"status 1000":            {"SIP/2.0 1000 X\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\n" + tail, ErrBadStatus},
		"no blank line":          {"INVITE sip:u2@example.com SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\n", ErrMalformed},
		"huge Content-Length":    {"INVITE sip:u2@example.com SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\nContent-Length: 99999999999\n" + tail, ErrBadContentLength},
	}
	for name, c := range invalid {
		_, err := ParseMessage([]byte(crlf(c.in)), Limits{})
		pe, ok := AsParseError(err)
		if !ok || pe.Code != c.code {
			t.Errorf("%s: got %v, want code %v", name, err, c.code)
		}
	}
}

func init() {
	seedMessages = append(seedMessages, "INVITE sip:u2@example.com SIP/2.0\r\nvIa : SIP/2.0/UDP\r\n  h;branch=z9hG4bK1\r\nMax-Forwards: 1\r\nTo: \"A, B\" <sip:u2@example.com>\r\nFrom: <sip:u1@example.com>;tag=1\r\nCall-ID: c\r\nCSeq: 1 INVITE\r\n\r\n")
}
