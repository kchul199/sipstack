package syntax

import (
	"strings"
	"testing"
)

const baseHeaders = "Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds\r\n" +
	"Max-Forwards: 70\r\n" +
	"To: Bob <sip:bob@biloxi.com>\r\n" +
	"From: Alice <sip:alice@atlanta.com>;tag=1928301774\r\n" +
	"Call-ID: a84b4c76e66710@pc33.atlanta.com\r\n" +
	"CSeq: 314159 INVITE\r\n"

// invite builds a request; extra is appended to the headers and body follows the blank line.
func invite(extra, body string) string {
	return "INVITE sip:bob@biloxi.com SIP/2.0\r\n" + baseHeaders + extra + "\r\n" + body
}

func mustParse(t *testing.T, s string) *Message {
	t.Helper()
	m, err := ParseMessage([]byte(s), Limits{})
	if err != nil {
		t.Fatalf("ParseMessage: %v\ninput: %q", err, s)
	}
	return m
}

func wantCode(t *testing.T, s string, lim Limits, code ErrorCode) *ParseError {
	t.Helper()
	_, err := ParseMessage([]byte(s), lim)
	pe, ok := AsParseError(err)
	if !ok {
		t.Fatalf("want ParseError %v, got %v\ninput: %q", code, err, s)
	}
	if pe.Code != code {
		t.Fatalf("want %v, got %v (%s)", code, pe.Code, pe.Reason)
	}
	return pe
}

func hdr(m *Message, name string) string { v, _ := m.Headers.Get(name); return v }

func repeat(s string, n int) string { return strings.Repeat(s, n) }
