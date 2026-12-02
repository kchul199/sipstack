package syntax

import (
	"strings"
	"testing"
)

func msgWith(callIDLines, viaLines string) string {
	return "INVITE sip:bob@biloxi.com SIP/2.0\r\n" + viaLines + "Max-Forwards: 70\r\nTo: <sip:bob@biloxi.com>\r\nFrom: <sip:alice@atlanta.com>;tag=1\r\n" + callIDLines + "CSeq: 1 INVITE\r\n\r\n"
}

const via1 = "Via: SIP/2.0/UDP a.example.com;branch=z9hG4bK3.aaaa\r\n"

// req: SHD-005, SHD-006, SHD-007
func TestExtractRoutingMatchesFullParser(t *testing.T) {
	cases := map[string]string{
		"plain":              msgWith("Call-ID: abc@host\r\n", via1),
		"compact i and v":    msgWith("i: abc@host\r\n", "v: SIP/2.0/UDP a.example.com;branch=z9hG4bK3.aaaa\r\n"),
		"upper case names":   msgWith("CALL-ID: abc@host\r\n", "VIA: SIP/2.0/UDP a.example.com;branch=z9hG4bK3.aaaa\r\n"),
		"lower case names":   msgWith("call-id: abc@host\r\n", "via: SIP/2.0/UDP a.example.com;branch=z9hG4bK3.aaaa\r\n"),
		"space before colon": msgWith("Call-ID : abc@host\r\n", "Via : SIP/2.0/UDP a.example.com;branch=z9hG4bK3.aaaa\r\n"),
		"folded Call-ID":     msgWith("Call-ID:\r\n abc@host\r\n", via1),
		"folded Via":         msgWith("Call-ID: abc@host\r\n", "Via: SIP/2.0/UDP\r\n   a.example.com;\r\n branch=z9hG4bK3.aaaa\r\n"),
		"two Via lines":      msgWith("Call-ID: abc@host\r\n", via1+"Via: SIP/2.0/UDP b.example.com;branch=z9hG4bKother\r\n"),
		"Via list":           msgWith("Call-ID: abc@host\r\n", "Via: SIP/2.0/UDP a.example.com;branch=z9hG4bK3.aaaa, SIP/2.0/UDP b.example.com;branch=z9hG4bKother\r\n"),
		"Call-ID odd chars":  msgWith("Call-ID: <a>\"b[1]\r\n", via1),
		"no branch":          msgWith("Call-ID: abc\r\n", "Via: SIP/2.0/UDP a.example.com\r\n"),
		"leading CRLF":       "\r\n\r\n" + msgWith("Call-ID: abc\r\n", via1),
		"response":           "SIP/2.0 200 OK\r\n" + via1 + "To: <sip:bob@biloxi.com>;tag=2\r\nFrom: <sip:alice@atlanta.com>;tag=1\r\nCall-ID: abc\r\nCSeq: 1 INVITE\r\n\r\n",
	}
	for name, in := range cases {
		m, err := ParseMessage([]byte(in), Limits{})
		if err != nil {
			t.Errorf("%s: full parse failed: %v", name, err)
			continue
		}
		r, err := ExtractRouting([]byte(in), Limits{})
		if err != nil {
			t.Errorf("%s: ExtractRouting: %v", name, err)
			continue
		}
		wantID, _ := m.CallID()
		vias, _ := m.Via()
		if r.CallID != wantID || r.Branch != vias[0].Branch() || r.IsRequest != m.IsRequest {
			t.Errorf("%s: got %+v, full parser says call-id %q branch %q", name, r, wantID, vias[0].Branch())
		}
	}
	// the answer for the compact and the long form is the same shard key
	a, _ := ExtractRouting([]byte(cases["compact i and v"]), Limits{})
	b, _ := ExtractRouting([]byte(cases["plain"]), Limits{})
	if a != b {
		t.Errorf("compact %+v vs plain %+v", a, b)
	}
}

// req: SHD-007
func TestExtractRoutingRejectsWhatTheParserRejects(t *testing.T) {
	bad := []string{
		msgWith("Call-ID: a\r\nCall-ID: b\r\n", via1),
		msgWith("", via1),
		msgWith("Call-ID: abc\r\n", ""),
		msgWith("Call-ID: a b\r\n", via1),
		"garbage",
		"",
	}
	for i, in := range bad {
		_, err1 := ExtractRouting([]byte(in), Limits{})
		_, err2 := ParseMessage([]byte(in), Limits{})
		if err1 == nil || err2 == nil {
			t.Errorf("case %d: extract=%v parse=%v", i, err1, err2)
		}
	}
	_ = strings.TrimSpace
}

// req: SHD-005
func FuzzExtractRouting(f *testing.F) {
	for _, s := range seedMessages {
		f.Add([]byte(s))
	}
	f.Add([]byte(msgWith("i: abc\r\n", "v: SIP/2.0/UDP h;branch=z9hG4bK1\r\n")))
	f.Fuzz(func(t *testing.T, in []byte) {
		m, err := ParseMessage(in, Limits{})
		if err != nil {
			return
		}
		r, err := ExtractRouting(in, Limits{})
		if err != nil {
			t.Fatalf("full parse accepted, ExtractRouting failed: %v\n%q", err, in)
		}
		id, _ := m.CallID()
		vias, _ := m.Via()
		if r.CallID != id || r.Branch != vias[0].Branch() {
			t.Fatalf("mismatch: %+v vs %q %q\n%q", r, id, vias[0].Branch(), in)
		}
	})
}
