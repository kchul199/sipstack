package syntax

import (
	"bytes"
	"errors"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// req: SYN-001
func TestSYN001_RequestLine(t *testing.T) {
	m := mustParse(t, invite("", ""))
	if !m.IsRequest || m.Method != INVITE || m.RequestURI.Host != "biloxi.com" || m.RequestURI.User != "bob" {
		t.Fatalf("got %+v", m)
	}
}

// req: SYN-002
func TestSYN002_StatusLine(t *testing.T) {
	resp := "SIP/2.0 180 Ringing\r\n" + baseHeaders + "\r\n"
	m := mustParse(t, resp)
	if m.IsRequest || m.StatusCode != 180 || m.Reason != "Ringing" {
		t.Fatalf("got %+v", m)
	}
	for _, bad := range []string{"SIP/2.0 99 X", "SIP/2.0 700 X", "SIP/2.0 20 X", "SIP/2.0 2000 X", "SIP/2.0 abc X", "SIP/2.0", "SIP/2.0 +20 X"} {
		wantCode(t, bad+"\r\n"+baseHeaders+"\r\n", Limits{}, map[bool]ErrorCode{true: ErrBadStartLine, false: ErrBadStatus}[bad == "SIP/2.0"])
	}
	// empty reason phrase is allowed
	if m := mustParse(t, "SIP/2.0 200 \r\n"+baseHeaders+"\r\n"); m.StatusCode != 200 || m.Reason != "" {
		t.Fatalf("empty reason: %+v", m)
	}
}

// req: SYN-003
func TestSYN003_Version(t *testing.T) {
	in := "INVITE sip:bob@biloxi.com SIP/3.0\r\n" + baseHeaders + "\r\n"
	_, err := ParseMessage([]byte(in), Limits{})
	pe, _ := AsParseError(err)
	if pe == nil || pe.Code != ErrBadVersion || pe.Status() != 505 {
		t.Fatalf("got %v", err)
	}
	in = "SIP/1.0 200 OK\r\n" + baseHeaders + "\r\n"
	m, err := ParseMessage([]byte(in), Limits{})
	if pe, _ := AsParseError(err); pe == nil || pe.Code != ErrBadVersion {
		t.Fatalf("response: got %v", err)
	}
	if a := Dispose(err, m, Datagram); a.Respond != 0 {
		t.Fatalf("a response with a bad version must be dropped, got %+v", a)
	}
}

// req: SYN-004
func TestSYN004_UnknownMethod(t *testing.T) {
	in := "FOOBAR sip:bob@biloxi.com SIP/2.0\r\n" + strings.Replace(baseHeaders, "314159 INVITE", "1 FOOBAR", 1) + "\r\n"
	m := mustParse(t, in)
	if m.Method != "FOOBAR" || m.Method.Known() {
		t.Fatalf("got %q", m.Method)
	}
}

// req: SYN-005
func TestSYN005_NameColon(t *testing.T) {
	a := mustParse(t, invite("Subject : hello\r\n", ""))
	b := mustParse(t, invite("Subject:hello\r\n", ""))
	if hdr(a, "Subject") != "hello" || hdr(b, "Subject") != "hello" {
		t.Fatalf("%q %q", hdr(a, "Subject"), hdr(b, "Subject"))
	}
}

// req: SYN-006
func TestSYN006_CaseInsensitive(t *testing.T) {
	m := mustParse(t, invite("", ""))
	for _, n := range []string{"call-id", "Call-ID", "CALL-ID"} {
		if v, ok := m.Headers.Get(n); !ok || v != "a84b4c76e66710@pc33.atlanta.com" {
			t.Fatalf("%s: %q %v", n, v, ok)
		}
	}
	m = mustParse(t, strings.Replace(invite("", ""), "Call-ID", "cAlL-iD", 1))
	if _, ok := m.Headers.Get("Call-ID"); !ok {
		t.Fatal("mixed-case header name not found")
	}
}

// req: SYN-007
func TestSYN007_Folding(t *testing.T) {
	folded := mustParse(t, invite("Subject: I know you're there,\r\n   pick up the phone\r\n\tand talk to me!\r\n", ""))
	flat := mustParse(t, invite("Subject: I know you're there, pick up the phone and talk to me!\r\n", ""))
	if hdr(folded, "Subject") != hdr(flat, "Subject") {
		t.Fatalf("%q != %q", hdr(folded, "Subject"), hdr(flat, "Subject"))
	}
	wantCode(t, "INVITE sip:a@b SIP/2.0\r\n continuation first\r\n"+baseHeaders+"\r\n", Limits{}, ErrBadHeader)
}

// req: SYN-008
func TestSYN008_Compact(t *testing.T) {
	in := "INVITE sip:bob@biloxi.com SIP/2.0\r\nv: SIP/2.0/UDP h;branch=z9hG4bK1\r\nMax-Forwards: 70\r\nt: <sip:b@x>\r\nf: <sip:a@y>;tag=1\r\ni: abc\r\nCSeq: 1 INVITE\r\nm: <sip:a@y>\r\nc: application/sdp\r\nl: 0\r\ns: subj\r\nk: 100rel\r\ne: gzip\r\n\r\n"
	m := mustParse(t, in)
	for n, want := range map[string]string{"Via": "SIP/2.0/UDP h;branch=z9hG4bK1", "To": "<sip:b@x>", "From": "<sip:a@y>;tag=1", "Call-ID": "abc", "Contact": "<sip:a@y>",
		"Content-Type": "application/sdp", "Content-Length": "0", "Subject": "subj", "Supported": "100rel", "Content-Encoding": "gzip"} {
		if got := hdr(m, n); got != want {
			t.Errorf("%s = %q, want %q", n, got, want)
		}
	}
	for _, n := range []string{"i", "m", "e", "c", "f", "l", "s", "k", "t", "v"} {
		if _, ok := m.Headers.Get(n); !ok {
			t.Errorf("compact lookup %q failed", n)
		}
	}
	if m.Headers.At(0).Name != "Via" {
		t.Errorf("stored name %q is not canonical", m.Headers.At(0).Name)
	}
}

// req: SYN-009
func TestSYN009_Order(t *testing.T) {
	m := mustParse(t, strings.Replace(invite("", ""), "Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds\r\n",
		"Via: SIP/2.0/UDP a;branch=z9hG4bK1\r\nVia: SIP/2.0/UDP b;branch=z9hG4bK2\r\nVia: SIP/2.0/UDP c;branch=z9hG4bK3\r\n", 1))
	v, err := m.Via()
	if err != nil || len(v) != 3 || v[0].Host != "a" || v[1].Host != "b" || v[2].Host != "c" {
		t.Fatalf("%v %v", v, err)
	}
}

// req: SYN-010
func TestSYN010_CommaSplit(t *testing.T) {
	m := mustParse(t, strings.Replace(invite("", ""), "Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds",
		"Via: SIP/2.0/UDP a;branch=z9hG4bK1, SIP/2.0/UDP b;branch=z9hG4bK2", 1))
	if v, err := m.Via(); err != nil || len(v) != 2 {
		t.Fatalf("%v %v", v, err)
	}
	m = mustParse(t, invite("Contact: \"x, y\" <sip:a@b>\r\nRoute: <sip:p1.example.com;lr,%2C>, <sip:p2.example.com;lr>\r\n", ""))
	if c, err := m.Contact(); err != nil || len(c) != 1 || c[0].DisplayName != "x, y" {
		t.Fatalf("quoted comma: %+v %v", c, err)
	}
	if vals := m.Headers.Values("Route"); len(vals) != 2 {
		t.Fatalf("comma inside <> split: %q", vals)
	}
}

// req: SYN-011
func TestSYN011_UnknownHeader(t *testing.T) {
	in := invite("X-Weird-Header: some value\r\n", "")
	m := mustParse(t, in)
	if hdr(m, "x-weird-header") != "some value" {
		t.Fatal("unknown header not found")
	}
	if !bytes.Contains(m.Bytes(), []byte("X-Weird-Header: some value\r\n")) {
		t.Fatal("unknown header lost on serialization")
	}
}

// req: SYN-012, SYN-013
func TestSYN012_013_Body(t *testing.T) {
	body := "v=0\r\no=- 1 1 IN IP4 1.2.3.4\r\n"
	m := mustParse(t, invite("Content-Length: "+itoa(len(body))+"\r\n", body))
	if string(m.Body) != body {
		t.Fatalf("body %q", m.Body)
	}
	// a body that itself contains a blank line is not cut short
	body2 := "a\r\n\r\nb"
	m = mustParse(t, invite("Content-Length: "+itoa(len(body2))+"\r\n", body2))
	if string(m.Body) != body2 {
		t.Fatalf("body %q", m.Body)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// req: SYN-014
func TestSYN014_ExtraData(t *testing.T) {
	m := mustParse(t, invite("Content-Length: 3\r\n", "abcdef"))
	if string(m.Body) != "abc" {
		t.Fatalf("body %q", m.Body)
	}
}

// req: SYN-015
func TestSYN015_Truncated(t *testing.T) {
	in := invite("Content-Length: 10\r\n", "abc")
	m, err := ParseMessage([]byte(in), Limits{})
	pe, _ := AsParseError(err)
	if pe == nil || pe.Code != ErrTruncatedBody {
		t.Fatalf("got %v", err)
	}
	if a := Dispose(err, m, Datagram); a.Respond != 400 {
		t.Fatalf("request: %+v", a)
	}
	resp := "SIP/2.0 200 OK\r\n" + baseHeaders + "Content-Length: 10\r\n\r\nabc"
	m, err = ParseMessage([]byte(resp), Limits{})
	if a := Dispose(err, m, Datagram); a.Respond != 0 {
		t.Fatalf("response must be dropped: %+v", a)
	}
}

// SYN-015 boundary: exactly one byte missing is already an error, exactly enough is fine.
func TestSYN015_Boundary(t *testing.T) {
	mustParse(t, invite("Content-Length: 3\r\n", "abc"))
	wantCode(t, invite("Content-Length: 4\r\n", "abc"), Limits{}, ErrTruncatedBody)
	wantCode(t, invite("Content-Length: 1\r\n", ""), Limits{}, ErrTruncatedBody)
}

// req: SYN-016
func TestSYN016_NoContentLength(t *testing.T) {
	m := mustParse(t, invite("", "rest of datagram"))
	if string(m.Body) != "rest of datagram" {
		t.Fatalf("body %q", m.Body)
	}
}

// req: SYN-020
func TestSYN020_MessageSize(t *testing.T) {
	lim := Limits{MaxMessageSize: 400, MaxBody: 1 << 20}
	pad := func(n int) string { return invite("X-Pad: "+repeat("a", n)+"\r\n", "") }
	base := len(pad(0))
	ok := pad(400 - base)
	if len(ok) != 400 {
		t.Fatalf("setup: %d", len(ok))
	}
	if _, err := ParseMessage([]byte(ok), lim); err != nil {
		t.Fatalf("limit exactly: %v", err)
	}
	pe := wantCode(t, pad(400-base+1), lim, ErrMessageTooLarge)
	if pe.Status() != 513 {
		t.Fatalf("status %d", pe.Status())
	}
	// default is 64 KiB
	if DefaultLimits().MaxMessageSize != 64<<10 {
		t.Fatal("default")
	}
}

// req: SYN-021
func TestSYN021_LineLength(t *testing.T) {
	lim := Limits{MaxHeaderLine: 100}
	mk := func(n int) string { return invite("X-Long: "+repeat("a", n)+"\r\n", "") }
	if _, err := ParseMessage([]byte(mk(100-len("X-Long: "))), lim); err != nil {
		t.Fatalf("at limit: %v", err)
	}
	wantCode(t, mk(100-len("X-Long: ")+1), lim, ErrLineTooLong)
	// folding cannot be used to get around the limit
	fold := invite("X-Long: "+repeat("a", 60)+"\r\n "+repeat("b", 60)+"\r\n", "")
	wantCode(t, fold, lim, ErrLineTooLong)
}

// req: SYN-022
func TestSYN022_HeaderCount(t *testing.T) {
	lim := Limits{MaxHeaders: 10}
	mk := func(n int) string { // baseHeaders has 6
		return invite(repeat("X-A: 1\r\n", n), "")
	}
	if _, err := ParseMessage([]byte(mk(4)), lim); err != nil {
		t.Fatalf("at limit: %v", err)
	}
	wantCode(t, mk(5), lim, ErrTooManyHeaders)
}

// req: SYN-023
func TestSYN023_BodySize(t *testing.T) {
	lim := Limits{MaxBody: 50}
	if _, err := ParseMessage([]byte(invite("", repeat("a", 50))), lim); err != nil {
		t.Fatalf("at limit: %v", err)
	}
	wantCode(t, invite("", repeat("a", 51)), lim, ErrBodyTooLarge)
	wantCode(t, invite("Content-Length: 51\r\n", repeat("a", 51)), lim, ErrBodyTooLarge)
}

// req: SYN-024
func TestSYN024_ViaHops(t *testing.T) {
	mk := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString("Via: SIP/2.0/UDP h" + string(rune('a'+i%26)) + ";branch=z9hG4bK" + string(rune('a'+i%26)) + "\r\n")
		}
		return "INVITE sip:a@b SIP/2.0\r\n" + b.String() + "Max-Forwards: 70\r\nTo: <sip:b@x>\r\nFrom: <sip:a@y>;tag=1\r\nCall-ID: c\r\nCSeq: 1 INVITE\r\n\r\n"
	}
	if _, err := ParseMessage([]byte(mk(70)), Limits{}); err != nil {
		t.Fatalf("70 hops: %v", err)
	}
	pe := wantCode(t, mk(71), Limits{}, ErrTooManyVia)
	if pe.Header != "Via" {
		t.Fatal("header name missing")
	}
	// counts values on one comma-separated line too
	line := "Via: " + strings.TrimSuffix(repeat("SIP/2.0/UDP h;branch=z9hG4bK1, ", 4), ", ") + "\r\n"
	in := "INVITE sip:a@b SIP/2.0\r\n" + line + "Max-Forwards: 70\r\nTo: <sip:b@x>\r\nFrom: <sip:a@y>;tag=1\r\nCall-ID: c\r\nCSeq: 1 INVITE\r\n\r\n"
	wantCode(t, in, Limits{MaxViaHops: 3}, ErrTooManyVia)
}

// req: SYN-025
func TestSYN025_CustomLimits(t *testing.T) {
	in := invite("", repeat("a", 20))
	if _, err := ParseMessage([]byte(in), Limits{}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, in, Limits{MaxBody: 10}, ErrBodyTooLarge)
}

// req: SYN-026
func TestSYN026_RequiredHeaders(t *testing.T) {
	for _, name := range []string{"Via", "From", "To", "Call-ID", "CSeq"} {
		var keep []string
		for _, l := range strings.SplitAfter(baseHeaders, "\r\n") {
			if !strings.HasPrefix(l, name+":") && l != "" {
				keep = append(keep, l)
			}
		}
		in := "INVITE sip:a@b SIP/2.0\r\n" + strings.Join(keep, "") + "\r\n"
		pe := wantCode(t, in, Limits{}, ErrMissingHeader)
		if pe.Header != name {
			t.Errorf("missing %s reported as %q", name, pe.Header)
		}
	}
}

// req: SYN-027
// A request without Max-Forwards parses (RFC 4475 "longreq"; a proxy adds 70,
// RFC 3261 §16.6). The accessor still reports it missing so the TU can decide;
// a bad value stays an error, and leading zeros are fine.
func TestSYN027_MaxForwards(t *testing.T) {
	in := "INVITE sip:a@b SIP/2.0\r\n" + strings.Replace(baseHeaders, "Max-Forwards: 70\r\n", "", 1) + "\r\n"
	m := mustParse(t, in)
	if _, err := m.MaxForwards(); err == nil || !isMissing(err) {
		t.Fatalf("want missing-header error from accessor, got %v", err)
	}
	wantCode(t, strings.Replace(in, "CSeq:", "Max-Forwards: abc\r\nCSeq:", 1), Limits{}, ErrBadHeaderValue)
	m = mustParse(t, strings.Replace(in, "CSeq:", "Max-Forwards: 0068\r\nCSeq:", 1))
	if n, err := m.MaxForwards(); err != nil || n != 68 {
		t.Fatalf("%d %v", n, err)
	}
	mustParse(t, "SIP/2.0 200 OK\r\n"+strings.Replace(baseHeaders, "Max-Forwards: 70\r\n", "", 1)+"\r\n")
}

// req: SYN-028
func TestSYN028_CSeqMethod(t *testing.T) {
	in := "BYE sip:a@b SIP/2.0\r\n" + baseHeaders + "\r\n" // CSeq says INVITE
	wantCode(t, in, Limits{}, ErrCSeqMethodMismatch)
}

// req: SYN-029
func TestSYN029_ParseError(t *testing.T) {
	in := "INVITE sip:a@b SIP/2.0\r\nBroken header line\r\n" + baseHeaders + "\r\n"
	_, err := ParseMessage([]byte(in), Limits{})
	var pe *ParseError
	if !errors.As(err, &pe) {
		t.Fatal("errors.As failed")
	}
	if want := strings.Index(in, "Broken"); pe.Offset != want {
		t.Fatalf("offset %d, want %d", pe.Offset, want)
	}
	if pe.Reason == "" || pe.Code != ErrBadHeader {
		t.Fatalf("%+v", pe)
	}
	// wrapped errors still unwrap
	if _, ok := AsParseError(errors.Join(errors.New("ctx"), err)); !ok {
		t.Fatal("wrapped")
	}
}

// req: SYN-030
func TestSYN030_Disposition(t *testing.T) {
	structural := "INVITE sip:a@b SIP/2.0\r\nBroken header line\r\n" + baseHeaders + "\r\n"
	missing := "INVITE sip:a@b SIP/2.0\r\n" + strings.Replace(baseHeaders, "CSeq: 314159 INVITE\r\n", "", 1) + "\r\n"
	noVia := "INVITE sip:a@b SIP/2.0\r\n" + strings.Replace(baseHeaders, "Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds\r\n", "", 1) + "\r\n"
	respMissing := "SIP/2.0 200 OK\r\n" + strings.Replace(baseHeaders, "CSeq: 314159 INVITE\r\n", "", 1) + "\r\n"
	oversize := invite("", repeat("a", 100))
	cases := []struct {
		name string
		in   string
		lim  Limits
		t    TransportKind
		want Action
	}{
		{"structural/udp", structural, Limits{}, Datagram, Action{}},
		{"structural/stream", structural, Limits{}, Stream, Action{Respond: 400, Close: true}},
		{"size/udp", oversize, Limits{MaxBody: 10}, Datagram, Action{}},
		{"size/stream", oversize, Limits{MaxBody: 10}, Stream, Action{Respond: 513, Close: true}},
		{"missing header/udp, Via readable", missing, Limits{}, Datagram, Action{Respond: 400}},
		{"missing header/stream", missing, Limits{}, Stream, Action{Respond: 400}},
		{"missing Via/udp", noVia, Limits{}, Datagram, Action{}},
		{"missing Via/stream", noVia, Limits{}, Stream, Action{Respond: 400}},
		{"response missing header", respMissing, Limits{}, Stream, Action{}},
	}
	for _, c := range cases {
		m, err := ParseMessage([]byte(c.in), c.lim)
		if err == nil {
			t.Errorf("%s: expected an error", c.name)
			continue
		}
		if got := Dispose(err, m, c.t); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
	// version error on a request: 505 when Via is readable
	in := "INVITE sip:a@b SIP/3.0\r\n" + baseHeaders + "\r\n"
	m, err := ParseMessage([]byte(in), Limits{})
	if got := Dispose(err, m, Datagram); got.Respond != 505 || got.Close {
		t.Errorf("version: %+v", got)
	}
}

// req: SYN-060
func TestSYN060_ContentLength(t *testing.T) {
	m := mustParse(t, invite("Content-Length: 0\r\n", ""))
	m.Body = []byte("hello")
	out := string(m.Bytes())
	if !strings.Contains(out, "Content-Length: 5\r\n") || strings.Count(out, "Content-Length") != 1 || !strings.HasSuffix(out, "\r\n\r\nhello") {
		t.Fatalf("%q", out)
	}
	// header absent: added
	m = mustParse(t, invite("", "abc"))
	if out := string(m.Bytes()); !strings.Contains(out, "Content-Length: 3\r\n") {
		t.Fatalf("%q", out)
	}
	// compact form kept when the value is already right
	m = mustParse(t, invite("l: 3\r\n", "abc"))
	if out := string(m.Bytes()); !strings.Contains(out, "\r\nl: 3\r\n") {
		t.Fatalf("%q", out)
	}
}

// req: SYN-061
func TestSYN061_RawPreserved(t *testing.T) {
	in := invite("X-Odd :   spaced   value  \r\nSubject: a\r\n  b\r\nv: SIP/2.0/UDP z;branch=z9hG4bK9\r\nContent-Length: 0\r\n", "")
	m := mustParse(t, in)
	if string(m.Bytes()) != in {
		t.Fatalf("not byte-identical:\n%q\n%q", m.Bytes(), in)
	}
	// modifying one header re-renders only that header
	m.Headers.Set("Subject", "changed")
	out := string(m.Bytes())
	if !strings.Contains(out, "Subject: changed\r\n") || !strings.Contains(out, "X-Odd :   spaced   value  \r\n") {
		t.Fatalf("%q", out)
	}
}

// req: SYN-062
func TestSYN062_HeaderOrder(t *testing.T) {
	m := mustParse(t, invite("Route: <sip:a;lr>\r\nRoute: <sip:b;lr>\r\n", ""))
	m.Headers.Prepend("Via", "SIP/2.0/UDP proxy;branch=z9hG4bKx")
	out := string(m.Bytes())
	i1, i2 := strings.Index(out, "Via: SIP/2.0/UDP proxy"), strings.Index(out, "Via: SIP/2.0/UDP pc33")
	r1, r2 := strings.Index(out, "<sip:a;lr>"), strings.Index(out, "<sip:b;lr>")
	if !(0 < i1 && i1 < i2 && r1 < r2) {
		t.Fatalf("order wrong: %q", out)
	}
}

// req: SYN-063
func TestSYN063_Roundtrip(t *testing.T) {
	ins := []string{
		invite("Contact: <sip:alice@pc33.atlanta.com>\r\nContent-Type: application/sdp\r\n", "v=0\r\n"),
		"SIP/2.0 200 OK\r\n" + baseHeaders + "Contact: <sip:bob@192.0.2.4>\r\nContent-Length: 0\r\n\r\n",
		invite("l: 4\r\nSubject: x\r\n y\r\n", "abcd"),
	}
	for _, in := range ins {
		a := mustParse(t, in)
		b := mustParse(t, string(a.Bytes()))
		if !sameMessage(a, b) {
			t.Fatalf("not equal after roundtrip:\n%q\n%q", in, a.Bytes())
		}
	}
}

func sameMessage(a, b *Message) bool {
	if a.IsRequest != b.IsRequest || a.Method != b.Method || a.StatusCode != b.StatusCode || a.Reason != b.Reason || !bytes.Equal(a.Body, b.Body) || !a.RequestURI.Equal(b.RequestURI) {
		return false
	}
	// compare headers ignoring Content-Length (it is recomputed)
	filter := func(m *Message) (out []Header) {
		for _, h := range m.Headers.All() {
			if h.Name != "Content-Length" {
				out = append(out, Header{Name: h.Name, Value: h.Value})
			}
		}
		return
	}
	x, y := filter(a), filter(b)
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i].Name != y[i].Name || x[i].Value != y[i].Value {
			return false
		}
	}
	return true
}

// req: SYN-064
func TestSYN064_Clone(t *testing.T) {
	m := mustParse(t, invite("Content-Length: 3\r\n", "abc"))
	c := m.Clone()
	c.Body[0] = 'X'
	c.Headers.Set("Call-ID", "other")
	c.RequestURI.Params = append(c.RequestURI.Params, Param{Name: "x"})
	c.Method = BYE
	if string(m.Body) != "abc" || hdr(m, "Call-ID") != "a84b4c76e66710@pc33.atlanta.com" || len(m.RequestURI.Params) != 0 || m.Method != INVITE {
		t.Fatal("original changed")
	}
	if !bytes.Equal(mustParse(t, invite("Content-Length: 3\r\n", "abc")).Bytes(), m.Clone().Bytes()) {
		t.Fatal("clone differs from original")
	}
}

// req: SYN-065
func TestSYN065_InputCopied(t *testing.T) {
	in := []byte(invite("Subject: keep\r\nContent-Length: 3\r\n", "abc"))
	m, err := ParseMessage(in, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	want := string(m.Bytes())
	for i := range in {
		in[i] = 'Z'
	}
	if string(m.Bytes()) != want || hdr(m, "Subject") != "keep" || string(m.Body) != "abc" {
		t.Fatal("result changed after the input was overwritten")
	}
	if _, err := m.Via(); err != nil {
		t.Fatal(err)
	}
}

// req: SYN-067 (bounded allocation; the fuzz target in fuzz_test.go covers random input)
func TestSYN067_BoundedAllocation(t *testing.T) {
	big := []byte(invite("X: "+repeat("a", 1<<20)+"\r\n", ""))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 100; i++ {
		_, _ = ParseMessage(big, Limits{})
	}
	runtime.ReadMemStats(&after)
	if per := (after.TotalAlloc - before.TotalAlloc) / 100; per > 4096 {
		t.Fatalf("oversize input should be rejected before copying, allocated %d bytes per call", per)
	}
}

// Extra: input hygiene
func TestLeadingCRLFAndBareLF(t *testing.T) {
	mustParse(t, "\r\n\r\n"+invite("", "")) // RFC 3261 §7.5
	wantCode(t, strings.ReplaceAll(invite("", ""), "\r\n", "\n"), Limits{}, ErrMalformed)
	wantCode(t, "", Limits{}, ErrMalformed)
	wantCode(t, "\r\n\r\n", Limits{}, ErrMalformed)
	wantCode(t, invite("X: a\x00b\r\n", ""), Limits{}, ErrMalformed)
	wantCode(t, invite("X: a\rb\r\n", ""), Limits{}, ErrMalformed)
	wantCode(t, "INVITE sip:a@b\r\n"+baseHeaders+"\r\n", Limits{}, ErrBadStartLine)
	wantCode(t, "INVITE  sip:a@b SIP/2.0\r\n"+baseHeaders+"\r\n", Limits{}, ErrBadStartLine)
	wantCode(t, invite("Content-Length: abc\r\n", ""), Limits{}, ErrBadContentLength)
	wantCode(t, invite("Content-Length: 1\r\nContent-Length: 2\r\n", "ab"), Limits{}, ErrBadContentLength)
	wantCode(t, "INVITE nonsense SIP/2.0\r\n"+baseHeaders+"\r\n", Limits{}, ErrBadRequestURI)
}

// req: SYN-067
// Folded lines are joined in linear time: a header folded thousands of times
// parses fast and with a small allocation.
func TestFolding_LinearCost(t *testing.T) {
	var b strings.Builder
	b.WriteString("OPTIONS sip:a@b SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bKx\r\nMax-Forwards: 70\r\nTo: <sip:a@b>\r\nFrom: <sip:c@d>;tag=1\r\nCall-ID: c\r\nCSeq: 1 OPTIONS\r\nSubject: x")
	for b.Len() < 60000 {
		b.WriteString("\r\n a")
	}
	b.WriteString("\r\n\r\n")
	in := []byte(b.String())
	lim := Limits{MaxMessageSize: 64 << 10, MaxHeaderLine: 64 << 10}
	var m *Message
	allocs := testing.AllocsPerRun(3, func() { m, _ = ParseMessage(in, lim) })
	if m == nil {
		t.Fatal("did not parse")
	}
	v, _ := m.Headers.Get("Subject")
	if len(v) < 25000 || !strings.HasPrefix(v, "x a a a") {
		t.Fatalf("folded value wrong: len %d", len(v))
	}
	if allocs > 200 {
		t.Fatalf("%v allocations for one message", allocs)
	}
	var ms0, ms1 runtime.MemStats
	runtime.ReadMemStats(&ms0)
	ParseMessage(in, lim)
	runtime.ReadMemStats(&ms1)
	if got := ms1.TotalAlloc - ms0.TotalAlloc; got > 1<<20 {
		t.Fatalf("%d bytes allocated for a %d byte message", got, len(in))
	}
}

// req: LIM-006, SYN-021
// The default limits are the values of the design table (chapter 4).
func TestDefaultLimitsAreTheDesignValues(t *testing.T) {
	d := DefaultLimits()
	want := Limits{MaxMessageSize: 64 << 10, MaxHeaderLine: 8 << 10, MaxHeaders: 128, MaxBody: 32 << 10, MaxViaHops: 70}
	if d != want {
		t.Fatalf("%+v, want %+v", d, want)
	}
	if got := (Limits{}).withDefaults(); got != want {
		t.Fatalf("zero value did not take the defaults: %+v", got)
	}
}

func TestRemoveFirstAndSetValues(t *testing.T) {
	var h Headers
	h.Add("Via", "SIP/2.0/UDP a;branch=z9hG4bK1, SIP/2.0/UDP b;branch=z9hG4bK2")
	h.Add("Route", "<sip:p1;lr>")
	h.Add("Via", "SIP/2.0/UDP c;branch=z9hG4bK3")
	h.Add("Route", "<sip:p2;lr>,<sip:p3;lr>")
	h.Add("To", "<sip:x>")
	if v, ok := h.RemoveFirst("Via"); !ok || v != "SIP/2.0/UDP a;branch=z9hG4bK1" {
		t.Fatal(v)
	}
	if got := h.Values("Via"); len(got) != 2 || got[0] != "SIP/2.0/UDP b;branch=z9hG4bK2" {
		t.Fatal(got)
	}
	h.RemoveFirst("Via")
	if got := h.Values("Via"); len(got) != 1 || h.Count("Via") != 1 {
		t.Fatal(got)
	}
	h.SetValues("Route", []string{"<sip:p2;lr>", "<sip:p3;lr>", "<sip:u>"})
	if got := h.Values("Route"); len(got) != 3 || got[2] != "<sip:u>" || h.At(1).Name != "Route" {
		t.Fatal(got, h.All())
	}
	h.SetValues("Route", nil)
	if h.Count("Route") != 0 {
		t.Fatal("route left")
	}
	if _, ok := h.RemoveFirst("Route"); ok {
		t.Fatal("removed from nothing")
	}
}
