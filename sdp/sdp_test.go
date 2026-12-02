package sdp

import (
	"errors"
	"math/rand"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const basic = "v=0\r\n" +
	"o=bot 2890844526 2890842807 IN IP4 192.0.2.10\r\n" +
	"s=call\r\n" +
	"c=IN IP4 192.0.2.10\r\n" +
	"t=0 0\r\n" +
	"m=audio 49170 RTP/AVP 0 8 101\r\n" +
	"a=rtpmap:101 telephone-event/8000\r\n" +
	"a=fmtp:101 0-15\r\n" +
	"a=ptime:20\r\n" +
	"a=sendrecv\r\n"

func mustParse(t *testing.T, s string) *Session {
	t.Helper()
	x, err := Parse([]byte(s), Limits{})
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, s)
	}
	return x
}

func code(err error) ErrorCode {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return 0
}

// req: SDP-001
func TestParseBasic(t *testing.T) {
	s := mustParse(t, basic)
	if s.Origin != (Origin{"bot", 2890844526, 2890842807, "IN", "IP4", "192.0.2.10"}) || s.Name != "call" {
		t.Fatalf("origin %+v name %q", s.Origin, s.Name)
	}
	if s.Conn == nil || s.Conn.Addr != "192.0.2.10" || len(s.Times) != 1 || s.Times[0] != "0 0" {
		t.Fatalf("conn %+v times %v", s.Conn, s.Times)
	}
	if len(s.Media) != 1 {
		t.Fatalf("media %d", len(s.Media))
	}
	m := s.Media[0]
	if m.Type != "audio" || m.Port != 49170 || m.Proto != "RTP/AVP" || !reflect.DeepEqual(m.Formats, []string{"0", "8", "101"}) {
		t.Fatalf("media %+v", m)
	}
}

// req: SDP-002
func TestLineEnds(t *testing.T) {
	lf := strings.ReplaceAll(basic, "\r\n", "\n")
	a, b := mustParse(t, basic), mustParse(t, lf)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("LF and CRLF parse differently")
	}
	mixed := strings.Replace(basic, "s=call\r\n", "s=call\n", 1)
	if !reflect.DeepEqual(a, mustParse(t, mixed)) {
		t.Fatal("mixed ends differ")
	}
	out := string(a.Bytes())
	if strings.Contains(strings.ReplaceAll(out, "\r\n", ""), "\n") || !strings.HasSuffix(out, "\r\n") {
		t.Fatalf("output ends: %q", out)
	}
}

// req: SDP-003
func TestMissingAndVersion(t *testing.T) {
	cases := []struct {
		name, body string
		want       ErrorCode
	}{
		{"version 1", strings.Replace(basic, "v=0", "v=1", 1), ErrVersion},
		{"no v", strings.Replace(basic, "v=0\r\n", "", 1), ErrMissing},
		{"no o", strings.Replace(basic, "o=bot 2890844526 2890842807 IN IP4 192.0.2.10\r\n", "", 1), ErrMissing},
		{"no s", strings.Replace(basic, "s=call\r\n", "", 1), ErrMissing},
		{"no t", strings.Replace(basic, "t=0 0\r\n", "", 1), ErrMissing},
	}
	seen := map[ErrorCode]bool{}
	for _, c := range cases {
		_, err := Parse([]byte(c.body), Limits{})
		if code(err) != c.want {
			t.Errorf("%s: got %v want %v", c.name, err, c.want)
		}
		if f := strings.TrimPrefix(c.name, "no "); strings.HasPrefix(c.name, "no ") && !strings.Contains(err.Error(), f+"=") {
			t.Errorf("%s: message does not name the field: %v", c.name, err)
		}
		seen[code(err)] = true
	}
	if !seen[ErrVersion] || !seen[ErrMissing] {
		t.Errorf("version and missing must be different kinds: %v", seen)
	}
}

// req: SDP-004
func TestOrder(t *testing.T) {
	bad := []string{
		"v=0\r\ns=x\r\no=bot 1 1 IN IP4 1.2.3.4\r\nt=0 0\r\n",                                                   // s before o
		"v=0\r\no=bot 1 1 IN IP4 1.2.3.4\r\ns=x\r\nc=IN IP4 1.2.3.4\r\ni=info\r\nt=0 0\r\n",                     // i after c
		"v=0\r\no=bot 1 1 IN IP4 1.2.3.4\r\ns=x\r\nt=0 0\r\nm=audio 1 RTP/AVP 0\r\nc=IN IP4 1.1.1.1\r\ni=x\r\n", // i after c in media
		"v=0\r\no=bot 1 1 IN IP4 1.2.3.4\r\ns=x\r\nm=audio 1 RTP/AVP 0\r\nt=0 0\r\n",                            // t after m                            // m before t
		"v=0\r\no=bot 1 1 IN IP4 1.2.3.4\r\ns=x\r\nt=0 0\r\na=x\r\nc=IN IP4 1.2.3.4\r\n",                        // c after a
	}
	for i, b := range bad {
		if _, err := Parse([]byte(b), Limits{StrictOrder: true}); code(err) != ErrOrder {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

// req: SDP-019
func TestOrderTolerated(t *testing.T) {
	ok := []string{
		"v=0\r\ns=x\r\no=bot 1 1 IN IP4 1.2.3.4\r\nt=0 0\r\n",                                                          // s before o
		"v=0\r\no=bot 1 1 IN IP4 1.2.3.4\r\ns=x\r\nc=IN IP4 1.2.3.4\r\ni=info\r\nt=0 0\r\n",                            // i after c
		"v=0\r\no=bot 1 1 IN IP4 1.2.3.4\r\ns=x\r\nt=0 0\r\nm=audio 1 RTP/AVP 0\r\na=sendrecv\r\nc=IN IP4 1.1.1.1\r\n", // c after a in media
		"v=0\r\no=bot 1 1 IN IP4 1.2.3.4\r\ns=x\r\nt=0 0\r\na=x\r\nc=IN IP4 1.2.3.4\r\n",                               // c after a
	}
	for i, b := range ok {
		before := OrderTolerated.Load()
		s, err := Parse([]byte(b), Limits{})
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if OrderTolerated.Load() != before+1 {
			t.Errorf("case %d: not counted", i)
		}
		if _, err := Parse(s.Bytes(), Limits{StrictOrder: true}); err != nil {
			t.Errorf("case %d: written form is not in order: %v", i, err)
		}
	}
	if s := mustParse(t, ok[2]); s.Media[0].Conn == nil || s.Media[0].Conn.Addr != "1.1.1.1" {
		t.Errorf("media c= after a= lost")
	}
	// still rejected without StrictOrder
	bad := []string{
		"v=0\r\no=bot 1 1 IN IP4 1.2.3.4\r\ns=x\r\nm=audio 1 RTP/AVP 0\r\nt=0 0\r\n", // session line in a media section
		"o=bot 1 1 IN IP4 1.2.3.4\r\nv=0\r\ns=x\r\nt=0 0\r\n",                        // v= not first
		"v=0\r\no=bot 1 1 IN IP4 1.2.3.4\r\ns=x\r\nv=0\r\nt=0 0\r\n",                 // second v=
	}
	for i, b := range bad {
		if _, err := Parse([]byte(b), Limits{}); err == nil {
			t.Errorf("bad case %d accepted", i)
		}
	}
}

// req: SDP-005
func TestConnMediaOverridesSession(t *testing.T) {
	body := "v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n" +
		"m=audio 4000 RTP/AVP 0\r\nc=IN IP4 10.0.0.2\r\n" +
		"m=audio 4002 RTP/AVP 0\r\n"
	s := mustParse(t, body)
	if got := s.ConnOf(&s.Media[0]).Addr; got != "10.0.0.2" {
		t.Errorf("media conn %s", got)
	}
	if got := s.ConnOf(&s.Media[1]).Addr; got != "10.0.0.1" {
		t.Errorf("session conn %s", got)
	}
}

// req: SDP-006
func TestConnTypes(t *testing.T) {
	ok := []string{"IN IP4 192.0.2.1", "IN IP6 2001:db8::1", "IN IP4 224.2.1.1/127/3", "IN IP6 ff15::101/3", "IN IP4 host.example.com"}
	for _, c := range ok {
		body := "v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\nc=" + c + "\r\nt=0 0\r\n"
		if _, err := Parse([]byte(body), Limits{}); err != nil {
			t.Errorf("%s: %v", c, err)
		}
	}
	bad := []string{"IN IP4 2001:db8::1", "IN IP6 192.0.2.1", "IN IP5 1.2.3.4", "ATM IP4 1.2.3.4", "IN IP4", "IN IP4 bad host"}
	for _, c := range bad {
		body := "v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\nc=" + c + "\r\nt=0 0\r\n"
		if _, err := Parse([]byte(body), Limits{}); code(err) != ErrConn {
			t.Errorf("%s: %v", c, err)
		}
	}
	s := mustParse(t, "v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\nc=IN IP4 224.2.1.1/127/3\r\nt=0 0\r\n")
	if s.Conn.Addr != "224.2.1.1" || s.Conn.Suffix != "/127/3" {
		t.Errorf("suffix not kept apart: %+v", s.Conn)
	}
}

// req: SDP-007
func TestMediaLine(t *testing.T) {
	good := func(m string) *Media {
		s := mustParse(t, "v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\nt=0 0\r\nm="+m+"\r\n")
		return &s.Media[0]
	}
	if m := good("audio 65535 RTP/AVP 0"); m.Port != 65535 {
		t.Error("max port")
	}
	if m := good("audio 5004/2 RTP/AVP 0 8"); m.Port != 5004 || m.PortCount != 2 {
		t.Errorf("port count %+v", m)
	}
	for _, m := range []string{"audio 65536 RTP/AVP 0", "audio -1 RTP/AVP 0", "audio x RTP/AVP 0", "audio 4000 RTP/AVP", "audio 4000", "audio 4000/0 RTP/AVP 0", "audio 4000 RTP/AVP 200", "audio 4000 RTP/AVP pcmu"} {
		_, err := Parse([]byte("v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\nt=0 0\r\nm="+m+"\r\n"), Limits{})
		if code(err) != ErrMedia {
			t.Errorf("%q: %v", m, err)
		}
	}
	if m := good("application 9 UDP/DTLS/SCTP webrtc-datachannel"); m.Formats[0] != "webrtc-datachannel" {
		t.Error("non-RTP formats kept as text")
	}
}

// req: SDP-008
func TestRejectedStream(t *testing.T) {
	body := "v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\nc=IN IP4 1.1.1.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\nm=video 0 RTP/AVP 31\r\n"
	s := mustParse(t, body)
	if len(s.Media) != 2 || s.Media[0].Rejected() || !s.Media[1].Rejected() {
		t.Fatalf("media %+v", s.Media)
	}
	if !strings.Contains(string(s.Bytes()), "m=video 0 RTP/AVP 31") {
		t.Fatal("rejected m= line not kept")
	}
}

// req: SDP-009
func TestRtpmapAndStatic(t *testing.T) {
	s := mustParse(t, basic)
	cs := s.Media[0].Codecs()
	want := []Codec{
		{0, "PCMU", 8000, 1, ""},
		{8, "PCMA", 8000, 1, ""},
		{101, "telephone-event", 8000, 1, "0-15"},
	}
	if !reflect.DeepEqual(cs, want) {
		t.Fatalf("codecs %+v", cs)
	}
	explicit := strings.Replace(basic, "a=rtpmap:101", "a=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101", 1)
	if got := mustParse(t, explicit).Media[0].Codecs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("explicit rtpmap differs: %+v", got)
	}
	opus := mustParse(t, "v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\nt=0 0\r\nm=audio 4000 RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\n")
	if c := opus.Media[0].Codecs()[0]; c.Name != "opus" || c.Clock != 48000 || c.Channels != 2 {
		t.Fatalf("opus %+v", c)
	}
	for _, bad := range []string{"101", "101 x", "101 x/abc", "abc x/8000", "101 x/8000/0", "101 x/8000/2/3", "200 x/8000"} {
		_, err := Parse([]byte("v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=rtpmap:"+bad+"\r\n"), Limits{})
		if code(err) != ErrAttr {
			t.Errorf("rtpmap %q: %v", bad, err)
		}
	}
}

// req: SDP-010
func TestFmtp(t *testing.T) {
	s := mustParse(t, basic)
	if got := s.Media[0].Codecs()[2].Fmtp; got != "0-15" {
		t.Fatalf("fmtp %q", got)
	}
	if s.Media[0].Codecs()[0].Fmtp != "" {
		t.Fatal("fmtp leaked to another payload type")
	}
}

// req: SDP-011
func TestDirection(t *testing.T) {
	head := "v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\nt=0 0\r\n"
	cases := []struct {
		sess, media string
		want        Direction
	}{
		{"", "", SendRecv},
		{"a=sendonly\r\n", "", SendOnly},
		{"a=sendonly\r\n", "a=recvonly\r\n", RecvOnly}, // media wins
		{"", "a=inactive\r\n", Inactive},
		{"a=inactive\r\n", "a=sendrecv\r\n", SendRecv},
	}
	for i, c := range cases {
		s := mustParse(t, head+c.sess+"m=audio 4000 RTP/AVP 0\r\n"+c.media)
		if got := s.Direction(&s.Media[0]); got != c.want {
			t.Errorf("case %d: %v want %v", i, got, c.want)
		}
	}
}

// req: SDP-012
func TestPtime(t *testing.T) {
	s := mustParse(t, basic+"a=maxptime:40\r\n")
	if s.Media[0].Ptime() != 20 || s.Media[0].Maxptime() != 40 {
		t.Fatalf("ptime %d maxptime %d", s.Media[0].Ptime(), s.Media[0].Maxptime())
	}
	if mustParse(t, strings.Replace(basic, "a=ptime:20\r\n", "", 1)).Media[0].Ptime() != 0 {
		t.Fatal("absent ptime must be 0")
	}
	for _, bad := range []string{"a=ptime:0", "a=ptime:-5", "a=ptime:abc", "a=ptime:", "a=maxptime:0", "a=maxptime:x"} {
		if _, err := Parse([]byte(basic+bad+"\r\n"), Limits{}); code(err) != ErrAttr {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// req: SDP-013
func TestUnknownLinesKept(t *testing.T) {
	body := "v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\ni=info\r\nu=http://x.example/\r\ne=a@example.com\r\np=+1 555\r\n" +
		"c=IN IP4 1.1.1.1\r\nb=AS:64\r\nt=0 0\r\nr=7d 1h 0 25h\r\nk=prompt\r\na=x-flag\r\na=x-key:some value\r\n" +
		"m=audio 4000 RTP/AVP 0\r\ni=media info\r\nb=TIAS:64000\r\nk=clear:key\r\na=x-media:1\r\n"
	s := mustParse(t, body)
	if got := string(s.Bytes()); got != body {
		t.Fatalf("not written back as read:\n%s\nwant\n%s", got, body)
	}
}

func randSession(r *rand.Rand) *Session {
	word := func() string { return "w" + strconv.Itoa(r.Intn(1000)) }
	s := &Session{
		Origin: Origin{word(), r.Uint64(), r.Uint64(), "IN", "IP4", "192.0.2." + strconv.Itoa(r.Intn(255))},
		Name:   word(), Times: []string{"0 0"},
	}
	if r.Intn(2) == 0 {
		s.Conn = &Conn{NetType: "IN", AddrType: "IP4", Addr: "10.0.0." + strconv.Itoa(r.Intn(255))}
	}
	if r.Intn(2) == 0 {
		s.Attrs = append(s.Attrs, Attr{Name: "x-" + word(), Value: word(), HasValue: true})
	}
	for i, n := 0, r.Intn(4); i < n; i++ {
		m := Media{Type: "audio", Port: r.Intn(65536), Proto: "RTP/AVP"}
		for j, k := 0, 1+r.Intn(5); j < k; j++ {
			m.Formats = append(m.Formats, strconv.Itoa(r.Intn(128)))
		}
		if r.Intn(2) == 0 {
			m.Conn = &Conn{NetType: "IN", AddrType: "IP6", Addr: "2001:db8::" + strconv.FormatInt(int64(r.Intn(255)), 16)}
		}
		m.Attrs = append(m.Attrs, Attr{Name: "ptime", Value: strconv.Itoa(1 + r.Intn(60)), HasValue: true})
		if r.Intn(2) == 0 {
			m.Attrs = append(m.Attrs, Attr{Name: "sendonly"})
		}
		s.Media = append(s.Media, m)
	}
	return s
}

// req: SDP-014
func TestRoundTrip(t *testing.T) {
	for _, body := range []string{basic} {
		s := mustParse(t, body)
		if got := string(s.Bytes()); got != body {
			t.Fatalf("round trip text differs:\n%s", got)
		}
	}
	r := rand.New(rand.NewSource(42))
	for i := 0; i < 2000; i++ {
		s := randSession(r)
		b := s.Bytes()
		back, err := Parse(b, Limits{})
		if err != nil {
			t.Fatalf("iteration %d: %v\n%s", i, err, b)
		}
		if !reflect.DeepEqual(s, back) {
			t.Fatalf("iteration %d: structure differs\n%s", i, b)
		}
	}
}

// req: SDP-015
func TestLimits(t *testing.T) {
	head := "v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\nt=0 0\r\n"
	// media count: 8 passes, 9 fails
	media := func(n int) string { return head + strings.Repeat("m=audio 4000 RTP/AVP 0\r\n", n) }
	if _, err := Parse([]byte(media(8)), Limits{}); err != nil {
		t.Errorf("8 media: %v", err)
	}
	if _, err := Parse([]byte(media(9)), Limits{}); code(err) != ErrLimit {
		t.Errorf("9 media: %v", err)
	}
	// formats: 32 passes, 33 fails
	fm := func(n int) string {
		var f []string
		for i := 0; i < n; i++ {
			f = append(f, strconv.Itoa(i))
		}
		return head + "m=audio 4000 RTP/AVP " + strings.Join(f, " ") + "\r\n"
	}
	if _, err := Parse([]byte(fm(32)), Limits{}); err != nil {
		t.Errorf("32 formats: %v", err)
	}
	if _, err := Parse([]byte(fm(33)), Limits{}); code(err) != ErrLimit {
		t.Errorf("33 formats: %v", err)
	}
	// lines: 256 pass, 257 fail
	lines := func(n int) string { return head + strings.Repeat("a=x\r\n", n-4) }
	if _, err := Parse([]byte(lines(256)), Limits{}); err != nil {
		t.Errorf("256 lines: %v", err)
	}
	if _, err := Parse([]byte(lines(257)), Limits{}); code(err) != ErrLimit {
		t.Errorf("257 lines: %v", err)
	}
	// size: exactly 16 KiB passes, one more fails
	pad := func(n int) string { s := head + "a=x-pad:"; return s + strings.Repeat("p", n-len(s)-2) + "\r\n" }
	if _, err := Parse([]byte(pad(16<<10)), Limits{}); err != nil {
		t.Errorf("16 KiB: %v", err)
	}
	if _, err := Parse([]byte(pad(16<<10+1)), Limits{}); code(err) != ErrTooLarge {
		t.Errorf("16 KiB + 1: %v", err)
	}
}

// req: SDP-016
func FuzzParse(f *testing.F) {
	f.Add([]byte(basic))
	f.Add([]byte(""))
	f.Add([]byte("v=0\r\n"))
	f.Add([]byte("v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\nt=0 0\r\nm=audio 9 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"))
	f.Add([]byte("m=\r\n=\r\n\x00\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Parse(b, Limits{})
		if err != nil {
			return
		}
		// whatever parses must write and parse again to the same structure
		back, err := Parse(s.Bytes(), Limits{})
		if err != nil {
			t.Fatalf("written form does not parse: %v\n%q", err, s.Bytes())
		}
		if !reflect.DeepEqual(s, back) {
			t.Fatalf("round trip differs for %q", b)
		}
		_ = s.OnHold()
		for i := range s.Media {
			_ = s.Media[i].Codecs()
		}
	})
}

// req: SDP-017
func TestHold(t *testing.T) {
	head := "v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\ns=-\r\n"
	cases := []struct {
		name, body string
		want       bool
	}{
		{"active", head + "c=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n", false},
		{"zero address", head + "c=IN IP4 0.0.0.0\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n", true},
		{"sendonly", head + "c=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=sendonly\r\n", true},
		{"inactive", head + "c=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=inactive\r\n", true},
		{"recvonly is not hold", head + "c=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=recvonly\r\n", false},
		{"media zero address", head + "t=0 0\r\nm=audio 4000 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\n", true},
		{"one live stream not held", head + "c=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=sendonly\r\nm=audio 4002 RTP/AVP 0\r\n", false},
		{"rejected stream ignored", head + "c=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=inactive\r\nm=video 0 RTP/AVP 31\r\n", true},
		{"no stream", head + "t=0 0\r\n", false},
	}
	for _, c := range cases {
		if got := mustParse(t, c.body).OnHold(); got != c.want {
			t.Errorf("%s: %v want %v", c.name, got, c.want)
		}
	}
}

// req: SDP-018
func TestOriginNumbers(t *testing.T) {
	mk := func(id, ver string) string {
		return "v=0\r\no=a " + id + " " + ver + " IN IP4 1.1.1.1\r\ns=-\r\nt=0 0\r\n"
	}
	s := mustParse(t, mk("18446744073709551615", "9223372036854775808")) // 2^64-1, 2^63
	if s.Origin.ID != 1<<64-1 || s.Origin.Version != 1<<63 {
		t.Fatalf("origin %+v", s.Origin)
	}
	if got := string(s.Bytes()); !strings.Contains(got, "o=a 18446744073709551615 9223372036854775808 IN IP4 1.1.1.1") {
		t.Fatalf("written: %s", got)
	}
	s.Origin.Version++
	if v := mustParse(t, string(s.Bytes())).Origin.Version; v != 1<<63+1 {
		t.Fatalf("version %d", v)
	}
	for _, bad := range [][2]string{{"-1", "1"}, {"1", "-1"}, {"x", "1"}, {"1", "1.5"}, {"18446744073709551616", "1"}, {"+1", "1"}} {
		if _, err := Parse([]byte(mk(bad[0], bad[1])), Limits{}); code(err) != ErrSyntax {
			t.Errorf("%v: %v", bad, err)
		}
	}
}
