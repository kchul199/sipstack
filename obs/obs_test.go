package obs

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/syntax"
)

const sampleMsg = "INVITE sip:01012345678@pbx.example.com SIP/2.0\r\n" +
	"Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKabc\r\n" +
	"From: \"Hong Gildong\" <sip:01099998888@example.com>;tag=1\r\n" +
	"To: Kim Cheolsu <sip:07011112222@example.com>\r\n" +
	"Call-ID: call-1@192.0.2.10\r\n" +
	"CSeq: 1 INVITE\r\n" +
	"Max-Forwards: 70\r\n" +
	"Contact: <sip:01099998888@198.51.100.7:5070;transport=udp>\r\n" +
	"P-Asserted-Identity: \"Hong Gildong\" <tel:+821099998888>\r\n" +
	"Content-Type: application/sdp\r\n" +
	"Content-Length: 123\r\n\r\n" +
	"v=0\r\no=hgd 2890844526 2890844526 IN IP4 198.51.100.7\r\ns=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n"

var secrets = []string{"01012345678", "01099998888", "07011112222", "Hong Gildong", "Kim Cheolsu", "+821099998888", "hgd", "198.51.100.7"}

func parsed(t *testing.T) *syntax.Message {
	t.Helper()
	var b []byte
	// fix Content-Length to the real body length
	i := strings.Index(sampleMsg, "\r\n\r\n") + 4
	b = []byte(strings.Replace(sampleMsg, "Content-Length: 123", "Content-Length: "+itoa(len(sampleMsg)-i), 1))
	m, err := syntax.ParseMessage(b, syntax.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func itoa(n int) string { return strconv.Itoa(n) }

// req: LOG-001
func TestMask_AllTargets(t *testing.T) {
	out := string(DefaultMasker.MaskMessage(parsed(t)))
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Errorf("masked message still holds %q:\n%s", s, out)
		}
	}
	// structure that is not personal data stays readable
	for _, keep := range []string{"INVITE ", "Call-ID: call-1@192.0.2.10", "branch=z9hG4bKabc", "CSeq: 1 INVITE", "m=audio 49170 RTP/AVP 0", "@pbx.example.com", "tag=1"} {
		if !strings.Contains(out, keep) {
			t.Errorf("lost %q:\n%s", keep, out)
		}
	}
	if !strings.Contains(out, "\r\nContact: <sip:") || !strings.Contains(out, "\r\nTo: *********su <sip:") {
		t.Errorf("header spacing or token display name wrong:\n%s", out)
	}
	// the last two characters stay visible
	if !strings.Contains(out, "sip:*********78@pbx.example.com") {
		t.Errorf("Request-URI user not masked as expected:\n%s", out)
	}
	if _, err := syntax.ParseMessage(DefaultMasker.MaskMessage(parsed(t)), syntax.Limits{}); err != nil {
		t.Errorf("masked text no longer parses: %v", err)
	}
}

func TestMask_Basics(t *testing.T) {
	m := Masker{Keep: 2}
	for in, want := range map[string]string{"": "", "a": "*", "abcd": "****", "abcde": "***de", "01012345678": "*********78", "한국어이름입니다": "******다"[:0] + "******" + "니다"} {
		if got := m.Mask(in); got != want {
			t.Errorf("Mask(%q)=%q want %q", in, got, want)
		}
	}
	if (Masker{}).Mask("123456") != "******" {
		t.Error("Keep=0 must hide everything")
	}
	pw := m.MaskHeaderValue("To", "<sips:bob:secretpw@example.com>")
	if strings.Contains(pw, "secretpw") || strings.Contains(pw, "bob") {
		t.Errorf("password or user visible: %s", pw)
	}
}

func TestMask_DoesNotChangeInput(t *testing.T) {
	m := parsed(t)
	before := string(m.Bytes())
	DefaultMasker.MaskMessage(m)
	if string(m.Bytes()) != before {
		t.Fatal("MaskMessage changed its input")
	}
}

func newDumper(t *testing.T, cfg DumpConfig) (*Dumper, *bytes.Buffer, *clock.Fake) {
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	var buf bytes.Buffer
	d, err := NewDumper(cfg, clk, NewLogger(&buf, slog.LevelDebug))
	if err != nil {
		t.Fatal(err)
	}
	return d, &buf, clk
}

// req: LOG-002, LOG-005
func TestDump_DefaultIsMaskedAndRawOff(t *testing.T) {
	if (DumpConfig{}).Raw {
		t.Fatal("raw dump must be off by default")
	}
	dir := t.TempDir()
	d, buf, _ := newDumper(t, DumpConfig{Dir: dir})
	d.Dump(For(d.log, "test", "c1", "b1", 0), "rx", parsed(t))
	for _, s := range secrets {
		if strings.Contains(buf.String(), s) {
			t.Errorf("default dump holds %q", s)
		}
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("raw files with Raw off: %d", len(ents))
	}
	if !strings.Contains(buf.String(), "sip message") {
		t.Fatal("nothing dumped")
	}
}

// req: LOG-003
func TestDump_RawNeedsConfigAndWritesAudit(t *testing.T) {
	clk := clock.NewFake(time.Unix(1, 0))
	if _, err := NewDumper(DumpConfig{Raw: true}, clk, NewLogger(&bytes.Buffer{}, slog.LevelInfo)); err == nil {
		t.Fatal("raw dump accepted without Dir and RawKeep")
	}
	dir := t.TempDir()
	d, buf, _ := newDumper(t, DumpConfig{Raw: true, Dir: filepath.Join(dir, "raw"), RawKeep: time.Hour, Actor: "ops"})
	if n := strings.Count(buf.String(), "raw_dump_enabled"); n != 1 || !strings.Contains(buf.String(), `"actor":"ops"`) {
		t.Fatalf("audit lines: %s", buf.String())
	}
	buf.Reset()
	d.Dump(For(d.log, "test", "c1", "b1", 0), "rx", parsed(t))
	ents, _ := os.ReadDir(filepath.Join(dir, "raw"))
	if len(ents) != 1 {
		t.Fatalf("raw files: %d", len(ents))
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "raw", ents[0].Name()))
	if !strings.Contains(string(raw), "01012345678") {
		t.Fatal("raw dump is not raw")
	}
	if strings.Contains(buf.String(), "01012345678") {
		t.Fatal("raw value leaked into the log")
	}
	if fi, _ := os.Stat(filepath.Join(dir, "raw", ents[0].Name())); fi.Mode().Perm() != 0o600 {
		t.Fatalf("raw file mode %v", fi.Mode().Perm())
	}
}

// req: LOG-004
func TestDump_RawRetention(t *testing.T) {
	dir := t.TempDir()
	d, _, clk := newDumper(t, DumpConfig{Raw: true, Dir: dir, RawKeep: time.Hour})
	l := For(d.log, "test", "c1", "b1", 0)
	d.Dump(l, "rx", parsed(t))
	clk.Advance(40 * time.Minute)
	d.Dump(l, "rx", parsed(t))
	clk.Advance(20*time.Minute + time.Second) // first is now 1h0m1s old
	if n := d.Purge(); n != 1 {
		t.Fatalf("purged %d, want 1", n)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("files left: %d", len(ents))
	}
	clk.Advance(time.Hour)
	if n := d.Purge(); n != 1 {
		t.Fatalf("purged %d, want 1", n)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("files remain after retention")
	}
	// exactly at the limit the file stays
	d.Dump(l, "rx", parsed(t))
	clk.Advance(time.Hour)
	if n := d.Purge(); n != 0 {
		t.Fatalf("purged a file that is exactly RawKeep old: %d", n)
	}
}

// req: LOG-006
func TestLog_RequiredFieldsOnEveryLine(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf, slog.LevelDebug)
	l.Info("bare")                                                   // nothing set by the caller
	l.With("module", "x").Warn("module only")                        // partial
	For(l, "transaction", "c1", "z9hG4bKb", 3).Error("full", "k", 1) // complete
	For(l, "transaction", "c1", "b", 3).With("extra", true).Info("chained")
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, ln := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{FieldCallID, FieldBranch, FieldShard, FieldModule} {
			if _, ok := m[k]; !ok {
				t.Errorf("line without %s: %s", k, ln)
			}
		}
		keys := 0
		for k := range m {
			if k == FieldCallID || k == FieldBranch || k == FieldShard || k == FieldModule {
				keys++
			}
		}
		if keys != 4 {
			t.Errorf("duplicate or missing required keys: %s", ln)
		}
	}
	if !strings.Contains(lines[2], `"shard":3`) || !strings.Contains(lines[2], `"call_id":"c1"`) {
		t.Errorf("set values lost: %s", lines[2])
	}
}

func parseRaw(t *testing.T, s string) *syntax.Message {
	t.Helper()
	m, err := syntax.ParseMessage([]byte(strings.ReplaceAll(s, "\n", "\r\n")), syntax.Limits{})
	if err != nil {
		t.Fatalf("%v\n%s", err, s)
	}
	return m
}

const head = "OPTIONS sip:b@example.com SIP/2.0\nVia: SIP/2.0/UDP h.example.com;branch=z9hG4bKx\nMax-Forwards: 70\nCall-ID: c\nCSeq: 1 OPTIONS\n"

// req: LOG-001
// Ways to slip personal data past the masker that a review found.
func TestMask_BypassAttempts(t *testing.T) {
	cases := []struct{ name, msg string }{
		{"folded From", head + "From: \"Hong Gildong\"\n <sip:01011112222@example.com>;tag=1\nTo: <sip:b@example.com>\n\n"},
		{"folded To value on next line", head + "To:\n Kim Cheolsu <sip:01033334444@example.com>\nFrom: <sip:a@example.com>;tag=1\n\n"},
		{"compact f and t", head + "f: \"Hong Gildong\" <sip:01011112222@example.com>;tag=1\nt: Kim Cheolsu <sip:01033334444@example.com>\n\n"},
		{"compact m", head + "From: <sip:a@example.com>;tag=1\nTo: <sip:b@example.com>\nm: <sip:01011112222@198.51.100.7:5070>\n\n"},
		{"user part with parameters", "OPTIONS sip:+8210111122;phone-context=example.com@example.com SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bKx\nMax-Forwards: 70\nTo: <sip:b@example.com>\nFrom: <sip:a@example.com>;tag=1\nCall-ID: c\nCSeq: 1 OPTIONS\n\n"},
		{"authorization", head + "Authorization: Digest username=\"01011112222\", realm=\"r\", nonce=\"n\", uri=\"sip:x\", response=\"0123456789abcdef0123456789abcdef\", cnonce=\"zz\"\nFrom: <sip:a@example.com>;tag=1\nTo: <sip:b@example.com>\n\n"},
		{"reply-to display name", head + "Reply-To: Kim Cheolsu <sip:b@example.com>\nFrom: <sip:a@example.com>;tag=1\nTo: <sip:b@example.com>\n\n"},
		{"free text digits", head + "Subject: call 01011112222 now\nX-Number: 01033334444\nFrom: <sip:a@example.com>;tag=1\nTo: <sip:b@example.com>\n\n"},
		{"comma list", head + "To: <sip:b@example.com>\nContact: <sip:b@example.com>, \"Kim Cheolsu\" <sip:01033334444@192.0.2.55>\nFrom: <sip:a@example.com>;tag=1\n\n"},
		{"unquoted Korean name", head + "To: <sip:b@example.com>\nReply-To: 홍길동 <sip:b@example.com>\nFrom: <sip:a@example.com>;tag=1\n\n"},
		{"text body", head + "Content-Type: text/plain\nContent-Length: 18\nFrom: <sip:a@example.com>;tag=1\nTo: <sip:b@example.com>\n\ncall 01011112222 ok"},
		{"sdp free text and candidate", head + "Content-Type: application/sdp\nContent-Length: 111\nFrom: <sip:a@example.com>;tag=1\nTo: <sip:b@example.com>\n\nv=0\no=- 1 1 IN IP4 198.51.100.7\ns=Hong Gildong\ne=01011112222\nc=IN IP4 198.51.100.7\na=candidate:1 1 UDP 1 198.51.100.7 5000 typ host\n"},
	}
	secret := []string{"192.0.2.55", "01011112222", "01033334444", "Hong Gildong", "Kim Cheolsu", "홍길동", "198.51.100.7", "0123456789abcdef0123456789abcdef", "+8210111122"}
	for _, c := range cases {
		m := parseRaw(t, c.msg)
		out := string(DefaultMasker.MaskMessage(m))
		for _, s := range secret {
			if strings.Contains(out, s) {
				t.Errorf("%s: %q survives:\n%s", c.name, s, out)
			}
		}
		if c.name == "authorization" && !strings.Contains(out, "\r\nAuthorization: Digest ***\r\n") {
			t.Errorf("credentials header not reduced to the scheme:\n%s", out)
		}
		if !strings.Contains(out, "branch=z9hG4bKx") || !strings.Contains(out, "Call-ID: c") {
			t.Errorf("%s: structure lost:\n%s", c.name, out)
		}
	}
}

// req: LOG-002
func TestDump_SkipsMaskingWhenDebugOff(t *testing.T) {
	var buf bytes.Buffer
	clk := clock.NewFake(time.Unix(1, 0))
	d, _ := NewDumper(DumpConfig{}, clk, NewLogger(&buf, slog.LevelInfo))
	d.Dump(For(d.log, "t", "c", "b", 0), "rx", parsed(t))
	if buf.Len() != 0 {
		t.Fatalf("logged at info level: %s", buf.String())
	}
}

// req: LOG-003, LOG-004
func TestDump_RawDirectoryAndLimits(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "raw")
	os.MkdirAll(dir, 0o755) // too open
	d, _, _ := newDumper(t, DumpConfig{Raw: true, Dir: dir, RawKeep: time.Hour, MaxFiles: 2})
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode %v", fi.Mode().Perm())
	}
	l := For(d.log, "t", "c", "b", 0)
	for i := 0; i < 4; i++ {
		d.Dump(l, "rx", parsed(t))
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 2 || d.Skipped.Load() != 2 {
		t.Fatalf("files %d skipped %d", len(ents), d.Skipped.Load())
	}
}

// req: OPS-001, OPS-002
func TestAdmin_Endpoints(t *testing.T) {
	a := NewAdmin(func(emit func(name, kind, help string, value float64, labels ...string)) {
		emit("sip_x_total", "counter", "x.", 3)
		emit("sip_q", "gauge", "q.", 2, "shard", "0")
		emit("sip_q", "gauge", "q.", 5, "shard", `1"\`)
	})
	drain := false
	a.Draining = func() bool { return drain }
	srv := httptest.NewServer(a.Handler())
	defer srv.Close()
	code := func(path string) int {
		r, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if code("/healthz") != 200 || code("/readyz") != 503 {
		t.Fatal("before start: healthz 200 and readyz 503 expected")
	}
	a.SetReady(true)
	if code("/readyz") != 200 {
		t.Fatal("ready expected")
	}
	drain = true
	if code("/readyz") != 503 {
		t.Fatal("draining must make readyz fail")
	}
	drain = false
	r, _ := http.Get(srv.URL + "/metrics")
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	want := "# TYPE sip_q gauge\nsip_q{shard=\"0\"} 2\nsip_q{shard=\"1\\\"\\\\\"} 5\n"
	if !strings.Contains(string(body), want) || !strings.Contains(string(body), "sip_x_total 3\n") {
		t.Fatalf("metrics:\n%s", body)
	}
	a.SetFatal()
	if code("/healthz") != 503 || code("/readyz") != 503 {
		t.Fatal("fatal must fail both")
	}
}

// req: LOG-008
func TestEvery(t *testing.T) {
	var got []uint64
	for n := uint64(0); n <= 3100; n++ {
		if Every(n) {
			got = append(got, n)
		}
	}
	want := []uint64{1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 3072}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v", got)
		}
	}
}

// Quality review P0-4: the admin server has time limits.
func TestAdminServerTimeouts(t *testing.T) {
	s := NewAdmin().Server("127.0.0.1:0")
	if s.ReadHeaderTimeout == 0 || s.ReadTimeout == 0 || s.WriteTimeout == 0 || s.IdleTimeout == 0 || s.MaxHeaderBytes == 0 {
		t.Fatalf("%+v", s)
	}
}

// POST /drain starts the graceful stop when the service provides one
// (HAA-003 "or a management request"; function review F13); other methods
// get 405, and without Drain there is no such path.
// req: HAA-003
func TestAdminDrain(t *testing.T) {
	n := 0
	a := NewAdmin()
	a.Drain = func() { n++ }
	a.Protect("s3cret", nil)
	h := a.Handler()
	do := func(method string) int {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(method, "/drain", nil)
		r.Header.Set("Authorization", "Bearer s3cret")
		h.ServeHTTP(rec, r)
		return rec.Code
	}
	if c := do(http.MethodGet); c != http.StatusMethodNotAllowed || n != 0 {
		t.Fatalf("GET: %d, drains %d", c, n)
	}
	if c := do(http.MethodPost); c != http.StatusAccepted || n != 1 {
		t.Fatalf("POST: %d, drains %d", c, n)
	}
	rec := httptest.NewRecorder()
	NewAdmin().Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/drain", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("without Drain: %d", rec.Code)
	}
}

// SDES keys never reach the log or a raw dump; the tag, suite and lifetime
// stay so the operator can see what was negotiated.
// req: SRT-019
func TestCryptoKeysMasked(t *testing.T) {
	key := "PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR"
	body := "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n" +
		"m=audio 4000 RTP/SAVP 0\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:" + key + "|2^31|1:4\r\n" +
		"a=crypto:2 AES_CM_128_HMAC_SHA1_32 inline:" + key + "\r\n"
	got := Masker{}.MaskSDP(body)
	if strings.Contains(got, key) || !strings.Contains(got, "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:***|2^31|1:4") {
		t.Fatalf("masked:\n%s", got)
	}
	raw := "INVITE sip:x@y SIP/2.0\r\nCall-ID: c\r\nContent-Type: application/sdp\r\n\r\n" + body
	if s := string(StripKeys([]byte(raw))); strings.Contains(s, key) || !strings.Contains(s, "a=crypto:2 AES_CM_128_HMAC_SHA1_32 inline:***") {
		t.Fatalf("raw:\n%s", s)
	}
	dir := t.TempDir()
	d, buf, _ := newDumper(t, DumpConfig{Raw: true, Dir: filepath.Join(dir, "raw"), RawKeep: time.Hour, Actor: "ops"})
	msg, perr := syntax.ParseMessage([]byte("INVITE sip:x@example.com SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.10;branch=z9hG4bK1\r\nFrom: <sip:a@b>;tag=1\r\nTo: <sip:x@example.com>\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContent-Type: application/sdp\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body), syntax.Limits{})
	if perr != nil {
		t.Fatal(perr)
	}
	d.Dump(For(d.log, "test", "c1", "b1", 0), "rx", msg)
	ents, _ := os.ReadDir(filepath.Join(dir, "raw"))
	rawFile, _ := os.ReadFile(filepath.Join(dir, "raw", ents[0].Name()))
	if strings.Contains(string(rawFile), key) || strings.Contains(buf.String(), key) {
		t.Fatal("key in the raw dump or the log")
	}
}
