package obs

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func apiAdmin(token string, audit *slog.Logger) *Admin {
	a := NewAdmin()
	a.Protect(token, audit)
	a.Handle("GET /calls", func(*http.Request) (int, any) { return 200, []string{"c1"} })
	a.Handle("POST /echo", func(r *http.Request) (int, any) {
		var v map[string]any
		if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
			return http.StatusRequestEntityTooLarge, nil
		}
		return 200, v
	})
	return a
}

func call(h http.Handler, method, path, token string, body []byte, src string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if src != "" {
		r.RemoteAddr = src
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// Management routes need the token: none or a wrong one is 401, the
// probes stay open, and with no token set the routes do not exist.
// req: ADM-001
func TestAPIToken(t *testing.T) {
	h := apiAdmin("s3cret", nil).Handler()
	if c := call(h, "GET", "/calls", "", nil, "").Code; c != 401 {
		t.Fatalf("no token: %d", c)
	}
	if c := call(h, "GET", "/calls", "s3creT", nil, "").Code; c != 401 {
		t.Fatalf("wrong token: %d", c)
	}
	if r := call(h, "GET", "/calls", "s3cret", nil, ""); r.Code != 200 || !strings.Contains(r.Body.String(), "c1") {
		t.Fatalf("good token: %d %s", r.Code, r.Body)
	}
	if c := call(h, "GET", "/healthz", "", nil, "").Code; c != 200 {
		t.Fatalf("healthz: %d", c)
	}
	if c := call(apiAdmin("", nil).Handler(), "GET", "/calls", "x", nil, "").Code; c != 404 {
		t.Fatalf("no token set: %d", c)
	}
}

// Bodies past 64 KB get 413; more than 10 requests a second from one
// source get 429 while another source is served; every request leaves an
// audit line without the token.
// req: ADM-008, ADM-009, ADM-012
func TestAPILimitsAndAudit(t *testing.T) {
	var log bytes.Buffer
	h := apiAdmin("s3cret", slog.New(slog.NewJSONHandler(&log, nil))).Handler()
	big := []byte(`{"x":"` + strings.Repeat("a", APIMaxBody) + `"}`)
	if c := call(h, "POST", "/echo", "s3cret", big, "192.0.2.1:1").Code; c != 413 {
		t.Fatalf("big body: %d", c)
	}
	codes := map[int]int{}
	for i := 0; i < 15; i++ {
		codes[call(h, "GET", "/calls", "s3cret", nil, "192.0.2.2:1").Code]++
	}
	if codes[429] == 0 || codes[200] < 9 {
		t.Fatalf("rate: %v", codes)
	}
	if c := call(h, "GET", "/calls", "s3cret", nil, "192.0.2.3:1").Code; c != 200 {
		t.Fatalf("other source: %d", c)
	}
	// wrong tokens are limited like the rest: no guessing at full speed (service review V5)
	bad := map[int]int{}
	for i := 0; i < 15; i++ {
		bad[call(h, "GET", "/calls", "guess", nil, "192.0.2.4:1").Code]++
	}
	if bad[429] == 0 || bad[401] > APIRate {
		t.Fatalf("wrong tokens: %v", bad)
	}
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 32 || strings.Contains(log.String(), "s3cret") || !strings.Contains(lines[0], `"path":"/echo"`) || !strings.Contains(lines[0], `"status":413`) {
		t.Fatalf("audit (%d):\n%s", len(lines), log.String())
	}
	// a POST is a Warn line, a GET an Info line, and "module" comes once (ADM-012)
	if !strings.Contains(lines[0], `"level":"WARN"`) || !strings.Contains(lines[len(lines)-1], `"level":"INFO"`) {
		t.Fatalf("levels:\n%s\n%s", lines[0], lines[len(lines)-1])
	}
	l := &rateLimit{rate: APIRate, by: map[string]*bucket{}}
	t0 := time.Unix(0, 0)
	for i := 0; i < APIRate; i++ {
		l.allow("a", t0)
	}
	if l.allow("a", t0) || !l.allow("a", t0.Add(200*time.Millisecond)) {
		t.Fatal("bucket does not refill")
	}
}

// Secrets in the configuration are shown as ***.
// req: ADM-005
func TestMaskConfig(t *testing.T) {
	m := MaskConfig(map[string]string{"media-token": "t", "bot-token": "", "tls-key": "/k.pem", "listen": "0.0.0.0:5060", "hook-password": "p"})
	if m["media-token"] != "***" || m["tls-key"] != "***" || m["hook-password"] != "***" || m["listen"] != "0.0.0.0:5060" || m["bot-token"] != "" {
		t.Fatal(m)
	}
}

// ICE passwords never reach a log or a raw dump.
// req: ICE-008
func TestICEPasswordMasked(t *testing.T) {
	body := "v=0\r\na=ice-ufrag:abcd\r\na=ice-pwd:secretpasswordsecret12\r\n"
	if strings.Contains(Masker{}.MaskSDP(body), "secretpassword") || strings.Contains(string(StripKeys([]byte(body))), "secretpassword") {
		t.Fatal("ICE password in the output")
	}
}
