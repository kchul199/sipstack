package cdr

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func rec(id string) *Record {
	t0 := time.Date(2026, 12, 3, 1, 2, 3, 4e6, time.UTC)
	return &Record{CallID: id, Start: At(t0), Answer: At(t0.Add(time.Second)), End: At(t0.Add(3500 * time.Millisecond)),
		Cause: CallerBye, SIPCode: 200, From: "01012345678", To: "0212345678", PAI: "+821012345678",
		Numbers: []Number{{Field: "ruri", Before: "0212345678", After: "+82212345678"}}}
}

func lines(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
		out = append(out, m)
	}
	return out
}

// A record is one JSON line with the schema's fields, UTC millisecond
// times and the duration from the answer; numbers are masked unless
// raw numbers were asked for; Close writes everything queued.
// req: CDR-001, CDR-003, CDR-008
func TestRecordSchemaAndMasking(t *testing.T) {
	for _, raw := range []bool{false, true} {
		dir := t.TempDir()
		w, err := Open(Config{Dir: dir, Node: "gw1", RawNumbers: raw})
		if err != nil {
			t.Fatal(err)
		}
		r := rec("c1@x")
		r.BAttempts = []Attempt{{CallID: "b1@gw", Host: "10.0.0.2", Code: 486}, {CallID: "b2@gw", Host: "10.0.0.3", Code: 200}}
		r.Media = &Media{Received: 100, Lost: 2, LossPct: 2, JitterMs: 3.5}
		w.Emit(r)
		if left := w.Close(context.Background()); left != 0 {
			t.Fatalf("left %d", left)
		}
		ls := lines(t, filepath.Join(dir, current))
		if len(ls) != 1 {
			t.Fatalf("%d lines", len(ls))
		}
		m := ls[0]
		for _, k := range []string{"call_id", "node", "start", "answer", "end", "duration_ms", "cause", "sip_code", "from", "to", "pai", "numbers", "b_attempts", "media"} {
			if _, ok := m[k]; !ok {
				t.Fatalf("no %s in %v", k, m)
			}
		}
		if m["start"] != "2026-12-03T01:02:03.004Z" || m["duration_ms"] != 2500.0 || m["node"] != "gw1" {
			t.Fatalf("times: %v %v %v", m["start"], m["duration_ms"], m["node"])
		}
		b, _ := os.ReadFile(filepath.Join(dir, current))
		has := strings.Contains(string(b), "01012345678") || strings.Contains(string(b), "0212345678")
		if has == !raw {
			t.Fatalf("raw=%v, numbers in clear: %v\n%s", raw, has, b)
		}
	}
	// no answer: no answer time, zero duration
	dir := t.TempDir()
	w, _ := Open(Config{Dir: dir})
	r := rec("c2@x")
	r.Answer, r.Cause = Time{}, NoAnswer
	w.Emit(r)
	w.Close(context.Background())
	m := lines(t, filepath.Join(dir, current))[0]
	if _, ok := m["answer"]; ok || m["duration_ms"] != 0.0 {
		t.Fatalf("unanswered: %v", m)
	}
}

// Every cause is one of the fixed set.
// req: CDR-002
func TestCauses(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Causes {
		if seen[c] || c == "" || strings.ToLower(c) != c {
			t.Fatalf("cause %q", c)
		}
		seen[c] = true
	}
	if len(Causes) != 14 {
		t.Fatalf("%d causes", len(Causes))
	}
}

// Files rotate by size and by age; a full file is named by its end time.
// req: CDR-004
func TestRotation(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	w, err := Open(Config{Dir: dir, MaxBytes: 1000, MaxAge: time.Hour, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ { // ~300 bytes each: rotations by size
		w.Emit(rec("size"))
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	now = now.Add(2 * time.Hour)
	mu.Unlock()
	w.Emit(rec("age")) // too old: rotates before this one
	w.Close(context.Background())
	names, _ := filepath.Glob(filepath.Join(dir, "cdr-*.jsonl"))
	if len(names) < 3 || w.Rotations.Load() < 3 {
		t.Fatalf("rotated files %v", names)
	}
	total := len(lines(t, filepath.Join(dir, current)))
	for _, n := range names {
		total += len(lines(t, n))
		if fi, _ := os.Stat(n); fi.Size() > 1000 {
			t.Fatalf("%s is %d bytes", n, fi.Size())
		}
	}
	if total != 11 {
		t.Fatalf("records %d", total)
	}
	if !strings.Contains(strings.Join(names, " "), "cdr-20261203T") {
		t.Fatalf("names %v", names)
	}
}

// Emit never blocks: a full queue drops and counts.
// req: CDR-005
func TestQueueFull(t *testing.T) {
	w := &Writer{cfg: Config{Dir: "x", Queue: 2}, q: make(chan []byte, 2)} // no loop: nothing drains
	start := time.Now()
	for i := 0; i < 5; i++ {
		w.Emit(rec("q"))
	}
	if time.Since(start) > time.Second || w.Queued.Load() != 2 || w.Dropped.Load() != 3 {
		t.Fatalf("queued %d dropped %d", w.Queued.Load(), w.Dropped.Load())
	}
}

// A directory that cannot be written: records are counted as failed and
// Emit still returns at once; when the directory comes back the file does.
// req: CDR-009
func TestWriteFailure(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	w.f.Close() // the disk goes away under the writer
	w.Emit(rec("lost"))
	time.Sleep(100 * time.Millisecond)
	w.Emit(rec("back")) // reopened
	w.Close(context.Background())
	if w.WriteFailed.Load() == 0 {
		t.Fatal("no failure counted")
	}
	if ls := lines(t, filepath.Join(dir, current)); len(ls) != 1 || ls[0]["call_id"] != "back" {
		t.Fatalf("after recovery: %v", ls)
	}
}

// The hook gets batches of JSON lines with the token; a failing collector
// is retried with growing waits, records past the limit are dropped and
// counted, and Close stops retrying at its deadline.
// req: CDR-006
func TestHook(t *testing.T) {
	var fails atomic.Int32
	fails.Store(2)
	var got atomic.Int32
	var auth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		if fails.Add(-1) >= 0 {
			rw.WriteHeader(503)
			return
		}
		b, _ := io.ReadAll(r.Body)
		got.Add(int32(strings.Count(string(b), "\n")))
	}))
	defer srv.Close()
	w, err := Open(Config{Hook: srv.URL, HookToken: "tok", HookBatch: 3, HookWait: 10 * time.Millisecond, HookMaxGap: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		w.Emit(rec("h"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if left := w.Close(ctx); left != 0 || got.Load() != 7 || w.HookFailed.Load() != 2 || auth.Load() != "Bearer tok" {
		t.Fatalf("left %d got %d failed %d auth %v", left, got.Load(), w.HookFailed.Load(), auth.Load())
	}
	// a collector that never answers well: Close gives up at its deadline, the hook queue bound drops the rest
	dead := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(500) }))
	defer dead.Close()
	w, _ = Open(Config{Hook: dead.URL, Queue: 4, HookBatch: 1, HookWait: time.Millisecond})
	for i := 0; i < 20; i++ {
		w.Emit(rec("d"))
		time.Sleep(time.Millisecond)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel2()
	start := time.Now()
	w.Close(ctx2)
	if time.Since(start) > 3*time.Second || w.HookSent.Load() != 0 || w.HookDropped.Load()+w.Dropped.Load() == 0 {
		t.Fatalf("dead collector: sent %d dropped %d/%d", w.HookSent.Load(), w.HookDropped.Load(), w.Dropped.Load())
	}
}

// An https collector whose certificate does not name it is refused.
// req: CDR-007
func TestHookTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	cl := srv.Client() // trusts the test CA, which names example.com and 127.0.0.1
	ok := &Writer{cfg: Config{Hook: srv.URL, HookClient: cl}, stop: make(chan struct{})}
	if err := ok.post([][]byte{[]byte("{}")}); err != nil {
		t.Fatalf("right name: %v", err)
	}
	bad := &Writer{cfg: Config{Hook: strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), HookClient: cl}, stop: make(chan struct{})}
	if err := bad.post([][]byte{[]byte("{}")}); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("wrong name accepted: %v", err)
	}
}

// A collector that fails once gets the same batch again after the wait
// without any new record arriving (review V1).
// req: CDR-006
func TestHookRetriesAlone(t *testing.T) {
	var calls, got atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			rw.WriteHeader(503)
			return
		}
		got.Add(1)
	}))
	defer srv.Close()
	w, err := Open(Config{Hook: srv.URL, HookBatch: 100, HookWait: 10 * time.Millisecond, HookMaxGap: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		w.Close(ctx)
	}()
	w.Emit(rec("once"))
	deadline := time.Now().Add(5 * time.Second)
	for got.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got.Load() != 1 || w.HookSent.Load() != 1 {
		t.Fatalf("retry: calls %d delivered %d", calls.Load(), got.Load())
	}
}

// A record that arrives after Close is dropped and counted, not a panic
// (a late media answer at shutdown; review D1).
// req: CDR-008
func TestEmitAfterClose(t *testing.T) {
	w, err := Open(Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	w.Close(context.Background())
	w.Emit(rec("late"))
	if w.Dropped.Load() != 1 {
		t.Fatalf("dropped %d", w.Dropped.Load())
	}
}

// A line a full disk cut short is dropped when the file opens again, so the
// next record is a line of its own; Written counts only what reached the file
// (review V2).
// req: CDR-009
func TestPartialLineCut(t *testing.T) {
	dir := t.TempDir()
	good, _ := json.Marshal(map[string]string{"call_id": "ok"})
	if err := os.WriteFile(filepath.Join(dir, current), append(append(good, '\n'), `{"call_id":"cu`...), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := Open(Config{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	w.Emit(rec("next"))
	w.Close(context.Background())
	ls := lines(t, filepath.Join(dir, current))
	if len(ls) != 2 || ls[0]["call_id"] != "ok" || ls[1]["call_id"] != "next" || w.Written.Load() != 1 {
		t.Fatalf("lines %v written %d", ls, w.Written.Load())
	}
}

// Bad CDR settings are refused at start (service review V10).
// req: CDR-001
func TestCheckFlags(t *testing.T) {
	ok := []struct {
		mb   int
		age  time.Duration
		hook string
	}{{100, time.Hour, ""}, {1, time.Second, "https://cdr.example.com/in"}, {5, time.Minute, "http://10.0.0.1:8080/x"}}
	for _, c := range ok {
		if err := CheckFlags(c.mb, c.age, c.hook); err != nil {
			t.Errorf("%v: %v", c, err)
		}
	}
	bad := []struct {
		mb   int
		age  time.Duration
		hook string
	}{{0, time.Hour, ""}, {-5, time.Hour, ""}, {100, 0, ""}, {100, -time.Second, ""},
		{100, time.Hour, "not a url"}, {100, time.Hour, "ftp://x/y"}, {100, time.Hour, "https:///nohost"}}
	for _, c := range bad {
		if CheckFlags(c.mb, c.age, c.hook) == nil {
			t.Errorf("%v accepted", c)
		}
	}
	if err := CheckFlags(1, time.Hour, "gopher://user:secret@x"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("hook error shows the URL: %v", err)
	}
}

// A batch the collector refuses with 4xx is dropped and counted, and the
// next records still go (CDR-015); a batch still retried at Close counts
// among the records left (CDR-014).
// req: CDR-014, CDR-015
func TestHookRefusedAndLeft(t *testing.T) {
	var calls, got atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			rw.WriteHeader(400)
			return
		}
		b, _ := io.ReadAll(r.Body)
		got.Add(int32(strings.Count(string(b), "\n")))
	}))
	defer srv.Close()
	w, err := Open(Config{Hook: srv.URL, HookBatch: 2, HookWait: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	w.Emit(rec("a"))
	w.Emit(rec("b"))
	time.Sleep(200 * time.Millisecond)
	w.Emit(rec("c"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if left := w.Close(ctx); left != 0 || got.Load() != 1 || w.HookDropped.Load() != 2 || w.HookSent.Load() != 1 {
		t.Fatalf("left %d got %d dropped %d sent %d", left, got.Load(), w.HookDropped.Load(), w.HookSent.Load())
	}
	dead := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(503) }))
	defer dead.Close()
	w, _ = Open(Config{Hook: dead.URL, HookBatch: 3, HookWait: time.Millisecond})
	w.Emit(rec("x"))
	w.Emit(rec("y"))
	time.Sleep(100 * time.Millisecond) // the batch is being retried
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	if left := w.Close(ctx2); left != 2 {
		t.Fatalf("left %d, want the 2 records of the retried batch", left)
	}
}
