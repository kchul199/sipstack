package transaction

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/obs"
	"sipstack/syntax"
	"sipstack/transport"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) lines() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for _, ln := range strings.Split(strings.TrimSpace(s.b.String()), "\n") {
		if ln == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			panic("log line is not JSON: " + ln)
		}
		out = append(out, m)
	}
	return out
}
func (s *syncBuf) text() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func personal(t *testing.T, method, branch, callID string) *syntax.Message {
	t.Helper()
	return mkMsg(t, method+" sip:bob.secretname@biloxi.com SIP/2.0\nVia: SIP/2.0/UDP pc33.atlanta.com:5060;branch="+branch+"\nMax-Forwards: 70\nTo: \"Bob Secretname\" <sip:bob.secretname@biloxi.com>\nFrom: \"Alice Privatename\" <sip:alice.privatename@atlanta.com>;tag=1928\nCall-ID: "+callID+"\nCSeq: 1 "+method+"\nContact: <sip:alice.privatename@192.0.2.7>\n\n")
}

// req: LOG-007, LOG-009
// Every line of the stack and transaction layers carries the four fields, and a
// message dump holds no personal value.
func TestObs_StackLinesAndMaskedDump(t *testing.T) {
	var buf syncBuf
	log := obs.NewLogger(&buf, slog.LevelDebug)
	d, err := obs.NewDumper(obs.DumpConfig{}, clock.Real{}, log)
	if err != nil {
		t.Fatal(err)
	}
	tp := &recTP{}
	tu := &holdTU{}
	s := NewStack(StackConfig{Shards: 2, Tick: 5 * time.Millisecond, Log: log, Dump: d}, tp, clock.Real{}, func(int) TU { return tu })
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.OnMessage(inbound(personal(t, "OPTIONS", "z9hG4bKo1", "call-obs-1"), transport.ProtoTCP))
	waitFor(t, "request seen", func() bool { return tu.has("OPTIONS") == 1 })
	tu.mu.Lock()
	tx := tu.txs[0]
	tu.mu.Unlock()
	s.loops[0].Post(func() {}) // flush nothing; the answer goes through the right shard below
	for i := range s.loops {
		i := i
		s.loops[i].Post(func() {
			if s.mgrs[i].Len() > 0 {
				_ = tx.Respond(syntax.NewResponse(tx.Request(), 200, ""))
			}
		})
	}
	waitFor(t, "answer sent", func() bool { return tp.count(200) == 1 })
	s.Stop(context.Background())

	lines := buf.lines()
	if len(lines) < 4 {
		t.Fatalf("too few log lines: %s", buf.text())
	}
	modules := map[string]bool{}
	for _, m := range lines {
		for _, f := range []string{"call_id", "branch", "shard", "module"} {
			if _, ok := m[f]; !ok {
				t.Fatalf("line without %s: %v", f, m)
			}
		}
		modules[m["module"].(string)] = true
	}
	if !modules["stack"] || !modules["transaction"] {
		t.Fatalf("modules seen: %v", modules)
	}
	var sawCall bool
	for _, m := range lines {
		if m["call_id"] == "call-obs-1" && m["branch"] == "z9hG4bKo1" {
			sawCall = true
		}
	}
	if !sawCall {
		t.Fatal("transaction lines do not carry the call id and branch")
	}
	for _, secret := range []string{"secretname", "privatename", "Secretname", "Privatename"} {
		if strings.Contains(buf.text(), secret) {
			t.Fatalf("personal value %q in the log:\n%s", secret, buf.text())
		}
	}
	if !strings.Contains(buf.text(), `"dir":"rx"`) || !strings.Contains(buf.text(), `"dir":"tx"`) {
		t.Fatal("message dumps for rx and tx expected at Debug level")
	}
}

// req: LOG-008
// A refusal that repeats is logged on a schedule, not every time.
func TestObs_RefusalsAreSampled(t *testing.T) {
	var buf syncBuf
	log := obs.NewLogger(&buf, slog.LevelInfo)
	e := newEnv(t, Config{MaxTransactions: 1})
	e.m.SetObs(log, nil)
	e.in(request(t, "OPTIONS", "z9hG4bKs0", "cs0", 1), e.udp())
	for i := 1; i <= 9; i++ {
		e.in(request(t, "OPTIONS", "z9hG4bKs"+string(rune('0'+i)), "cs"+string(rune('0'+i)), 1), e.udp())
	}
	if e.m.Limited.Load() != 9 {
		t.Fatalf("limited %d", e.m.Limited.Load())
	}
	n := 0
	for _, m := range buf.lines() {
		if strings.Contains(m["msg"].(string), "transaction limit") {
			n++
		}
	}
	if n != 4 { // refusals 1, 2, 4, 8
		t.Fatalf("%d lines for 9 refusals, want 4", n)
	}
}

// req: LOG-007
func TestObs_TimeoutIsLogged(t *testing.T) {
	var buf syncBuf
	log := obs.NewLogger(&buf, slog.LevelInfo)
	e := newEnv(t, Config{})
	e.m.SetObs(log, nil)
	e.in(request(t, "INVITE", "z9hG4bKt1", "ct1", 1), e.udp())
	e.tu.srv.Respond(syntax.NewResponse(e.tu.reqs[0], 486, ""))
	e.adv(40 * time.Second) // Timer H: no ACK
	found := false
	for _, m := range buf.lines() {
		if m["msg"] == "transaction timed out" && m["call_id"] == "ct1" && m["branch"] == "z9hG4bKt1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no timeout line: %s", buf.text())
	}
}
