package b2b

import (
	"errors"
	"strings"
	"testing"

	"sipstack/internal/shard"
)

// req: B2B-001, B2B-016
func TestTable(t *testing.T) {
	tb := NewTable(3)
	p, err := tb.Open("a-1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := tb.AddB(p, "b-1")
	if err != nil {
		t.Fatal(err)
	}
	if fp, l := tb.Find("b-1"); fp != p || l != b || p.Peer(l) != p.A || p.Peer(p.A) != b {
		t.Fatal("peer lookup")
	}
	if _, err := tb.AddB(p, "b-2"); err == nil {
		t.Fatal("second B while the first is active")
	}
	p.Set(b, Ended, "486", 486)
	if _, err := tb.AddB(p, "b-2"); err != nil { // serial targets
		t.Fatal(err)
	}
	if fp, _ := tb.Find("b-1"); fp != nil {
		t.Fatal("old B leg still found")
	}
	if _, err := tb.Open("a-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := tb.Open("a-3"); !errors.Is(err, ErrLimit) || tb.Stats.Refused.Load() != 1 {
		t.Fatalf("limit: %v", err)
	}
	tb.Remove(p)
	if tb.Len() != 1 {
		t.Fatalf("len %d", tb.Len())
	}
}

// req: B2B-017
func TestStatesOnceInOrder(t *testing.T) {
	var seen []string
	p := &Pair{A: &Leg{Side: A, State: Trying}, OnState: func(_ *Pair, l *Leg) { seen = append(seen, string(l.Side)+":"+l.State.String()) }}
	p.Set(p.A, Ringing, "", 0)
	p.Set(p.A, Ringing, "", 0)   // again: ignored
	p.Set(p.A, Connected, "", 0) //
	p.Set(p.A, Trying, "", 0)    // backwards: ignored
	p.Set(p.A, Ended, "bye", 0)
	if strings.Join(seen, " ") != "A:ringing A:connected A:ended" || p.A.Cause != "bye" || !p.Done() {
		t.Fatalf("%v", seen)
	}
}

// req: B2B-002
func TestCallIDOnSameShard(t *testing.T) {
	const n = 8
	aID := "abcdef0123456789@caller.example"
	seen := map[string]bool{}
	for i := 0; i < 100000; i++ {
		idx := i % n
		id := CallIDFor(idx, n, "vbgw.example")
		if shard.Index(id, n) != idx {
			t.Fatalf("Call-ID %s on shard %d, want %d", id, shard.Index(id, n), idx)
		}
		if strings.Contains(id, "abcdef0123456789") || seen[id] {
			t.Fatalf("leaked or repeated: %s", id)
		}
		seen[id] = true
	}
	if id := CallIDFor(0, 1, ""); len(id) != 32 {
		t.Fatalf("128 random bits: %q", id)
	}
	_ = aID
}
