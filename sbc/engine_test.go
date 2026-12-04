package sbc

import (
	"net/netip"
	"os"
	"testing"
)

// A rule file without trunks is refused at start and on reload, and the
// old rules stay; the reload counters are there from the start with a
// result label (SBC-029, SBC-030).
// req: SBC-029, SBC-030
func TestReloadEmptyAndCounters(t *testing.T) {
	if _, err := Parse([]byte(`{"trunks": []}`)); err == nil {
		t.Fatal("no trunks accepted")
	}
	dir := t.TempDir()
	p := dir + "/r.json"
	if err := os.WriteFile(p, []byte(`{"trunks": [{"name": "a", "sources": ["10.0.0.0/8"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := LoadFlag(p)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]float64{}
	collect := func() {
		e.Collect(func(name, _, _ string, v float64, labels ...string) {
			if name == "sbc_reloads_total" {
				m[labels[1]] = v
			}
		})
	}
	collect()
	if len(m) != 2 || m["ok"] != 0 || m["failed"] != 0 {
		t.Fatalf("at start: %v", m)
	}
	_ = os.WriteFile(p, []byte(`{"trunks": []}`), 0o600)
	if e.Reload(p) == nil || e.Rules().Match(netip.MustParseAddr("10.1.1.1"), "") == nil {
		t.Fatal("empty reload taken or old rules lost")
	}
	collect()
	if m["failed"] != 1 {
		t.Fatalf("after a failure: %v", m)
	}
}
