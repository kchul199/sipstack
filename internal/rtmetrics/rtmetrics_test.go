package rtmetrics

import (
	"os"
	"runtime"
	"testing"
)

// The runtime series are there with sane values; a file we open shows in
// process_open_fds (SOK-009) on Linux and macOS.
// req: SOK-009
func TestCollect(t *testing.T) {
	read := func() map[string]float64 {
		m := map[string]float64{}
		Collect(func(name, _, _ string, v float64, _ ...string) { m[name] = v })
		return m
	}
	runtime.GC()
	m := read()
	if m["go_goroutines"] < 1 || m["go_heap_live_bytes"] <= 0 || m["go_gc_cycles_total"] < 1 {
		t.Fatalf("%v", m)
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return
	}
	before := m["process_open_fds"]
	f, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if after := read()["process_open_fds"]; after != before+1 {
		t.Fatalf("fds %v -> %v", before, after)
	}
}
