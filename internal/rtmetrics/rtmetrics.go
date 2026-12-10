// Package rtmetrics reports the Go runtime and process numbers a soak test
// watches for leaks (SOK-009): goroutines, the live heap after the last GC,
// GC cycles and open file descriptors. It uses only the standard library, so
// both the signalling and the media executables can link it (D-24).
package rtmetrics

import (
	"os"
	"runtime/metrics"
)

var names = []struct{ metric, name, kind, help string }{
	{"/sched/goroutines:goroutines", "go_goroutines", "gauge", "goroutines that exist now"},
	{"/gc/heap/live:bytes", "go_heap_live_bytes", "gauge", "heap bytes live after the last GC (a leak makes it grow)"},
	{"/gc/cycles/total:gc-cycles", "go_gc_cycles_total", "counter", "GC cycles completed"},
}

// Collect emits the numbers; it has the obs.Collector shape.
func Collect(emit func(name, kind, help string, value float64, labels ...string)) {
	s := make([]metrics.Sample, len(names))
	for i, n := range names {
		s[i].Name = n.metric
	}
	metrics.Read(s)
	for i, n := range names {
		var v float64
		switch s[i].Value.Kind() {
		case metrics.KindUint64:
			v = float64(s[i].Value.Uint64())
		case metrics.KindFloat64:
			v = s[i].Value.Float64()
		default:
			continue // not on this Go version
		}
		emit(n.name, n.kind, n.help, v)
	}
	if n, ok := openFDs(); ok {
		emit("process_open_fds", "gauge", "open file descriptors", float64(n))
	}
}

// openFDs counts this process's open descriptors: Linux lists them in
// /proc/self/fd, macOS and the BSDs in /dev/fd; elsewhere ok is false. Names
// only: a stat of each entry fails on macOS for a descriptor closed meanwhile.
func openFDs() (int, bool) {
	for _, dir := range []string{"/proc/self/fd", "/dev/fd"} {
		d, err := os.Open(dir) // #nosec G304 -- one of the two fixed directories above
		if err != nil {
			continue
		}
		names, err := d.Readdirnames(-1)
		_ = d.Close() // a directory opened for reading: nothing to flush
		if err == nil {
			return len(names) - 1, true // less the one we held for reading
		}
	}
	return 0, false
}
