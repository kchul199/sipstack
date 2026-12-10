//go:build soakprof

// Soak investigation only (go build -tags soakprof): writes a heap profile
// every VBGW_HEAPPROF_EVERY (default 5m) into VBGW_HEAPPROF_DIR. Not in the
// product build.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"time"
)

func init() {
	dir := os.Getenv("VBGW_HEAPPROF_DIR")
	if dir == "" {
		return
	}
	every, err := time.ParseDuration(os.Getenv("VBGW_HEAPPROF_EVERY"))
	if err != nil || every <= 0 {
		every = 5 * time.Minute
	}
	go func() {
		for i := 0; ; i++ {
			time.Sleep(every)
			runtime.GC()
			f, err := os.Create(filepath.Join(dir, fmt.Sprintf("heap-%03d.pb.gz", i))) // #nosec G304 -- the operator names the directory (soak investigation build only)
			if err != nil {
				continue
			}
			_ = pprof.Lookup("heap").WriteTo(f, 0)
			_ = f.Close()
		}
	}()
}
