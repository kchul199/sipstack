// Command soak collects and judges long runs (M6 F1, F2).
//
//	soak scrape  -url http://127.0.0.1:9100/metrics -url ... -every 60s -for 24h -out run.csv
//	soak analyze -in run.csv -warmup 1h [-idle-from 24h] [-svg dir]
//	soak sample  -pid 1234 -metrics http://.../metrics -calls 500 -for 60s
//
// scrape writes one CSV row per target and minute with the series a leak
// shows in (SOK-002). analyze gives the verdicts of SOK-003, SOK-004 and
// SOK-006 as JSON and draws one SVG per series. sample measures a process's
// CPU and memory under a known number of calls and divides by it (PRF-001).
// It imports nothing from this module: it reads /metrics as text, like any
// collector would.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: soak scrape|analyze|sample [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "scrape":
		err = scrapeCmd(os.Args[2:])
	case "analyze":
		err = analyzeCmd(os.Args[2:])
	case "sample":
		err = sampleCmd(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "soak:", err)
		os.Exit(2)
	}
}
