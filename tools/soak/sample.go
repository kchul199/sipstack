package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// Proc is what /proc says about a process at one moment.
type Proc struct {
	Ticks uint64 // user + system CPU, in clock ticks
	RSSKB uint64
}

// ParseStat takes utime and stime from /proc/<pid>/stat. The command name
// in parentheses may hold spaces, so fields are counted after the last ')'.
func ParseStat(stat string) (uint64, error) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, fmt.Errorf("stat: no command field")
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 13 { // state is f[0]; utime and stime are fields 14 and 15 of the whole line
		return 0, fmt.Errorf("stat: %d fields", len(f))
	}
	u, err1 := strconv.ParseUint(f[11], 10, 64)
	s, err2 := strconv.ParseUint(f[12], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("stat: utime/stime")
	}
	return u + s, nil
}

// ParseRSS takes VmRSS (kB) from /proc/<pid>/status.
func ParseRSS(status string) uint64 {
	for _, ln := range strings.Split(status, "\n") {
		if strings.HasPrefix(ln, "VmRSS:") {
			f := strings.Fields(ln)
			if len(f) >= 2 {
				v, _ := strconv.ParseUint(f[1], 10, 64)
				return v
			}
		}
	}
	return 0
}

func readProc(pid int) (Proc, error) {
	st, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return Proc{}, err
	}
	t, err := ParseStat(string(st))
	if err != nil {
		return Proc{}, err
	}
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return Proc{}, err
	}
	return Proc{Ticks: t, RSSKB: ParseRSS(string(status))}, nil
}

// PerCall turns two samples dt apart under calls calls into the report of
// PRF-001: CPU in percent of one core, in total and per call, memory over
// the idle baseline per call.
func PerCall(a, b Proc, dt time.Duration, hz float64, calls int, idleRSSKB uint64) map[string]float64 {
	cpu := 100 * float64(b.Ticks-a.Ticks) / hz / dt.Seconds()
	r := map[string]float64{"cpu_pct": round(cpu), "rss_mb": round(float64(b.RSSKB) / 1024), "calls": float64(calls)}
	if calls > 0 {
		r["cpu_pct_per_call"] = math4(cpu / float64(calls))
		if b.RSSKB > idleRSSKB {
			r["rss_kb_per_call"] = round(float64(b.RSSKB-idleRSSKB) / float64(calls))
		}
	}
	return r
}

func math4(v float64) float64 { return float64(int64(v*10000+0.5)) / 10000 }

func sampleCmd(args []string) error {
	fs := flag.NewFlagSet("sample", flag.ContinueOnError)
	pid := fs.Int("pid", 0, "process to measure")
	metrics := fs.String("metrics", "", "its /metrics URL (goroutines, live heap), optional")
	calls := fs.Int("calls", 0, "calls up during the sample (the load tool's -calls)")
	idle := fs.Uint64("idle-rss-kb", 0, "RSS with no calls, for the per-call memory")
	dur := fs.Duration("for", time.Minute, "sample length")
	hz := fs.Float64("hz", 100, "clock ticks per second (getconf CLK_TCK)")
	label := fs.String("label", "", "a name for the run (plain, srtp, ...)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := readProc(*pid)
	if err != nil {
		return err
	}
	t0 := time.Now()
	time.Sleep(*dur)
	b, err := readProc(*pid)
	if err != nil {
		return err
	}
	rep := map[string]any{"label": *label, "pid": *pid, "seconds": round(time.Since(t0).Seconds())}
	for k, v := range PerCall(a, b, time.Since(t0), *hz, *calls, *idle) {
		rep[k] = v
	}
	if *metrics != "" {
		if resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(*metrics); err == nil {
			m := Parse(resp.Body)
			resp.Body.Close()
			rep["goroutines"], rep["heap_live_mb"] = m["go_goroutines"], round(m["go_heap_live_bytes"]/(1<<20))
		}
	}
	out, _ := json.Marshal(rep)
	fmt.Println(string(out))
	return nil
}
