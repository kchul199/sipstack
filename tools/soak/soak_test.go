package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A page is summed over labels per series; comments, timestamps and
// unknown lines do not disturb it (SOK-002).
// req: SOK-002
func TestParse(t *testing.T) {
	page := "# HELP go_goroutines g\n# TYPE go_goroutines gauge\ngo_goroutines 42\n" +
		"sip_uas_dialogs{shard=\"0\"} 3\nsip_uas_dialogs{shard=\"1\"} 4 1700000000000\nbad line\n"
	m := Parse(strings.NewReader(page))
	if m["go_goroutines"] != 42 || m["sip_uas_dialogs"] != 7 {
		t.Fatalf("%v", m)
	}
}

func rows(hours int, step time.Duration, f func(h float64) map[string]float64) []Row {
	t0 := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	var rs []Row
	for t := t0; t.Before(t0.Add(time.Duration(hours) * time.Hour)); t = t.Add(step) {
		rs = append(rs, Row{T: t, Target: "vbgw", V: f(t.Sub(t0).Hours())})
	}
	return rs
}

func verdict(cs []Check, req, series string) (Check, bool) {
	for _, c := range cs {
		if c.Req == req && c.Series == series {
			return c, true
		}
	}
	return Check{}, false
}

// A flat run passes; goroutines that grow and a heap that climbs fail; call
// series that stay up after the load fail (SOK-003, SOK-004, SOK-006).
// req: SOK-002, SOK-008
func TestAnalyze(t *testing.T) {
	flatRun := rows(6, 10*time.Minute, func(h float64) map[string]float64 {
		calls := 500.0
		if h >= 5 {
			calls = 0
		}
		return map[string]float64{"go_goroutines": 2000 + float64(int(h*7)%3), "go_heap_live_bytes": 50e6, "process_open_fds": 600, "vbgw_calls": calls}
	})
	cs := Analyze(flatRun, time.Hour, 5*time.Hour-5*time.Minute)
	for _, c := range cs {
		if !c.Pass {
			t.Fatalf("flat run failed: %+v", c)
		}
	}
	if _, ok := verdict(cs, "SOK-006", "vbgw_calls"); !ok {
		t.Fatalf("no idle check: %+v", cs)
	}
	leak := rows(6, 10*time.Minute, func(h float64) map[string]float64 {
		return map[string]float64{"go_goroutines": 2000 + 50*h, "go_heap_live_bytes": 50e6 * (1 + 0.03*h), "process_open_fds": 600, "vbgw_calls": 500}
	})
	cs = Analyze(leak, time.Hour, 5*time.Hour)
	if c, _ := verdict(cs, "SOK-003", "go_goroutines"); c.Pass {
		t.Fatalf("goroutine growth passed: %+v", c)
	}
	if c, _ := verdict(cs, "SOK-004", "go_heap_live_bytes"); c.Pass || c.Value < 2 {
		t.Fatalf("heap growth passed: %+v", c)
	}
	if c, _ := verdict(cs, "SOK-006", "vbgw_calls"); c.Pass {
		t.Fatalf("calls left after the load passed: %+v", c)
	}
	if g := Graphs(flatRun); len(g) != 4 || !strings.HasPrefix(g[0].SVG, "<svg") {
		t.Fatalf("graphs: %d", len(g))
	}
}

// The CSV the scraper writes reads back.
func TestReadCSV(t *testing.T) {
	in := "time,target,go_goroutines,vbgw_calls\n2026-12-04T00:00:00Z,a,10,\n2026-12-04T00:01:00Z,a,11,2\n"
	rs, err := ReadCSV(strings.NewReader(in))
	if err != nil || len(rs) != 2 || rs[1].V["vbgw_calls"] != 2 || len(rs[0].V) != 1 {
		t.Fatalf("%v %+v", err, rs)
	}
}

// /proc parsing and the per-call figures (PRF-001).
// req: PRF-001
func TestPerCall(t *testing.T) {
	stat := "1234 (vbgw media) S 1 1234 1234 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 12 0 100 0 0"
	ticks, err := ParseStat(stat)
	if err != nil || ticks != 300 {
		t.Fatalf("%v %d", err, ticks)
	}
	if ParseRSS("Name:\tx\nVmRSS:\t  20480 kB\n") != 20480 {
		t.Fatal("rss")
	}
	r := PerCall(Proc{Ticks: 1000, RSSKB: 10240}, Proc{Ticks: 1600, RSSKB: 61440}, 10*time.Second, 100, 100, 10240)
	if r["cpu_pct"] != 60 || r["cpu_pct_per_call"] != 0.6 || r["rss_kb_per_call"] != 512 || r["rss_mb"] != 60 {
		t.Fatal(fmt.Sprint(r))
	}
}
