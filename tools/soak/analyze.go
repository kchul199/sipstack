package main

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Row is one scrape of one target.
type Row struct {
	T      time.Time
	Target string
	V      map[string]float64
}

// flat are the series that must not grow under the same load (SOK-003);
// idle are those that must come back to 0 after the load (SOK-006).
var (
	flat = []string{"go_goroutines", "process_open_fds", "vbgw_media_ports_in_use", "sip_uas_dialogs", "sip_tcp_connections"}
	idle = []string{"vbgw_calls", "vbgw_legs", "sip_uas_dialogs", "vbgw_media_calls", "vbgw_media_ports_in_use", "vbgw_bot_sessions", "sip_proxy_contexts"}
)

// Check is one verdict.
type Check struct {
	Req, Target, Series string
	Value, Limit        float64
	Pass                bool
	Note                string `json:",omitempty"`
}

// ReadCSV reads a scrape file.
func ReadCSV(r io.Reader) ([]Row, error) {
	cr := csv.NewReader(r)
	recs, err := cr.ReadAll()
	if err != nil {
		return nil, err
	}
	if len(recs) < 2 {
		return nil, fmt.Errorf("no rows")
	}
	head := recs[0]
	var rows []Row
	for _, rec := range recs[1:] {
		t, err := time.Parse(time.RFC3339, rec[0])
		if err != nil {
			continue
		}
		row := Row{T: t, Target: rec[1], V: map[string]float64{}}
		for i := 2; i < len(rec) && i < len(head); i++ {
			if v, err := strconv.ParseFloat(rec[i], 64); err == nil {
				row.V[head[i]] = v
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// Analyze judges the rows: after warmup, the last hour's mean of each flat
// series is at most 2 % over the first hour's (SOK-003), the live heap grows
// at most 1 % an hour (SOK-004), and from idleFrom on (0: not judged) the
// call series are back at 0 within 5 minutes (SOK-006).
func Analyze(rows []Row, warmup, idleFrom time.Duration) []Check {
	by := map[string][]Row{}
	for _, r := range rows {
		by[r.Target] = append(by[r.Target], r)
	}
	targets := make([]string, 0, len(by))
	for t := range by {
		targets = append(targets, t)
	}
	sort.Strings(targets)
	var out []Check
	for _, tg := range targets {
		rs := by[tg]
		sort.Slice(rs, func(i, j int) bool { return rs[i].T.Before(rs[j].T) })
		t0 := rs[0].T
		loadEnd := rs[len(rs)-1].T
		if idleFrom > 0 {
			loadEnd = t0.Add(idleFrom)
		}
		load := window(rs, t0.Add(warmup), loadEnd)
		if len(load) < 2 {
			continue
		}
		hour := time.Hour
		if span := loadEnd.Sub(t0.Add(warmup)); span < 2*hour {
			hour = span / 2
		}
		for _, s := range flat {
			first, okf := mean(window(load, load[0].T, load[0].T.Add(hour)), s)
			last, okl := mean(window(load, loadEnd.Add(-hour), loadEnd.Add(time.Nanosecond)), s)
			if !okf || !okl {
				continue
			}
			growth := 0.0
			if first > 0 {
				growth = 100 * (last - first) / first
			} else if last > 0 {
				growth = math.Inf(1)
			}
			out = append(out, Check{Req: "SOK-003", Target: tg, Series: s, Value: round(growth), Limit: 2, Pass: growth <= 2})
		}
		if slope, ok := heapSlope(load); ok {
			out = append(out, Check{Req: "SOK-004", Target: tg, Series: "go_heap_live_bytes", Value: round(slope), Limit: 1, Pass: slope <= 1, Note: "% of the mean per hour"})
		}
		if idleFrom > 0 {
			after := window(rs, loadEnd.Add(5*time.Minute), rs[len(rs)-1].T.Add(time.Nanosecond))
			for _, s := range idle {
				if len(after) == 0 {
					break
				}
				if v, ok := after[len(after)-1].V[s]; ok {
					out = append(out, Check{Req: "SOK-006", Target: tg, Series: s, Value: v, Limit: 0, Pass: v == 0})
				}
			}
		}
	}
	return out
}

func window(rs []Row, from, to time.Time) []Row {
	var w []Row
	for _, r := range rs {
		if !r.T.Before(from) && r.T.Before(to) {
			w = append(w, r)
		}
	}
	return w
}

func mean(rs []Row, s string) (float64, bool) {
	sum, n := 0.0, 0
	for _, r := range rs {
		if v, ok := r.V[s]; ok {
			sum += v
			n++
		}
	}
	if n == 0 {
		return 0, false
	}
	return sum / float64(n), true
}

// heapSlope is the least-squares slope of the live heap, in percent of its
// mean per hour.
func heapSlope(rs []Row) (float64, bool) {
	var xs, ys []float64
	for _, r := range rs {
		if v, ok := r.V["go_heap_live_bytes"]; ok {
			xs = append(xs, r.T.Sub(rs[0].T).Hours())
			ys = append(ys, v)
		}
	}
	if len(xs) < 3 {
		return 0, false
	}
	var mx, my float64
	for i := range xs {
		mx += xs[i]
		my += ys[i]
	}
	mx /= float64(len(xs))
	my /= float64(len(ys))
	var num, den float64
	for i := range xs {
		num += (xs[i] - mx) * (ys[i] - my)
		den += (xs[i] - mx) * (xs[i] - mx)
	}
	if den == 0 || my == 0 {
		return 0, false
	}
	return 100 * num / den / my, true
}

func round(v float64) float64 { return math.Round(v*100) / 100 }

func analyzeCmd(args []string) error {
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	in := fs.String("in", "soak.csv", "scrape file")
	warmup := fs.Duration("warmup", time.Hour, "time before the first-hour window (SOK-003)")
	idleFrom := fs.Duration("idle-from", 0, "time from the start at which the load stopped (SOK-006); 0: not judged")
	svg := fs.String("svg", "", "directory for one graph per target and series")
	if err := fs.Parse(args); err != nil {
		return err
	}
	f, err := os.Open(*in)
	if err != nil {
		return err
	}
	defer f.Close()
	rows, err := ReadCSV(f)
	if err != nil {
		return err
	}
	checks := Analyze(rows, *warmup, *idleFrom)
	pass := true
	for _, c := range checks {
		pass = pass && c.Pass
	}
	b, _ := json.MarshalIndent(map[string]any{"pass": pass, "checks": checks}, "", "  ")
	fmt.Println(string(b))
	if *svg != "" {
		if err := os.MkdirAll(*svg, 0o755); err != nil {
			return err
		}
		for _, g := range Graphs(rows) {
			if err := os.WriteFile(filepath.Join(*svg, g.Name), []byte(g.SVG), 0o644); err != nil { //nolint:gosec // a report
				return err
			}
		}
	}
	if !pass {
		os.Exit(1)
	}
	return nil
}

// Graph is one SVG line chart.
type Graph struct{ Name, SVG string }

// Graphs draws each series of each target over time.
func Graphs(rows []Row) []Graph {
	by := map[string][]Row{}
	for _, r := range rows {
		by[r.Target] = append(by[r.Target], r)
	}
	var gs []Graph
	for tg, rs := range by {
		sort.Slice(rs, func(i, j int) bool { return rs[i].T.Before(rs[j].T) })
		for _, s := range Series {
			var pts [][2]float64
			for _, r := range rs {
				if v, ok := r.V[s]; ok {
					pts = append(pts, [2]float64{r.T.Sub(rs[0].T).Hours(), v})
				}
			}
			if len(pts) < 2 {
				continue
			}
			gs = append(gs, Graph{Name: slug(tg) + "_" + s + ".svg", SVG: line(tg+" "+s, pts)})
		}
	}
	sort.Slice(gs, func(i, j int) bool { return gs[i].Name < gs[j].Name })
	return gs
}

func slug(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "_")
}

func line(title string, pts [][2]float64) string {
	const w, h, pad = 640.0, 240.0, 40.0
	maxX, minY, maxY := pts[len(pts)-1][0], pts[0][1], pts[0][1]
	for _, p := range pts {
		minY, maxY = math.Min(minY, p[1]), math.Max(maxY, p[1])
	}
	if maxX == 0 {
		maxX = 1
	}
	if maxY == minY {
		maxY = minY + 1
	}
	var path strings.Builder
	for i, p := range pts {
		x := pad + p[0]/maxX*(w-2*pad)
		y := h - pad - (p[1]-minY)/(maxY-minY)*(h-2*pad)
		if i == 0 {
			fmt.Fprintf(&path, "M%.1f %.1f", x, y)
		} else {
			fmt.Fprintf(&path, " L%.1f %.1f", x, y)
		}
	}
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%g" height="%g" font-family="sans-serif" font-size="11">`+
		`<text x="%g" y="16">%s</text><rect x="%g" y="%g" width="%g" height="%g" fill="none" stroke="#ccc"/>`+
		`<text x="2" y="%g">%.4g</text><text x="2" y="%g">%.4g</text><text x="%g" y="%g">%.1f h</text>`+
		`<path d="%s" fill="none" stroke="#1f6feb" stroke-width="1.5"/></svg>`+"\n",
		w, h, pad, escape(title), pad, pad, w-2*pad, h-2*pad, pad+4, maxY, h-pad, minY, w-pad-30, h-pad+14, maxX, path.String())
}

func escape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}
