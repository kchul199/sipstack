package main

import (
	"bufio"
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// Series are the columns of a scrape: the leak signs of SOK-002. A series
// a process does not have is left empty in its rows.
var Series = []string{
	"go_goroutines", "go_heap_live_bytes", "process_open_fds",
	"vbgw_calls", "vbgw_legs", "sip_uas_dialogs", "sip_uac_live", "sip_tcp_connections",
	"vbgw_media_calls", "vbgw_media_ports_in_use", "vbgw_bot_sessions",
	"sip_proxy_contexts", "cdr_queue_depth",
}

type urls []string

func (u *urls) String() string     { return strings.Join(*u, ",") }
func (u *urls) Set(v string) error { *u = append(*u, v); return nil }

func scrapeCmd(args []string) error {
	fs := flag.NewFlagSet("scrape", flag.ContinueOnError)
	var targets urls
	fs.Var(&targets, "url", "a /metrics URL (repeat for each process)")
	every := fs.Duration("every", time.Minute, "how often")
	total := fs.Duration("for", 24*time.Hour, "how long")
	out := fs.String("out", "soak.csv", "CSV file (appended)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(targets) == 0 || *every <= 0 {
		return fmt.Errorf("-url is required and -every positive")
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644) //nolint:gosec // the operator names the file
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	if st, _ := f.Stat(); st.Size() == 0 {
		_ = w.Write(append([]string{"time", "target"}, Series...))
	}
	cl := &http.Client{Timeout: 10 * time.Second}
	end := time.Now().Add(*total)
	for t := time.Now(); !t.After(end); t = <-time.After(time.Until(t.Add(*every))) {
		for _, u := range targets {
			row, err := scrapeOnce(cl, u)
			if err != nil {
				fmt.Fprintln(os.Stderr, "soak scrape:", u, err)
				continue
			}
			_ = w.Write(append([]string{t.UTC().Format(time.RFC3339), u}, row...))
		}
		w.Flush()
		if err := w.Error(); err != nil {
			return err
		}
		t = time.Now()
	}
	return nil
}

func scrapeOnce(cl *http.Client, u string) ([]string, error) {
	resp, err := cl.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	vals := Parse(resp.Body)
	row := make([]string, len(Series))
	for i, s := range Series {
		if v, ok := vals[s]; ok {
			row[i] = strconv.FormatFloat(v, 'f', -1, 64)
		}
	}
	return row, nil
}

// Parse sums each series of a Prometheus text page over its labels (a
// per-shard gauge becomes the process's total).
func Parse(r io.Reader) map[string]float64 {
	m := map[string]float64{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || ln[0] == '#' {
			continue
		}
		name := ln
		if i := strings.IndexAny(ln, "{ "); i >= 0 {
			name = ln[:i]
		}
		var f []string
		if i := strings.LastIndexByte(ln, '}'); i >= 0 {
			f = strings.Fields(ln[i+1:]) // value [timestamp]
		} else if f = strings.Fields(ln); len(f) > 0 {
			f = f[1:] // name value [timestamp]
		}
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseFloat(f[0], 64)
		if err != nil {
			continue
		}
		m[name] += v
	}
	return m
}
