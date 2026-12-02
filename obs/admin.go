package obs

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// Collector reports metrics through emit. kind is "counter" or "gauge";
// labels are name, value pairs. The Stack and the UDP transport have a
// Collect method of exactly this type, so they need no import of this package.
type Collector = func(emit func(name, kind, help string, value float64, labels ...string))

// Admin serves the operations endpoints (design chapter 12):
//
//	/healthz  200 while the process runs and has not reported a fatal fault
//	/readyz   200 while it accepts new work, 503 while draining or not yet started
//	/metrics  Prometheus text format
//
// It holds no SIP data and never logs message content. Bind it to a loopback or
// management address only; it has no authentication.
type Admin struct {
	collectors []Collector
	ready      atomic.Bool
	fatal      atomic.Bool
	// Draining, when set, is asked on every /readyz.
	Draining func() bool
	// NotReady, when set, is asked on every /readyz after Draining: a non-empty
	// reason (overload, no media process, no bot engine) answers 503 (HAA-002).
	NotReady func() string
}

// NewAdmin creates an Admin that is not ready until SetReady(true).
func NewAdmin(c ...Collector) *Admin { return &Admin{collectors: c} }

// Add registers more collectors.
func (a *Admin) Add(c ...Collector) { a.collectors = append(a.collectors, c...) }

// SetReady marks the service as started (or not).
func (a *Admin) SetReady(v bool) { a.ready.Store(v) }

// SetFatal makes /healthz and /readyz fail (use it as the Stack's OnFatal).
func (a *Admin) SetFatal() { a.fatal.Store(true) }

// Handler returns the HTTP handler for the three endpoints.
// Server is an http.Server for the admin port with time limits, so a few slow
// clients cannot hold it (quality review P0-4, gosec G114).
func (a *Admin) Server(addr string) *http.Server {
	return &http.Server{
		Addr: addr, Handler: a.Handler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
}

func (a *Admin) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if a.fatal.Load() {
			http.Error(w, "fatal", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case a.fatal.Load():
			http.Error(w, "fatal", http.StatusServiceUnavailable)
		case !a.ready.Load():
			http.Error(w, "not started", http.StatusServiceUnavailable)
		case a.Draining != nil && a.Draining():
			http.Error(w, "draining", http.StatusServiceUnavailable)
		case a.NotReady != nil && a.NotReady() != "":
			http.Error(w, a.NotReady(), http.StatusServiceUnavailable)
		default:
			_, _ = io.WriteString(w, "ready\n")
		}
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = io.WriteString(w, a.Render())
	})
	return mux
}

type sample struct {
	labels string
	value  float64
}

type family struct {
	kind, help string
	samples    []sample
}

// Render returns all metrics in the Prometheus text format, sorted by name.
func (a *Admin) Render() string {
	fams := map[string]*family{}
	emit := func(name, kind, help string, value float64, labels ...string) {
		f := fams[name]
		if f == nil {
			f = &family{kind: kind, help: help}
			fams[name] = f
		}
		f.samples = append(f.samples, sample{labelString(labels), value})
	}
	for _, c := range a.collectors {
		c(emit)
	}
	names := make([]string, 0, len(fams))
	for n := range fams {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		f := fams[n]
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", n, escapeHelp(f.help), n, f.kind)
		for _, s := range f.samples {
			fmt.Fprintf(&b, "%s%s %g\n", n, s.labels, s.value)
		}
	}
	return b.String()
}

func labelString(l []string) string {
	if len(l) < 2 {
		return ""
	}
	var parts []string
	for i := 0; i+1 < len(l); i += 2 {
		parts = append(parts, l[i]+`="`+escapeLabel(l[i+1])+`"`)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func escapeLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

func escapeHelp(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, "\n", `\n`)
}
