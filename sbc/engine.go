package sbc

import (
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Engine holds the current rules and the state that outlives a reload: the
// trunks' call counts and rate buckets, and the counters. It is safe for
// concurrent use by every shard.
type Engine struct {
	rules atomic.Pointer[Rules]

	mu      sync.Mutex
	trunks  map[string]*trunkState
	count   map[string]uint64 // metric key -> value
	lastLog map[netip.Addr]time.Time

	// Pending says what a slot is: in a proxy, which keeps no dialogs, a
	// trunk's max_calls bounds INVITE transactions in progress, and the
	// gauge is named for that (D-45).
	Pending bool
}

type trunkState struct {
	calls  int
	tokens float64
	at     time.Time
}

// New makes an engine with rules r (nil: no rules, every request passes
// untouched; Enabled reports false).
func New(r *Rules) *Engine {
	e := &Engine{trunks: map[string]*trunkState{}, count: map[string]uint64{}, lastLog: map[netip.Addr]time.Time{}}
	if r != nil {
		e.rules.Store(r)
	}
	return e
}

// Enabled reports whether rules are loaded.
func (e *Engine) Enabled() bool { return e != nil && e.rules.Load() != nil }

// Rules are the current rules (nil when none).
func (e *Engine) Rules() *Rules {
	if e == nil {
		return nil
	}
	return e.rules.Load()
}

// Reload reads path and swaps the rules in one step. On any error the old
// rules stay (SBC-024). Calls admitted under the old rules keep their trunk
// (SBC-025).
func (e *Engine) Reload(path string) error {
	r, err := Load(path)
	if err != nil {
		e.inc("reload_failed")
		return err
	}
	e.rules.Store(r)
	e.inc("reloads")
	return nil
}

// Reasons of a refusal (metric label, SBC-005).
const (
	ReasonNoTrunk  = "no_trunk"
	ReasonBlocked  = "blocked"
	ReasonCalls    = "max_calls"
	ReasonRate     = "cps"
	ReasonCodecs   = "codecs"
	ReasonNumber   = "number"
	ReasonSRTP     = "srtp"
	RetryAfterSecs = 5
)

// Decision is the result of Admit.
type Decision struct {
	Trunk      *Trunk
	Code       int    // 0: admitted; else 403 or 503
	RetryAfter int    // seconds, with 503
	Reason     string // ReasonX
	Release    func() // with an admitted call: call once when it ends (idempotent)
}

// Admit decides an INVITE from src with the From user fromUser at now
// (SBC-001..004). An admitted call holds a slot of its trunk until Release.
func (e *Engine) Admit(src netip.Addr, domain, fromUser string, now time.Time) Decision {
	r := e.Rules()
	if r == nil {
		return Decision{Release: func() {}}
	}
	t := r.Match(src, domain)
	if t == nil {
		return e.refuse(nil, 403, ReasonNoTrunk)
	}
	src = src.Unmap()
	for _, p := range t.BlockSources {
		if p.Contains(src) {
			return e.refuse(t, 403, ReasonBlocked)
		}
	}
	for _, re := range t.BlockFrom {
		if re.MatchString(fromUser) {
			return e.refuse(t, 403, ReasonBlocked)
		}
	}
	e.mu.Lock()
	st := e.trunks[t.Name]
	if st == nil {
		st = &trunkState{tokens: float64(t.Burst), at: now}
		e.trunks[t.Name] = st
	}
	if t.CPS > 0 {
		st.tokens += now.Sub(st.at).Seconds() * t.CPS
		if st.tokens > float64(t.Burst) {
			st.tokens = float64(t.Burst)
		}
		st.at = now
		if st.tokens < 1 {
			e.mu.Unlock()
			return e.refuse(t, 503, ReasonRate)
		}
	}
	if t.MaxCalls > 0 && st.calls >= t.MaxCalls {
		e.mu.Unlock()
		return e.refuse(t, 503, ReasonCalls)
	}
	if t.CPS > 0 {
		st.tokens--
	}
	st.calls++
	e.mu.Unlock()
	e.inc("admitted|" + t.Name)
	var once sync.Once
	return Decision{Trunk: t, Release: func() {
		once.Do(func() {
			e.mu.Lock()
			if s := e.trunks[t.Name]; s != nil && s.calls > 0 {
				s.calls--
			}
			e.mu.Unlock()
		})
	}}
}

func (e *Engine) refuse(t *Trunk, code int, reason string) Decision {
	name := ""
	if t != nil {
		name = t.Name
	}
	e.Refused(name, reason)
	d := Decision{Trunk: t, Code: code, Reason: reason, Release: func() {}}
	if code == 503 {
		d.RetryAfter = RetryAfterSecs
	}
	return d
}

// Refused counts a refusal of trunk for reason (SBC-005).
func (e *Engine) Refused(trunk, reason string) { e.inc("refused|" + trunk + "|" + reason) }

// LogOK reports whether a refusal from src may be logged: at most one line
// a second per source (SBC-005). The table is bounded.
func (e *Engine) LogOK(src netip.Addr, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if last, ok := e.lastLog[src]; ok && now.Sub(last) < time.Second {
		return false
	}
	if len(e.lastLog) >= 4096 {
		e.lastLog = map[netip.Addr]time.Time{}
	}
	e.lastLog[src] = now
	return true
}

// Calls is the number of admitted calls of a trunk.
func (e *Engine) Calls(trunk string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if s := e.trunks[trunk]; s != nil {
		return s.calls
	}
	return 0
}

func (e *Engine) inc(key string) { e.add(key, 1) }

func (e *Engine) get(key string) uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.count[key]
}

func (e *Engine) add(key string, n uint64) {
	if e == nil || n == 0 {
		return
	}
	e.mu.Lock()
	if len(e.count) < 10000 || e.count[key] > 0 { // label sets are bounded by the rule file
		e.count[key] += n
	}
	e.mu.Unlock()
}

// Count reads a counter (tests and the admin page): "refused|trunk|reason",
// "admitted|trunk", "stripped|trunk", "rule|trunk|dir|n", "number_refused|trunk".
func (e *Engine) Count(key string) uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.count[key]
}

// Collect emits the SBC metrics (SBC-005, SBC-009, SBC-026).
func (e *Engine) Collect(emit func(name, kind, help string, value float64, labels ...string)) {
	if e == nil {
		return
	}
	e.mu.Lock()
	keys := make([]string, 0, len(e.count))
	for k := range e.count {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	vals := make([]uint64, len(keys))
	for i, k := range keys {
		vals[i] = e.count[k]
	}
	calls := map[string]int{}
	for n, s := range e.trunks {
		calls[n] = s.calls
	}
	e.mu.Unlock()
	for i, k := range keys {
		f := split(k)
		v := float64(vals[i])
		switch f[0] {
		case "admitted":
			emit("sbc_admitted_total", "counter", "INVITEs admitted per trunk", v, "trunk", f[1])
		case "refused":
			emit("sbc_refused_total", "counter", "INVITEs refused per trunk and reason (SBC-005)", v, "trunk", f[1], "reason", f[2])
		case "stripped":
			emit("sbc_headers_removed_total", "counter", "headers removed by policy (SBC-009)", v, "trunk", f[1])
		case "rule":
			emit("sbc_rule_hits_total", "counter", "number rule hits (SBC-026)", v, "trunk", f[1], "dir", f[2], "rule", f[3])
		case "number_refused":
			emit("sbc_numbers_refused_total", "counter", "translations refused as unsafe (SBC-012)", v, "trunk", f[1])
		}
	}
	// from the start, so an alert on increase() sees the first failure (SBC-029)
	emit("sbc_reloads_total", "counter", "rule file reloads by result", float64(e.get("reloads")), "result", "ok")
	emit("sbc_reloads_total", "counter", "rule file reloads by result", float64(e.get("reload_failed")), "result", "failed")
	name, help := "sbc_calls", "admitted calls in progress per trunk"
	if e.Pending {
		name, help = "sbc_pending_invites", "admitted INVITE transactions in progress per trunk (a proxy's max_calls, D-45)"
	}
	for n, c := range calls {
		emit(name, "gauge", help, float64(c), "trunk", n)
	}
}

func split(k string) []string {
	var out []string
	start := 0
	for i := 0; i < len(k); i++ {
		if k[i] == '|' {
			out = append(out, k[start:i])
			start = i + 1
		}
	}
	out = append(out, k[start:])
	for len(out) < 4 {
		out = append(out, "")
	}
	return out
}

func ruleKey(trunk, dir string, i int) string {
	return "rule|" + trunk + "|" + dir + "|" + strconv.Itoa(i+1)
}

// LoadFlag makes the engine of the -sbc-rules flag: no rules when path is
// empty; a file that does not load is an error (exit code 2 at start,
// SBC-023).
func LoadFlag(path string) (*Engine, error) {
	if path == "" {
		return New(nil), nil
	}
	r, err := Load(path)
	if err != nil {
		return nil, err
	}
	return New(r), nil
}

// WatchHUP reloads path on SIGHUP for ever (SBC-024). A failure is a Warn
// line, a success an Info line (SBC-029).
func (e *Engine) WatchHUP(path string, lg *slog.Logger) {
	if path == "" {
		return
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	for range hup {
		if err := e.Reload(path); err != nil {
			lg.Warn("sbc rules: reload failed, old rules kept: " + err.Error())
			continue
		}
		lg.Info("sbc rules: reloaded " + path)
	}
}
