package ua

import (
	"strconv"
	"strings"
	"time"

	"sipstack/internal/shard"
	"sipstack/syntax"
)

// Session timers (RFC 4028). One sessTimer belongs to a confirmed dialog and
// runs on the shard goroutine.

// SessionConfig turns on session timers.
type SessionConfig struct {
	// Expires is the session interval we ask for or allow. 0 leaves the
	// feature off on the UAS side (a peer's timer on an outgoing call is still
	// honoured).
	Expires time.Duration
	// MinSE is the smallest interval we accept (default and floor: 90 s, SST-016).
	MinSE time.Duration
}

const minSEFloor = 90 * time.Second

func (c SessionConfig) minSE() time.Duration {
	if c.MinSE < minSEFloor {
		return minSEFloor
	}
	return c.MinSE
}

// parseSE reads Session-Expires (or its compact form x): seconds and refresher.
func parseSE(m *syntax.Message) (d time.Duration, refresher string, ok bool) {
	v, has := m.Headers.Get("Session-Expires")
	if !has {
		v, has = m.Headers.Get("x")
	}
	if !has {
		return 0, "", false
	}
	parts := strings.Split(v, ";")
	n, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 31)
	if err != nil {
		return 0, "", false
	}
	for _, p := range parts[1:] {
		k, val, _ := strings.Cut(strings.TrimSpace(p), "=")
		if strings.EqualFold(k, "refresher") {
			refresher = strings.ToLower(strings.TrimSpace(val))
		}
	}
	return time.Duration(n) * time.Second, refresher, true
}

func parseMinSE(m *syntax.Message) (time.Duration, bool) {
	v, has := m.Headers.Get("Min-SE")
	if !has {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(strings.Split(v, ";")[0]), 10, 31)
	if err != nil {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}

func seconds(d time.Duration) string { return strconv.FormatInt(int64(d/time.Second), 10) }

func supportsTimer(m *syntax.Message) bool { return hasTag(m, "timer", "Supported") }

// allowsMethod reports whether the Allow headers of m list method.
func allowsMethod(m *syntax.Message, method string) bool { return hasTag(m, method, "Allow") }

type sessTimer struct {
	interval  time.Duration
	weRefresh bool
	minSE     time.Duration // largest Min-SE seen (SST-008)
	sched     shard.Scheduler
	refT      timer
	expT      timer
	busy      bool
	retried   bool
	pending   time.Duration // interval of an incoming refresh not answered yet
	refresh   func()        // sends the refresh; the answer goes to refreshResult
	bye       func()        // ends the dialog: session timer expired
}

func (st *sessTimer) stop() {
	stopT(&st.refT)
	stopT(&st.expT)
}

// arm (re)starts both timers from now (SST-009, SST-012, SST-013).
func (st *sessTimer) arm() {
	st.stop()
	if st.sched == nil || st.interval <= 0 {
		return
	}
	var expire time.Duration
	if st.weRefresh {
		st.refT = st.sched.AfterFunc(st.interval/2, st.doRefresh)
		expire = st.interval
	} else {
		lead := 32 * time.Second
		if third := st.interval / 3; third < lead {
			lead = third
		}
		expire = st.interval - lead
	}
	st.expT = st.sched.AfterFunc(expire, func() { st.expT = nil; st.bye() })
}

func (st *sessTimer) doRefresh() {
	st.refT = nil
	if st.busy || st.refresh == nil {
		return
	}
	st.busy = true
	st.refresh()
}

// refreshResult takes the answer to our refresh (SST-010, SST-011).
func (st *sessTimer) refreshResult(code int, resp *syntax.Message) {
	st.busy = false
	switch {
	case code >= 200 && code < 300:
		if resp != nil {
			if d, _, ok := parseSE(resp); ok && d >= minSEFloor {
				st.interval = d
			}
		}
		st.retried = false
		st.arm()
	case code == 422 && !st.retried && resp != nil:
		st.retried = true
		if m, ok := parseMinSE(resp); ok && m > st.minSE {
			st.minSE = m
			if st.interval < m {
				st.interval = m
			}
		}
		st.doRefresh()
	case code == 0 || code == 408 || code == 481:
		st.bye()
	}
	// other failures: the session stays; the expiry timer ends it if nothing refreshes it
}

// requestHeaders puts the timer headers on a refresh we send: refresher=uac
// says that the sender (we) refresh, refresher=uas the peer (SST-009).
func (st *sessTimer) requestHeaders(req *syntax.Message) {
	ref := "uas"
	if st.weRefresh {
		ref = "uac"
	}
	req.Headers.Set("Session-Expires", seconds(st.interval)+";refresher="+ref)
	if st.minSE > 0 {
		req.Headers.Set("Min-SE", seconds(st.minSE))
	}
}

// responseHeaders puts Session-Expires on the 2xx to a refresh of the peer
// (SST-014). The refresher parameter repeats the request's, or follows our role.
func (st *sessTimer) responseHeaders(resp, req *syntax.Message) {
	iv := st.interval
	if st.pending > 0 {
		iv = st.pending
	}
	_, ref, _ := parseSE(req)
	if ref == "" {
		ref = "uac" // the peer sent the request and refreshes
		if st.weRefresh {
			ref = "uas"
		}
	}
	resp.Headers.Set("Session-Expires", seconds(iv)+";refresher="+ref)
	resp.Headers.Set("Require", "timer")
}

// incoming checks a refresh from the peer (re-INVITE or UPDATE). It returns the
// Min-SE to answer 422 with, or 0 when the request is fine; a fine one is
// remembered until its 2xx is sent (SST-014).
func (st *sessTimer) incoming(req *syntax.Message, localMin time.Duration) time.Duration {
	st.pending = 0
	d, _, ok := parseSE(req)
	if !ok {
		return 0
	}
	if d < localMin {
		return localMin
	}
	st.pending = d
	return 0
}

// refreshed runs when we answered the peer's refresh with a 2xx.
func (st *sessTimer) refreshed() {
	if st.pending > 0 {
		st.interval = st.pending
	}
	st.pending = 0
	st.arm()
}
