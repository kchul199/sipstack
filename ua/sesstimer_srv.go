package ua

import (
	"time"

	"sipstack/syntax"
	"sipstack/transaction"
)

// Session timers on the UAS side and on the UAC side (RFC 4028 §7, §9).

func (s *Server) sessEnabled() bool { return s.cfg.Session.Expires > 0 }

// sessCheckInvite answers 422 when the INVITE asks for an interval below our
// minimum (SST-003, SST-016). It returns false when it answered.
func (s *Server) sessCheckInvite(tx transaction.ServerTx, req *syntax.Message) bool {
	if !s.sessEnabled() {
		return true
	}
	if se, _, ok := parseSE(req); ok {
		if m := s.cfg.Session.minSE(); se < m {
			s.Stats.Sess422.Add(1)
			s.reply(tx, req, 422, "Min-SE", seconds(m))
			return false
		}
	}
	return true
}

type sessPlan struct {
	interval  time.Duration
	refresher string // "uac" or "uas"
	timerOK   bool   // the caller listed timer in Supported
}

// sessPlanFor decides interval and refresher for the 2xx (SST-004, SST-005).
func (s *Server) sessPlanFor(req *syntax.Message) *sessPlan {
	if !s.sessEnabled() {
		return nil
	}
	p := &sessPlan{interval: s.cfg.Session.Expires, refresher: "uas", timerOK: supportsTimer(req)}
	if p.interval < minSEFloor { // SST-016
		p.interval = minSEFloor
	}
	if se, ref, ok := parseSE(req); ok {
		if se < p.interval {
			p.interval = se // never above the request's value
		}
		if lo, ok := parseMinSE(req); ok && p.interval < lo && lo <= se {
			p.interval = lo
		}
		if ref == "uac" || ref == "uas" {
			p.refresher = ref
		}
	}
	// We refresh only with UPDATE. If the peer does not list it, we cannot be the
	// refresher: ask the caller to refresh, or run no timer when it cannot (RFC
	// review F6, V2).
	if p.refresher == "uas" && !allowsMethod(req, "UPDATE") {
		if !p.timerOK {
			return nil
		}
		p.refresher = "uac"
	}
	return p
}

// apply puts the timer headers on the 2xx (SST-004, SST-006).
func (p *sessPlan) apply(resp *syntax.Message) {
	resp.Headers.Add("Session-Expires", seconds(p.interval)+";refresher="+p.refresher)
	resp.Headers.Add("Supported", "timer")
	if p.refresher == "uac" || p.timerOK {
		resp.Headers.Add("Require", "timer")
	}
}

// startSess starts the timers of a dialog we answered (SST-009, SST-012).
func (s *Server) startSess(d *Dialog, p *sessPlan) {
	st := &sessTimer{interval: p.interval, weRefresh: p.refresher == "uas"}
	if s.cfg.Session.MinSE > 0 { // our refreshes carry our own minimum (RFC 4028 §7.1, review F3)
		st.minSE = s.cfg.Session.minSE()
	}
	startSessTimer(s, d, st)
}

// startSess on the UAC side (SST-007).
func (u *UAC) startSess(c *OutCall, d *Dialog, resp *syntax.Message) {
	d.peerUpdate = allowsMethod(resp, "UPDATE")
	iv, ref, ok := parseSE(resp)
	weRefresh := false
	switch {
	case ok:
		weRefresh = ref == "uac"
	case c.opts.SessionExpires > 0: // asked for, not confirmed: we refresh
		iv, weRefresh = c.opts.SessionExpires, true
	default:
		return
	}
	if iv < minSEFloor {
		return
	}
	startSessTimer(u, d, &sessTimer{interval: iv, weRefresh: weRefresh, minSE: c.opts.MinSE})
}

// addSessionHeaders puts Supported: timer and, when asked, Session-Expires and
// Min-SE on an INVITE (SST-001, SST-002).
func (o *InviteOpts) sessionHeaders(r *syntax.Message) {
	r.Headers.Add("Supported", "timer")
	if o.SessionExpires > 0 {
		v := seconds(o.SessionExpires)
		if o.Refresher == "uac" || o.Refresher == "uas" {
			v += ";refresher=" + o.Refresher
		}
		r.Headers.Add("Session-Expires", v)
		if o.MinSE > 0 {
			r.Headers.Add("Min-SE", seconds(o.MinSE))
		}
	}
}

// retryTooSmall answers a 422 to the first INVITE: ask again with at least the
// Min-SE of the answer, once (SST-008). It reports whether it resent.
func (u *UAC) retryTooSmall(c *OutCall, resp *syntax.Message) bool {
	m, ok := parseMinSE(resp)
	if !ok || c.sessTry > 0 || m < minSEFloor {
		return false
	}
	c.sessTry++
	c.opts.MinSE = m
	if c.opts.SessionExpires < m {
		c.opts.SessionExpires = m
	}
	return u.resendInvite(c)
}
