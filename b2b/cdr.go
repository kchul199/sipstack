package b2b

// Call detail records (M5 F5): the facts of a call are gathered on its
// state while it runs and become one record when it ends.

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"sipstack/cdr"
	"sipstack/mctl"
	"sipstack/sbc"
	"sipstack/syntax"
	"sipstack/ua"
)

// callFacts are what a call's record needs beyond the rest of its state.
type callFacts struct {
	start, answer time.Time
	cause         string // set where the end is decided; else derived in finish
	code          int    // final code to the caller when not answered
	reason        string
	attempts      []cdr.Attempt
	xferKind      string // refer, bridge, attended
	xferHost      string
}

// qualityReleaser is a Media that reports the leg's receive quality when it
// is released (MctlMedia; CDR-010). A Media without it leaves the field empty.
type qualityReleaser interface {
	ReleaseQ(mid, reason string, fn func(*cdr.Media, string))
}

// ReleaseQ releases the leg and hands fn its quality and recording file
// (nil, "" when the media process did not answer).
func (m *MctlMedia) ReleaseQ(mid, reason string, fn func(*cdr.Media, string)) {
	m.ids.Delete(mid)
	var args any
	if reason != "" {
		args = endArgs(reason)
	}
	m.Conn().DoAsync(mctl.OpRelease, mid, args, m.timeout(), func(raw json.RawMessage, err error) {
		var r mctl.ReleaseResult
		if err != nil || json.Unmarshal(raw, &r) != nil {
			fn(nil, "")
			return
		}
		q := &cdr.Media{Received: r.Rx, Lost: r.Lost, JitterMs: r.JitterMs, SRTP: r.SRTP}
		if n := r.Rx + r.Lost; n > 0 {
			q.LossPct = float64(r.Lost) * 100 / float64(n)
		}
		fn(q, r.Record)
	})
}

// endCause derives the cause of a call whose end path did not set one (CDR-002).
func (st *state) endCause() string {
	if st.cause != "" {
		return st.cause
	}
	switch st.endReason {
	case "gateway_shutdown", "handed_off":
		return cdr.Drain
	case "session_timer":
		return cdr.Timeout
	case "transferred":
		return cdr.Transfer
	case "bot_hangup":
		return cdr.BotHangup
	case "rx_timeout", "media_error":
		return cdr.MediaLost
	}
	if st.code != 0 && st.aDlg == nil && st.aRemote == "" {
		switch {
		case st.ringOut:
			return cdr.NoAnswer
		case st.code == 503:
			return cdr.Overload
		case len(st.attempts) > 0:
			return cdr.BFailed
		}
		return cdr.Refused
	}
	switch {
	case strings.HasPrefix(st.reason, "b:"):
		return cdr.CalleeBye
	case strings.HasPrefix(st.reason, "other leg"):
		return cdr.BFailed
	case st.reason == "orphan":
		return cdr.Timeout
	}
	return cdr.CallerBye
}

// record builds the call's record at its end.
func (b *B2B) record(st *state) *cdr.Record {
	callID, _ := st.a.Req.CallID()
	r := &cdr.Record{CallID: callID, Node: b.cfg.Host, Start: cdr.At(st.start), End: cdr.At(time.Now()),
		Cause: st.endCause(), Reason: st.reason, BAttempts: st.attempts, Q850: st.peerQ850()}
	if !st.answer.IsZero() {
		r.Answer, r.SIPCode = cdr.At(st.answer), 200
	} else {
		r.SIPCode = st.code
	}
	if st.trunk != nil {
		r.Trunk = st.trunk.Name
	}
	for _, a := range st.attempts {
		r.BCallIDs = append(r.BCallIDs, a.CallID)
	}
	fillParties(r, st.a.Req, st.numbers)
	if st.xferKind != "" {
		res := "failed"
		if st.endReason == "transferred" || st.endReason == "bridged" {
			res = "ok"
		}
		r.Transfer = &cdr.XferInfo{Kind: st.xferKind, Host: st.xferHost, Result: res}
	}
	if st.bot {
		r.Bot = &cdr.BotInfo{Engine: b.cfg.BotEngine, End: st.endReason}
	}
	return r
}

// fillParties puts the caller's numbers and the SBC's translations in r.
func fillParties(r *cdr.Record, req *syntax.Message, changes []sbc.Change) {
	if f, err := req.From(); err == nil {
		r.From = f.URI.User
	}
	if t, err := req.To(); err == nil {
		r.To = t.URI.User
	}
	if v, ok := req.Headers.Get("P-Asserted-Identity"); ok {
		if na, err := syntax.ParseNameAddr(v); err == nil {
			r.PAI = na.URI.User
		}
	}
	for _, c := range changes {
		r.Numbers = append(r.Numbers, cdr.Number{Field: c.Field, Before: c.Before, After: c.After})
	}
}

// emitRefused writes the record of a call refused before it had a state
// (SBC admission, our own limits, no offer).
func (b *B2B) emitRefused(c *ua.Call, code int, cause, reason string, trunk *sbc.Trunk, changes []sbc.Change) {
	if !b.cfg.CDR.Enabled() {
		return
	}
	callID, _ := c.Req.CallID()
	now := time.Now()
	r := &cdr.Record{CallID: callID, Node: b.cfg.Host, Start: cdr.At(now), End: cdr.At(now), Cause: cause, SIPCode: code, Reason: reason}
	if trunk != nil {
		r.Trunk = trunk.Name
	}
	fillParties(r, c.Req, changes)
	b.cfg.CDR.Emit(r)
}

// attempt notes a B leg placed for the call (CDR-011).
func (st *state) attempt(callID, target string) {
	st.attempts = append(st.attempts, cdr.Attempt{CallID: callID, Host: hostOf(target)})
}

func hostOf(target string) string {
	if u, err := syntax.ParseURI(target); err == nil {
		return u.Host
	}
	return ""
}

// attemptCode notes the final code of the last B leg.
func (st *state) attemptCode(code int) {
	if n := len(st.attempts); n > 0 && st.attempts[n-1].Code == 0 {
		st.attempts[n-1].Code = code
	}
}

// releaseA frees the caller's leg and, with records on, writes the call's
// record once the media process has told the leg's quality.
func (b *B2B) releaseA(st *state, reason string) {
	if q := st.peerQ850(); q != 0 && reason != "" {
		reason += ";q850=" + strconv.Itoa(q) // the bot hears it in end (RSN-003); MctlMedia splits it off
	}
	if !b.cfg.CDR.Enabled() {
		b.cfg.Media.Release(st.midA, reason)
		return
	}
	r := b.record(st)
	if q, ok := b.cfg.Media.(qualityReleaser); ok {
		w := b.cfg.CDR
		q.ReleaseQ(st.midA, reason, func(m *cdr.Media, file string) {
			r.Media, r.Recording = m, file
			w.Emit(r) // from the control link's goroutine: Emit only queues
		})
		return
	}
	b.cfg.Media.Release(st.midA, reason)
	b.cfg.CDR.Emit(r)
}

// ReleaseQ is Release with the leg's quality (CDR-010); fn gets nil when
// the leg's process is down or the alloc was still in flight.
func (p *MediaPool) ReleaseQ(mid, reason string, fn func(*cdr.Media, string)) {
	p.mu.Lock()
	n := p.where[mid]
	if n == nil && p.inflight[mid] > 0 {
		p.gone[mid] = true
	}
	up := n != nil && n.up
	p.forget(mid)
	p.mu.Unlock()
	if !up {
		fn(nil, "")
		return
	}
	n.mm.ReleaseQ(mid, reason, fn)
}
