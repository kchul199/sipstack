package ua

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"sipstack/syntax"
	"sipstack/transaction"
)

// Reliable provisional responses and PRACK (RFC 3262).

var (
	// ErrDialogEnded: the dialog was terminated (BYE, timer) before the app answered.
	ErrDialogEnded = errors.New("ua: dialog already ended")
	// ErrPRACKPending: Accept was called while a reliable provisional response
	// still waits for its PRACK (PRK-007).
	ErrPRACKPending = errors.New("ua: a reliable provisional response is not acknowledged yet")
	// ErrNo100rel: the INVITE did not offer 100rel (PRK-001).
	ErrNo100rel = errors.New("ua: the caller does not support 100rel")
	// ErrBadProvisional: Reliable needs a code from 101 to 199.
	ErrBadProvisional = errors.New("ua: reliable response needs a 101-199 code")
)

type relPending struct {
	resp *syntax.Message
	rseq uint32
	sdp  bool // carries a body: the final 2xx waits for its PRACK (PRK-007)
	ival time.Duration
	rt   timer
	give timer
}

type relState struct {
	key     string
	next    uint32        // RSeq of the next reliable response (PRK-002)
	cur     *relPending   // sent, not acknowledged
	queue   []*relPending // waiting for cur (PRK-005)
	lastAck uint32        // RSeq of the last acknowledged response
	acked   bool
	done    bool
}

// hasTag reports whether any of the headers lists the option tag.
func hasTag(m *syntax.Message, tag string, names ...string) bool {
	for _, n := range names {
		for _, v := range m.Headers.Values(n) {
			for _, t := range strings.Split(v, ",") {
				if strings.EqualFold(strings.TrimSpace(t), tag) {
					return true
				}
			}
		}
	}
	return false
}

// Reliable sends a provisional response (101..199) with Require: 100rel and an
// RSeq, and retransmits it until the PRACK arrives (PRK-001..006). The caller
// must have offered 100rel in Supported or Require. A second response is
// queued until the first is acknowledged (PRK-005).
func (c *Call) Reliable(code int, contentType string, body []byte) error {
	if c.final {
		return errors.New("ua: call already answered")
	}
	if code <= 100 || code >= 200 {
		return ErrBadProvisional
	}
	if !hasTag(c.Req, "100rel", "Supported", "Require") {
		return ErrNo100rel
	}
	s := c.srv
	if c.rel == nil {
		c.rel = &relState{next: 1} // PRK-001
	}
	rs := c.rel
	resp := c.response(code)
	resp.Headers.Add("Contact", "<"+s.cfg.Contact+">")
	resp.Headers.Add("Require", "100rel")
	resp.Headers.Add("RSeq", strconv.FormatUint(uint64(rs.next), 10))
	if len(body) > 0 {
		resp.Headers.Add("Content-Type", contentType)
		resp.Body = body
	}
	p := &relPending{resp: resp, sdp: len(body) > 0, rseq: rs.next, ival: s.UAS.cfg.T1}
	rs.next++
	if rs.key == "" {
		callID, from, _, _ := ids(c.Req)
		rs.key = callID + "\x00" + from + "\x00" + c.tag
		s.early[rs.key] = c
	}
	if rs.cur != nil {
		rs.queue = append(rs.queue, p)
		return nil
	}
	return c.relSend(p)
}

func (c *Call) relSend(p *relPending) error {
	s, rs := c.srv, c.rel
	if err := c.tx.Respond(p.resp); err != nil {
		return err
	}
	s.Stats.RelSent.Add(1)
	rs.cur = p
	t1 := s.UAS.cfg.T1
	p.rt = s.UAS.sched.AfterFunc(p.ival, func() { c.relRetx(p) })
	p.give = s.UAS.sched.AfterFunc(64*t1, func() { c.relGiveUp(p) })
	return nil
}

func (c *Call) relRetx(p *relPending) {
	p.rt = nil
	if c.rel == nil || c.rel.cur != p || c.final {
		return
	}
	c.srv.Stats.RelRetx.Add(1)
	_ = c.tx.Respond(p.resp)
	p.ival *= 2
	p.rt = c.srv.UAS.sched.AfterFunc(p.ival, func() { c.relRetx(p) })
}

// relGiveUp: no PRACK within 64*T1, the call is refused with 504 (PRK-003).
func (c *Call) relGiveUp(p *relPending) {
	p.give = nil
	if c.rel == nil || c.rel.cur != p || c.final {
		return
	}
	c.srv.Stats.RelTimeout.Add(1)
	_ = c.Reject(504)
}

func (c *Call) relBlocksFinal() bool {
	rs := c.rel
	if rs == nil || rs.done {
		return false
	}
	if rs.cur != nil && rs.cur.sdp {
		return true
	}
	for _, p := range rs.queue {
		if p.sdp {
			return true
		}
	}
	return false
}

// relDone stops the timers and forgets the call's PRACK state.
func (c *Call) relDone() {
	rs := c.rel
	if rs == nil || rs.done {
		return
	}
	rs.done = true
	if rs.cur != nil {
		stopT(&rs.cur.rt)
		stopT(&rs.cur.give)
		rs.cur = nil
	}
	rs.queue = nil
	if rs.key != "" {
		delete(c.srv.early, rs.key)
	}
}

// onPrack handles a PRACK from the caller (PRK-003, PRK-004, PRK-010).
func (s *Server) onPrack(tx transaction.ServerTx, req *syntax.Message) {
	callID, from, to, ok := ids(req)
	var c *Call
	if ok {
		c = s.early[callID+"\x00"+from+"\x00"+to]
	}
	if c == nil || c.rel == nil || c.rel.done {
		s.Stats.PrackNoMatch.Add(1)
		s.reply(tx, req, 481)
		return
	}
	rs := c.rel
	rseq, cseq, method, good := parseRAck(req)
	if !good {
		s.reply(tx, req, 400)
		return
	}
	icseq, _ := c.Req.CSeq()
	if method != "INVITE" || cseq != icseq.Num {
		s.Stats.PrackNoMatch.Add(1)
		s.reply(tx, req, 481)
		return
	}
	switch {
	case rs.cur != nil && rs.cur.rseq == rseq:
		stopT(&rs.cur.rt)
		stopT(&rs.cur.give)
		rs.cur, rs.lastAck, rs.acked = nil, rseq, true
		s.Stats.PrackOK.Add(1)
		s.reply(tx, req, 200)
		if s.cfg.OnPRACK != nil {
			s.cfg.OnPRACK(c, req)
		}
		if len(rs.queue) > 0 && !c.final {
			p := rs.queue[0]
			rs.queue = rs.queue[1:]
			_ = c.relSend(p)
		}
	case rs.acked && rseq <= rs.lastAck: // repeat of an acknowledged one
		s.reply(tx, req, 200)
	default:
		s.Stats.PrackNoMatch.Add(1)
		s.reply(tx, req, 481)
	}
}

func parseRAck(req *syntax.Message) (rseq, cseq uint32, method string, ok bool) {
	v, has := req.Headers.Get("RAck")
	if !has {
		return
	}
	f := strings.Fields(v)
	if len(f) != 3 {
		return
	}
	a, e1 := strconv.ParseUint(f[0], 10, 32)
	b, e2 := strconv.ParseUint(f[1], 10, 32)
	if e1 != nil || e2 != nil {
		return
	}
	return uint32(a), uint32(b), f[2], true
}

// reliable runs on the UAC for every 1xx of an INVITE with a To tag. It sends
// the PRACK for a reliable response and returns false for one that must not
// reach the application: a repeat or one out of order (PRK-009, PRK-011, PRK-013).
func (u *UAC) reliable(c *OutCall, resp *syntax.Message) bool {
	if !hasTag(resp, "100rel", "Require") {
		return true
	}
	v, has := resp.Headers.Get("RSeq")
	n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
	to, terr := resp.To()
	if !has || err != nil || terr != nil || to.Tag() == "" {
		return true
	}
	d := c.early[to.Tag()]
	if d == nil {
		return true
	}
	rseq := uint32(n)
	if d.relSeen {
		if rseq <= d.relLast {
			u.Stats.RelDup.Add(1)
			return false
		}
		if rseq != d.relLast+1 {
			u.Stats.RelOutOfOrder.Add(1)
			return false
		}
	}
	cs, err := resp.CSeq()
	if err != nil {
		return true
	}
	d.relSeen, d.relLast = true, rseq
	pr, err := d.NewRequest("PRACK")
	if err != nil {
		return true
	}
	pr.Headers.Add("RAck", strconv.FormatUint(uint64(rseq), 10)+" "+strconv.FormatUint(uint64(cs.Num), 10)+" "+string(cs.Method))
	if h, ok := c.h.(interface {
		PRACKBody(c *OutCall, resp *syntax.Message) (contentType string, body []byte)
	}); ok { // PRK-012
		if ct, b := h.PRACKBody(c, resp); len(b) > 0 {
			pr.Headers.Add("Content-Type", ct)
			pr.Body = b
		}
	}
	if u.cl != nil {
		if _, err := u.cl.SendRef(pr, d.NextHop(), u); err == nil {
			u.Stats.PrackTx.Add(1)
		}
	}
	return true
}
