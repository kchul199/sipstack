package ua

import (
	"strconv"
	"strings"

	"sipstack/syntax"
	"sipstack/transaction"
)

// UPDATE in an early dialog (RFC 3311 §5.1, rfc-gap D2). The early dialog of an
// incoming call exists from our first reliable provisional response (Call.
// Reliable) until the final response. There is no Dialog yet, so the Update
// carries the Call instead.

// EarlyUpdateHandler is the optional interface of the application for UPDATE
// requests in an early dialog. u.Call is set and u.Dialog is nil. Without it an
// UPDATE without a body is answered 200 by the stack, and one with an offer gets
// 488, because only the application can negotiate.
type EarlyUpdateHandler interface {
	OnEarlyUpdate(u *Update)
}

// earlyCall finds the incoming call whose early dialog req belongs to.
func (s *Server) earlyCall(req *syntax.Message) *Call {
	callID, from, to, ok := ids(req)
	if !ok || to == "" {
		return nil
	}
	c := s.early[callID+"\x00"+from+"\x00"+to]
	if c == nil || c.final || c.rel == nil || c.rel.done {
		return nil
	}
	return c
}

// onEarlyUpdate handles an UPDATE for a call that is still ringing.
func (s *Server) onEarlyUpdate(tx transaction.ServerTx, req *syntax.Message, c *Call) {
	if !strings.Contains(s.allow, "UPDATE") { // we do not offer UPDATE at all: the dialog exists, so 405, not 481
		s.Stats.NotAllowed.Add(1)
		s.reply(tx, req, 405, "Allow", s.allow)
		return
	}
	if c.upCSeq == 0 { // the early dialog's remote sequence starts at the INVITE's
		if ic, err := c.Req.CSeq(); err == nil {
			c.upCSeq = ic.Num
		}
	}
	cs, err := req.CSeq()
	if err != nil || cs.Num <= c.upCSeq {
		s.Stats.LowCSeq.Add(1)
		s.reply(tx, req, 500)
		return
	}
	c.upCSeq = cs.Num
	if c.inUp != nil { // a previous UPDATE has no final answer yet (UPD-004)
		s.Stats.UpdateBusy.Add(1)
		s.reply(tx, req, 500, "Retry-After", strconv.Itoa(1+int(cs.Num%10)))
		return
	}
	if len(req.Body) > 0 && c.rel.cur != nil && c.rel.cur.sdp {
		// our answer (or offer) in a reliable 1xx is not acknowledged yet: the
		// offer/answer exchange is not over, so a new offer must wait (RFC 3311 §5.2)
		s.Stats.UpdateBusy.Add(1)
		s.reply(tx, req, 500, "Retry-After", "1")
		return
	}
	u := &Update{Req: req, Call: c, srv: s, tx: tx}
	c.inUp = u
	s.openEarly[tx] = c
	s.Stats.EarlyUpdateIn.Add(1)
	if h, ok := s.app.(EarlyUpdateHandler); ok {
		h.OnEarlyUpdate(u)
		return
	}
	if len(req.Body) > 0 {
		_ = u.Reject(488)
		return
	}
	_ = u.Accept("", nil)
}

// acceptEarly is Update.Accept for an early dialog: 200 with our Contact, and
// the Contact of the UPDATE becomes the remote target once the call is answered.
func (u *Update) acceptEarly(contentType string, body []byte) error {
	c, s := u.Call, u.srv
	if c.final && c.Dialog == nil { // the call was refused meanwhile
		return ErrDialogEnded
	}
	resp := syntax.NewResponse(u.Req, 200, "")
	resp.Headers.Add("Contact", "<"+s.cfg.Contact+">")
	resp.Headers.Add("Allow", s.allow)
	if len(body) > 0 {
		resp.Headers.Add("Content-Type", contentType)
		resp.Body = body
	}
	if err := u.tx.Respond(resp); err != nil {
		return err
	}
	u.final = true
	c.inUp = nil
	if cts, err := u.Req.Contact(); err == nil && len(cts) > 0 {
		t := cts[0].URI.Clone()
		if c.Dialog != nil {
			c.Dialog.RemoteTarget = t
		} else {
			c.upTarget = &t
		}
	}
	if len(body) > 0 {
		c.upCT, c.upBody = contentType, body
	}
	s.Stats.UpdateIn.Add(1)
	return nil
}
