package ua

// Responses to our INVITE: provisional, 2xx (with forks and retransmissions)
// and failures (UAC-002..UAC-007, DLG-001, DLG-002, DLG-016, DLG-017).

import (
	"strconv"
	"strings"

	"sipstack/syntax"
	"sipstack/transaction"
)

// OnResponse implements transaction.TU for the INVITE, CANCEL and BYE transactions.
func (u *UAC) OnResponse(tx transaction.ClientTx, resp *syntax.Message) {
	switch tx.Request().Method {
	case "INVITE":
		if c := u.calls[branchOf(tx.Request())]; c != nil {
			u.onInviteResponse(c, resp)
		}
	case "BYE":
		b := branchOf(tx.Request())
		if c := u.byeTx[b]; c != nil && resp.StatusCode >= 200 {
			info := u.byeInfo[b]
			delete(u.byeTx, b)
			delete(u.byeInfo, b)
			if (resp.StatusCode == 401 || resp.StatusCode == 407) && info != nil && u.refreshAuth(info.d, resp, info.tries) {
				u.sendByeOwner(info.d, c, info.tries+1) // BYE again with credentials (UAC-017)
				return
			}
			u.endCall(c, "bye")
		}
	}
}

func (u *UAC) onInviteResponse(c *OutCall, resp *syntax.Message) {
	code := resp.StatusCode
	switch {
	case code == 100:
	case code < 200:
		u.onProvisional(c, resp)
	case code < 300:
		u.on2xx(c, resp)
	default:
		u.onFailure(c, resp)
	}
}

// onProvisional handles a 101-199 to our INVITE: an early dialog for a To
// tag (DLG-001), PRACK for a reliable one (PRK-011), the ringing event.
func (u *UAC) onProvisional(c *OutCall, resp *syntax.Message) {
	if c.done || c.dlg != nil {
		return
	}
	u.earlyDialog(c, resp)
	c.state = CallRinging
	if len(resp.Body) > 0 {
		if s, err := BodyOffer(resp); err == nil && s != nil {
			c.sdpSeen = true
		}
	}
	if !u.reliable(c, resp) { // a repeated or out of order reliable response (PRK-011, PRK-013)
		return
	}
	if code := resp.StatusCode; (code == 180 || code == 183) && c.h != nil {
		c.h.OnRinging(c, code, code == 183)
	}
}

// earlyDialog stores the early dialog a provisional response with a new To
// tag creates (DLG-001).
func (u *UAC) earlyDialog(c *OutCall, resp *syntax.Message) {
	to, err := resp.To()
	if err != nil || to.Tag() == "" {
		return
	}
	if _, ok := c.early[to.Tag()]; ok {
		return
	}
	d, err := u.newDialog(c, resp, Early)
	if err != nil {
		return
	}
	if c.early == nil {
		c.early = map[string]*Dialog{}
	}
	c.early[to.Tag()] = d
	u.dlgs[dlgKey(d.ID)] = d
	u.refresh()
}

// onFailure handles a 3xx-6xx to our INVITE: a retry with credentials
// (UAC-009) or a larger session interval (SST-008), else the call fails.
func (u *UAC) onFailure(c *OutCall, resp *syntax.Message) {
	code := resp.StatusCode
	if c.dlg != nil || c.done {
		return
	}
	retryable := !c.cancel
	if retryable && (code == 401 || code == 407) && u.retryAuth(c, resp) {
		return
	}
	if retryable && code == 422 && u.retryTooSmall(c, resp) {
		return
	}
	if code == 503 && u.nextTarget(c) { // the server is out of service: the next one (RSV-010)
		return
	}
	// 300-302 name new targets; 305's Contact is a proxy to go through and
	// 380's alternatives are in the body (RFC 3261 §21.3.5, §21.3.6): those
	// are the call's failure (UAC-018, rfc review R12)
	if retryable && code >= 300 && code <= 302 && u.redirect(c, resp) { // UAC-018
		return
	}
	if c.cancel && code == 487 {
		u.Stats.Cancelled.Add(1)
	}
	c.q850 = syntax.Q850Cause(resp)
	delete(u.calls, c.ref.Branch) // no 2xx can follow a final 3xx-6xx on this transaction
	u.fail(c, code, strconv.Itoa(code)+" "+syntax.ReasonPhrase(code))
}

// on2xx handles every 2xx of an INVITE, the first one, other forks and
// retransmissions (UAC-003, DLG-002, DLG-016, DLG-017, UAC-007).
func (u *UAC) on2xx(c *OutCall, resp *syntax.Message) {
	to, err := resp.To()
	if err != nil || to.Tag() == "" {
		return
	}
	d := c.early[to.Tag()]
	if d != nil && d.State == Terminated { // a 2xx repeated after we ended this dialog: ACK it, never revive it (review R8)
		u.ack(d, cseqOf(resp, d))
		return
	}
	if d != nil && d.State == Confirmed { // retransmitted 2xx: ACK again (DLG-016)
		u.ack(d, cseqOf(resp, d))
		u.Stats.ReACK.Add(1)
		return
	}
	if d == nil {
		if d, err = u.newDialog(c, resp, Confirmed); err != nil {
			return
		}
		if c.early == nil {
			c.early = map[string]*Dialog{}
		}
		c.early[to.Tag()] = d
	}
	u.confirm(c, d, resp)
	u.takeDelayedAnswer(c, d, resp)
	u.ack(d, cseqOf(resp, d))
	u.settle2xx(c, d, resp)
}

// confirm turns d Confirmed with the target and route set of the 2xx (DLG-002).
func (u *UAC) confirm(c *OutCall, d *Dialog, resp *syntax.Message) {
	d.State = Confirmed
	if cts, err := resp.Contact(); err == nil && len(cts) > 0 {
		d.RemoteTarget = cts[0].URI.Clone() // the 2xx Contact and Record-Route are final
	}
	if d.RemoteTarget.IsZero() && c.Req != nil { // a 2xx without Contact: fall back to where we sent the INVITE
		d.RemoteTarget = c.Req.RequestURI.Clone()
	}
	d.RouteSet = reversedRecordRoutes(resp)
	u.dlgs[dlgKey(d.ID)] = d
	u.refresh()
}

// takeDelayedAnswer asks the handler for the ACK body when our INVITE had no
// offer: the 2xx carries the offer and our answer goes in the ACK (OAN-007).
func (u *UAC) takeDelayedAnswer(c *OutCall, d *Dialog, resp *syntax.Message) {
	if len(c.opts.Body) != 0 || c.cancel || c.dlg != nil {
		return
	}
	h, ok := c.h.(interface {
		ACKBody(c *OutCall, resp *syntax.Message) (contentType string, body []byte)
	})
	if !ok {
		return
	}
	if ct, b := h.ACKBody(c, resp); len(b) > 0 {
		d.ackCT, d.ackBody, d.ackCSeq = ct, b, cseqOf(resp, d)
	}
}

// settle2xx decides what an ACKed 2xx means for the call: answered, or a
// dialog to end at once (late CANCEL, bad answer, another fork).
func (u *UAC) settle2xx(c *OutCall, d *Dialog, resp *syntax.Message) {
	switch {
	case c.cancel && c.dlg == nil:
		// CANCEL lost the race with the 2xx: ACK, then BYE (UAC-007)
		u.Stats.Late2xx.Add(1)
		u.sendBye(d, nil)
		u.fail(c, 487, "cancelled, call was answered first")
	case c.dlg == nil && u.badAnswer(c, resp): // the 2xx has no usable answer to our offer (OAN-006)
		u.Stats.BadAnswer.Add(1)
		u.sendBye(d, nil)
		u.fail(c, 488, "no usable SDP answer in 2xx")
	case c.dlg == nil:
		c.stopTimers()
		c.dlg = d
		c.state = CallAnswered
		d.lastCT, d.lastBody = c.opts.ContentType, c.opts.Body
		u.startSess(c, d, resp)
		u.Stats.Answered.Add(1)
		u.endOtherEarly(c, d)
		if c.h != nil {
			c.h.OnAnswered(c, d, resp)
		}
	default:
		if !u.cfg.KeepForks { // another fork answered: ACK then BYE (DLG-017)
			u.Stats.ForkBye.Add(1)
			u.sendBye(d, nil)
		}
	}
}

// badAnswer tells whether our INVITE carried an SDP offer and the 2xx neither
// answers it nor follows a provisional response that did (RFC 6337 §3.1).
func (u *UAC) badAnswer(c *OutCall, resp *syntax.Message) bool {
	if len(c.opts.Body) == 0 || c.sdpSeen {
		return false
	}
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.opts.ContentType)), SDPType) {
		return false
	}
	ans, err := BodyOffer(resp)
	return err != nil || ans == nil
}

func (u *UAC) endOtherEarly(c *OutCall, keep *Dialog) {
	for tag, d := range c.early {
		if d != keep && d.State == Early {
			d.State = Terminated
			delete(u.dlgs, dlgKey(d.ID))
			u.gone.add(dlgKey(d.ID))
			delete(c.early, tag)
		}
	}
	u.refresh()
}

// ack sends the ACK for a 2xx of the INVITE (or re-INVITE) with CSeq number cseq.
func (u *UAC) ack(d *Dialog, cseq uint32) {
	a, err := d.NewACKFor(cseq)
	if err != nil {
		return
	}
	if len(d.ackBody) > 0 && cseq == d.ackCSeq {
		a.Headers.Add("Content-Type", d.ackCT)
		a.Body = d.ackBody
	}
	if err := sendACK(u.cl, a, d.Hop()); err != nil {
		u.log.Warn("ACK failed", "call_id", d.ID.CallID, "err", err.Error())
	}
}
