package ua

import (
	"errors"
	"math/rand/v2"
	"strconv"

	"sipstack/sdp"
	"sipstack/syntax"
	"sipstack/transaction"
)

// UPDATE (RFC 3311). Incoming: UpdateHandler. Outgoing: OutCall.Update and
// Server.Update. No ACK is involved.

// UpdateHandler is the optional interface of the application for incoming
// UPDATE requests (UPD-001). An app without it gets 405 or 501 for UPDATE (UPD-007).
type UpdateHandler interface {
	OnUpdate(u *Update)
}

// Update is one incoming UPDATE waiting for our answer.
type Update struct {
	Req    *syntax.Message
	Dialog *Dialog // nil for an UPDATE in an early dialog: then Call is set
	Call   *Call   // the ringing call of an early UPDATE (EarlyUpdateHandler)
	srv    *Server
	tx     transaction.ServerTx
	final  bool
}

// Final reports whether a final response has gone out.
func (u *Update) Final() bool { return u.final }

// Offer returns the offer in the UPDATE: nil when it has no body.
func (u *Update) Offer() (*sdp.Session, error) { return BodyOffer(u.Req) }

// Accept answers 200 with our Contact and an optional body (UPD-002, UPD-003),
// refreshes the remote target and the session timer.
func (u *Update) Accept(contentType string, body []byte) error {
	if u.final {
		return errors.New("ua: UPDATE already answered")
	}
	if u.Call != nil {
		return u.acceptEarly(contentType, body)
	}
	if u.Dialog.State == Terminated {
		return ErrDialogEnded
	}
	s, d := u.srv, u.Dialog
	resp := syntax.NewResponse(u.Req, 200, "")
	resp.Headers.Add("Contact", "<"+s.cfg.Contact+">")
	resp.Headers.Add("Allow", s.allow)
	if len(body) > 0 {
		resp.Headers.Add("Content-Type", contentType)
		resp.Body = body
	}
	if d.sess != nil {
		d.sess.responseHeaders(resp, u.Req)
	}
	if err := u.tx.Respond(resp); err != nil {
		return err
	}
	u.final = true
	d.inUp = nil
	if cts, err := u.Req.Contact(); err == nil && len(cts) > 0 {
		d.RemoteTarget = cts[0].URI.Clone()
	}
	if len(body) > 0 {
		d.lastCT, d.lastBody = contentType, body
	}
	if d.sess != nil {
		d.sess.refreshed()
	}
	s.Stats.UpdateIn.Add(1)
	return nil
}

// AcceptSDP answers like Reinvite.AcceptSDP: 491 or 500 when an offer is in
// flight (UPD-005), 488 when nothing in the offer is acceptable (UPD-006).
func (u *Update) AcceptSDP(n *sdp.Negotiator, caps sdp.Caps) error {
	off, err := u.Offer()
	if err == nil {
		if off == nil {
			return u.Accept("", nil) // no offer, no answer
		}
		if err = n.ReceiveOffer(off); errors.Is(err, sdp.ErrOfferPending) {
			code := n.ConflictStatus()
			if code == 500 {
				return u.Reject(500, "Retry-After", "3")
			}
			return u.Reject(code)
		} else if err == nil {
			var ans *sdp.Session
			if ans, err = sdp.Answer(off, caps, 0, 0); err == nil {
				if err = n.SendAnswer(ans); err == nil {
					return u.Accept(SDPType, ans.Bytes())
				}
			}
			n.Rollback()
		}
	}
	if rerr := u.Reject(rejectCode(err)); rerr != nil {
		return rerr
	}
	return err
}

// Reject answers 3xx-6xx; the session stays as it was (UPD-006).
func (u *Update) Reject(code int, hdrs ...string) error {
	if code < 300 || code > 699 {
		return errors.New("ua: Reject needs a 3xx-6xx code")
	}
	if u.final {
		return errors.New("ua: UPDATE already answered")
	}
	resp := syntax.NewResponse(u.Req, code, "")
	for i := 0; i+1 < len(hdrs); i += 2 {
		resp.Headers.Add(hdrs[i], hdrs[i+1])
	}
	if err := u.tx.Respond(resp); err != nil {
		return err
	}
	u.final = true
	if u.Call != nil {
		u.Call.inUp = nil
		return nil
	}
	u.Dialog.inUp = nil
	if d := u.Dialog; d.sess != nil {
		d.sess.pending = 0
	}
	return nil
}

// onUpdate handles an UPDATE from the peer (UPD-001, UPD-004, UPD-005).
func (s *Server) onUpdate(tx transaction.ServerTx, req *syntax.Message) {
	h, ok := s.app.(UpdateHandler)
	d := s.lookup(req)
	if d == nil {
		if c := s.earlyCall(req); c != nil { // RFC 3311 §5.1: UPDATE while ringing (rfc-gap D2)
			s.onEarlyUpdate(tx, req, c)
			return
		}
	}
	// Without a handler the stack still answers a session refresh (an UPDATE
	// without a body in a dialog that runs a session timer): the timer was
	// agreed on our behalf (quality review P0-3). Anything else is not handled.
	if !ok && (len(req.Body) > 0 || d == nil || d.sess == nil) {
		s.onOther(tx, req)
		return
	}
	if d == nil || d.State == Terminated || d.State == Early {
		s.Stats.NoDialog.Add(1)
		s.reply(tx, req, 481)
		return
	}
	cs, err := req.CSeq()
	if err != nil || !d.acceptCSeq(cs.Num) {
		s.Stats.LowCSeq.Add(1)
		s.reply(tx, req, 500)
		return
	}
	retry := func() { s.reply(tx, req, 500, "Retry-After", strconv.Itoa(rand.IntN(11))) } //nolint:gosec // Retry-After jitter, not a secret
	if d.inUp != nil {                                                                    // a previous UPDATE has no final answer yet
		s.Stats.UpdateBusy.Add(1)
		retry()
		return
	}
	if len(req.Body) > 0 {
		if d.reinvInProgress() { // our own offer is outstanding: glare
			s.Stats.Glare.Add(1)
			s.reply(tx, req, 491)
			return
		}
		if d.inReOpen != nil { // the peer's offer is not answered yet
			s.Stats.UpdateBusy.Add(1)
			retry()
			return
		}
	}
	if d.sess != nil {
		if m := d.sess.incoming(req, s.cfg.Session.minSE()); m > 0 { // SST-014
			s.Stats.Sess422.Add(1)
			s.reply(tx, req, 422, "Min-SE", seconds(m))
			return
		}
	}
	u := &Update{Req: req, Dialog: d, srv: s, tx: tx}
	d.inUp = u
	s.open[tx] = d
	if !ok {
		_ = u.Accept("", nil) // a refresh only: nothing for an app to decide
		return
	}
	h.OnUpdate(u)
}

// buildUpdate makes an UPDATE of ours inside d (UPD-008).
func buildUpdate(d *Dialog, contact string, o ReinviteOpts) (*syntax.Message, error) {
	req, err := d.NewRequest("UPDATE")
	if err != nil {
		return nil, err
	}
	if contact != "" {
		req.Headers.Add("Contact", "<"+contact+">")
	}
	req.Headers.Add("Supported", "timer")
	for _, h := range o.Headers {
		req.Headers.Add(h[0], h[1])
	}
	if len(o.Body) > 0 {
		req.Headers.Add("Content-Type", o.ContentType)
		req.Body = o.Body
	}
	if d.sess != nil {
		d.sess.requestHeaders(req)
	}
	return req, nil
}

// Update sends an UPDATE inside a dialog of an incoming call on the shard
// goroutine. fn gets the final code and response, or 0 and nil when it could not
// be sent or got no answer (UPD-008, UPD-010). A 491 is retried once (UPD-009).
func (s *Server) Update(d *Dialog, o ReinviteOpts, fn func(code int, resp *syntax.Message)) {
	startUpdate(s, d, o, fn)
}

// Update sends an UPDATE inside the answered call. fn reports the final code
// and response on the shard goroutine, or 0 and nil when it could not be sent,
// timed out or the peer does not list UPDATE in Allow (UPD-011). A 491 is
// retried once after the glare delay (UPD-009). Safe from any goroutine.
func (c *OutCall) Update(o ReinviteOpts, fn func(code int, resp *syntax.Message)) error {
	return c.d.post(c.CallID, func() { startUpdate(c.uac, c.dlg, o, fn) })
}
