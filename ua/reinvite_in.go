package ua

import (
	"context"
	"errors"
	"math/rand/v2"
	"strconv"
	"time"

	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// ReinviteHandler is the optional second interface of the application: it
// decides what to do with a re-INVITE from the peer (UAS-018). An app that
// does not implement it gets 501 for every re-INVITE, as before.
type ReinviteHandler interface {
	// OnReinvite delivers a re-INVITE inside a dialog. The app answers through
	// r (Accept or Reject), at once or later on the shard goroutine.
	OnReinvite(r *Reinvite)
}

// Reinvite is one incoming re-INVITE waiting for our answer.
type Reinvite struct {
	Req    *syntax.Message
	Dialog *Dialog
	srv    *Server
	tx     transaction.ServerTx
	final  bool
}

// Final reports whether a final response has gone out.
func (r *Reinvite) Final() bool { return r.final }

// inReinvite is the 2xx of an accepted incoming re-INVITE that still waits for
// its ACK (UAS-019). It lives in Dialog.inRe.
type inReinvite struct {
	r      *Reinvite
	cseq   uint32
	resp   *syntax.Message
	peer   transport.Addr
	ival   int64
	rt     timer
	giveUp timer
}

// stopInRe cancels the 2xx retransmission of an incoming re-INVITE.
func (d *Dialog) stopInRe() {
	if d.inRe != nil {
		stopT(&d.inRe.rt)
		stopT(&d.inRe.giveUp)
		d.inRe = nil
	}
	d.inReOpen = nil
}

// Accept answers the re-INVITE with 200, our Contact and an optional body,
// refreshes the remote target from the request's Contact (RFC 3261 §12.2.2)
// and retransmits the 2xx until the ACK arrives or 64*T1 pass, when the
// session is ended with a BYE (§14.2) (UAS-018, UAS-019).
func (r *Reinvite) Accept(contentType string, body []byte) error {
	if r.final {
		return errors.New("ua: re-INVITE already answered")
	}
	if r.Dialog.State == Terminated { // a 2xx now would start retransmission for a dialog that is gone
		return ErrDialogEnded
	}
	s := r.srv
	resp := syntax.NewResponse(r.Req, 200, "")
	resp.Headers.Add("Contact", "<"+s.cfg.Contact+">")
	if len(body) > 0 {
		resp.Headers.Add("Content-Type", contentType)
		resp.Body = body
	}
	d := r.Dialog
	if d.sess != nil {
		d.sess.responseHeaders(resp, r.Req)
	}
	if err := r.tx.Respond(resp); err != nil {
		return err
	}
	r.final = true
	if d.sess != nil {
		d.sess.refreshed()
	}
	if len(body) > 0 {
		d.lastCT, d.lastBody = contentType, body
	}
	d.inReOpen = nil
	if cts, err := r.Req.Contact(); err == nil && len(cts) > 0 {
		d.RemoteTarget = cts[0].URI.Clone()
	}
	cs, _ := r.Req.CSeq()
	peer := d.Peer
	if p, ok := r.tx.(interface{ Peer() transport.Addr }); ok {
		peer = p.Peer()
	}
	d.stopInRe()
	in := &inReinvite{r: r, cseq: cs.Num, resp: resp, peer: peer, ival: int64(s.UAS.cfg.T1)}
	d.inRe = in
	sched := s.UAS.sched
	in.rt = sched.AfterFunc(time.Duration(in.ival), func() { s.retransmitReinvite(d, in) })
	in.giveUp = sched.AfterFunc(64*s.UAS.cfg.T1, func() { s.reinviteAckTimeout(d, in) })
	s.Stats.ReinviteIn.Add(1)
	return nil
}

// Reject answers the re-INVITE with a 3xx-6xx code. The session stays as it was.
func (r *Reinvite) Reject(code int, hdrs ...string) error {
	if code < 300 || code > 699 {
		return errors.New("ua: Reject needs a 3xx-6xx code")
	}
	if r.final {
		return errors.New("ua: re-INVITE already answered")
	}
	resp := syntax.NewResponse(r.Req, code, "")
	for i := 0; i+1 < len(hdrs); i += 2 {
		resp.Headers.Add(hdrs[i], hdrs[i+1])
	}
	if err := r.tx.Respond(resp); err != nil {
		return err
	}
	r.final = true
	r.Dialog.inReOpen = nil
	if d := r.Dialog; d.sess != nil {
		d.sess.pending = 0
	}
	return nil
}

func (s *Server) retransmitReinvite(d *Dialog, in *inReinvite) {
	in.rt = nil
	if d.inRe != in {
		return
	}
	s.Stats.ReinviteRetx.Add(1)
	if err := s.UAS.tp.Send(context.Background(), in.peer, in.resp); err != nil {
		s.UAS.log.Warn("re-INVITE 2xx retransmit failed", "call_id", d.ID.CallID, "err", err.Error())
	}
	in.ival *= 2
	if in.ival > int64(s.UAS.cfg.T2) {
		in.ival = int64(s.UAS.cfg.T2)
	}
	in.rt = s.UAS.sched.AfterFunc(time.Duration(in.ival), func() { s.retransmitReinvite(d, in) })
}

// reinviteAckTimeout ends the session with a BYE when the ACK of a re-INVITE
// 2xx never came (RFC 3261 §14.2) (UAS-019).
func (s *Server) reinviteAckTimeout(d *Dialog, in *inReinvite) {
	in.giveUp = nil
	if d.inRe != in || d.State == Terminated {
		return
	}
	s.Stats.ReinviteAckTimeout.Add(1)
	s.UAS.log.Warn("no ACK for re-INVITE 2xx; sending BYE", "call_id", d.ID.CallID)
	if s.UAS.req != nil {
		if bye, err := d.NewRequest("BYE"); err == nil {
			if d.uac && s.UAC != nil {
				s.UAC.addAuth(d, bye)
			}
			_ = s.UAS.req.Send(bye, d.NextHop(), byeTU{})
		}
	}
	if d.uac && s.UAC != nil && d.call != nil {
		s.UAC.endCall(d.call, "ack timeout")
		return
	}
	s.UAS.End(d)
	s.report(d, "ack timeout")
}

// ackReinvite stops the 2xx retransmission when the matching ACK arrives.
func (s *Server) ackReinvite(d *Dialog, ack *syntax.Message) bool {
	in := d.inRe
	if in == nil {
		return false
	}
	cs, err := ack.CSeq()
	if err != nil || cs.Num != in.cseq {
		return false
	}
	d.stopInRe()
	s.Stats.ReinviteAcked.Add(1)
	if s.cfg.OnReinviteACK != nil {
		s.cfg.OnReinviteACK(d, ack)
	}
	return true
}

// handleACK routes an ACK: first to a re-INVITE 2xx waiting for it, otherwise to the UAS core.
func (s *Server) handleACK(ack *syntax.Message) bool {
	if ack == nil || !ack.IsRequest || ack.Method != "ACK" {
		return false
	}
	if d := s.lookup(ack); d != nil && s.ackReinvite(d, ack) {
		return true
	}
	return s.UAS.HandleACK(ack)
}

// onReinviteIn is called for a re-INVITE that passed the dialog, CSeq and
// glare checks (UAS-018).
func (s *Server) onReinviteIn(d *Dialog, tx transaction.ServerTx, req *syntax.Message) {
	h, ok := s.app.(ReinviteHandler)
	if !ok {
		s.reply(tx, req, 501)
		return
	}
	if d.inReOpen != nil { // another re-INVITE of the peer is still unanswered: 500 + Retry-After (§14.2)
		s.Stats.ReinviteBusy.Add(1)
		s.reply(tx, req, 500, "Retry-After", strconv.Itoa(1+rand.IntN(10))) //nolint:gosec // Retry-After jitter, not a secret
		return
	}
	if d.sess != nil { // a refresh below our minimum gets 422 (SST-014)
		if m := d.sess.incoming(req, s.cfg.Session.minSE()); m > 0 {
			s.Stats.Sess422.Add(1)
			s.reply(tx, req, 422, "Min-SE", seconds(m))
			return
		}
	}
	r := &Reinvite{Req: req, Dialog: d, srv: s, tx: tx}
	d.inReOpen = r
	s.open[tx] = d
	h.OnReinvite(r)
}
