package ua

import (
	"math/rand/v2"
	"net/netip"

	"sipstack/internal/shard"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// The two sides of a dialog as dialogOwner (usage.go).

// Server: dialogs of incoming calls.

func (s *Server) ownerReady(*Dialog) bool { return s.UAS.req != nil }
func (s *Server) ownerContact(d *Dialog) string {
	return dialogContact(d, s.cfg.Contact, s.cfg.ContactTLS)
}
func (s *Server) ownerSched() shard.Scheduler                                   { return s.UAS.sched }
func (s *Server) ownerRand() float64                                            { return rand.Float64() } //nolint:gosec // back-off jitter
func (s *Server) ownerReinviteRefresh(*Dialog, func(int, *syntax.Message)) bool { return false }

func (s *Server) ownerSend(d *Dialog, req *syntax.Message, tu transaction.TU) error {
	return sendReq(s.UAS.req, req, d.Hop(), tu)
}

func (s *Server) ownerLost(d *Dialog, reason string) {
	s.UAS.End(d)
	s.report(d, reason)
}

func (s *Server) ownerHangup(d *Dialog, reason string) {
	if err := s.Hangup(d); err != nil { // the BYE could not go out: the dialog is over for us anyway (review R9)
		s.UAS.log.Warn("BYE failed", "reason", reason, "call_id", d.ID.CallID, "err", err.Error())
		s.UAS.End(d)
	}
	s.report(d, reason)
}

func (s *Server) ownerACK(d *Dialog, cseq uint32) {
	a, err := d.NewACKFor(cseq)
	if err != nil {
		return
	}
	acker, ok := s.UAS.req.(interface {
		SendACK(req *syntax.Message, dst netip.AddrPort) error
	})
	if !ok {
		s.UAS.log.Warn("no ACK sender for a re-INVITE 2xx", "call_id", d.ID.CallID)
		return
	}
	if err := sendACK(acker, a, d.Hop()); err != nil {
		s.UAS.log.Warn("ACK failed", "call_id", d.ID.CallID, "err", err.Error())
	}
}

func (s *Server) ownerReauth(*Dialog, *syntax.Message, int) bool { return false }
func (s *Server) ownerMaxReinvites() int                         { return 3 }

func (s *Server) ownerCount(ev usageEvent) {
	switch ev {
	case evReinviteOut:
		s.Stats.ReinviteOut.Add(1)
	case evReinviteOK:
		s.Stats.ReinviteOK.Add(1)
	case evReACK:
		s.Stats.ReACK.Add(1)
	case evGlare:
		s.Stats.GlareOut.Add(1)
	case evUpdateOut:
		s.Stats.UpdateOut.Add(1)
	case evSessRefresh:
		s.Stats.SessRefresh.Add(1)
	case evSessBye:
		s.Stats.SessBye.Add(1)
	}
}

// UAC: dialogs of outgoing calls.

func (u *UAC) ownerReady(d *Dialog) bool {
	c := d.call
	return c != nil && c.state == CallAnswered && u.cl != nil
}

func (u *UAC) ownerContact(d *Dialog) string {
	if d.call != nil && d.call.opts.Contact != "" {
		return d.call.opts.Contact
	}
	return dialogContact(d, u.cfg.Contact, u.cfg.ContactTLS)
}

// dialogContact is our Contact inside a dialog: the TLS one for a dialog on
// TLS, sips when the dialog's peer uses sips (TLS-018).
func dialogContact(d *Dialog, plain, tls string) string {
	ct := plain
	if d != nil && d.Peer.Proto == transport.ProtoTLS && tls != "" {
		ct = tls
	}
	if d != nil && d.RemoteTarget.Scheme == "sips" {
		ct = sipsContact(ct)
	}
	return ct
}

func (u *UAC) ownerSched() shard.Scheduler { return u.sched }
func (u *UAC) ownerRand() float64          { return glareRand(u.cfg.Rand) }

func (u *UAC) ownerSend(d *Dialog, req *syntax.Message, tu transaction.TU) error {
	u.addAuth(d, req)
	_, err := sendRef(u.cl, req, d.Hop(), tu)
	return err
}

func (u *UAC) ownerLost(d *Dialog, reason string) {
	if c := d.call; c != nil && c.dlg == d && !c.endedReported() {
		c.reason = reason
		u.sendBye(d, c)
	}
}

func (u *UAC) ownerHangup(d *Dialog, reason string) {
	if c := d.call; c != nil && !c.endedReported() {
		c.reason = reason
		u.sendBye(d, c)
	}
}

func (u *UAC) ownerReinviteRefresh(d *Dialog, fn func(int, *syntax.Message)) bool {
	startReinvite(u, d, ReinviteOpts{ContentType: d.lastCT, Body: d.lastBody}, fn)
	return true
}

func (u *UAC) ownerACK(d *Dialog, cseq uint32) { u.ack(d, cseq) }

func (u *UAC) ownerReauth(d *Dialog, resp *syntax.Message, tries int) bool {
	return u.refreshAuth(d, resp, tries)
}

func (u *UAC) ownerMaxReinvites() int { return u.cfg.ReinviteMaxRetries }

func (u *UAC) ownerCount(ev usageEvent) {
	switch ev {
	case evReinviteOut:
		u.Stats.Reinvite.Add(1)
	case evReinviteOK:
		u.Stats.ReinviteOK.Add(1)
	case evReACK:
		u.Stats.ReACK.Add(1)
	case evGlare:
		u.Stats.Glare.Add(1)
	case evUpdateOut:
		u.Stats.UpdateOut.Add(1)
	case evSessRefresh:
		u.Stats.SessRefresh.Add(1)
	case evSessBye:
		u.Stats.SessBye.Add(1)
	}
}
