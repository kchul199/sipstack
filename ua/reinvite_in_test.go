package ua

import (
	"testing"
	"time"

	"sipstack/syntax"
)

// reApp is an app that also handles re-INVITEs.
type reApp struct {
	app
	got []*Reinvite
	fn  func(r *Reinvite)
}

func (a *reApp) OnReinvite(r *Reinvite) {
	a.got = append(a.got, r)
	if a.fn != nil {
		a.fn(r)
	}
}

func reinviteReq(t *testing.T, d *Dialog, cseq, contact string) *syntax.Message {
	t.Helper()
	return mk(t, "INVITE", d.ID.CallID, d.ID.RemoteTag, d.ID.LocalTag, cseq,
		"Contact: <"+contact+">\r\nContent-Type: application/sdp\r\n")
}

func ackOfReinvite(t *testing.T, d *Dialog, cseq string) *syntax.Message {
	t.Helper()
	return mk(t, "ACK", d.ID.CallID, d.ID.RemoteTag, d.ID.LocalTag, cseq, "")
}

func est(t *testing.T, a *reApp) (*env, *Server, *Dialog) {
	t.Helper()
	e, s := newServer(t, &a.app, ServerConfig{})
	s.app = a
	d, _ := established(t, s, &a.app)
	return e, s, d
}

func count2xx(e *env) int {
	n := 0
	for _, m := range e.tpOut {
		if !m.msg.IsRequest && m.msg.StatusCode == 200 {
			n++
		}
	}
	return n
}

// req: UAS-018, UAS-019
// An incoming re-INVITE reaches the app, Accept answers 200 with our Contact
// and the SDP, the remote target follows the request's Contact, the 2xx is
// retransmitted at T1, 2*T1, ... and the ACK (CSeq of the re-INVITE) stops it.
func TestIncomingReinviteAccepted(t *testing.T) {
	a := &reApp{}
	a.fn = func(r *Reinvite) {
		if err := r.Accept("application/sdp", []byte("v=0\r\n")); err != nil {
			t.Error(err)
		}
	}
	e, s, d := est(t, a)
	base := count2xx(e)
	req := reinviteReq(t, d, "8", "sip:alice@192.0.2.99:5060")
	tx := &fakeTx{req: req}
	s.OnRequest(tx, req)
	if len(a.got) != 1 || len(tx.resp) != 1 || tx.resp[0].StatusCode != 200 {
		t.Fatalf("handler %d responses %v", len(a.got), codes(tx))
	}
	r := tx.resp[0]
	if c, _ := r.Headers.Get("Contact"); c != "<sip:bot@198.51.100.5:5060>" || string(r.Body) != "v=0\r\n" {
		t.Fatalf("Contact %q body %q", c, r.Body)
	}
	if to, _ := r.To(); to.Tag() != d.ID.LocalTag {
		t.Fatalf("To tag %q want %q", to.Tag(), d.ID.LocalTag)
	}
	if d.RemoteTarget.String() != "sip:alice@192.0.2.99:5060" {
		t.Fatalf("remote target %s", d.RemoteTarget)
	}
	// retransmissions at 0.5, 1.5, 3.5 s
	e.run(3600 * time.Millisecond)
	if got := count2xx(e) - base; got != 3 {
		t.Fatalf("2xx retransmissions %d, want 3", got)
	}
	s.OnStray(inboundOf(ackOfReinvite(t, d, "8")))
	e.run(20 * time.Second)
	if got := count2xx(e) - base; got != 3 {
		t.Fatalf("after ACK: %d retransmissions", got)
	}
	if len(e.byes) != 0 || s.Stats.ReinviteAcked.Load() != 1 || len(a.terminated) != 0 || d.State != Confirmed {
		t.Fatalf("byes %d acked %d terminated %v state %v", len(e.byes), s.Stats.ReinviteAcked.Load(), a.terminated, d.State)
	}
	// an ACK with another CSeq does not count
	if s.UAS.HandleACK(ackOfReinvite(t, d, "99")) {
		t.Fatal("ACK with a foreign CSeq was taken")
	}
}

// req: UAS-019
// No ACK for the 2xx: 64*T1 later the session ends with a BYE and the app is told.
func TestIncomingReinviteNoAckSendsBye(t *testing.T) {
	a := &reApp{}
	a.fn = func(r *Reinvite) { r.Accept("", nil) }
	e, s, d := est(t, a)
	req := reinviteReq(t, d, "8", "sip:alice@192.0.2.10:5060")
	s.OnRequest(&fakeTx{req: req}, req)
	e.run(31 * time.Second)
	if len(e.byes) != 0 {
		t.Fatalf("BYE too early")
	}
	e.run(3 * time.Second)
	if len(e.byes) != 1 || e.byes[0].Method != "BYE" || len(a.terminated) != 1 || a.terminated[0] != "ack timeout" ||
		s.UAS.Lookup(req) != nil || s.Stats.ReinviteAckTimeout.Load() != 1 {
		t.Fatalf("byes %d terminated %v ack timeouts %d", len(e.byes), a.terminated, s.Stats.ReinviteAckTimeout.Load())
	}
	n := count2xx(e)
	e.run(20 * time.Second)
	if count2xx(e) != n {
		t.Fatal("2xx still retransmitted after the dialog ended")
	}
}

// req: UAS-018
// Reject keeps the session, starts no retransmission and allows the next
// re-INVITE; a second one while the first is unanswered gets 500 with Retry-After.
func TestIncomingReinviteRejectAndBusy(t *testing.T) {
	a := &reApp{}
	e, s, d := est(t, a)
	var held *Reinvite
	a.fn = func(r *Reinvite) { held = r } // answer later
	req1 := reinviteReq(t, d, "8", "sip:alice@192.0.2.10:5060")
	tx1 := &fakeTx{req: req1}
	s.OnRequest(tx1, req1)
	if len(tx1.resp) != 0 || held == nil {
		t.Fatalf("answered too early: %v", codes(tx1))
	}
	req2 := reinviteReq(t, d, "9", "sip:alice@192.0.2.10:5060")
	tx2 := &fakeTx{req: req2}
	s.OnRequest(tx2, req2)
	if got := codes(tx2); len(got) != 1 || got[0] != 500 {
		t.Fatalf("second re-INVITE: %v", got)
	}
	ra, _ := last(tx2).Headers.Get("Retry-After")
	n := 0
	for _, c := range ra {
		n = n*10 + int(c-'0')
	}
	if ra == "" || n < 1 || n > 10 || s.Stats.ReinviteBusy.Load() != 1 {
		t.Fatalf("Retry-After %q busy %d", ra, s.Stats.ReinviteBusy.Load())
	}
	if err := held.Reject(488); err != nil {
		t.Fatal(err)
	}
	if got := codes(tx1); len(got) != 1 || got[0] != 488 || held.Reject(486) == nil || held.Accept("", nil) == nil {
		t.Fatalf("after Reject: %v", got)
	}
	e.run(40 * time.Second)
	if len(e.byes) != 0 || d.State != Confirmed || d.inRe != nil {
		t.Fatalf("byes %d state %v", len(e.byes), d.State)
	}
	// the dialog accepts the next one
	a.fn = func(r *Reinvite) { r.Accept("", nil) }
	req3 := reinviteReq(t, d, "10", "sip:alice@192.0.2.10:5060")
	tx3 := &fakeTx{req: req3}
	s.OnRequest(tx3, req3)
	if got := codes(tx3); len(got) != 1 || got[0] != 200 {
		t.Fatalf("third re-INVITE: %v", got)
	}
}

// req: UAS-018
// An app without ReinviteHandler keeps the old answer, 501; an unknown dialog is 481.
func TestIncomingReinviteWithoutHandler(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{})
	d, _ := established(t, s, a)
	req := reinviteReq(t, d, "8", "sip:alice@192.0.2.10:5060")
	tx := &fakeTx{req: req}
	s.OnRequest(tx, req)
	if got := codes(tx); len(got) != 1 || got[0] != 501 {
		t.Fatalf("no handler: %v", got)
	}
	bad := mk(t, "INVITE", "other-call", "ftag", "nosuch", "3", "Contact: <sip:a@192.0.2.10>\r\n")
	tx2 := &fakeTx{req: bad}
	s.OnRequest(tx2, bad)
	if got := codes(tx2); len(got) != 1 || got[0] != 481 {
		t.Fatalf("unknown dialog: %v", got)
	}
}

// req: UAS-018, UAS-019, DLG-017
// The same on the dialog of an outgoing call: the app accepts, the ACK found
// through the UAC store stops the retransmission.
func TestIncomingReinviteOnOutgoingDialog(t *testing.T) {
	a := &reApp{}
	a.fn = func(r *Reinvite) { r.Accept("application/sdp", []byte("v=0\r\n")) }
	e, s := newServer(t, &a.app, ServerConfig{})
	s.app = a
	u, cl, _, c, _ := newUACCfg(t, UACConfig{})
	s.SetUAC(u)
	answered(t, u, cl)
	f, _ := cl.invites[0].req.From()
	req := mk(t, "INVITE", c.CallID, "rt1", f.Tag(), "5", "Contact: <sip:bob@203.0.113.50:5060>\r\n")
	tx := &fakeTx{req: req}
	s.OnRequest(tx, req)
	if got := codes(tx); len(got) != 1 || got[0] != 200 {
		t.Fatalf("outgoing dialog re-INVITE: %v", got)
	}
	if c.dlg.RemoteTarget.String() != "sip:bob@203.0.113.50:5060" {
		t.Fatalf("target %s", c.dlg.RemoteTarget)
	}
	e.run(1600 * time.Millisecond)
	if n := count2xx(e); n != 2 {
		t.Fatalf("2xx sends %d", n)
	}
	s.OnStray(inboundOf(mk(t, "ACK", c.CallID, "rt1", f.Tag(), "5", "")))
	n := count2xx(e)
	e.run(10 * time.Second)
	if count2xx(e) != n || s.Stats.ReinviteAcked.Load() != 1 {
		t.Fatalf("after ACK: %d -> %d, acked %d", n, count2xx(e), s.Stats.ReinviteAcked.Load())
	}
}

// req: UAS-018, OAN-007
// Review F2: the ACK of a re-INVITE we answered with 200 is handed to the app,
// because without an offer in the re-INVITE the answer is in the ACK.
func TestReinviteACKReachesApp(t *testing.T) {
	a := &reApp{}
	a.fn = func(r *Reinvite) { _ = r.Accept("application/sdp", []byte("v=0\r\n")) }
	e, s := newServer(t, &a.app, ServerConfig{})
	s.app = a
	var got *syntax.Message
	s.cfg.OnReinviteACK = func(_ *Dialog, ack *syntax.Message) { got = ack }
	_ = e
	d, _ := established(t, s, &a.app)
	req := reinviteReq(t, d, "8", "sip:alice@192.0.2.99:5060")
	s.OnRequest(&fakeTx{req: req}, req)
	if got != nil {
		t.Fatal("hook ran before the ACK")
	}
	s.OnStray(inboundOf(ackOfReinvite(t, d, "8")))
	if got == nil || got.Method != "ACK" {
		t.Fatal("ACK not passed to OnReinviteACK")
	}
}
