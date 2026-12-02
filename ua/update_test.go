package ua

import (
	"strings"
	"testing"
	"time"

	"sipstack/sdp"
	"sipstack/syntax"
)

// updApp is an application that also handles UPDATE.
type updApp struct {
	*app
	updates []*Update
	onUpd   func(u *Update)
}

func (a *updApp) OnUpdate(u *Update) {
	a.updates = append(a.updates, u)
	if a.onUpd != nil {
		a.onUpd(u)
	}
}

func newUpdServer(t *testing.T, cfg ServerConfig) (*env, *Server, *updApp) {
	t.Helper()
	e := newEnv()
	u := newUAS(e, Config{})
	if cfg.Contact == "" {
		cfg.Contact = "sip:bot@198.51.100.5:5060"
	}
	a := &updApp{app: &app{}}
	return e, NewServer(cfg, u, a), a
}

// confirm answers an INVITE (with the extra INVITE headers) and ACKs it.
func confirm(t *testing.T, s *Server, a *app, extra string) (*Dialog, string) {
	t.Helper()
	a.onInvite = func(c *Call) { _, _ = c.Accept("", nil) }
	tx := &fakeTx{req: invite(t, extra)}
	s.OnRequest(tx, tx.req)
	d := a.invites[len(a.invites)-1].Dialog
	if d == nil {
		t.Fatalf("no dialog: %v", codes(tx))
	}
	s.OnStray(inboundOf(ackFor(t, last(tx), "7")))
	return d, d.ID.LocalTag
}

func updateReq(t *testing.T, tag string, cseq int, extra string) *syntax.Message {
	return mk(t, "UPDATE", "call-1@192.0.2.10", "ftag", tag, itoa(cseq), "Contact: <sip:alice@192.0.2.10:5060>\r\n"+extra)
}

// req: UPD-001, UPD-002, UPD-012
func TestUpdateDelivered(t *testing.T) {
	_, s, a := newUpdServer(t, ServerConfig{})
	// no dialog: 481
	nx := &fakeTx{req: updateReq(t, "nope", 8, "")}
	s.OnRequest(nx, nx.req)
	if last(nx).StatusCode != 481 {
		t.Fatalf("no dialog: %v", codes(nx))
	}
	d, tag := confirm(t, s, a.app, "")
	a.onUpd = func(u *Update) {
		if err := u.Accept("", nil); err != nil {
			t.Fatal(err)
		}
	}
	tx := &fakeTx{req: updateReq(t, tag, 8, "")}
	s.OnRequest(tx, tx.req)
	r := last(tx)
	if len(a.updates) != 1 || r.StatusCode != 200 {
		t.Fatalf("codes %v", codes(tx))
	}
	if ct, _ := r.Headers.Get("Contact"); ct != "<sip:bot@198.51.100.5:5060>" {
		t.Fatalf("Contact %q", ct)
	}
	if al, _ := r.Headers.Get("Allow"); !strings.Contains(al, "UPDATE") {
		t.Fatalf("Allow %q", al)
	}
	if len(r.Body) != 0 {
		t.Fatal("answer body without an offer")
	}
	// a lower CSeq is refused
	lo := &fakeTx{req: updateReq(t, tag, 5, "")}
	s.OnRequest(lo, lo.req)
	if last(lo).StatusCode != 500 || len(a.updates) != 1 {
		t.Fatalf("low CSeq: %v", codes(lo))
	}
	_ = d
}

// req: UPD-003
func TestUpdateWithOfferIsAnswered(t *testing.T) {
	_, s, a := newUpdServer(t, ServerConfig{})
	_, tag := confirm(t, s, a.app, "")
	n := sdp.NewNegotiator(9)
	a.onUpd = func(u *Update) {
		if err := u.AcceptSDP(n, oanCaps()); err != nil {
			t.Fatal(err)
		}
	}
	m := withBody(updateReq(t, tag, 8, ""), SDPType, oanOffer)
	tx := &fakeTx{req: m}
	s.OnRequest(tx, tx.req)
	r := last(tx)
	if r.StatusCode != 200 || len(r.Body) == 0 {
		t.Fatalf("codes %v body %d", codes(tx), len(r.Body))
	}
	if _, err := sdp.Parse(r.Body, sdp.Limits{}); err != nil {
		t.Fatal(err)
	}
}

// req: UPD-004
func TestUpdateWhileAnotherIsOpen(t *testing.T) {
	_, s, a := newUpdServer(t, ServerConfig{})
	_, tag := confirm(t, s, a.app, "")
	a.onUpd = func(u *Update) {} // the app keeps the first one open
	first := &fakeTx{req: updateReq(t, tag, 8, "")}
	s.OnRequest(first, first.req)
	second := &fakeTx{req: updateReq(t, tag, 9, "")}
	s.OnRequest(second, second.req)
	r := last(second)
	if r.StatusCode != 500 {
		t.Fatalf("second UPDATE: %v", codes(second))
	}
	ra, _ := r.Headers.Get("Retry-After")
	if ra == "" {
		t.Fatal("no Retry-After")
	}
	if len(a.updates) != 1 {
		t.Fatalf("handler calls %d", len(a.updates))
	}
}

// req: UPD-005
func TestUpdateOfferGlare(t *testing.T) {
	_, s, a := newUpdServer(t, ServerConfig{})
	d, tag := confirm(t, s, a.app, "")
	a.onUpd = func(u *Update) { t.Fatal("handler reached") }
	// our own re-INVITE offer is outstanding: 491
	d.reinv = &reinvState{d: d}
	tx := &fakeTx{req: withBody(updateReq(t, tag, 8, ""), SDPType, oanOffer)}
	s.OnRequest(tx, tx.req)
	if last(tx).StatusCode != 491 {
		t.Fatalf("own offer outstanding: %v", codes(tx))
	}
	d.reinv = nil
	// the peer's re-INVITE offer is not answered yet: 500 with Retry-After
	d.inReOpen = &Reinvite{}
	tx2 := &fakeTx{req: withBody(updateReq(t, tag, 9, ""), SDPType, oanOffer)}
	s.OnRequest(tx2, tx2.req)
	if last(tx2).StatusCode != 500 {
		t.Fatalf("peer offer open: %v", codes(tx2))
	}
	if _, ok := last(tx2).Headers.Get("Retry-After"); !ok {
		t.Fatal("no Retry-After")
	}
	// without an offer the UPDATE is not in conflict
	d.inReOpen = nil
}

// req: UPD-006
func TestUpdateRejected(t *testing.T) {
	_, s, a := newUpdServer(t, ServerConfig{})
	_, tag := confirm(t, s, a.app, "")
	n := sdp.NewNegotiator(9)
	a.onUpd = func(u *Update) {
		if err := u.AcceptSDP(n, oanCaps()); err == nil {
			t.Fatal("bad offer accepted")
		}
	}
	tx := &fakeTx{req: withBody(updateReq(t, tag, 8, ""), SDPType, "v=0\r\ngarbage\r\n")}
	s.OnRequest(tx, tx.req)
	if c := last(tx).StatusCode; c != 488 && c != 400 {
		t.Fatalf("codes %v", codes(tx))
	}
	if n.Remote() != nil {
		t.Fatal("session changed by a rejected UPDATE")
	}
	// explicit reject
	a.onUpd = func(u *Update) { _ = u.Reject(488) }
	tx2 := &fakeTx{req: updateReq(t, tag, 9, "")}
	s.OnRequest(tx2, tx2.req)
	if last(tx2).StatusCode != 488 {
		t.Fatalf("%v", codes(tx2))
	}
	if err := (&Update{}).Reject(200); err == nil {
		t.Fatal("Reject accepted a 2xx")
	}
}

// req: UPD-007
func TestUpdateWithoutHandler(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{Known: []string{"UPDATE"}})
	_, tag := established(t, s, a)
	tx := &fakeTx{req: updateReq(t, tag, 8, "")}
	s.OnRequest(tx, tx.req)
	if last(tx).StatusCode != 405 {
		t.Fatalf("%v", codes(tx))
	}
	if al, _ := last(tx).Headers.Get("Allow"); strings.Contains(al, "UPDATE") {
		t.Fatalf("Allow %q lists UPDATE without a handler", al)
	}
}

// req: UPD-008, UPD-011
func TestServerSendsUpdate(t *testing.T) {
	e, s, a := newUpdServer(t, ServerConfig{})
	// the caller did not list UPDATE: nothing is sent
	d, _ := confirm(t, s, a.app, "")
	var got []int
	s.Update(d, ReinviteOpts{}, func(c int, _ *syntax.Message) { got = append(got, c) })
	if len(e.byes) != 0 || len(got) != 1 || got[0] != 0 {
		t.Fatalf("sent %d callbacks %v", len(e.byes), got)
	}
	// the caller lists UPDATE
	e2, s2, a2 := newUpdServer(t, ServerConfig{})
	a2.onInvite = nil
	d2, _ := confirm(t, s2, a2.app, "Allow: INVITE, ACK, BYE, UPDATE\r\n")
	got = nil
	s2.Update(d2, ReinviteOpts{ContentType: SDPType, Body: []byte("v=0\r\n")}, func(c int, _ *syntax.Message) { got = append(got, c) })
	if len(e2.byes) != 1 {
		t.Fatalf("sent %d", len(e2.byes))
	}
	r := e2.byes[0]
	cs, _ := r.CSeq()
	if r.Method != "UPDATE" || cs.Method != "UPDATE" || cs.Num != 1 {
		t.Fatalf("%s %v", r.Method, cs)
	}
	if ct, _ := r.Headers.Get("Contact"); ct == "" || string(r.Body) != "v=0\r\n" {
		t.Fatalf("Contact %q body %q", ct, r.Body)
	}
	if !hasTag(r, "timer", "Supported") {
		t.Fatal("no Supported: timer (SST-001)")
	}
	// a second UPDATE while the first is open is refused
	s2.Update(d2, ReinviteOpts{}, func(c int, _ *syntax.Message) { got = append(got, c+1000) })
	if len(e2.byes) != 1 || got[len(got)-1] != 1000 {
		t.Fatalf("second UPDATE sent: %d %v", len(e2.byes), got)
	}
	// the answer
	resp := syntax.NewResponse(r, 200, "")
	e2.tus[0].OnResponse(nil, resp)
	if len(got) != 2 || got[1] != 200 {
		t.Fatalf("callback %v", got)
	}
	// 481 ends the dialog (UPD-010)
	s2.Update(d2, ReinviteOpts{}, func(c int, _ *syntax.Message) { got = append(got, c) })
	e2.tus[len(e2.tus)-1].OnResponse(nil, syntax.NewResponse(e2.byes[len(e2.byes)-1], 481, ""))
	if d2.State != Terminated || len(a2.terminated) != 1 {
		t.Fatalf("state %v terminated %v", d2.State, a2.terminated)
	}
}

// req: UPD-004
// Review R12: an UPDATE the app never answers frees its slot when the
// transaction ends, so the next UPDATE is not refused as busy.
func TestUpdateSlotFreedWhenTxEnds(t *testing.T) {
	_, s, a := newUpdServer(t, ServerConfig{})
	d, tag := confirm(t, s, a.app, "")
	tx := &fakeTx{req: updateReq(t, tag, 8, "")} // the app does not answer
	s.OnRequest(tx, tx.req)
	if d.inUp == nil {
		t.Fatal("UPDATE not pending")
	}
	tx2 := &fakeTx{req: updateReq(t, tag, 9, "")}
	s.OnRequest(tx2, tx2.req)
	if last(tx2).StatusCode != 500 {
		t.Fatalf("second UPDATE while pending: %v", codes(tx2))
	}
	s.OnTerminated(tx) // the transaction answered 500 itself and ended
	if d.inUp != nil {
		t.Fatal("slot not freed")
	}
	a.onUpd = func(u *Update) { _ = u.Accept("", nil) }
	tx3 := &fakeTx{req: updateReq(t, tag, 10, "")}
	s.OnRequest(tx3, tx3.req)
	if last(tx3).StatusCode != 200 {
		t.Fatalf("after the slot was freed: %v", codes(tx3))
	}
}

// req: UPD-004
// Review R1: accepting an UPDATE after the dialog ended is refused.
func TestUpdateAcceptAfterBye(t *testing.T) {
	_, s, a := newUpdServer(t, ServerConfig{})
	d, tag := confirm(t, s, a.app, "")
	var held *Update
	a.onUpd = func(u *Update) { held = u }
	tx := &fakeTx{req: updateReq(t, tag, 8, "")}
	s.OnRequest(tx, tx.req)
	s.UAS.End(d)
	if err := held.Accept("", nil); err != ErrDialogEnded {
		t.Fatalf("Accept after end: %v", err)
	}
	if d.inUp != nil {
		t.Fatal("slot kept after the dialog ended")
	}
}

// req: SST-009, UPD-007
// Quality review P0-3: an app without UpdateHandler still has session refreshes
// answered, because the stack agreed the timer. UPDATE is listed in Allow then;
// an UPDATE with an offer is not handled.
func TestRefreshUpdateWithoutHandler(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{Session: SessionConfig{Expires: 1800 * time.Second}})
	if !strings.Contains(s.allow, "UPDATE") {
		t.Fatalf("Allow %q", s.allow)
	}
	d, tag := confirm(t, s, a, "Supported: timer\r\nAllow: INVITE, ACK, BYE, UPDATE\r\n")
	if d.sess == nil {
		t.Fatal("no session timer")
	}
	tx := &fakeTx{req: updateReq(t, tag, 8, "Session-Expires: 1800;refresher=uac\r\n")}
	s.OnRequest(tx, tx.req)
	if r := last(tx); r.StatusCode != 200 || hdr(r, "Session-Expires") == "" {
		t.Fatalf("refresh: %v", codes(tx))
	}
	off := &fakeTx{req: updateReq(t, tag, 9, "Content-Type: application/sdp\r\n")}
	off.req.Body = []byte("v=0\r\n")
	s.OnRequest(off, off.req)
	if last(off).StatusCode < 400 {
		t.Fatalf("offer without a handler: %v", codes(off))
	}
}
