package ua

import (
	"testing"
	"time"

	"sipstack/syntax"
)

type uacRig struct {
	e   *env
	u   *UAC
	cl  *fakeClient
	app *uacApp
	c   *OutCall
}

func newUACRig(t *testing.T, o func(*InviteOpts), cfg UACConfig) *uacRig {
	t.Helper()
	e := newEnv()
	cl := &fakeClient{}
	cfg.Contact = "sip:bot@198.51.100.5:5060"
	u := NewUAC(cfg, e.wheel)
	d := NewDialer(fullClient{cl, poster{}}, []*UAC{u})
	app := &uacApp{}
	io := InviteOpts{Target: "sip:bob@example.com", From: "sip:alice@example.com", To: "sip:bob@example.com", NextHop: nextHop,
		ContentType: SDPType, Body: []byte("v=0 our offer")}
	if o != nil {
		o(&io)
	}
	c, err := d.Invite(io, app)
	if err != nil {
		t.Fatal(err)
	}
	return &uacRig{e, u, cl, app, c}
}

// answer sends a 200 for the latest INVITE with the given extra headers.
func (r *uacRig) answer(extra ...string) {
	tx := r.cl.txs["z9hG4bKfake1"]
	resp := syntax.NewResponse(tx.req, 200, "")
	resp.EnsureToTag("rtag")
	resp.Headers.Add("Contact", "<sip:bob@203.0.113.7:5060>")
	for i := 0; i+1 < len(extra); i += 2 {
		resp.Headers.Add(extra[i], extra[i+1])
	}
	if len(r.c.opts.Body) > 0 { // our offer needs an answer in the 2xx (OAN-006)
		resp.Headers.Add("Content-Type", SDPType)
		resp.Body = []byte(oanOffer)
	}
	r.u.OnResponse(tx, resp)
}

// sent returns the requests of a method the client sent after the INVITE.
func (r *uacRig) sent(method string) []*syntax.Message {
	var out []*syntax.Message
	for _, s := range r.cl.invites {
		if string(s.req.Method) == method {
			out = append(out, s.req)
		}
	}
	for _, s := range r.cl.byes {
		if string(s.req.Method) == method {
			out = append(out, s.req)
		}
	}
	return out
}

// reply answers req through the transaction user it was sent with, as the
// stack does: the UAC itself for INVITE and BYE, the UPDATE's own state for
// UPDATE (S1-06).
func (r *uacRig) reply(req *syntax.Message, code int, extra ...string) {
	b := branchOf(req)
	tx := r.cl.txs[b]
	resp := syntax.NewResponse(req, code, "")
	for i := 0; i+1 < len(extra); i += 2 {
		resp.Headers.Add(extra[i], extra[i+1])
	}
	if tu := r.cl.tus[b]; tu != nil {
		tu.OnResponse(tx, resp)
		return
	}
	r.u.OnResponse(tx, resp)
}

// req: SST-001, SST-002
func TestUACSessionHeaders(t *testing.T) {
	r := newUACRig(t, func(o *InviteOpts) { o.SessionExpires, o.MinSE = 1800*time.Second, 120*time.Second }, UACConfig{})
	inv := r.sent("INVITE")[0]
	if !hasTag(inv, "timer", "Supported") || hdr(inv, "Session-Expires") != "1800" || hdr(inv, "Min-SE") != "120" {
		t.Fatalf("Supported %v SE %q Min-SE %q", inv.Headers.Values("Supported"), hdr(inv, "Session-Expires"), hdr(inv, "Min-SE"))
	}
	r2 := newUACRig(t, nil, UACConfig{})
	inv2 := r2.sent("INVITE")[0]
	if !hasTag(inv2, "timer", "Supported") || hdr(inv2, "Session-Expires") != "" || hdr(inv2, "Min-SE") != "" {
		t.Fatal("timer headers without a request for a timer")
	}
}

// req: SST-007, SST-009, SST-010
// The 2xx confirms our request without a refresher: we refresh by UPDATE at half the interval.
func TestUACRefreshByUpdate(t *testing.T) {
	r := newUACRig(t, func(o *InviteOpts) { o.SessionExpires = 120 * time.Second }, UACConfig{})
	r.answer("Allow", "INVITE, ACK, BYE, UPDATE") // no Session-Expires: we asked, so we refresh
	r.e.run(59 * time.Second)
	if len(r.sent("UPDATE")) != 0 {
		t.Fatal("refresh before half the interval")
	}
	r.e.run(2 * time.Second)
	ups := r.sent("UPDATE")
	if len(ups) != 1 {
		t.Fatalf("UPDATE count %d", len(ups))
	}
	if hdr(ups[0], "Session-Expires") != "120;refresher=uac" || hdr(ups[0], "Contact") == "" {
		t.Fatalf("Session-Expires %q", hdr(ups[0], "Session-Expires"))
	}
	if cs, _ := ups[0].CSeq(); cs.Num != 2 {
		t.Fatalf("CSeq %v", cs)
	}
	r.reply(ups[0], 200, "Session-Expires", "120;refresher=uac")
	r.e.run(61 * time.Second)
	if len(r.sent("UPDATE")) != 2 {
		t.Fatalf("second refresh missing: %d", len(r.sent("UPDATE")))
	}
	if len(r.cl.acks) != 1 {
		t.Fatalf("ACKs %d (an UPDATE needs none)", len(r.cl.acks))
	}
}

// req: SST-009
// The peer lists no UPDATE: the refresh is a re-INVITE that repeats our SDP.
func TestUACRefreshByReinvite(t *testing.T) {
	r := newUACRig(t, func(o *InviteOpts) { o.SessionExpires = 120 * time.Second }, UACConfig{})
	r.answer("Session-Expires", "120;refresher=uac")
	r.e.run(61 * time.Second)
	if len(r.sent("UPDATE")) != 0 {
		t.Fatal("UPDATE sent to a peer without UPDATE in Allow")
	}
	inv := r.sent("INVITE")
	if len(inv) != 2 {
		t.Fatalf("INVITEs %d", len(inv))
	}
	re := inv[1]
	if string(re.Body) != "v=0 our offer" || hdr(re, "Session-Expires") != "120;refresher=uac" || !hasTag(re, "timer", "Supported") {
		t.Fatalf("body %q SE %q", re.Body, hdr(re, "Session-Expires"))
	}
}

// req: SST-007, SST-012
// The peer is the refresher: we send nothing, and end the call before the interval runs out.
func TestUACPeerIsRefresher(t *testing.T) {
	r := newUACRig(t, nil, UACConfig{})
	r.answer("Session-Expires", "120;refresher=uas", "Allow", "UPDATE")
	r.e.run(87 * time.Second)
	if len(r.sent("UPDATE"))+len(r.sent("BYE")) != 0 {
		t.Fatal("request before the expiry lead")
	}
	r.e.run(2 * time.Second)
	if len(r.sent("BYE")) != 1 {
		t.Fatalf("BYE count %d", len(r.sent("BYE")))
	}
	bye := r.sent("BYE")[0]
	r.reply(bye, 200)
	if len(r.app.ended) != 1 || r.app.ended[0] != "session timer" {
		t.Fatalf("ended %v", r.app.ended)
	}
}

// req: SST-007
// No timer in the 2xx and none asked for: nothing runs.
func TestUACNoTimer(t *testing.T) {
	r := newUACRig(t, nil, UACConfig{})
	r.answer()
	r.e.run(3600 * time.Second)
	if len(r.sent("UPDATE"))+len(r.sent("BYE"))+len(r.sent("INVITE"))-1 != 0 {
		t.Fatal("request without a session timer")
	}
}

// req: SST-011
func TestUACRefreshFailures(t *testing.T) {
	// 481 ends the call
	r := newUACRig(t, func(o *InviteOpts) { o.SessionExpires = 120 * time.Second }, UACConfig{})
	r.answer("Allow", "UPDATE")
	r.e.run(61 * time.Second)
	r.reply(r.sent("UPDATE")[0], 481)
	if len(r.sent("BYE")) != 1 {
		t.Fatalf("BYE after 481: %d", len(r.sent("BYE")))
	}
	// 422 once, with the larger Min-SE
	r2 := newUACRig(t, func(o *InviteOpts) { o.SessionExpires = 120 * time.Second }, UACConfig{})
	r2.answer("Allow", "UPDATE")
	r2.e.run(61 * time.Second)
	r2.reply(r2.sent("UPDATE")[0], 422, "Min-SE", "200")
	ups := r2.sent("UPDATE")
	if len(ups) != 2 || hdr(ups[1], "Min-SE") != "200" {
		t.Fatalf("UPDATEs %d", len(ups))
	}
	if se, _, _ := parseSE(ups[1]); se < 200*time.Second {
		t.Fatalf("interval %v", se)
	}
	// no answer at all until the interval ends
	r3 := newUACRig(t, func(o *InviteOpts) { o.SessionExpires = 120 * time.Second }, UACConfig{})
	r3.answer("Allow", "UPDATE")
	r3.e.run(121 * time.Second)
	if len(r3.sent("BYE")) != 1 {
		t.Fatalf("BYE at the end of the interval: %d", len(r3.sent("BYE")))
	}
}

// req: SST-008
func TestUAC422OnInvite(t *testing.T) {
	r := newUACRig(t, func(o *InviteOpts) { o.SessionExpires = 60 * time.Second }, UACConfig{})
	tx := r.cl.txs["z9hG4bKfake1"]
	resp := syntax.NewResponse(tx.req, 422, "")
	resp.EnsureToTag("rtag")
	resp.Headers.Add("Min-SE", "120")
	r.u.OnResponse(tx, resp)
	inv := r.sent("INVITE")
	if len(inv) != 2 {
		t.Fatalf("INVITEs %d", len(inv))
	}
	if cs, _ := inv[1].CSeq(); cs.Num != 2 {
		t.Fatalf("CSeq %v", cs)
	}
	if se, _, _ := parseSE(inv[1]); se != 120*time.Second || hdr(inv[1], "Min-SE") != "120" {
		t.Fatalf("SE %v Min-SE %q", se, hdr(inv[1], "Min-SE"))
	}
	// a second 422 fails the call
	tx2 := r.cl.txs["z9hG4bKfake2"]
	r2 := syntax.NewResponse(tx2.req, 422, "")
	r2.EnsureToTag("rtag")
	r2.Headers.Add("Min-SE", "300")
	r.u.OnResponse(tx2, r2)
	if len(r.app.failed) != 1 || r.app.failed[0] != 422 || len(r.sent("INVITE")) != 2 {
		t.Fatalf("failed %v INVITEs %d", r.app.failed, len(r.sent("INVITE")))
	}
}

// req: UPD-008, UPD-009, UPD-010, UPD-011
func TestUACUpdate(t *testing.T) {
	r := newUACRig(t, nil, UACConfig{Rand: func() float64 { return 0 }})
	r.answer("Allow", "INVITE, UPDATE")
	var codes []int
	fn := func(c int, _ *syntax.Message) { codes = append(codes, c) }
	r.c.Update(ReinviteOpts{ContentType: SDPType, Body: []byte("v=0 new")}, fn)
	ups := r.sent("UPDATE")
	if len(ups) != 1 || string(ups[0].Body) != "v=0 new" || hdr(ups[0], "Contact") == "" {
		t.Fatalf("UPDATEs %d", len(ups))
	}
	// 491 is retried once after the glare delay
	r.reply(ups[0], 491)
	if len(r.sent("UPDATE")) != 1 {
		t.Fatal("retried at once")
	}
	r.e.run(5 * time.Second)
	ups = r.sent("UPDATE")
	if len(ups) != 2 {
		t.Fatalf("no retry after 491: %d", len(ups))
	}
	r.reply(ups[1], 200)
	if len(codes) != 1 || codes[0] != 200 || len(r.cl.acks) != 1 {
		t.Fatalf("codes %v acks %d", codes, len(r.cl.acks))
	}
	// 481 ends the dialog with a BYE
	r.c.Update(ReinviteOpts{}, fn)
	ups = r.sent("UPDATE")
	r.reply(ups[2], 481)
	if len(r.sent("BYE")) != 1 || codes[len(codes)-1] != 481 {
		t.Fatalf("BYE %d codes %v", len(r.sent("BYE")), codes)
	}
	// a peer that did not list UPDATE is not sent one
	r2 := newUACRig(t, nil, UACConfig{})
	r2.answer()
	var c2 []int
	r2.c.Update(ReinviteOpts{}, func(c int, _ *syntax.Message) { c2 = append(c2, c) })
	if len(r2.sent("UPDATE")) != 0 || len(c2) != 1 || c2[0] != 0 {
		t.Fatalf("UPDATEs %d codes %v", len(r2.sent("UPDATE")), c2)
	}
}
