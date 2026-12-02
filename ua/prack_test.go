package ua

import (
	"sipstack/syntax"
	"strconv"
	"testing"
	"time"
)

func reliableApp(a *app, f func(c *Call)) {
	a.onInvite = f
}

func prack(t *testing.T, toTag string, cseq int, rack string) *syntax.Message {
	return mk(t, "PRACK", "call-1@192.0.2.10", "ftag", toTag, strconv.Itoa(cseq), "RAck: "+rack+"\r\n")
}

func rseqOf(t *testing.T, tx *fakeTx, i int) string {
	v, _ := tx.resp[i].Headers.Get("RSeq")
	return v
}

// req: PRK-001
func TestReliableHeaders(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{Supported: []string{"100rel"}})
	reliableApp(a, func(c *Call) {
		if err := c.Reliable(183, "", nil); err != nil {
			t.Fatal(err)
		}
	})
	tx := &fakeTx{req: invite(t, "Supported: 100rel\r\n")}
	s.OnRequest(tx, tx.req)
	r := tx.resp[0]
	if v, _ := r.Headers.Get("Require"); v != "100rel" || rseqOf(t, tx, 0) != "1" {
		t.Fatalf("Require %q RSeq %q", v, rseqOf(t, tx, 0))
	}
	// no 100rel offered
	a2 := &app{}
	_, s2 := newServer(t, a2, ServerConfig{})
	var got error
	reliableApp(a2, func(c *Call) { got = c.Reliable(180, "", nil) })
	tx2 := &fakeTx{req: invite(t, "")}
	s2.OnRequest(tx2, tx2.req)
	if got != ErrNo100rel || len(tx2.resp) != 0 {
		t.Fatalf("err %v resp %d", got, len(tx2.resp))
	}
}

// req: PRK-002, PRK-003
func TestReliableRetransmitAndTimeout(t *testing.T) {
	a := &app{}
	e, s := newServer(t, a, ServerConfig{Supported: []string{"100rel"}})
	reliableApp(a, func(c *Call) { _ = c.Reliable(180, "", nil) })
	tx := &fakeTx{req: invite(t, "Supported: 100rel\r\n")}
	s.OnRequest(tx, tx.req)
	e.run(5 * t1) // 2.5s: retransmits at 0.5, 1.5 (0.5+1)
	if n := len(tx.resp); n != 3 {
		t.Fatalf("after 2.5s %d responses, want 3", n)
	}
	e.run(64*t1 - 5*t1 + 100*1e6)
	if c := codes(tx); c[len(c)-1] != 504 {
		t.Fatalf("codes %v", c)
	}
	if s.Stats.RelTimeout.Load() != 1 {
		t.Fatalf("timeouts %d", s.Stats.RelTimeout.Load())
	}
}

// req: PRK-004, PRK-005
func TestReliableQueueAndPrack(t *testing.T) {
	a := &app{}
	e, s := newServer(t, a, ServerConfig{Supported: []string{"100rel"}})
	reliableApp(a, func(c *Call) {
		_ = c.Reliable(180, "", nil)
		_ = c.Reliable(183, "", nil)
	})
	tx := &fakeTx{req: invite(t, "Supported: 100rel\r\n")}
	s.OnRequest(tx, tx.req)
	if len(tx.resp) != 1 {
		t.Fatalf("second sent before ack: %v", codes(tx))
	}
	to, _ := tx.resp[0].To()
	px := &fakeTx{req: prack(t, to.Tag(), 8, "1 7 INVITE")}
	s.OnRequest(px, px.req)
	if last(px).StatusCode != 200 {
		t.Fatalf("PRACK got %v", codes(px))
	}
	if len(tx.resp) != 2 || rseqOf(t, tx, 1) != "2" {
		t.Fatalf("queued one not sent: %v", codes(tx))
	}
	n := len(tx.resp)
	px2 := &fakeTx{req: prack(t, to.Tag(), 9, "2 7 INVITE")}
	s.OnRequest(px2, px2.req)
	e.run(10 * t1)
	if len(tx.resp) != n || last(px2).StatusCode != 200 {
		t.Fatalf("retransmits continued: %d vs %d", len(tx.resp), n)
	}
}

// req: PRK-006
func TestPrackNoMatch(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{Supported: []string{"100rel"}})
	reliableApp(a, func(c *Call) { _ = c.Reliable(180, "", nil) })
	tx := &fakeTx{req: invite(t, "Supported: 100rel\r\n")}
	s.OnRequest(tx, tx.req)
	to, _ := tx.resp[0].To()
	for _, rack := range []string{"5 7 INVITE", "1 8 INVITE", "1 7 BYE"} {
		px := &fakeTx{req: prack(t, to.Tag(), 8, rack)}
		s.OnRequest(px, px.req)
		if last(px).StatusCode != 481 {
			t.Fatalf("RAck %q -> %v", rack, codes(px))
		}
	}
	px := &fakeTx{req: prack(t, "nope", 8, "1 7 INVITE")} // no such call
	s.OnRequest(px, px.req)
	if last(px).StatusCode != 481 {
		t.Fatalf("unknown tag -> %v", codes(px))
	}
	px = &fakeTx{req: mk(t, "PRACK", "call-1@192.0.2.10", "ftag", to.Tag(), "8", "")} // no RAck
	s.OnRequest(px, px.req)
	if last(px).StatusCode != 400 {
		t.Fatalf("no RAck -> %v", codes(px))
	}
}

// req: PRK-007, PRK-008
func TestFinalWaitsForPrack(t *testing.T) {
	a := &app{}
	var hooked string
	_, s := newServer(t, a, ServerConfig{Supported: []string{"100rel"}})
	s.cfg.OnPRACK = func(c *Call, p *syntax.Message) { hooked = string(p.Body) }
	var c *Call
	reliableApp(a, func(cc *Call) {
		c = cc
		_ = c.Reliable(183, "application/sdp", []byte("v=0\r\n"))
	})
	tx := &fakeTx{req: invite(t, "Supported: 100rel\r\n")}
	s.OnRequest(tx, tx.req)
	if _, err := c.Accept("", nil); err != ErrPRACKPending {
		t.Fatalf("Accept err %v", err)
	}
	to, _ := tx.resp[0].To()
	pm := prack(t, to.Tag(), 8, "1 7 INVITE")
	pm.Body = []byte("v=0 answer")
	px := &fakeTx{req: pm}
	s.OnRequest(px, px.req)
	if hooked != "v=0 answer" {
		t.Fatalf("hook got %q", hooked)
	}
	if _, err := c.Accept("", nil); err != nil {
		t.Fatalf("Accept after PRACK: %v", err)
	}
	// a non-2xx final goes at once, even with a response outstanding
	a2 := &app{}
	_, s2 := newServer(t, a2, ServerConfig{Supported: []string{"100rel"}})
	reliableApp(a2, func(cc *Call) {
		_ = cc.Reliable(183, "application/sdp", []byte("v=0\r\n"))
		if err := cc.Reject(486); err != nil {
			t.Fatal(err)
		}
	})
	tx2 := &fakeTx{req: invite(t, "Supported: 100rel\r\n")}
	s2.OnRequest(tx2, tx2.req)
	if got := codes(tx2); got[len(got)-1] != 486 || len(s2.early) != 0 {
		t.Fatalf("codes %v early %d", got, len(s2.early))
	}
}

func relInvite(t *testing.T) (*UAC, *fakeClient, *uacApp, *OutCall) {
	t.Helper()
	cl := &fakeClient{}
	u := NewUAC(UACConfig{Contact: "sip:bot@198.51.100.5:5060"}, nil)
	d := NewDialer(fullClient{cl, poster{}}, []*UAC{u})
	app := &uacApp{}
	c, err := d.Invite(InviteOpts{Target: "sip:bob@example.com", From: "sip:alice@example.com", To: "sip:bob@example.com", NextHop: nextHop, Reliable: true}, app)
	if err != nil {
		t.Fatal(err)
	}
	return u, cl, app, c
}

func relResp(cl *fakeClient, code int, rseq int) *syntax.Message {
	r := resp(cl, code, "rtag")
	r.Headers.Add("Require", "100rel")
	r.Headers.Add("RSeq", strconv.Itoa(rseq))
	return r
}

func pracks(cl *fakeClient) []*syntax.Message {
	var out []*syntax.Message
	for _, s := range cl.invites {
		if s.req.Method == "PRACK" {
			out = append(out, s.req)
		}
	}
	return out
}

// req: PRK-009
func TestUACSupported(t *testing.T) {
	_, cl, _, _ := relInvite(t)
	if !hasTag(cl.invites[0].req, "100rel", "Supported") {
		t.Fatalf("Supported %q", cl.invites[0].req.Headers.Values("Supported"))
	}
	_, cl2, _, _ := newUAC(t)
	if hasTag(cl2.invites[0].req, "100rel", "Supported") {
		t.Fatal("100rel without Reliable")
	}
}

// req: PRK-010, PRK-011, PRK-013
func TestUACPrackOrder(t *testing.T) {
	u, cl, app, _ := relInvite(t)
	tx := inviteTx(cl)
	send := func(r *syntax.Message) { u.OnResponse(tx, r) }
	send(relResp(cl, 180, 5)) // first: any RSeq
	send(relResp(cl, 180, 5)) // retransmission
	send(relResp(cl, 183, 7)) // skipped 6
	send(relResp(cl, 183, 6))
	p := pracks(cl)
	if len(p) != 2 {
		t.Fatalf("%d PRACKs", len(p))
	}
	if v, _ := p[0].Headers.Get("RAck"); v != "5 1 INVITE" {
		t.Fatalf("RAck %q", v)
	}
	if cs, _ := p[0].CSeq(); cs.Num != 2 || cs.Method != "PRACK" {
		t.Fatalf("CSeq %v", cs)
	}
	if v, _ := p[1].Headers.Get("RAck"); v != "6 1 INVITE" {
		t.Fatalf("RAck %q", v)
	}
	if len(app.ringing) != 2 { // PRK-013: 5 and 6 once each
		t.Fatalf("ringing %v", app.ringing)
	}
}

type prackApp struct{ uacApp }

func (*prackApp) PRACKBody(*OutCall, *syntax.Message) (string, []byte) {
	return "application/sdp", []byte("v=0 answer")
}

// req: PRK-012
func TestUACPrackBody(t *testing.T) {
	cl := &fakeClient{}
	u := NewUAC(UACConfig{Contact: "sip:bot@198.51.100.5:5060"}, nil)
	d := NewDialer(fullClient{cl, poster{}}, []*UAC{u})
	if _, err := d.Invite(InviteOpts{Target: "sip:bob@example.com", From: "sip:alice@example.com", To: "sip:bob@example.com", NextHop: nextHop, Reliable: true}, &prackApp{}); err != nil {
		t.Fatal(err)
	}
	u.OnResponse(inviteTx(cl), relResp(cl, 183, 1))
	p := pracks(cl)
	if len(p) != 1 || string(p[0].Body) != "v=0 answer" {
		t.Fatalf("PRACKs %d", len(p))
	}
	if ct, _ := p[0].Headers.Get("Content-Type"); ct != "application/sdp" {
		t.Fatalf("Content-Type %q", ct)
	}
}

// req: PRK-002
// The retransmission instants are T1, 3*T1, 7*T1 ... (interval doubles, RFC
// 3262 §3): the count is checked just before and just after each one.
func TestReliableRetransmitInstants(t *testing.T) {
	a := &app{}
	e, s := newServer(t, a, ServerConfig{Supported: []string{"100rel"}})
	reliableApp(a, func(c *Call) { _ = c.Reliable(180, "", nil) })
	tx := &fakeTx{req: invite(t, "Supported: 100rel\r\n")}
	s.OnRequest(tx, tx.req)
	at := 0 * time.Millisecond
	for i, want := range []time.Duration{500, 1500, 3500, 7500, 15500, 31500} { // ms
		w := want * time.Millisecond
		e.run(w - 20*time.Millisecond - at)
		at = w - 20*time.Millisecond
		if n := len(tx.resp); n != i+1 {
			t.Fatalf("before %v: %d responses, want %d", w, n, i+1)
		}
		e.run(40 * time.Millisecond)
		at += 40 * time.Millisecond
		if n := len(tx.resp); n != i+2 {
			t.Fatalf("after %v: %d responses, want %d", w, n, i+2)
		}
	}
}
