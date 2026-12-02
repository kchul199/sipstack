package ua_test

import (
	"sipstack/syntax"
	"strings"
	"testing"
	"time"

	"sipstack/ua"
)

// relApp sends a reliable 183 and then answers.
type relApp struct{ *uasApp }

func (a *relApp) OnInvite(c *ua.Call) {
	a.invited <- c
	if err := c.Reliable(183, "", nil); err != nil {
		c.Reject(500)
		return
	}
	c.Accept("", nil)
}

// req: PRK-009, PRK-010, PRK-013
// Over real UDP: the caller offers 100rel, the callee's reliable 183 is
// acknowledged with a PRACK, retransmissions stop and the call is answered.
func TestE2EReliableProvisional(t *testing.T) {
	callee := newNode(t, &relApp{newApp("")}, 10*time.Millisecond)
	caller := newNode(t, newApp("busy"), 10*time.Millisecond)
	ev := &callEvents{ev: make(chan string, 8)}
	o := opts(callee)
	o.Reliable = true
	if _, err := caller.dial.Invite(o, ev); err != nil {
		t.Fatal(err)
	}
	expect(t, ev.ev, "ringing 183")
	expect(t, ev.ev, "answered")
	var tx, dup uint64
	for _, u := range caller.uacs {
		tx += u.Stats.PrackTx.Load()
		dup += u.Stats.RelDup.Load()
	}
	if tx != 1 {
		t.Fatalf("PRACKs sent %d", tx)
	}
	select {
	case e := <-ev.ev:
		t.Fatalf("extra event %q", e)
	case <-time.After(200 * time.Millisecond): // no repeated 183 reaches the application
	}
}

// Without 100rel in the INVITE the callee must not send a reliable response.
func TestE2EReliableNeedsOffer(t *testing.T) {
	app := &relApp{newApp("")}
	callee := newNode(t, app, 10*time.Millisecond)
	caller := newNode(t, newApp("busy"), 10*time.Millisecond)
	ev := &callEvents{ev: make(chan string, 8)}
	caller.dial.Invite(opts(callee), ev)
	expect(t, ev.ev, "failed 500")
}

// updApp answers a re-INVITE or UPDATE with 200 and no body.
type updE2EApp struct {
	*uasApp
	updates chan string
}

func (a *updE2EApp) OnUpdate(u *ua.Update) {
	a.updates <- "update"
	_ = u.Accept("", nil)
}

// req: UPD-001, UPD-008, UPD-012, SST-004, SST-007
// Over real UDP: the caller asks for a session timer, the callee confirms it and
// is the refresher; the caller then sends an UPDATE that the callee answers.
func TestE2EUpdateAndSessionTimer(t *testing.T) {
	app := &updE2EApp{uasApp: newApp("answer"), updates: make(chan string, 4)}
	callee := newNodeSrv(t, app, 10*time.Millisecond, ua.UACConfig{}, ua.ServerConfig{Session: ua.SessionConfig{Expires: 1800 * time.Second}})
	caller := newNode(t, newApp("busy"), 10*time.Millisecond)
	var answer *syntax.Message
	ev := &answerSpy{callEvents: &callEvents{ev: make(chan string, 8)}, resp: make(chan *syntax.Message, 1)}
	o := opts(callee)
	o.SessionExpires, o.MinSE = 3600*time.Second, 90*time.Second
	c, err := caller.dial.Invite(o, ev)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, ev.ev, "ringing 180")
	expect(t, ev.ev, "answered")
	answer = <-ev.resp
	if v, _ := answer.Headers.Get("Session-Expires"); v != "1800;refresher=uas" {
		t.Fatalf("Session-Expires %q", v)
	}
	if al, _ := answer.Headers.Get("Allow"); !strings.Contains(al, "UPDATE") {
		t.Fatalf("Allow %q", al)
	}
	got := make(chan int, 1)
	if err := c.Update(ua.ReinviteOpts{}, func(code int, _ *syntax.Message) { got <- code }); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-got:
		if code != 200 {
			t.Fatalf("UPDATE answered %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer to the UPDATE")
	}
	if e := <-app.updates; e != "update" {
		t.Fatal(e)
	}
	c.Hangup()
}

// answerSpy keeps the 2xx of the call.
type answerSpy struct {
	*callEvents
	resp chan *syntax.Message
}

func (a *answerSpy) OnAnswered(c *ua.OutCall, d *ua.Dialog, r *syntax.Message) {
	a.resp <- r
	a.callEvents.OnAnswered(c, d, r)
}
