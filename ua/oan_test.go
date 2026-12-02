package ua

import (
	"strings"
	"testing"

	"sipstack/sdp"
	"sipstack/syntax"
)

const oanOffer = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n" +
	"m=audio 30000 RTP/AVP 8 0 96\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:0 PCMU/8000\r\n" +
	"a=rtpmap:96 telephone-event/8000\r\na=sendrecv\r\n"

func oanCaps() sdp.Caps { return sdp.Caps{Addr: "198.51.100.5", Port: 20000, TelephoneEvent: 101} }

func withBody(m *syntax.Message, ct, body string) *syntax.Message {
	if ct != "" {
		m.Headers.Set("Content-Type", ct)
	}
	m.Body = []byte(body)
	return m
}

func inviteWith(t *testing.T, s *Server, a *app, ct, body string, n *sdp.Negotiator) (*fakeTx, error) {
	t.Helper()
	var err error
	a.onInvite = func(c *Call) { _, err = c.AcceptSDP(n, oanCaps()) }
	tx := &fakeTx{req: withBody(invite(t, ""), ct, body)}
	s.OnRequest(tx, tx.req)
	return tx, err
}

// req: OAN-002, OAN-003, OAN-004
// An INVITE with an offer is answered with 200 and our answer in the offer's order.
func TestUASAnswersOffer(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{})
	n := sdp.NewNegotiator(5)
	tx, err := inviteWith(t, s, a, SDPType, oanOffer, n)
	if err != nil {
		t.Fatal(err)
	}
	r := last(tx)
	if r.StatusCode != 200 {
		t.Fatalf("codes %v", codes(tx))
	}
	ans, err := sdp.Parse(r.Body, sdp.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ans.Media[0].Formats, " "); got != "0 8 96" || ans.Media[0].Port != 20000 {
		t.Fatalf("answer\n%s", r.Body)
	}
	if n.Remote() == nil || n.Local() == nil || n.Pending() {
		t.Fatal("negotiator not settled")
	}
	if ct, _ := r.Headers.Get("Content-Type"); ct != SDPType {
		t.Fatalf("content type %q", ct)
	}
}

// req: OAN-003, OAN-011, OAN-013
// No common codec: 488; a broken SDP or an empty one: 400; another content type: 415.
func TestUASRejectsBadOffers(t *testing.T) {
	g729 := strings.Replace(strings.Replace(oanOffer, "RTP/AVP 8 0 96", "RTP/AVP 18", 1), "a=rtpmap:8 PCMA/8000\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:96 telephone-event/8000\r\n", "a=rtpmap:18 G729/8000\r\n", 1)
	for _, c := range []struct {
		ct, body string
		want     int
	}{
		{SDPType, g729, 488},
		{SDPType, "v=1\r\n", 400},
		{SDPType, "", 400},
		{"text/plain", "hello", 415},
	} {
		a := &app{}
		_, s := newServer(t, a, ServerConfig{})
		n := sdp.NewNegotiator(5)
		tx, err := inviteWith(t, s, a, c.ct, c.body, n)
		if err == nil || last(tx).StatusCode != c.want {
			t.Errorf("%s: err %v codes %v want %d", c.ct, err, codes(tx), c.want)
		}
		if n.Pending() {
			t.Errorf("%d: negotiator left pending", c.want)
		}
	}
}

// req: OAN-007, OAN-014
// Delayed offer: the 2xx carries our offer, the answer arrives in the ACK.
func TestUASDelayedOffer(t *testing.T) {
	a := &app{}
	e := newEnv()
	var got *syntax.Message
	u := newUAS(e, Config{OnACK: func(d *Dialog, ack *syntax.Message) { got = ack }})
	s := NewServer(ServerConfig{Contact: "sip:bot@198.51.100.5:5060"}, u, a)
	n := sdp.NewNegotiator(5)
	tx, err := inviteWith(t, s, a, "", "", n)
	if err != nil {
		t.Fatal(err)
	}
	r := last(tx)
	off, err := sdp.Parse(r.Body, sdp.Limits{})
	if err != nil || r.StatusCode != 200 || len(off.Media) != 1 || !n.Pending() {
		t.Fatalf("code %d err %v pending %v", r.StatusCode, err, n.Pending())
	}
	ack := withBody(ackFor(t, r, "7"), SDPType, oanOffer)
	s.OnStray(inboundOf(ack))
	if got == nil {
		t.Fatal("OnACK not called")
	}
	if _, err := TakeAnswer(n, got); err != nil || n.Pending() || n.Remote() == nil {
		t.Fatalf("TakeAnswer %v", err)
	}
}

// req: OAN-008, OAN-009
// An incoming re-INVITE with a hold offer is answered recvonly, and the version
// of our description rises.
func TestUASReinviteHold(t *testing.T) {
	a := &reApp{}
	n := sdp.NewNegotiator(5)
	e, s := newServer(t, &a.app, ServerConfig{})
	_ = e
	s.app = a
	a.onInvite = func(c *Call) { c.AcceptSDP(n, oanCaps()) }
	tx := &fakeTx{req: withBody(invite(t, ""), SDPType, oanOffer)}
	s.OnRequest(tx, tx.req)
	d := a.invites[0].Dialog
	s.OnStray(inboundOf(ackFor(t, last(tx), "7")))
	v1 := n.Local().Origin.Version

	hold := strings.Replace(oanOffer, "a=sendrecv", "a=sendonly", 1)
	a.fn = func(r *Reinvite) {
		if err := r.AcceptSDP(n, oanCaps()); err != nil {
			t.Error(err)
		}
	}
	req := withBody(reinviteReq(t, d, "8", "sip:alice@192.0.2.10:5060"), SDPType, hold)
	rtx := &fakeTx{req: req}
	s.OnRequest(rtx, req)
	if last(rtx) == nil || last(rtx).StatusCode != 200 {
		t.Fatalf("codes %v", codes(rtx))
	}
	ans, _ := sdp.Parse(last(rtx).Body, sdp.Limits{})
	if ans.Direction(&ans.Media[0]) != sdp.RecvOnly {
		t.Fatalf("answer\n%s", last(rtx).Body)
	}
	if n.Local().Origin.Version != v1+1 || !n.Remote().OnHold() {
		t.Fatalf("version %d->%d onhold %v", v1, n.Local().Origin.Version, n.Remote().OnHold())
	}
}

// req: OAN-003, OAN-010
// A re-INVITE we cannot accept gets 488 and the agreed pair stays; one that
// arrives while our offer is in flight gets 491.
func TestUASReinviteRejects(t *testing.T) {
	a := &reApp{}
	n := sdp.NewNegotiator(5)
	_, s := newServer(t, &a.app, ServerConfig{})
	s.app = a
	a.onInvite = func(c *Call) { c.AcceptSDP(n, oanCaps()) }
	tx := &fakeTx{req: withBody(invite(t, ""), SDPType, oanOffer)}
	s.OnRequest(tx, tx.req)
	d := a.invites[0].Dialog
	s.OnStray(inboundOf(ackFor(t, last(tx), "7")))
	remote := n.Remote()

	a.fn = func(r *Reinvite) { r.AcceptSDP(n, oanCaps()) }
	bad := strings.Replace(strings.Replace(oanOffer, "RTP/AVP 8 0 96", "RTP/AVP 18", 1), "a=rtpmap:8 PCMA/8000\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:96 telephone-event/8000\r\n", "a=rtpmap:18 G729/8000\r\n", 1)
	req := withBody(reinviteReq(t, d, "8", "sip:alice@192.0.2.10:5060"), SDPType, bad)
	rtx := &fakeTx{req: req}
	s.OnRequest(rtx, req)
	if last(rtx).StatusCode != 488 || n.Remote() != remote || n.Pending() {
		t.Fatalf("codes %v", codes(rtx))
	}

	if err := n.SendOffer(sdp.NewOffer(oanCaps(), 0, 0)); err != nil { // our own offer in flight
		t.Fatal(err)
	}
	req = withBody(reinviteReq(t, d, "9", "sip:alice@192.0.2.10:5060"), SDPType, oanOffer)
	rtx = &fakeTx{req: req}
	s.OnRequest(rtx, req)
	if last(rtx).StatusCode != 491 {
		t.Fatalf("codes %v", codes(rtx))
	}
}

// req: OAN-001, OAN-006
func TestSetOfferAndTakeAnswer(t *testing.T) {
	n := sdp.NewNegotiator(9)
	var o InviteOpts
	if err := o.SetOffer(n, oanCaps()); err != nil || o.ContentType != SDPType {
		t.Fatal(err)
	}
	if _, err := sdp.Parse(o.Body, sdp.Limits{}); err != nil {
		t.Fatal(err)
	}
	if err := o.SetOffer(n, oanCaps()); err == nil {
		t.Fatal("second offer while one is pending")
	}
	resp := withBody(syntax.NewResponse(invite(t, ""), 200, ""), SDPType, oanOffer)
	if _, err := TakeAnswer(n, resp); err != nil || n.Pending() {
		t.Fatal(err)
	}
	// a 2xx without a body rolls the next offer back
	var ro ReinviteOpts
	if err := ro.SetSession(n, sdp.Hold(n.Local())); err != nil {
		t.Fatal(err)
	}
	if _, err := TakeAnswer(n, syntax.NewResponse(invite(t, ""), 200, "")); err == nil || n.Pending() {
		t.Fatal("missing answer accepted")
	}
}

// req: OAN-006, OAN-012
// A 183 carries the answer; the 200 repeats it unchanged.
func TestUAS183ThenAccept(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{})
	n := sdp.NewNegotiator(5)
	a.onInvite = func(c *Call) {
		if err := c.Session(n, oanCaps()); err != nil {
			t.Error(err)
		}
		if _, err := c.AcceptSDP(n, oanCaps()); err != nil {
			t.Error(err)
		}
	}
	tx := &fakeTx{req: withBody(invite(t, ""), SDPType, oanOffer)}
	s.OnRequest(tx, tx.req)
	if c := codes(tx); len(c) != 2 || c[0] != 183 || c[1] != 200 {
		t.Fatalf("codes %v", c)
	}
	if string(tx.resp[0].Body) != string(tx.resp[1].Body) || len(tx.resp[0].Body) == 0 {
		t.Fatal("183 and 200 bodies differ")
	}
}
