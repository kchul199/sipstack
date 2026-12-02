package ua

import (
	"testing"

	"sipstack/syntax"
)

// ackApp is a uacApp that gives its answer for a delayed offer in the ACK.
type ackApp struct {
	uacApp
	got string
}

func (a *ackApp) ACKBody(c *OutCall, resp *syntax.Message) (string, []byte) {
	a.got = string(resp.Body)
	return SDPType, []byte("v=0 our answer")
}

func (r *uacRig) answerWith(ct, body string) {
	tx := r.cl.txs["z9hG4bKfake1"]
	resp := syntax.NewResponse(tx.req, 200, "")
	resp.EnsureToTag("rtag")
	resp.Headers.Add("Contact", "<sip:bob@203.0.113.7:5060>")
	if body != "" {
		resp.Headers.Add("Content-Type", ct)
		resp.Body = []byte(body)
	}
	r.u.OnResponse(tx, resp)
}

// req: OAN-006
// A 2xx without an answer to our offer ends the call: ACK, then BYE, OnFailed.
func TestUACBadAnswerEndsCall(t *testing.T) {
	for _, tc := range []struct{ name, ct, body string }{
		{"missing", "", ""},
		{"broken", SDPType, "not sdp"},
		{"foreign", "text/plain", "hello"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newUACRig(t, nil, UACConfig{})
			r.answerWith(tc.ct, tc.body)
			if len(r.cl.acks) != 1 || len(r.sent("BYE")) != 1 {
				t.Fatalf("acks %d byes %d", len(r.cl.acks), len(r.sent("BYE")))
			}
			if len(r.app.failed) != 1 || r.app.failed[0] != 488 || len(r.app.answered) != 0 {
				t.Fatalf("failed %v answered %d", r.app.failed, len(r.app.answered))
			}
			if r.u.Stats.BadAnswer.Load() != 1 {
				t.Fatal("BadAnswer not counted")
			}
		})
	}
}

// req: OAN-006
// An answer that came in a provisional response, or a call without an offer, is fine.
func TestUACAnswerInProvisional(t *testing.T) {
	r := newUACRig(t, nil, UACConfig{})
	tx := r.cl.txs["z9hG4bKfake1"]
	p := syntax.NewResponse(tx.req, 183, "")
	p.EnsureToTag("rtag")
	p.Headers.Add("Contact", "<sip:bob@203.0.113.7:5060>")
	p.Headers.Add("Content-Type", SDPType)
	p.Body = []byte(oanOffer)
	r.u.OnResponse(tx, p)
	r.answerWith("", "") // 200 repeats nothing
	if len(r.app.answered) != 1 || len(r.sent("BYE")) != 0 {
		t.Fatalf("answered %d byes %d", len(r.app.answered), len(r.sent("BYE")))
	}
	r2 := newUACRig(t, func(o *InviteOpts) { o.ContentType, o.Body = "", nil }, UACConfig{})
	r2.answerWith("", "")
	if len(r2.app.answered) != 1 {
		t.Fatal("call without offer rejected")
	}
}

// req: OAN-007
// Delayed offer: the 2xx carries the offer, the ACK carries our answer, and a
// repeated 2xx gets the same ACK again.
func TestUACDelayedOfferACK(t *testing.T) {
	app := &ackApp{}
	r := newUACRig(t, func(o *InviteOpts) { o.ContentType, o.Body = "", nil }, UACConfig{})
	r.app = &app.uacApp
	r.c.h = app
	r.answerWith(SDPType, oanOffer)
	if len(r.cl.acks) != 1 || app.got != oanOffer {
		t.Fatalf("acks %d got %q", len(r.cl.acks), app.got)
	}
	a := r.cl.acks[0].req
	if hdr(a, "Content-Type") != SDPType || string(a.Body) != "v=0 our answer" {
		t.Fatalf("ACK body %q type %q", a.Body, hdr(a, "Content-Type"))
	}
	r.answerWith(SDPType, oanOffer) // retransmitted 2xx
	if len(r.cl.acks) != 2 || string(r.cl.acks[1].req.Body) != "v=0 our answer" {
		t.Fatalf("repeat ACK %d", len(r.cl.acks))
	}
}
