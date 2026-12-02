package ua

import (
	"strings"
	"testing"

	"sipstack/auth"
	"sipstack/syntax"
)

// authedCall brings an outgoing call to Answered through one 401 challenge:
// fake1 = first INVITE, fake2 = INVITE with credentials (answered).
func authedCall(t *testing.T, hdr string, code int) (*UAC, *fakeClient, *uacApp, *OutCall) {
	t.Helper()
	u, cl, app, c, _ := newUACCfg(t, UACConfig{Credentials: auth.Static{User: "alice", Secret: "pw"}})
	tx, r := challenge(cl, 1, code, hdr, wwwAuth)
	cl.deliver(u, tx, r)
	tx2 := cl.txs["z9hG4bKfake2"]
	ok := syntax.NewResponse(tx2.req, 200, "")
	ok.EnsureToTag("rt1")
	ok.Headers.Add("Contact", "<sip:bob@203.0.113.7:5060>")
	cl.deliver(u, tx2, ok)
	if len(app.answered) != 1 {
		t.Fatalf("answered %d", len(app.answered))
	}
	return u, cl, app, c
}

// req: UAC-017, AUT-006
// A re-INVITE carries the call's credentials from the start (nonce reuse, nc
// 2), a 401 with stale=true and a new nonce makes one resend with a new CSeq,
// nc restarted for the new nonce, and the 200 is the result.
func TestReinviteAuthRetry(t *testing.T) {
	u, cl, _, c := authedCall(t, "WWW-Authenticate", 401)
	var code int
	if err := c.Reinvite(ReinviteOpts{ContentType: "application/sdp", Body: []byte("v=0\r\n")}, func(cd int, _ *syntax.Message) { code = cd }); err != nil {
		t.Fatal(err)
	}
	first := cl.invites[2].req // fake3
	v, ok := first.Headers.Get("Authorization")
	if !ok || !strings.Contains(v, "nc=00000002") || !strings.Contains(v, `nonce="n1"`) {
		t.Fatalf("first re-INVITE Authorization %q", v)
	}
	tx := cl.txs["z9hG4bKfake3"]
	r := syntax.NewResponse(tx.req, 401, "")
	r.EnsureToTag("rt1")
	r.Headers.Add("WWW-Authenticate", `Digest realm="example.com", nonce="n9", algorithm=MD5, qop="auth", stale=true`)
	cl.deliver(u, tx, r)
	if len(cl.invites) != 4 || code != 0 {
		t.Fatalf("invites %d code %d", len(cl.invites), code)
	}
	again := cl.invites[3].req
	c1, _ := first.CSeq()
	c2, _ := again.CSeq()
	if c2.Num != c1.Num+1 || c2.Method != "INVITE" {
		t.Fatalf("CSeq %d -> %v", c1.Num, c2)
	}
	if to, _ := again.To(); to.Tag() != "rt1" {
		t.Fatalf("To tag %q", to.Tag())
	}
	v, _ = again.Headers.Get("Authorization")
	if !strings.Contains(v, `nonce="n9"`) || !strings.Contains(v, "nc=00000001") || !strings.Contains(v, `uri="sip:bob@203.0.113.7:5060"`) {
		t.Fatalf("resent Authorization %q", v)
	}
	if len(again.Body) == 0 {
		t.Fatal("resent re-INVITE lost its body")
	}
	tx4 := cl.txs["z9hG4bKfake4"]
	cl.deliver(u, tx4, ok2xx(tx4, "sip:bob@203.0.113.7:5060"))
	if code != 200 || u.Stats.AuthRetry.Load() != 2 {
		t.Fatalf("code %d AuthRetry %d", code, u.Stats.AuthRetry.Load())
	}
	if a, _ := cl.acks[len(cl.acks)-1].req.CSeq(); a.Num != c2.Num {
		t.Fatalf("ACK CSeq %d want %d", a.Num, c2.Num)
	}
}

// req: UAC-017
// The same nonce refused again, and the retry cap, both end the re-INVITE with
// the 401 and no further resend; no provider means a plain 401 result.
func TestReinviteAuthRefusedAndCapped(t *testing.T) {
	u, cl, _, c := authedCall(t, "WWW-Authenticate", 401)
	var code int
	c.Reinvite(ReinviteOpts{}, func(cd int, _ *syntax.Message) { code = cd })
	tx := cl.txs["z9hG4bKfake3"]
	r := syntax.NewResponse(tx.req, 401, "")
	r.EnsureToTag("rt1")
	r.Headers.Add("WWW-Authenticate", wwwAuth) // nonce n1 again, not stale: refused
	cl.deliver(u, tx, r)
	if code != 401 || len(cl.invites) != 3 || u.Stats.AuthFailed.Load() != 1 {
		t.Fatalf("code %d invites %d AuthFailed %d", code, len(cl.invites), u.Stats.AuthFailed.Load())
	}
	// cap: every answer brings a new nonce; 2 resends, then the 401 is the result
	u2, cl2, _, c2 := authedCall(t, "WWW-Authenticate", 401)
	code = 0
	c2.Reinvite(ReinviteOpts{}, func(cd int, _ *syntax.Message) { code = cd })
	for n := 3; n <= 5; n++ {
		tx := cl2.txs["z9hG4bKfake"+itoa(n)]
		r := syntax.NewResponse(tx.req, 401, "")
		r.EnsureToTag("rt1")
		r.Headers.Add("WWW-Authenticate", `Digest realm="example.com", nonce="m`+itoa(n)+`", qop="auth"`)
		cl2.deliver(u2, tx, r)
	}
	if code != 401 || len(cl2.invites) != 5 {
		t.Fatalf("code %d invites %d (want 401 after 2 resends)", code, len(cl2.invites))
	}
	// no credential provider: the first 401 is the result
	u3, cl3, _, c3, _ := newUACCfg(t, UACConfig{})
	answered(t, u3, cl3)
	code = 0
	c3.Reinvite(ReinviteOpts{}, func(cd int, _ *syntax.Message) { code = cd })
	tx3 := cl3.txs["z9hG4bKfake2"]
	r3 := syntax.NewResponse(tx3.req, 401, "")
	r3.EnsureToTag("rt1")
	r3.Headers.Add("WWW-Authenticate", wwwAuth)
	cl3.deliver(u3, tx3, r3)
	if code != 401 || len(cl3.invites) != 2 {
		t.Fatalf("code %d invites %d", code, len(cl3.invites))
	}
}

// req: UAC-017, AUT-006
// A BYE is sent with the call's credentials; a 407 with a new nonce makes one
// resend (Proxy-Authorization, CSeq + 1) and the 200 ends the call.
func TestByeAuthRetry(t *testing.T) {
	u, cl, app, c := authedCall(t, "Proxy-Authenticate", 407)
	if v, _ := cl.invites[1].req.Headers.Get("Proxy-Authorization"); v == "" {
		t.Fatal("INVITE retry had no Proxy-Authorization")
	}
	if err := c.Hangup(); err != nil {
		t.Fatal(err)
	}
	if len(cl.byes) != 1 {
		t.Fatalf("byes %d", len(cl.byes))
	}
	b1 := cl.byes[0].req
	if v, ok := b1.Headers.Get("Proxy-Authorization"); !ok || !strings.Contains(v, "nc=00000002") {
		t.Fatalf("first BYE Proxy-Authorization %q", v)
	}
	tx := cl.txs["z9hG4bKfake3"]
	r := syntax.NewResponse(tx.req, 407, "")
	r.EnsureToTag("rt1")
	r.Headers.Add("Proxy-Authenticate", `Digest realm="example.com", nonce="n7", algorithm=MD5, qop="auth"`)
	cl.deliver(u, tx, r)
	if len(cl.byes) != 2 || len(app.ended) != 0 {
		t.Fatalf("byes %d ended %v", len(cl.byes), app.ended)
	}
	b2 := cl.byes[1].req
	c1, _ := b1.CSeq()
	c2, _ := b2.CSeq()
	v, _ := b2.Headers.Get("Proxy-Authorization")
	if c2.Num != c1.Num+1 || c2.Method != "BYE" || !strings.Contains(v, `nonce="n7"`) || !strings.Contains(v, "nc=00000001") {
		t.Fatalf("resent BYE CSeq %v Proxy-Authorization %q", c2, v)
	}
	tx2 := cl.txs["z9hG4bKfake4"]
	cl.deliver(u, tx2, syntax.NewResponse(tx2.req, 200, ""))
	if len(app.ended) != 1 || u.Stats.AuthRetry.Load() != 2 {
		t.Fatalf("ended %v AuthRetry %d", app.ended, u.Stats.AuthRetry.Load())
	}
}

// req: UAC-017
// A BYE whose credentials are refused is not repeated for ever: the call
// still ends (with the 401 as the final answer of the BYE).
func TestByeAuthRefusedStillEnds(t *testing.T) {
	u, cl, app, c := authedCall(t, "WWW-Authenticate", 401)
	c.Hangup()
	tx := cl.txs["z9hG4bKfake3"]
	r := syntax.NewResponse(tx.req, 401, "")
	r.EnsureToTag("rt1")
	r.Headers.Add("WWW-Authenticate", wwwAuth) // same nonce, not stale
	cl.deliver(u, tx, r)
	if len(cl.byes) != 1 || len(app.ended) != 1 || u.Stats.AuthFailed.Load() != 1 {
		t.Fatalf("byes %d ended %v AuthFailed %d", len(cl.byes), app.ended, u.Stats.AuthFailed.Load())
	}
}
