package ua

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"sipstack/auth"
	"sipstack/syntax"
)

// newUACCfg is newUAC with a config and an environment that has a scheduler.
func newUACCfg(t *testing.T, cfg UACConfig) (*UAC, *fakeClient, *uacApp, *OutCall, *env) {
	t.Helper()
	e := newEnv()
	cl := &fakeClient{}
	cfg.Contact = "sip:bot@198.51.100.5:5060"
	u := NewUAC(cfg, e.wheel)
	d := NewDialer(fullClient{cl, poster{}}, []*UAC{u})
	app := &uacApp{}
	c, err := d.Invite(InviteOpts{Target: "sip:bob@example.com", From: "sip:alice@example.com", To: "sip:bob@example.com", NextHop: nextHop}, app)
	if err != nil {
		t.Fatal(err)
	}
	return u, cl, app, c, e
}

func challenge(cl *fakeClient, n int, code int, hdr, val string) (*fakeCTx, *syntax.Message) {
	tx := cl.txs["z9hG4bKfake"+itoa(n)]
	r := syntax.NewResponse(tx.req, code, "")
	r.EnsureToTag("srv")
	r.Headers.Add(hdr, val)
	return tx, r
}

func itoa(n int) string { return strconv.Itoa(n) }

const wwwAuth = `Digest realm="example.com", nonce="n1", algorithm=MD5, qop="auth"`

// req: UAC-009, AUT-006
func TestAuthRetry(t *testing.T) {
	u, cl, app, _, _ := newUACCfg(t, UACConfig{Credentials: auth.Static{User: "alice", Secret: "pw"}})
	first := cl.invites[0].req
	tx, r := challenge(cl, 1, 401, "WWW-Authenticate", wwwAuth)
	cl.deliver(u, tx, r)
	if len(cl.invites) != 2 || len(app.failed) != 0 {
		t.Fatalf("invites %d failed %v", len(cl.invites), app.failed)
	}
	second := cl.invites[1].req
	id1, _ := first.CallID()
	id2, _ := second.CallID()
	cs1, _ := first.CSeq()
	cs2, _ := second.CSeq()
	f1, _ := first.From()
	f2, _ := second.From()
	if id1 != id2 || cs2.Num != cs1.Num+1 || cs2.Method != "INVITE" || f1.Tag() != f2.Tag() {
		t.Fatalf("call-id %q/%q cseq %d->%d tags %q/%q", id1, id2, cs1.Num, cs2.Num, f1.Tag(), f2.Tag())
	}
	if _, has := first.Headers.Get("Authorization"); has {
		t.Fatal("first INVITE had Authorization")
	}
	v, ok := second.Headers.Get("Authorization")
	if !ok || !strings.Contains(v, `username="alice"`) || !strings.Contains(v, `realm="example.com"`) || !strings.Contains(v, "nc=00000001") ||
		!strings.Contains(v, `uri="sip:bob@example.com"`) {
		t.Fatalf("Authorization %q", v)
	}
	if cl.invites[1].dst != nextHop {
		t.Fatalf("dst %v", cl.invites[1].dst)
	}
	// the answer to the second INVITE completes the call and its dialog uses the new CSeq for the ACK
	tx2 := cl.txs["z9hG4bKfake2"]
	ok200 := syntax.NewResponse(tx2.req, 200, "")
	ok200.EnsureToTag("rt1")
	ok200.Headers.Add("Contact", "<sip:bob@203.0.113.7:5060>")
	cl.deliver(u, tx2, ok200)
	if len(app.answered) != 1 || len(cl.acks) != 1 {
		t.Fatalf("answered %d acks %d", len(app.answered), len(cl.acks))
	}
	if cs, _ := cl.acks[0].req.CSeq(); cs.Num != 2 || cs.Method != "ACK" {
		t.Fatalf("ACK CSeq %v", cs)
	}
}

// req: UAC-009 (407 and Proxy-Authorization)
func TestProxyAuthRetry(t *testing.T) {
	u, cl, _, _, _ := newUACCfg(t, UACConfig{Credentials: auth.Static{User: "alice", Secret: "pw"}})
	tx, r := challenge(cl, 1, 407, "Proxy-Authenticate", wwwAuth)
	cl.deliver(u, tx, r)
	if len(cl.invites) != 2 {
		t.Fatalf("invites %d", len(cl.invites))
	}
	if _, ok := cl.invites[1].req.Headers.Get("Proxy-Authorization"); !ok {
		t.Fatal("no Proxy-Authorization")
	}
	if _, ok := cl.invites[1].req.Headers.Get("Authorization"); ok {
		t.Fatal("Authorization on a 407 answer")
	}
	// the registrar then challenges too: both headers present, Proxy nc goes up
	tx2, r2 := challenge(cl, 2, 401, "WWW-Authenticate", `Digest realm="reg.example.com", nonce="n9", qop="auth"`)
	cl.deliver(u, tx2, r2)
	if len(cl.invites) != 3 {
		t.Fatalf("invites %d", len(cl.invites))
	}
	third := cl.invites[2].req
	pa, _ := third.Headers.Get("Proxy-Authorization")
	az, _ := third.Headers.Get("Authorization")
	if !strings.Contains(pa, "nc=00000002") || !strings.Contains(az, `realm="reg.example.com"`) {
		t.Fatalf("PA %q AZ %q", pa, az)
	}
}

// req: AUT-007
func TestStaleNonceRetries(t *testing.T) {
	u, cl, app, _, _ := newUACCfg(t, UACConfig{Credentials: auth.Static{User: "alice", Secret: "pw"}})
	tx, r := challenge(cl, 1, 401, "WWW-Authenticate", wwwAuth)
	cl.deliver(u, tx, r)
	tx2, r2 := challenge(cl, 2, 401, "WWW-Authenticate", `Digest realm="example.com", nonce="n2", qop="auth", stale=true`)
	cl.deliver(u, tx2, r2)
	if len(cl.invites) != 3 || len(app.failed) != 0 {
		t.Fatalf("invites %d failed %v", len(cl.invites), app.failed)
	}
	v, _ := cl.invites[2].req.Headers.Get("Authorization")
	if !strings.Contains(v, `nonce="n2"`) || !strings.Contains(v, "nc=00000001") {
		t.Fatalf("Authorization %q", v)
	}
}

// req: UAC-009, AUT-022
func TestRejectedCredentialsStop(t *testing.T) {
	u, cl, app, _, _ := newUACCfg(t, UACConfig{Credentials: auth.Static{User: "alice", Secret: "bad"}})
	tx, r := challenge(cl, 1, 401, "WWW-Authenticate", wwwAuth)
	cl.deliver(u, tx, r)
	tx2, r2 := challenge(cl, 2, 401, "WWW-Authenticate", `Digest realm="example.com", nonce="n2", qop="auth"`)
	cl.deliver(u, tx2, r2)
	if len(cl.invites) != 2 || len(app.failed) != 1 || app.failed[0] != 401 || !strings.Contains(app.reasons[0], "rejected") {
		t.Fatalf("invites %d failed %v %v", len(cl.invites), app.failed, app.reasons)
	}
	if u.Stats.AuthFailed.Load() != 1 {
		t.Fatalf("AuthFailed %d", u.Stats.AuthFailed.Load())
	}
}

// req: AUT-008
func TestNoCredentialsNoResend(t *testing.T) {
	u, cl, app, _, _ := newUACCfg(t, UACConfig{Credentials: auth.Static{User: "someone-else", Secret: "x"}})
	tx, r := challenge(cl, 1, 401, "WWW-Authenticate", wwwAuth)
	cl.deliver(u, tx, r)
	if len(cl.invites) != 1 || len(app.failed) != 1 || app.failed[0] != 401 || !strings.Contains(app.reasons[0], "no credentials") {
		t.Fatalf("invites %d failed %v %v", len(cl.invites), app.failed, app.reasons)
	}
	// no provider at all: plain failure, still no resend
	u2, cl2, app2, _, _ := newUACCfg(t, UACConfig{})
	tx, r = challenge(cl2, 1, 401, "WWW-Authenticate", wwwAuth)
	cl2.deliver(u2, tx, r)
	if len(cl2.invites) != 1 || len(app2.failed) != 1 {
		t.Fatalf("invites %d failed %v", len(cl2.invites), app2.failed)
	}
}

// req: AUT-009
func TestAuthRetryLimit(t *testing.T) {
	u, cl, app, _, _ := newUACCfg(t, UACConfig{Credentials: auth.Static{User: "alice", Secret: "pw"}, AuthMaxRetries: 2})
	// stale=true challenges would loop for ever without the cap
	for n := 1; n <= 5; n++ {
		if len(app.failed) > 0 {
			break
		}
		tx, r := challenge(cl, n, 401, "WWW-Authenticate", `Digest realm="example.com", nonce="x`+itoa(n)+`", qop="auth", stale=true`)
		cl.deliver(u, tx, r)
	}
	if len(cl.invites) != 3 || len(app.failed) != 1 || !strings.Contains(app.reasons[0], "too many") {
		t.Fatalf("invites %d failed %v %v", len(cl.invites), app.failed, app.reasons)
	}
}

// req: AUT-001, AUT-021
func TestStrongestChallengePicked(t *testing.T) {
	u, cl, _, _, _ := newUACCfg(t, UACConfig{Credentials: auth.Static{User: "alice", Secret: "pw"}})
	tx := cl.txs["z9hG4bKfake1"]
	r := syntax.NewResponse(tx.req, 401, "")
	r.Headers.Add("WWW-Authenticate", `Digest realm="example.com", nonce="a", algorithm=MD5`)
	r.Headers.Add("WWW-Authenticate", `Digest realm="example.com", nonce="b", algorithm=SHA-256`)
	r.Headers.Add("WWW-Authenticate", `Digest realm="example.com", nonce="c", algorithm=UNKNOWN`)
	cl.deliver(u, tx, r)
	v, _ := cl.invites[1].req.Headers.Get("Authorization")
	if !strings.Contains(v, "algorithm=SHA-256") || !strings.Contains(v, `nonce="b"`) {
		t.Fatalf("Authorization %q", v)
	}
}

func answered(t *testing.T, u *UAC, cl *fakeClient) {
	t.Helper()
	cl.deliver(u, inviteTx(cl), resp(cl, 200, "rt1"))
}

func reinviteTxN(cl *fakeClient, n int) *fakeCTx { return cl.txs["z9hG4bKfake"+itoa(n)] }

func ok2xx(tx *fakeCTx, contact string) *syntax.Message {
	r := syntax.NewResponse(tx.req, 200, "")
	r.Headers.Add("Contact", "<"+contact+">")
	return r
}

// req: UAC-010, UAC-013, UAC-016
func TestReinvite(t *testing.T) {
	u, cl, _, c, _ := newUACCfg(t, UACConfig{})
	answered(t, u, cl)
	var code int
	var got *syntax.Message
	if err := c.Reinvite(ReinviteOpts{ContentType: "application/sdp", Body: []byte("v=0\r\n")}, func(cd int, r *syntax.Message) { code, got = cd, r }); err != nil {
		t.Fatal(err)
	}
	if len(cl.invites) != 2 {
		t.Fatalf("invites %d", len(cl.invites))
	}
	re := cl.invites[1].req
	cs, _ := re.CSeq()
	if re.Method != "INVITE" || cs.Num != 2 || cs.Method != "INVITE" {
		t.Fatalf("%s CSeq %v", re.Method, cs)
	}
	if to, _ := re.To(); to.Tag() != "rt1" {
		t.Fatalf("To tag %q", to.Tag())
	}
	if _, ok := re.Headers.Get("Contact"); !ok || len(re.Body) == 0 {
		t.Fatal("no Contact or body")
	}
	tx := reinviteTxN(cl, 2)
	cl.deliver(u, tx, ok2xx(tx, "sip:bob@203.0.113.9:5060"))
	if code != 200 || got == nil {
		t.Fatalf("result %d", code)
	}
	if len(cl.acks) != 2 { // the call's ACK and the re-INVITE's
		t.Fatalf("acks %d", len(cl.acks))
	}
	last := cl.acks[1].req
	if acs, _ := last.CSeq(); acs.Num != 2 || acs.Method != "ACK" {
		t.Fatalf("ACK CSeq %v", acs)
	}
	if last.RequestURI.String() != "sip:bob@203.0.113.9:5060" {
		t.Fatalf("ACK to %s (target must be refreshed)", last.RequestURI)
	}
	// a repeated 2xx is ACKed again and does not report twice
	code = 0
	cl.deliver(u, tx, ok2xx(tx, "sip:bob@203.0.113.9:5060"))
	if len(cl.acks) != 3 || code != 0 {
		t.Fatalf("acks %d code %d", len(cl.acks), code)
	}
	// a later BYE continues the CSeq count
	if err := c.Hangup(); err != nil {
		t.Fatal(err)
	}
	if bcs, _ := cl.byes[0].req.CSeq(); bcs.Num != 3 {
		t.Fatalf("BYE CSeq %d", bcs.Num)
	}
}

// req: UAC-010, UAC-014
func TestReinviteNotPossible(t *testing.T) {
	u, cl, _, c, _ := newUACCfg(t, UACConfig{})
	var codes []int
	fn := func(cd int, _ *syntax.Message) { codes = append(codes, cd) }
	_ = c.Reinvite(ReinviteOpts{}, fn) // not answered yet
	answered(t, u, cl)
	_ = c.Reinvite(ReinviteOpts{}, fn)
	_ = c.Reinvite(ReinviteOpts{}, fn) // second one while the first is outstanding
	if len(codes) != 2 || codes[0] != 0 || codes[1] != 0 || len(cl.invites) != 2 {
		t.Fatalf("codes %v invites %d", codes, len(cl.invites))
	}
}

// req: UAC-011
func TestGlareDelayRanges(t *testing.T) {
	for _, f := range []float64{0, 0.25, 0.5, 0.999999} {
		o := GlareDelay(true, f)
		n := GlareDelay(false, f)
		if o < 2100*time.Millisecond || o > 4*time.Second {
			t.Errorf("owner %v at %v", o, f)
		}
		if n < 0 || n > 2*time.Second {
			t.Errorf("other %v at %v", n, f)
		}
	}
}

// req: UAC-011
func TestReinviteGlareRetriesAfterDelay(t *testing.T) {
	rnd := 0.5 // owner delay: 2.1 + 0.5*1.9 = 3.05 s
	u, cl, _, c, e := newUACCfg(t, UACConfig{Rand: func() float64 { return rnd }})
	answered(t, u, cl)
	var code = -1
	_ = c.Reinvite(ReinviteOpts{}, func(cd int, _ *syntax.Message) { code = cd })
	tx := reinviteTxN(cl, 2)
	cl.deliver(u, tx, syntax.NewResponse(tx.req, 491, ""))
	if len(cl.invites) != 2 || code != -1 {
		t.Fatalf("resent too early: invites %d code %d", len(cl.invites), code)
	}
	e.run(3 * time.Second)
	if len(cl.invites) != 2 {
		t.Fatalf("resent before the delay: %d", len(cl.invites))
	}
	e.run(200 * time.Millisecond) // 3.2 s in total
	if len(cl.invites) != 3 {
		t.Fatalf("not resent after 3.05 s: %d", len(cl.invites))
	}
	if cs, _ := cl.invites[2].req.CSeq(); cs.Num != 3 {
		t.Fatalf("resent CSeq %d", cs.Num)
	}
	tx3 := reinviteTxN(cl, 3)
	cl.deliver(u, tx3, ok2xx(tx3, "sip:bob@203.0.113.7:5060"))
	if code != 200 || u.Stats.Glare.Load() != 1 {
		t.Fatalf("code %d glare %d", code, u.Stats.Glare.Load())
	}
}

// req: UAC-011, UAC-015
func TestReinviteGlareGivesUp(t *testing.T) {
	u, cl, _, c, e := newUACCfg(t, UACConfig{Rand: func() float64 { return 0 }, ReinviteMaxRetries: 2})
	answered(t, u, cl)
	code := -1
	_ = c.Reinvite(ReinviteOpts{}, func(cd int, _ *syntax.Message) { code = cd })
	for n := 2; n <= 4; n++ {
		tx := reinviteTxN(cl, n)
		cl.deliver(u, tx, syntax.NewResponse(tx.req, 491, ""))
		e.run(2200 * time.Millisecond)
	}
	if code != 491 || len(cl.invites) != 4 { // INVITE + re-INVITE + 2 resends
		t.Fatalf("code %d invites %d", code, len(cl.invites))
	}
}

// req: UAC-011, UAC-015
func TestReinviteGlareStopsWhenCallEnds(t *testing.T) {
	u, cl, _, c, e := newUACCfg(t, UACConfig{Rand: func() float64 { return 0 }})
	answered(t, u, cl)
	code := -1
	_ = c.Reinvite(ReinviteOpts{}, func(cd int, _ *syntax.Message) { code = cd })
	tx := reinviteTxN(cl, 2)
	cl.deliver(u, tx, syntax.NewResponse(tx.req, 491, ""))
	u.remoteBye(c.dlg)
	e.run(5 * time.Second)
	if len(cl.invites) != 2 || code != 0 {
		t.Fatalf("invites %d code %d", len(cl.invites), code)
	}
}

// req: UAC-010 (failure and timeout reach the caller)
func TestReinviteRejectedAndTimeout(t *testing.T) {
	u, cl, _, c, _ := newUACCfg(t, UACConfig{})
	answered(t, u, cl)
	code := -1
	_ = c.Reinvite(ReinviteOpts{}, func(cd int, _ *syntax.Message) { code = cd })
	tx := reinviteTxN(cl, 2)
	cl.deliver(u, tx, syntax.NewResponse(tx.req, 488, ""))
	if code != 488 {
		t.Fatalf("code %d", code)
	}
	code = -1
	_ = c.Reinvite(ReinviteOpts{}, func(cd int, _ *syntax.Message) { code = cd })
	cl.tus[branchOf(reinviteTxN(cl, 3).req)].OnTimeout(reinviteTxN(cl, 3))
	if code != 0 {
		t.Fatalf("timeout code %d", code)
	}
	if c.dlg.reinv != nil {
		t.Fatal("re-INVITE state left behind")
	}
}

// req: UAS-014, UAS-017
func TestIncomingReinviteDuringOwnGets491(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{})
	u, cl, _, c, e := newUACCfg(t, UACConfig{Rand: func() float64 { return 0 }})
	s.SetUAC(u)
	answered(t, u, cl)
	f, _ := cl.invites[0].req.From()
	incoming := func(cseq string) *fakeTx {
		tx := &fakeTx{req: mk(t, "INVITE", c.CallID, "rt1", f.Tag(), cseq, "Contact: <sip:bob@203.0.113.7:5060>\r\n")}
		s.OnRequest(tx, tx.req)
		return tx
	}
	// nothing of ours outstanding: not 491 (re-INVITE handling itself is M3)
	if got := codes(incoming("5")); len(got) != 1 || got[0] == 491 {
		t.Fatalf("idle: %v", got)
	}
	// our re-INVITE outstanding: 491
	_ = c.Reinvite(ReinviteOpts{}, func(int, *syntax.Message) {})
	if got := codes(incoming("6")); len(got) != 1 || got[0] != 491 {
		t.Fatalf("outstanding: %v", got)
	}
	// we got 491 ourselves and wait for the glare timer: not in progress, so not 491
	tx := reinviteTxN(cl, 2)
	cl.deliver(u, tx, syntax.NewResponse(tx.req, 491, ""))
	if got := codes(incoming("7")); len(got) != 1 || got[0] == 491 {
		t.Fatalf("waiting: %v", got)
	}
	e.run(100 * time.Millisecond)
	_ = e
}

// req: UAC-011 (the side that did not make the Call-ID waits 0 to 2 s)
func TestNonOwnerGlareDelay(t *testing.T) {
	u, cl, _, c, e := newUACCfg(t, UACConfig{Rand: func() float64 { return 0.99 }})
	answered(t, u, cl)
	c.dlg.uac = false // pretend the remote side made the Call-ID
	_ = c.Reinvite(ReinviteOpts{}, func(int, *syntax.Message) {})
	tx := reinviteTxN(cl, 2)
	cl.deliver(u, tx, syntax.NewResponse(tx.req, 491, ""))
	e.run(2100 * time.Millisecond) // the owner would still be waiting
	if len(cl.invites) != 3 {
		t.Fatalf("invites %d", len(cl.invites))
	}
}
