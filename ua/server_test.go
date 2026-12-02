package ua

import (
	"net/netip"
	"sipstack/auth"
	"strconv"
	"strings"
	"testing"
	"time"

	"sipstack/syntax"
	"sipstack/transaction"
)

type app struct {
	invites    []*Call
	cancelled  []*Call
	terminated []string
	onInvite   func(c *Call)
}

func (a *app) OnInvite(c *Call) {
	a.invites = append(a.invites, c)
	if a.onInvite != nil {
		a.onInvite(c)
	}
}
func (a *app) OnCancelled(c *Call)              { a.cancelled = append(a.cancelled, c) }
func (a *app) OnTerminated(_ *Dialog, r string) { a.terminated = append(a.terminated, r) }

func newServer(t *testing.T, a *app, cfg ServerConfig) (*env, *Server) {
	e := newEnv()
	u := newUAS(e, Config{})
	if cfg.Contact == "" {
		cfg.Contact = "sip:bot@198.51.100.5:5060"
	}
	return e, NewServer(cfg, u, a)
}

func last(tx *fakeTx) *syntax.Message {
	if len(tx.resp) == 0 {
		return nil
	}
	return tx.resp[len(tx.resp)-1]
}

func codes(tx *fakeTx) []int {
	var out []int
	for _, r := range tx.resp {
		out = append(out, r.StatusCode)
	}
	return out
}

func mk(t *testing.T, method, callID, fromTag, toTag, cseq, extra string) *syntax.Message {
	to := "<sip:bot@example.com>"
	if toTag != "" {
		to += ";tag=" + toTag
	}
	return parse(t, method+" sip:bot@198.51.100.5:5060 SIP/2.0\r\n"+
		"Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKx"+cseq+method+"\r\nMax-Forwards: 70\r\n"+
		"From: <sip:alice@example.com>;tag="+fromTag+"\r\nTo: "+to+"\r\nCall-ID: "+callID+"\r\n"+
		"CSeq: "+cseq+" "+method+"\r\n"+extra+"Content-Length: 0\r\n\r\n")
}

// answer an INVITE with Accept and ACK it; returns the dialog and the tag.
func established(t *testing.T, s *Server, a *app) (*Dialog, string) {
	a.onInvite = func(c *Call) { c.Accept("", nil) }
	tx := &fakeTx{req: invite(t, "")}
	s.OnRequest(tx, tx.req)
	d := a.invites[len(a.invites)-1].Dialog
	if d == nil {
		t.Fatal("no dialog")
	}
	s.OnStray(inboundOf(ackFor(t, last(tx), "7")))
	return d, d.ID.LocalTag
}

// req: UAS-001, UAS-002, UAS-003, UAS-005
func TestInviteFlowAndReject(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{})
	a.onInvite = func(c *Call) {
		if err := c.Ringing(); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Accept("", nil); err != nil {
			t.Fatal(err)
		}
	}
	tx := &fakeTx{req: invite(t, "")}
	s.OnRequest(tx, tx.req)
	if got := codes(tx); len(got) != 2 || got[0] != 180 || got[1] != 200 {
		t.Fatalf("codes %v", got)
	}
	t180, _ := tx.resp[0].To()
	t200, _ := tx.resp[1].To()
	if t180.Tag() == "" || t180.Tag() != t200.Tag() {
		t.Fatalf("180 tag %q, 200 tag %q", t180.Tag(), t200.Tag())
	}
	if ct, _ := tx.resp[1].Headers.Get("Contact"); ct != "<sip:bot@198.51.100.5:5060>" {
		t.Fatalf("Contact %q", ct)
	}
	// Reject
	a2 := &app{}
	_, s2 := newServer(t, a2, ServerConfig{})
	a2.onInvite = func(c *Call) {
		if c.Reject(200) == nil {
			t.Fatal("Reject accepted a 2xx")
		}
		if err := c.Reject(486); err != nil {
			t.Fatal(err)
		}
		if c.Reject(486) == nil {
			t.Fatal("second final accepted")
		}
	}
	tx2 := &fakeTx{req: invite(t, "")}
	s2.OnRequest(tx2, tx2.req)
	if got := codes(tx2); len(got) != 1 || got[0] != 486 {
		t.Fatalf("codes %v", got)
	}
}

// req: UAS-006, UAS-007
func TestCancel(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{})
	itx := &fakeTx{req: invite(t, "")}
	s.OnRequest(itx, itx.req) // app does not answer: INVITE still in progress
	ctx := &fakeTx{req: mk(t, "CANCEL", "call-1@192.0.2.10", "ftag", "", "7", "")}
	s.OnCancel(ctx, itx)
	if got := codes(ctx); len(got) != 1 || got[0] != 200 {
		t.Fatalf("CANCEL answered %v", got)
	}
	if got := codes(itx); len(got) != 1 || got[0] != 487 {
		t.Fatalf("INVITE answered %v", got)
	}
	if len(a.cancelled) != 1 {
		t.Fatal("app not told")
	}
	// after a final answer: 200 only
	a2 := &app{}
	_, s2 := newServer(t, a2, ServerConfig{})
	a2.onInvite = func(c *Call) { c.Accept("", nil) }
	itx2 := &fakeTx{req: invite(t, "")}
	s2.OnRequest(itx2, itx2.req)
	ctx2 := &fakeTx{req: mk(t, "CANCEL", "call-1@192.0.2.10", "ftag", "", "7", "")}
	s2.OnCancel(ctx2, itx2)
	if got := codes(ctx2); len(got) != 1 || got[0] != 200 {
		t.Fatalf("late CANCEL answered %v", got)
	}
	if got := codes(itx2); len(got) != 1 || got[0] != 200 || len(a2.cancelled) != 0 {
		t.Fatalf("late CANCEL changed the INVITE: %v", got)
	}
	// no such transaction: 481
	ctx3 := &fakeTx{req: mk(t, "CANCEL", "nobody", "ftag", "", "1", "")}
	s.OnCancel(ctx3, nil)
	if got := codes(ctx3); len(got) != 1 || got[0] != 481 {
		t.Fatalf("CANCEL without target %v", got)
	}
}

// req: UAS-008, UAS-009, DLG-009, DLG-013
func TestBye(t *testing.T) {
	a := &app{}
	e, s := newServer(t, a, ServerConfig{})
	_, tag := established(t, s, a)
	// unknown dialog: 481
	bad := &fakeTx{req: mk(t, "BYE", "call-1@192.0.2.10", "ftag", "other", "8", "")}
	s.OnRequest(bad, bad.req)
	if got := codes(bad); len(got) != 1 || got[0] != 481 {
		t.Fatalf("unknown dialog: %v", got)
	}
	// lower CSeq: 500, dialog stays
	low := &fakeTx{req: mk(t, "BYE", "call-1@192.0.2.10", "ftag", tag, "3", "")}
	s.OnRequest(low, low.req)
	if got := codes(low); len(got) != 1 || got[0] != 500 || s.UAS.Len() != 1 {
		t.Fatalf("low CSeq: %v len %d", got, s.UAS.Len())
	}
	// good BYE: 200, dialog gone, event
	ok := &fakeTx{req: mk(t, "BYE", "call-1@192.0.2.10", "ftag", tag, "8", "")}
	s.OnRequest(ok, ok.req)
	if got := codes(ok); len(got) != 1 || got[0] != 200 || s.UAS.Len() != 0 {
		t.Fatalf("BYE: %v len %d", got, s.UAS.Len())
	}
	if len(a.terminated) != 1 || a.terminated[0] != "bye" {
		t.Fatalf("events %v", a.terminated)
	}
	// repeated BYE: dialog is gone, so 481 (the transaction layer absorbs true retransmissions)
	again := &fakeTx{req: mk(t, "BYE", "call-1@192.0.2.10", "ftag", tag, "9", "")}
	s.OnRequest(again, again.req)
	if got := codes(again); got[0] != 481 {
		t.Fatalf("second BYE: %v", got)
	}
	if e.wheel.Active() != 0 {
		t.Fatal("timers left")
	}
}

// req: UAS-010, UAS-011
func TestOptionsAndRequire(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{Supported: []string{"timer"}})
	o := &fakeTx{req: mk(t, "OPTIONS", "o1", "ft", "", "1", "")}
	s.OnRequest(o, o.req)
	r := last(o)
	if r.StatusCode != 200 {
		t.Fatalf("OPTIONS %d", r.StatusCode)
	}
	if al, _ := r.Headers.Get("Allow"); !strings.Contains(al, "BYE") || !strings.Contains(al, "OPTIONS") {
		t.Fatalf("Allow %q", al)
	}
	if sp, _ := r.Headers.Get("Supported"); sp != "timer, 100rel" { // 100rel is added automatically
		t.Fatalf("Supported %q", sp)
	}
	q := &fakeTx{req: invite(t, "Require: 100rel, timer, foo\r\n")}
	s.OnRequest(q, q.req)
	r = last(q)
	if r.StatusCode != 420 {
		t.Fatalf("Require: %d", r.StatusCode)
	}
	if u, _ := r.Headers.Get("Unsupported"); u != "foo" {
		t.Fatalf("Unsupported %q", u)
	}
	if len(a.invites) != 0 {
		t.Fatal("app got an INVITE with an unsupported Require")
	}
}

// req: UAS-012
func TestUnknownMethods(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{Known: []string{"REGISTER"}})
	x := &fakeTx{req: mk(t, "FOO", "m1", "ft", "", "1", "")}
	s.OnRequest(x, x.req)
	if r := last(x); r.StatusCode != 501 {
		t.Fatalf("unknown method: %d", r.StatusCode)
	}
	k := &fakeTx{req: mk(t, "REGISTER", "m2", "ft", "", "1", "")}
	s.OnRequest(k, k.req)
	r := last(k)
	if r.StatusCode != 405 {
		t.Fatalf("known method: %d", r.StatusCode)
	}
	if al, _ := r.Headers.Get("Allow"); al == "" {
		t.Fatal("405 without Allow")
	}
	// in-dialog request of an unknown dialog: 481 whatever the method
	d := &fakeTx{req: mk(t, "INFO", "m3", "ft", "nope", "2", "")}
	s.OnRequest(d, d.req)
	if r := last(d); r.StatusCode != 481 {
		t.Fatalf("INFO in unknown dialog: %d", r.StatusCode)
	}
}

// req: UAS-015
func TestMergedRequest(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{})
	first := &fakeTx{req: invite(t, "")}
	s.OnRequest(first, first.req)
	second := invite(t, "")
	second.Headers.Set("Via", "SIP/2.0/UDP 203.0.113.9:5060;branch=z9hG4bKother")
	tx := &fakeTx{req: second}
	s.OnRequest(tx, second)
	if r := last(tx); r.StatusCode != 482 || len(a.invites) != 1 {
		t.Fatalf("merged: %v invites %d", codes(tx), len(a.invites))
	}
	// once the first call's transaction ends, the same triple is new again
	s.OnTerminated(first)
	if s.Live() != 0 {
		t.Fatalf("live %d", s.Live())
	}
}

// req: UAS-016, DLG-015
func TestStrayACKAndAckTimeout(t *testing.T) {
	a := &app{}
	e, s := newServer(t, a, ServerConfig{})
	d, _ := established(t, s, a)
	if d.State != Confirmed {
		t.Fatalf("state %v after stray ACK", d.State)
	}
	// second call: never ACKed
	a.onInvite = func(c *Call) { c.Accept("", nil) }
	inv := invite(t, "")
	inv.Headers.Set("Call-ID", "call-2@192.0.2.10")
	tx := &fakeTx{req: inv}
	s.OnRequest(tx, inv)
	e.run(33 * time.Second)
	if len(e.byes) != 1 {
		t.Fatalf("BYE %d", len(e.byes))
	}
	if len(a.terminated) != 1 || a.terminated[0] != "ack timeout" {
		t.Fatalf("events %v", a.terminated)
	}
}

// Hangup sends a BYE and removes the dialog.
func TestHangup(t *testing.T) {
	a := &app{}
	e, s := newServer(t, a, ServerConfig{})
	d, _ := established(t, s, a)
	if err := s.Hangup(d); err != nil {
		t.Fatal(err)
	}
	if len(e.byes) != 1 || s.UAS.Len() != 0 {
		t.Fatalf("byes %d len %d", len(e.byes), s.UAS.Len())
	}
}

var _ transaction.TU = (*Server)(nil)
var _ transaction.CancelHandler = (*Server)(nil)

// req: LIM-005
func TestRecordRouteLimit(t *testing.T) {
	rr := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString("Record-Route: <sip:p" + strconv.Itoa(i) + ".example.com;lr>\r\n")
		}
		return b.String()
	}
	a := &app{}
	_, s := newServer(t, a, ServerConfig{MaxRecordRoute: 5})
	a.onInvite = func(c *Call) { _, _ = c.Accept("", nil) }
	ok := &fakeTx{req: invite(t, rr(5))} // at the limit: accepted
	s.OnRequest(ok, ok.req)
	if last(ok).StatusCode != 200 {
		t.Fatalf("at limit: %v", codes(ok))
	}
	over := &fakeTx{req: parse(t, strings.Replace(inviteTxt, "%s", rr(6), 1))}
	over.req.Headers.Set("Call-ID", "call-2@192.0.2.10")
	s.OnRequest(over, over.req)
	if last(over).StatusCode != 513 || len(a.invites) != 1 || s.Stats.RouteLimit.Load() != 1 {
		t.Fatalf("over limit: %v invites %d", codes(over), len(a.invites))
	}
}

// req: AUT-010
func TestServerAuthInvite(t *testing.T) {
	v := &auth.Verifier{Realm: "example.com", Creds: auth.Static{User: "alice", Secret: "pw"}, Secret: []byte("0123456789abcdef0123")}
	a := &app{}
	_, s := newServer(t, a, ServerConfig{Auth: v})
	a.onInvite = func(c *Call) { _, _ = c.Accept("", nil) }
	tx := &fakeTx{req: invite(t, "")}
	s.OnRequest(tx, tx.req)
	if last(tx).StatusCode != 401 || len(a.invites) != 0 {
		t.Fatalf("no credentials: %v", codes(tx))
	}
	ch, _ := last(tx).Headers.Get("WWW-Authenticate")
	c, err := auth.ParseChallenge(ch)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := auth.NewSession("alice", "pw", c).Authorization("INVITE", "sip:bot@example.com")
	tx2 := &fakeTx{req: invite(t, "Authorization: "+h+"\r\n")}
	s.OnRequest(tx2, tx2.req)
	if last(tx2).StatusCode != 200 || len(a.invites) != 1 {
		t.Fatalf("with credentials: %v", codes(tx2))
	}
}

// req: DLG-006
// RFC 3261 §12.1.1: 1xx (not 100) and 2xx to a dialog-creating INVITE carry the
// request's Record-Route headers in order; final errors do not (RFC review F1).
func TestUASCopiesRecordRoute(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{})
	a.onInvite = func(c *Call) { c.Ringing(); c.Accept("", nil) }
	tx := &fakeTx{req: invite(t, "Record-Route: <sip:p1.example.com;lr>\r\nRecord-Route: <sip:p2.example.com;lr>\r\n")}
	s.OnRequest(tx, tx.req)
	for _, r := range tx.resp {
		if r.StatusCode == 100 {
			continue
		}
		rr := r.Headers.Values("Record-Route")
		if len(rr) != 2 || rr[0] != "<sip:p1.example.com;lr>" || rr[1] != "<sip:p2.example.com;lr>" {
			t.Fatalf("%d Record-Route %v", r.StatusCode, rr)
		}
	}
	a2 := &app{}
	_, s2 := newServer(t, a2, ServerConfig{})
	a2.onInvite = func(c *Call) { c.Reject(486) }
	tx2 := &fakeTx{req: invite(t, "Record-Route: <sip:p1.example.com;lr>\r\n")}
	s2.OnRequest(tx2, tx2.req)
	if len(last(tx2).Headers.Values("Record-Route")) != 0 {
		t.Fatal("486 carries Record-Route")
	}
}

// req: PRK-001
// A caller that requires 100rel gets its 180 as a reliable response (RFC review F5).
func TestRingingIsReliableWhenRequired(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{})
	a.onInvite = func(c *Call) { c.Ringing() }
	tx := &fakeTx{req: invite(t, "Require: 100rel\r\n")}
	s.OnRequest(tx, tx.req)
	r := last(tx)
	if r.StatusCode != 180 {
		t.Fatalf("codes %v", codes(tx))
	}
	if req, _ := r.Headers.Get("Require"); req != "100rel" {
		t.Fatalf("Require %q", req)
	}
	if rs, _ := r.Headers.Get("RSeq"); rs == "" {
		t.Fatal("no RSeq")
	}
}

// req: DLG-006
// Decision 3 (2026-11-19): in-dialog requests go where RFC 3261 §8.1.2 says, the
// first Route or else the remote target, not the address the INVITE came from.
func TestInDialogRequestFollowsRouteAndContact(t *testing.T) {
	a := &app{}
	e, s := newServer(t, a, ServerConfig{})
	a.onInvite = func(c *Call) { c.Accept("", nil) }
	tx := &fakeTx{req: invite(t, "Record-Route: <sip:203.0.113.9:5070;lr>\r\n")}
	s.OnRequest(tx, tx.req)
	d := a.invites[0].Dialog
	if got := d.NextHop().String(); got != "203.0.113.9:5070" {
		t.Fatalf("next hop %s", got)
	}
	if err := s.Hangup(d); err != nil {
		t.Fatal(err)
	}
	if len(e.byeTo) != 1 || e.byeTo[0].String() != "203.0.113.9:5070" {
		t.Fatalf("BYE sent to %v", e.byeTo)
	}
	// without a route set: the Contact of the INVITE (192.0.2.10:5060 in this fixture)
	a2 := &app{}
	e2, s2 := newServer(t, a2, ServerConfig{})
	a2.onInvite = func(c *Call) { c.Accept("", nil) }
	tx2 := &fakeTx{req: invite(t, "")}
	s2.OnRequest(tx2, tx2.req)
	d2 := a2.invites[0].Dialog
	d2.RemoteTarget.Host, d2.RemoteTarget.Port = "198.51.100.77", 5099
	_ = s2.Hangup(d2)
	if len(e2.byeTo) != 1 || e2.byeTo[0].String() != "198.51.100.77:5099" {
		t.Fatalf("BYE sent to %v", e2.byeTo)
	}
}

// req: UAS-001
// IP trunk (decision 1, 2026-11-19): with TrustedPeers set, an INVITE from outside
// the list gets 403 and never reaches the application.
func TestTrustedPeers(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{TrustedPeers: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}})
	tx := &fakeTx{req: invite(t, "")} // the fixture peer is 192.0.2.10
	s.OnRequest(tx, tx.req)
	if last(tx).StatusCode != 403 || len(a.invites) != 0 || s.Stats.NotTrusted.Load() != 1 {
		t.Fatalf("%v invites %d", codes(tx), len(a.invites))
	}
	a2 := &app{onInvite: func(c *Call) { c.Reject(486) }}
	_, s2 := newServer(t, a2, ServerConfig{TrustedPeers: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
	tx2 := &fakeTx{req: invite(t, "")}
	s2.OnRequest(tx2, tx2.req)
	if last(tx2).StatusCode != 486 || len(a2.invites) != 1 {
		t.Fatalf("%v", codes(tx2))
	}
}

// req: DLG-009
// The boundary: a CSeq below the stored one is refused, an equal one passes (RFC
// 3261 §12.2.2 only refuses lower numbers) and a higher one is stored.
func TestRemoteCSeqBoundary(t *testing.T) {
	d := &Dialog{remoteCSeq: 10}
	for _, c := range []struct {
		n    uint32
		want bool
	}{{9, false}, {10, true}, {11, true}, {10, false}} {
		if got := d.acceptCSeq(c.n); got != c.want {
			t.Fatalf("acceptCSeq(%d) = %v, want %v", c.n, got, c.want)
		}
	}
}

// req: UAS-012
// The 501 for an unknown method lists the methods we handle in Allow.
func TestNotImplementedHasAllow(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{})
	x := &fakeTx{req: mk(t, "FOO", "m1", "ft", "", "1", "")}
	s.OnRequest(x, x.req)
	al, _ := last(x).Headers.Get("Allow")
	if last(x).StatusCode != 501 || !strings.Contains(al, "INVITE") || !strings.Contains(al, "BYE") {
		t.Fatalf("%d Allow %q", last(x).StatusCode, al)
	}
}

// req: UAC-011, AUT-009
// The defaults of the retry caps are what the decisions say (D-10).
func TestUACRetryDefaults(t *testing.T) {
	u := NewUAC(UACConfig{Contact: "sip:x@192.0.2.1"}, nil)
	if u.cfg.AuthMaxRetries != 2 || u.cfg.ReinviteMaxRetries != 3 {
		t.Fatalf("auth %d reinvite %d", u.cfg.AuthMaxRetries, u.cfg.ReinviteMaxRetries)
	}
}

// Quality review P0-2: every server counter reaches the metrics.
func TestServerCollectAllCounters(t *testing.T) {
	_, s := newServer(t, &app{}, ServerConfig{})
	s.Stats.NotTrusted.Add(3)
	got := map[string]float64{}
	n := 0
	s.Collect(func(name, kind, help string, v float64, labels ...string) {
		n++
		got[labels[3]] = v
	})
	if got["not_trusted"] != 3 || got["auth_rejected"] != 0 || n < 26 {
		t.Fatalf("%d series, not_trusted %v", n, got["not_trusted"])
	}
	if _, ok := got["sess422"]; !ok {
		t.Fatalf("names %v", got)
	}
}

// req: UAS-020
func TestRequireOnEveryMethod(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{})
	d, tag := established(t, s, a)
	_ = d
	for _, m := range []string{"BYE", "UPDATE", "PRACK", "OPTIONS"} {
		x := &fakeTx{req: mk(t, m, "c1", "ft", tag, "9", "Require: foo\r\n")}
		s.OnRequest(x, x.req)
		r := last(x)
		if r.StatusCode != 420 {
			t.Fatalf("%s with Require foo: %d", m, r.StatusCode)
		}
		if u, _ := r.Headers.Get("Unsupported"); u != "foo" {
			t.Fatalf("%s Unsupported %q", m, u)
		}
	}
	if d.State == Terminated {
		t.Fatal("BYE with an unsupported Require ended the dialog")
	}
	// outside a dialog as well
	x := &fakeTx{req: mk(t, "OPTIONS", "o9", "ft", "", "1", "Require: foo\r\n")}
	s.OnRequest(x, x.req)
	if r := last(x); r.StatusCode != 420 {
		t.Fatalf("OPTIONS out of dialog: %d", r.StatusCode)
	}
	// unknown methods are 501 before any Require check (RFC 3261 §8.2.1)
	y := &fakeTx{req: mk(t, "FOO", "o10", "ft", "", "1", "Require: foo\r\n")}
	s.OnRequest(y, y.req)
	if r := last(y); r.StatusCode != 501 {
		t.Fatalf("unknown method with Require: %d", r.StatusCode)
	}
}

// req: UAS-021
func TestOptionsAccept(t *testing.T) {
	_, s := newServer(t, &app{}, ServerConfig{})
	o := &fakeTx{req: mk(t, "OPTIONS", "o1", "ft", "", "1", "")}
	s.OnRequest(o, o.req)
	r := last(o)
	for h, want := range map[string]string{"Accept": "application/sdp", "Accept-Encoding": "identity", "Accept-Language": "en"} {
		if v, _ := r.Headers.Get(h); v != want {
			t.Errorf("%s = %q, want %q", h, v, want)
		}
	}
}
