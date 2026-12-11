package ua

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"sipstack/auth"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

type regClient struct{ sent []*syntax.Message }

func (c *regClient) Send(req *syntax.Message, dst netip.AddrPort, tu transaction.TU) error {
	_, err := c.SendRef(req, dst, tu)
	return err
}
func (c *regClient) SendRef(req *syntax.Message, _ netip.AddrPort, _ transaction.TU) (transaction.Ref, error) {
	c.sent = append(c.sent, req.Clone())
	return transaction.Ref{Branch: regBranch(len(c.sent) - 1)}, nil
}

func regBranch(i int) string { return "z9hG4bKreg" + strconv.Itoa(i) }

// regTx is the client transaction of the i-th REGISTER sent.
type regTx struct {
	i   int
	req *syntax.Message
}

func (x regTx) Key() transaction.Key {
	return transaction.Key{Branch: regBranch(x.i), Method: "REGISTER"}
}
func (x regTx) State() transaction.State                                       { return 0 }
func (x regTx) Request() *syntax.Message                                       { return x.req }
func (c *regClient) tx(i int) regTx                                            { return regTx{i, c.sent[i]} }
func (c *regClient) lastTx() regTx                                             { return c.tx(len(c.sent) - 1) }
func (c *regClient) Cancel(transaction.Ref, transaction.TU, func(error)) error { return nil }
func (c *regClient) SendACK(*syntax.Message, netip.AddrPort) error             { return nil }
func (c *regClient) last() *syntax.Message                                     { return c.sent[len(c.sent)-1] }

type regRig struct {
	e     *env
	cl    *regClient
	r     *Registration
	pings []func(bool)
}

func newRegRig(t *testing.T, mod func(*RegConfig)) *regRig {
	g := &regRig{e: newEnv(), cl: &regClient{}}
	cfg := RegConfig{Name: "pbx", Registrar: "sip:pbx.example.com", AOR: "sip:1000@pbx.example.com", Contact: "sip:1000@192.0.2.10:5060",
		NextHop: transport.Addr{Remote: netip.MustParseAddrPort("192.0.2.1:5060")}, Expires: 600 * time.Second,
		Rand: func() float64 { return 0 }, Credentials: auth.Static{User: "1000", Secret: "pw"}}
	cfg.Ping = func(_ transport.Addr, _ time.Duration, fn func(bool)) error {
		g.pings = append(g.pings, fn)
		return nil
	}
	if mod != nil {
		mod(&cfg)
	}
	g.r = NewRegistration(cfg, g.cl, g.e.wheel, func(fn func()) { fn() })
	return g
}

func (g *regRig) answer(code int, hdrs ...string) {
	r := syntax.NewResponse(g.cl.last(), code, "")
	for i := 0; i+1 < len(hdrs); i += 2 {
		r.Headers.Add(hdrs[i], hdrs[i+1])
	}
	g.r.OnResponse(g.cl.lastTx(), r)
}

// The REGISTER: To and From the AOR, the registrar as Request-URI, our
// Contact and Expires; the granted time sets the refresh at 80 %; a 401
// is answered with credentials and CSeq + 1; 423 asks again with
// Min-Expires; Expires 0 removes the binding.
// req: REG-001, REG-002, REG-003, REG-004, REG-005
func TestRegister(t *testing.T) {
	g := newRegRig(t, nil)
	g.r.Start()
	m := g.cl.last()
	to, _ := m.To()
	from, _ := m.From()
	if m.Method != "REGISTER" || m.RequestURI.String() != "sip:pbx.example.com" || to.URI.String() != "sip:1000@pbx.example.com" ||
		from.URI.String() != to.URI.String() || hdr(m, "Expires") != "600" || !strings.Contains(hdr(m, "Contact"), "sip:1000@192.0.2.10:5060") {
		t.Fatalf("REGISTER:\n%s", m.Bytes())
	}
	g.answer(401, "WWW-Authenticate", `Digest realm="pbx", nonce="n1", algorithm=MD5`)
	m2 := g.cl.last()
	c1, _ := m.CSeq()
	c2, _ := m2.CSeq()
	if !strings.HasPrefix(hdr(m2, "Authorization"), "Digest ") || c2.Num != c1.Num+1 || hdr(m2, "Call-ID") != hdr(m, "Call-ID") {
		t.Fatalf("after 401:\n%s", m2.Bytes())
	}
	g.answer(423, "Min-Expires", "1200")
	if hdr(g.cl.last(), "Expires") != "1200" {
		t.Fatal("423 not followed")
	}
	g.answer(200, "Contact", "<sip:1000@192.0.2.10:5060>;expires=1000")
	if g.r.State() != RegRegistered {
		t.Fatal(g.r.State())
	}
	n := len(g.cl.sent)
	g.e.run(790 * time.Second)
	if len(g.cl.sent) != n {
		t.Fatal("refreshed too early")
	}
	g.e.run(20 * time.Second) // 80 % of 1000 s
	if len(g.cl.sent) != n+1 {
		t.Fatal("no refresh at 800 s")
	}
	g.answer(200, "Expires", "1000")
	done := false
	g.r.Stop(func() { done = true })
	if hdr(g.cl.last(), "Expires") != "0" || done {
		t.Fatal("unregister")
	}
	g.answer(200)
	if !done || g.r.State() != RegStopped {
		t.Fatal("stop not done")
	}
}

// Failures wait 60 s * [0.5, 1), then twice as long each time, at most
// 30 min; a 503 whose Retry-After is longer than that waits that long.
// req: REG-018
func TestRegisterBackoff(t *testing.T) {
	if Backoff(30*time.Second, 30*time.Minute, 1, 0) != 30*time.Second || Backoff(30*time.Second, 30*time.Minute, 1, 0.999) < 59*time.Second ||
		Backoff(30*time.Second, 30*time.Minute, 3, 0.999) < 239*time.Second ||
		Backoff(30*time.Second, 30*time.Minute, 30, 0.999) > 30*time.Minute {
		t.Fatal("backoff")
	}
	g := newRegRig(t, nil)
	g.r.Start()
	g.answer(503, "Retry-After", "120")
	n := len(g.cl.sent)
	g.e.run(119 * time.Second)
	if len(g.cl.sent) != n || g.r.State() != RegFailed {
		t.Fatal("too early after Retry-After")
	}
	g.e.run(2 * time.Second)
	if len(g.cl.sent) != n+1 {
		t.Fatal("no retry after Retry-After")
	}
	g.answer(500) // second failure: 30 s * 2^2 * 0.5 (rand 0)
	n = len(g.cl.sent)
	g.e.run(59 * time.Second)
	if len(g.cl.sent) != n {
		t.Fatal("backoff too short")
	}
	g.e.run(2 * time.Second)
	if len(g.cl.sent) != n+1 {
		t.Fatal("no retry after the backoff")
	}
	g.r.OnTimeout(g.cl.lastTx()) // no answer counts as a failure
	if g.r.State() != RegFailed {
		t.Fatal("timeout")
	}
}

// A 503's Retry-After only makes the wait longer: a short one does not undo
// the growing waits (RFC 5626 §4.5: the UA must wait at least the backoff).
// req: REG-018
func TestRegisterRetryAfterShort(t *testing.T) {
	g := newRegRig(t, nil)
	g.r.Start()
	// rand 0: the backoff after failures 1, 2, 3 is 30 s, 60 s, 120 s; each 503 says 5 s
	for i, want := range []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second} {
		g.answer(503, "Retry-After", "5")
		n := len(g.cl.sent)
		g.e.run(want - time.Second)
		if len(g.cl.sent) != n {
			t.Fatalf("failure %d: retried before the backoff of %v", i+1, want)
		}
		g.e.run(2 * time.Second)
		if len(g.cl.sent) != n+1 {
			t.Fatalf("failure %d: no retry after the backoff of %v", i+1, want)
		}
	}
}

// Retry-After is the leading delta-seconds (RFC 3261 §20.33): a comment or
// parameters may follow, more than a day is cut to a day, and only a 503's
// counts.
// req: REG-018
func TestRetryAfterValue(t *testing.T) {
	for _, c := range []struct {
		code int
		v    string
		want time.Duration
	}{
		{503, "120", 120 * time.Second},
		{503, " 120 ", 120 * time.Second},
		{503, "120 (maintenance)", 120 * time.Second},
		{503, "120;duration=3600", 120 * time.Second},
		{503, "120 (maintenance);duration=3600", 120 * time.Second},
		{503, "172800", 24 * time.Hour},
		{503, "99999999999999999999", 24 * time.Hour},
		{503, "0", 0},
		{503, "soon", 0},
		{503, "", 0},
		{500, "120", 0},
	} {
		r := &syntax.Message{StatusCode: c.code}
		if c.v != "" {
			r.Headers.Add("Retry-After", c.v)
		}
		if got := retryAfter(r); got != c.want {
			t.Errorf("%d %q: %v, want %v", c.code, c.v, got, c.want)
		}
	}
}

// Outbound: the instance (kept in a file across restarts) and reg-id on
// the Contact, Supported: outbound, path; the registrar's support turns on
// keepalives at 80..100 % of Flow-Timer and ;ob on dialog Contacts; a
// failed keepalive registers again.
// req: OUT-001, OUT-002, OUT-003, OUT-006, OUT-007
func TestOutbound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "instance")
	id, err := LoadInstanceID(path)
	if err != nil || !strings.HasPrefix(id, "urn:uuid:") {
		t.Fatal(id, err)
	}
	if again, _ := LoadInstanceID(path); again != id {
		t.Fatal("instance changed over a restart")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode())
	}
	g := newRegRig(t, func(c *RegConfig) { c.Outbound, c.InstanceID, c.RegID = true, id, 2 })
	g.r.Start()
	m := g.cl.last()
	if c := hdr(m, "Contact"); !strings.Contains(c, `+sip.instance="<`+id+`>"`) || !strings.Contains(c, "reg-id=2") || hdr(m, "Supported") != "outbound, path" {
		t.Fatalf("REGISTER:\n%s", m.Bytes())
	}
	g.answer(200, "Require", "outbound", "Flow-Timer", "50", "Expires", "600")
	if !g.r.Outbound() || !strings.HasSuffix(g.r.DialogContact(), ";ob") {
		t.Fatal("outbound not on")
	}
	g.e.run(39 * time.Second)
	if len(g.pings) != 0 {
		t.Fatal("keepalive before 80 % of Flow-Timer")
	}
	g.e.run(2 * time.Second)
	if len(g.pings) != 1 {
		t.Fatal("no keepalive at 40 s")
	}
	g.pings[0](true)
	n := len(g.cl.sent)
	g.e.run(41 * time.Second)
	g.pings[1](false) // the flow is gone
	if len(g.cl.sent) != n+1 || g.r.Outbound() || g.r.Stats.FlowFailed.Load() != 1 {
		t.Fatal("no re-REGISTER after a failed flow")
	}
	// a registrar without outbound: no keepalives, no ;ob
	h := newRegRig(t, func(c *RegConfig) { c.Outbound, c.InstanceID = true, id })
	h.r.Start()
	h.answer(200, "Expires", "600")
	h.e.run(60 * time.Second)
	if h.r.Outbound() || len(h.pings) != 0 || strings.Contains(h.r.DialogContact(), ";ob") {
		t.Fatal("outbound without the registrar")
	}
}

// Two registrars (reg-id 1 and 2): one flow failing leaves the other
// registered.
// req: OUT-008, REG-020
func TestTwoFlows(t *testing.T) {
	a := newRegRig(t, func(c *RegConfig) {
		c.Outbound, c.InstanceID, c.RegID = true, "urn:uuid:00000000-0000-4000-8000-000000000000", 1
	})
	b := newRegRig(t, func(c *RegConfig) {
		c.Outbound, c.InstanceID, c.RegID = true, "urn:uuid:00000000-0000-4000-8000-000000000000", 2
		c.NextHop.Remote = netip.MustParseAddrPort("192.0.2.2:5060")
	})
	for _, g := range []*regRig{a, b} {
		g.r.Start()
		g.answer(200, "Supported", "outbound", "Expires", "600")
	}
	a.e.run(30 * time.Second)
	b.e.run(30 * time.Second)
	a.pings[0](false)
	b.pings[0](true)
	if a.r.State() == RegRegistered || b.r.State() != RegRegistered || !b.r.Outbound() {
		t.Fatal(a.r.State(), b.r.State())
	}
	stopped := 0
	b.r.Stop(func() { stopped++ })
	b.answer(200)
	if stopped != 1 || hdr(b.cl.last(), "Expires") != "0" {
		t.Fatal("stop b")
	}
	// a is registering again over a new flow: Stop lets that REGISTER end,
	// then removes the binding the registrar may hold (review F5)
	a.r.Stop(func() { stopped++ })
	if stopped != 1 {
		t.Fatal("a done before its REGISTER ended")
	}
	a.answer(200, "Expires", "600")
	if hdr(a.cl.last(), "Expires") != "0" || stopped != 1 {
		t.Fatalf("a: no removal:\n%s", a.cl.last().Bytes())
	}
	a.answer(200)
	if stopped != 2 {
		t.Fatal("stop a")
	}
}

// A refresh in flight and a flow failure: no second REGISTER at the same
// time, and the old transaction's end does not undo the new answer
// (RFC 3261 §10.2; review F4).
// req: REG-002, OUT-005
func TestRegisterOneAtATime(t *testing.T) {
	g := newRegRig(t, func(c *RegConfig) {
		c.Outbound, c.InstanceID = true, "urn:uuid:00000000-0000-4000-8000-000000000000"
	})
	g.r.Start()
	g.answer(200, "Supported", "outbound", "Expires", "100", "Flow-Timer", "90")
	g.e.run(80 * time.Second) // the refresh is out
	n := len(g.cl.sent)
	old := g.cl.lastTx()
	g.pings[len(g.pings)-1](false) // the flow fails while it is in flight
	if len(g.cl.sent) != n {
		t.Fatalf("second REGISTER while one is in flight: %d", len(g.cl.sent))
	}
	g.answer(200, "Supported", "outbound", "Expires", "100")
	g.r.OnTimeout(old) // a late end of an ended transaction
	g.r.OnTimeout(regTx{0, g.cl.sent[0]})
	if g.r.State() != RegRegistered || !g.r.Outbound() {
		t.Fatalf("state %v outbound %v", g.r.State(), g.r.Outbound())
	}
}

// Stop while the first REGISTER is being answered with credentials: the
// REGISTER ends, and its binding is removed (review F5).
// req: REG-020
func TestStopDuringChallenge(t *testing.T) {
	g := newRegRig(t, nil)
	g.r.Start()
	g.answer(401, "WWW-Authenticate", `Digest realm="pbx", nonce="n1"`)
	done := false
	g.r.Stop(func() { done = true })
	g.answer(200, "Expires", "600")
	if done || hdr(g.cl.last(), "Expires") != "0" {
		t.Fatalf("no removal after Stop:\n%s", g.cl.last().Bytes())
	}
	g.answer(200)
	if !done {
		t.Fatal("not done")
	}
}

// A REGISTER for a trunk with a registration reaches the registrar's
// domain; Serves tells which B legs go through it.
// req: OUT-003
func TestServes(t *testing.T) {
	g := newRegRig(t, nil)
	if !g.r.Serves("pbx.example.com") || !g.r.Serves("192.0.2.1") || g.r.Serves("other.example.com") {
		t.Fatal("serves")
	}
	if g.r.State() != RegIdle || g.r.State().String() != "idle" {
		t.Fatal(g.r.State())
	}
}

// Registered stays true after a later failure: readiness waits for the
// first registration only (REG-019; service review V6).
// req: REG-019
func TestRegisteredOnce(t *testing.T) {
	g := newRegRig(t, nil)
	g.r.Start()
	if g.r.Registered() {
		t.Fatal("registered before any answer")
	}
	g.answer(200, "Expires", "600")
	g.e.run(480 * time.Second) // the refresh
	g.answer(503)
	if g.r.State() != RegFailed || !g.r.Registered() {
		t.Fatalf("state %v registered %v", g.r.State(), g.r.Registered())
	}
}
