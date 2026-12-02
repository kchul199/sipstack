package ua_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"sipstack/auth"
	"sipstack/internal/clock"
	"sipstack/internal/shard"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
	"sipstack/ua"
)

func freeAddr(t *testing.T) netip.AddrPort {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

// reqFn lets a UAS use its stack before the stack exists.
type reqFn func(*syntax.Message, netip.AddrPort, transaction.TU) error

func (f reqFn) Send(r *syntax.Message, d netip.AddrPort, tu transaction.TU) error { return f(r, d, tu) }

type uasApp struct {
	mode       string // "answer", "ring", "busy"
	invited    chan *ua.Call
	cancelled  chan struct{}
	terminated chan string
}

func (a *uasApp) OnInvite(c *ua.Call) {
	a.invited <- c
	switch a.mode {
	case "answer":
		c.Ringing()
		c.Accept("", nil)
	case "ring":
		c.Ringing()
	case "busy":
		c.Reject(486)
	}
}
func (a *uasApp) OnCancelled(*ua.Call)                { a.cancelled <- struct{}{} }
func (a *uasApp) OnTerminated(_ *ua.Dialog, r string) { a.terminated <- r }

type node struct {
	appForTest ua.Handler
	st         *transaction.Stack
	addr       netip.AddrPort
	uas        []*ua.UAS
	uacs       []*ua.UAC
	dial       *ua.Dialer
}

func newNode(t *testing.T, app ua.Handler, t1 time.Duration) *node {
	t.Helper()
	return newNodeCfg(t, app, t1, ua.UACConfig{})
}

func newNodeCfg(t *testing.T, app ua.Handler, t1 time.Duration, ucfg ua.UACConfig) *node {
	return newNodeSrv(t, app, t1, ucfg, ua.ServerConfig{})
}

func newNodeSrv(t *testing.T, app ua.Handler, t1 time.Duration, ucfg ua.UACConfig, scfg ua.ServerConfig) *node {
	t.Helper()
	addr := freeAddr(t)
	tp := transport.NewUDP(transport.UDPConfig{Listen: addr, Clock: clock.Real{}})
	n := &node{addr: addr, appForTest: app}
	var st *transaction.Stack
	contact := "sip:bot@" + addr.String()
	st = transaction.NewStack(transaction.StackConfig{Shards: 2, QueueLen: 256, Tick: 5 * time.Millisecond, SentBy: addr.String(),
		Timers: transaction.Config{T1: t1},
		NewTU: func(i int, sched shard.Scheduler) transaction.TU {
			req := reqFn(func(r *syntax.Message, d netip.AddrPort, x transaction.TU) error { return st.Send(r, d, x) })
			uas := ua.NewUAS(ua.Config{T1: t1, Shard: i}, tp, req, sched)
			cfg := ucfg
			cfg.Contact, cfg.Shard = contact, i
			uac := ua.NewUAC(cfg, sched)
			scfg.Contact = contact
			srv := ua.NewServer(scfg, uas, app)
			srv.SetUAC(uac)
			n.uas, n.uacs = append(n.uas, uas), append(n.uacs, uac)
			return &tuPair{Server: srv, uac: uac}
		}}, tp, clock.Real{}, nil)
	n.st = st
	n.dial = ua.NewDialer(st, n.uacs)
	if err := st.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Stop(context.Background()) })
	return n
}

// tuPair routes client transaction callbacks to the UAC and the rest to the Server.
type tuPair struct {
	*ua.Server
	uac *ua.UAC
}

func (p *tuPair) OnResponse(tx transaction.ClientTx, r *syntax.Message) { p.uac.OnResponse(tx, r) }
func (p *tuPair) OnTimeout(tx transaction.Tx)                           { p.uac.OnTimeout(tx) }

type callEvents struct{ ev chan string }

func (c *callEvents) OnRinging(_ *ua.OutCall, code int, _ bool) { c.ev <- fmt.Sprint("ringing ", code) }
func (c *callEvents) OnAnswered(*ua.OutCall, *ua.Dialog, *syntax.Message) {
	c.ev <- "answered"
}
func (c *callEvents) OnFailed(_ *ua.OutCall, code int, reason string) {
	c.ev <- fmt.Sprint("failed ", code)
}
func (c *callEvents) OnEnded(_ *ua.OutCall, reason string) { c.ev <- "ended " + reason }

func expect(t *testing.T, ch chan string, want string) {
	t.Helper()
	select {
	case got := <-ch:
		if got != want {
			t.Fatalf("event %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for %q", want)
	}
}

func opts(callee *node) ua.InviteOpts {
	return ua.InviteOpts{Target: "sip:bob@" + callee.addr.String(), From: "sip:alice@example.com", To: "sip:bob@example.com", NextHop: callee.addr}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

func liveUAS(n *node) (live int64) {
	for _, u := range n.uas {
		live += u.Live()
	}
	return
}
func liveUAC(n *node) (live int64) {
	for _, u := range n.uacs {
		live += u.Live()
	}
	return
}

func newApp(mode string) *uasApp {
	return &uasApp{mode: mode, invited: make(chan *ua.Call, 4), cancelled: make(chan struct{}, 4), terminated: make(chan string, 4)}
}

// req: UAC-003, UAC-008, UAS-004
func TestE2ECallAndHangup(t *testing.T) {
	app := newApp("answer")
	callee := newNode(t, app, 10*time.Millisecond)
	caller := newNode(t, newApp("busy"), 10*time.Millisecond)
	ev := &callEvents{ev: make(chan string, 8)}
	c, err := caller.dial.Invite(opts(callee), ev)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, ev.ev, "ringing 180")
	expect(t, ev.ev, "answered")
	var acks uint64
	waitFor(t, "ACK matched at the callee", func() bool {
		acks = 0
		for _, u := range callee.uas {
			acks += u.Confirmed.Load()
		}
		return acks == 1
	})
	if err := c.Hangup(); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-app.terminated:
		if r != "bye" {
			t.Fatalf("callee terminated %q", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("callee never saw the BYE")
	}
	expect(t, ev.ev, "ended bye")
	waitFor(t, "dialogs gone", func() bool { return liveUAS(callee) == 0 && liveUAC(caller) == 0 })
}

// req: UAC-005, UAC-006, UAS-006
func TestE2ECancel(t *testing.T) {
	app := newApp("ring")
	callee := newNode(t, app, 10*time.Millisecond)
	caller := newNode(t, newApp("busy"), 10*time.Millisecond)
	ev := &callEvents{ev: make(chan string, 8)}
	c, _ := caller.dial.Invite(opts(callee), ev)
	expect(t, ev.ev, "ringing 180")
	if err := c.Cancel(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-app.cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("callee never saw the CANCEL")
	}
	expect(t, ev.ev, "failed 487")
	waitFor(t, "state cleaned", func() bool { return liveUAC(caller) == 0 && liveUAS(callee) == 0 })
}

// req: UAC-004
func TestE2EBusy(t *testing.T) {
	callee := newNode(t, newApp("busy"), 10*time.Millisecond)
	caller := newNode(t, newApp("busy"), 10*time.Millisecond)
	ev := &callEvents{ev: make(chan string, 8)}
	caller.dial.Invite(opts(callee), ev)
	expect(t, ev.ev, "failed 486")
}

// req: UAC-012
func TestE2ETimeout(t *testing.T) {
	dead := freeAddr(t) // nobody listens
	caller := newNode(t, newApp("busy"), 10*time.Millisecond)
	ev := &callEvents{ev: make(chan string, 8)}
	o := ua.InviteOpts{Target: "sip:bob@" + dead.String(), From: "sip:alice@example.com", To: "sip:bob@example.com", NextHop: dead}
	caller.dial.Invite(o, ev)
	expect(t, ev.ev, "failed 0")
	waitFor(t, "state cleaned", func() bool { return liveUAC(caller) == 0 })
}

// digestApp is a callee that wants Digest credentials before it answers.
type digestApp struct {
	*uasApp
	secret string
	nonce  string
	seen   chan string // outcome of each INVITE: "challenge", "ok", "bad"
}

func (a *digestApp) OnInvite(c *ua.Call) {
	v, has := c.Req.Headers.Get("Authorization")
	if !has {
		a.seen <- "challenge"
		c.RejectWith(401, [2]string{"WWW-Authenticate", `Digest realm="e2e.example.com", nonce="` + a.nonce + `", algorithm=SHA-256, qop="auth"`})
		return
	}
	// check the response the way a server would, from the header's own fields
	f := map[string]string{}
	for _, part := range splitAuth(v) {
		f[part[0]] = part[1]
	}
	cs, _ := c.Req.CSeq()
	want, _ := auth.Response("SHA-256", "alice", "e2e.example.com", a.secret, "INVITE", f["uri"], a.nonce, f["nc"], f["cnonce"], "auth")
	if f["response"] != want || f["username"] != "alice" || cs.Num != 2 {
		a.seen <- "bad"
		c.RejectWith(401, [2]string{"WWW-Authenticate", `Digest realm="e2e.example.com", nonce="` + a.nonce + `", algorithm=SHA-256, qop="auth"`})
		return
	}
	a.seen <- "ok"
	c.Ringing()
	c.Accept("", nil)
}

// splitAuth reads `Digest a="b", c=d` into pairs (test helper, quotes only).
func splitAuth(v string) [][2]string {
	var out [][2]string
	v = strings.TrimPrefix(v, "Digest ")
	for len(v) > 0 {
		v = strings.TrimLeft(v, ", ")
		eq := strings.IndexByte(v, '=')
		if eq < 0 {
			break
		}
		name := v[:eq]
		v = v[eq+1:]
		var val string
		if strings.HasPrefix(v, `"`) {
			end := strings.IndexByte(v[1:], '"')
			val, v = v[1:1+end], v[end+2:]
		} else {
			end := strings.IndexByte(v, ',')
			if end < 0 {
				end = len(v)
			}
			val, v = v[:end], v[end:]
		}
		out = append(out, [2]string{name, val})
	}
	return out
}

// req: UAC-009, AUT-007, AUT-008
func TestE2EDigestRetry(t *testing.T) {
	callee := newNode(t, &digestApp{uasApp: newApp("busy"), secret: "pw", nonce: "e2e-nonce", seen: make(chan string, 8)}, 10*time.Millisecond)
	da := callee.appForTest.(*digestApp)
	caller := newNodeCfg(t, newApp("busy"), 10*time.Millisecond, ua.UACConfig{Credentials: auth.Static{User: "alice", Secret: "pw"}})
	ev := &callEvents{ev: make(chan string, 8)}
	if _, err := caller.dial.Invite(opts(callee), ev); err != nil {
		t.Fatal(err)
	}
	expect(t, ev.ev, "ringing 180")
	expect(t, ev.ev, "answered")
	if a, b := <-da.seen, <-da.seen; a != "challenge" || b != "ok" {
		t.Fatalf("callee saw %s, %s", a, b)
	}
	// wrong secret: one challenge, one retry, then a failure, no third INVITE
	callee2 := newNode(t, &digestApp{uasApp: newApp("busy"), secret: "other", nonce: "n2", seen: make(chan string, 8)}, 10*time.Millisecond)
	da2 := callee2.appForTest.(*digestApp)
	ev2 := &callEvents{ev: make(chan string, 8)}
	caller.dial.Invite(opts(callee2), ev2)
	expect(t, ev2.ev, "failed 401")
	if a, b := <-da2.seen, <-da2.seen; a != "challenge" || b != "bad" {
		t.Fatalf("callee2 saw %s, %s", a, b)
	}
	select {
	case x := <-da2.seen:
		t.Fatalf("a third INVITE arrived: %s", x)
	case <-time.After(300 * time.Millisecond):
	}
}

var _ = syntax.Method("")
