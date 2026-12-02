package ua

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sipstack/internal/shard"
	"sipstack/syntax"
)

// req: RFR-016, RFR-017
func TestReplacesValue(t *testing.T) {
	// RFC 3891 §5 example: the Refer-To of an attended transfer
	r := Replaces{CallID: "12345@192.168.118.3", ToTag: "12345", FromTag: "5FFE-3994"}
	if got := WithReplaces("sips:bob@bobster.example.org", r); got != "sips:bob@bobster.example.org?Replaces=12345%40192.168.118.3%3Bto-tag%3D12345%3Bfrom-tag%3D5FFE-3994" {
		t.Fatal(got)
	}
	if u, err := syntax.ParseURI(WithReplaces("sip:x@h", r)); err != nil || !strings.Contains(u.String(), "Replaces=") {
		t.Fatal(err)
	}
	p, err := ParseReplaces("425928@bobster.example.org;to-tag=7743;from-tag=6472;early-only")
	if err != nil || p.CallID != "425928@bobster.example.org" || p.ToTag != "7743" || p.FromTag != "6472" || !p.EarlyOnly {
		t.Fatalf("%+v %v", p, err)
	}
	if p.String() != "425928@bobster.example.org;to-tag=7743;from-tag=6472;early-only" {
		t.Fatal(p.String())
	}
	for _, bad := range []string{"", ";to-tag=1;from-tag=2", "c;to-tag=1", "c;from-tag=2", "c;to-tag=;from-tag=2", "a b;to-tag=1;from-tag=2"} {
		if _, err := ParseReplaces(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	d := &Dialog{ID: ID{CallID: "cid", LocalTag: "ours", RemoteTag: "theirs"}}
	if f := ReplacesFor(d); f.ToTag != "theirs" || f.FromTag != "ours" {
		t.Fatalf("%+v", f)
	}
}

type replApp struct {
	app
	allow bool
	seen  []DialogInfo
}

func (a *replApp) OnReplaces(c *Call, info DialogInfo) bool {
	a.seen = append(a.seen, info)
	return a.allow
}

func replInvite(t *testing.T, callID, branch, repl string) *fakeTx {
	h := ""
	if repl != "" {
		h = "Replaces: " + repl + "\r\n"
	}
	m := strings.Replace(strings.Replace(inviteTxt, "call-1@192.0.2.10", callID, 1), "z9hG4bK0000.aaaa", "z9hG4bK"+branch, 1)
	return &fakeTx{req: parse(t, strings.Replace(m, "%s", h, 1))}
}

// req: RFR-017, RFR-018, RFR-019, RFR-020, RFR-021
func TestReplacesIncoming(t *testing.T) {
	a := &replApp{allow: true}
	e, s := newServer(t, &a.app, ServerConfig{})
	s.app = a // the server sees the Replaces handler
	if !strings.Contains(strings.Join(NewServer(ServerConfig{Contact: "sip:x@h"}, newUAS(e, Config{}), a).cfg.Supported, ","), "replaces") {
		t.Fatal("replaces not in Supported")
	}
	if strings.Contains(strings.Join(s.cfg.Supported, ","), "replaces") {
		t.Fatal("built with a plain app: no replaces tag expected on this one")
	}
	a.onInvite = func(c *Call) { _, _ = c.Accept("", nil) }
	old, tag := established(t, s, &a.app)
	repl := old.ID.CallID + ";to-tag=" + tag + ";from-tag=" + old.ID.RemoteTag
	cases := []struct {
		name, repl string
		code       int
	}{
		{"no dialog", old.ID.CallID + ";to-tag=nope;from-tag=" + old.ID.RemoteTag, 481},
		{"early-only on a confirmed dialog", repl + ";early-only", 486},
		{"bad", old.ID.CallID + ";to-tag=" + tag, 400},
	}
	for i, tc := range cases {
		tx := replInvite(t, "new-"+strings.ReplaceAll(tc.name, " ", "-"), "b"+string(rune('a'+i)), tc.repl)
		s.OnRequest(tx, tx.req)
		if c := codes(tx); len(c) == 0 || c[len(c)-1] != tc.code {
			t.Errorf("%s: %v", tc.name, c)
		}
	}
	// two Replaces headers: 400
	tx := replInvite(t, "two", "btwo", repl)
	tx.req.Headers.Add("Replaces", repl)
	s.OnRequest(tx, tx.req)
	if c := codes(tx); c[len(c)-1] != 400 {
		t.Fatalf("two headers %v", c)
	}
	// an early dialog we received (we rang, not answered): 481 (§3; function review F11)
	var early *Call
	a.onInvite = func(c *Call) { early = c; _ = c.Ringing() }
	etx := replInvite(t, "early-in", "bearly", "")
	s.OnRequest(etx, etx.req)
	if early == nil || codes(etx)[len(codes(etx))-1] != 180 {
		t.Fatalf("early call %v", codes(etx))
	}
	etag, _ := last(etx).To()
	tx = replInvite(t, "repl-early", "brepe", "early-in;to-tag="+etag.Tag()+";from-tag=ftag")
	s.OnRequest(tx, tx.req)
	if c := codes(tx); c[len(c)-1] != 481 {
		t.Fatalf("early UAS dialog %v", c)
	}
	a.onInvite = func(c *Call) { _, _ = c.Accept("", nil) }
	// the policy hook says no: 403
	a.allow = false
	tx = replInvite(t, "refused", "bref", repl)
	s.OnRequest(tx, tx.req)
	if c := codes(tx); c[len(c)-1] != 403 || len(a.seen) == 0 || a.seen[len(a.seen)-1].RemoteURI == "" {
		t.Fatalf("policy %v", c)
	}
	// accepted: the app gets the call with Replaces, our 200, then BYE on the old dialog
	a.allow = true
	before, n := len(e.byes), len(a.invites)
	tx = replInvite(t, "takeover", "btake", repl)
	s.OnRequest(tx, tx.req)
	if len(a.invites) != n+1 {
		t.Fatal("app did not get the call")
	}
	if r, info, ok := a.invites[n].Replaces(); !ok || r.ToTag != tag || info.State != Confirmed {
		t.Fatalf("Replaces() %+v %+v %v", r, info, ok)
	}
	byeCID := ""
	if len(e.byes) > before {
		byeCID, _ = e.byes[before].Headers.Get("Call-ID")
	}
	if c := codes(tx); c[len(c)-1] != 200 || len(e.byes) != before+1 || byeCID != old.ID.CallID {
		t.Fatalf("takeover %v byes %d", c, len(e.byes)-before)
	}
	if a.terminated[len(a.terminated)-1] != "replaced" {
		t.Fatalf("terminated %v", a.terminated)
	}
	// the old dialog is gone now: 603
	tx = replInvite(t, "late", "blate", repl)
	s.OnRequest(tx, tx.req)
	if c := codes(tx); c[len(c)-1] != 603 {
		t.Fatalf("ended dialog %v", c)
	}
	// without a handler the header is ignored, and Require: replaces is refused
	pa := &app{}
	_, plain := newServer(t, pa, ServerConfig{})
	tx = replInvite(t, "plain", "bplain", repl)
	tx.req.Headers.Add("Require", "replaces")
	plain.OnRequest(tx, tx.req)
	if c := codes(tx); c[len(c)-1] != 420 {
		t.Fatalf("require without support %v", c)
	}
}

// shardLoops runs one goroutine per shard; post sends work to a shard.
type shardLoops struct {
	ch   []chan func()
	on   []atomic.Bool // shard i is running work now
	stop chan struct{}
}

func newLoops(n int) *shardLoops {
	l := &shardLoops{stop: make(chan struct{}), on: make([]atomic.Bool, n)}
	for i := 0; i < n; i++ {
		c := make(chan func(), 256)
		l.ch = append(l.ch, c)
		go func(i int) {
			for {
				select {
				case fn := <-c:
					l.on[i].Store(true)
					fn()
					l.on[i].Store(false)
				case <-l.stop:
					return
				}
			}
		}(i)
	}
	return l
}

func (l *shardLoops) post(callID string, fn func()) error {
	l.ch[shard.Index(callID, len(l.ch))] <- fn
	return nil
}

// A shard asks another about a dialog and gets a copy back on its own
// goroutine; a shard that does not answer means not found after the
// timeout; lookups in flight are bounded.
// req: XSH-001, XSH-002, XSH-003, XSH-004
func TestCrossShardLookup(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{})
	d, tag := established(t, s, a)
	callID := d.ID.CallID
	there := shard.Index(callID, 2)
	here := 1 - there
	origin := "x"
	for shard.Index(origin, 2) != here {
		origin += "x"
	}
	loops := newLoops(2)
	defer close(loops.stop)
	x := NewShards(2, loops.post)
	x.Set(there, s)
	_, other := newServer(t, &app{}, ServerConfig{})
	x.Set(here, other)
	var wg sync.WaitGroup
	var bad atomic.Int64
	for i := 0; i < 100; i++ {
		wg.Add(1)
		_ = x.Lookup(origin, callID, tag, d.ID.RemoteTag, func(info DialogInfo) {
			defer wg.Done()
			if !info.Found || info.State != Confirmed || info.UAC || !loops.on[here].Load() {
				bad.Add(1)
			}
		})
	}
	wg.Wait()
	if bad.Load() != 0 || x.Stats.Lookups.Load() != 100 {
		t.Fatalf("bad answers %d", bad.Load())
	}
	// a stuck shard: not found after the timeout, and the in-flight cap
	stuck := &shardLoops{ch: []chan func(){make(chan func(), 1), make(chan func(), 1)}}
	go func() { // only the origin shard runs
		for fn := range stuck.ch[here] {
			fn()
		}
	}()
	y := NewShards(2, func(cid string, fn func()) error {
		select {
		case stuck.ch[shard.Index(cid, 2)] <- fn:
		default: // the stuck shard's queue is full: drop
		}
		return nil
	})
	y.Timeout, y.Max = 50*time.Millisecond, 1
	got := make(chan DialogInfo, 1)
	t0 := time.Now()
	_ = y.Lookup(origin, callID, tag, d.ID.RemoteTag, func(i DialogInfo) { got <- i })
	if err := y.Lookup(origin, callID, tag, d.ID.RemoteTag, func(DialogInfo) {}); err != ErrBusy {
		t.Fatalf("cap: %v", err)
	}
	select {
	case i := <-got:
		if i.Found || time.Since(t0) < 40*time.Millisecond || y.Stats.Timeouts.Load() != 1 {
			t.Fatalf("timeout answer %+v", i)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no answer after the timeout")
	}
	close(stuck.ch[here])
}

// A Replaces aimed at an early dialog of an outgoing call of ours takes it
// over with a CANCEL of that call (RFC 3891 §3).
// req: RFR-019
func TestReplacesOurEarlyDialog(t *testing.T) {
	u, cl, _, c := newUAC(t)
	tx := inviteTx(cl)
	u.OnResponse(tx, resp(cl, 180, "rt1"))
	a := &replApp{allow: true}
	_, s := newServer(t, &a.app, ServerConfig{})
	s.app = a
	s.SetUAC(u)
	var d *Dialog
	for _, x := range u.dlgs {
		d = x
	}
	if info := s.dialogInfo(c.CallID, d.ID.LocalTag, "rt1"); !info.Found || info.State != Early || !info.UAC {
		t.Fatalf("%+v", info)
	}
	a.onInvite = func(c *Call) { _, _ = c.Accept("", nil) }
	in := replInvite(t, "takeover-early", "bearly", c.CallID+";to-tag="+d.ID.LocalTag+";from-tag=rt1;early-only")
	s.OnRequest(in, in.req)
	if cs := codes(in); cs[len(cs)-1] != 200 || len(cl.cancels) != 1 {
		t.Fatalf("codes %v cancels %d", cs, len(cl.cancels))
	}
}

// The Refer-To of an attended transfer carries the encoded Replaces.
// req: RFR-016
func TestReferWithReplaces(t *testing.T) {
	r := newReferRig(t)
	ref := r.refer(t, ReferOpts{Target: "sip:1002@pbx.example", Replaces: &Replaces{CallID: "b-leg@x", ToTag: "agent", FromTag: "us"}})
	if rt, _ := ref.Headers.Get("Refer-To"); rt != "<sip:1002@pbx.example?Replaces=b-leg%40x%3Bto-tag%3Dagent%3Bfrom-tag%3Dus>" {
		t.Fatalf("Refer-To %s", rt)
	}
}
