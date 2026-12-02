package ua

import (
	"errors"
	"net/netip"
	"testing"

	"sipstack/resolve"
	"sipstack/syntax"
)

type fakeLocator struct {
	ts     []resolve.Target
	err    error
	asked  []string
	failed []resolve.Target
}

func (f *fakeLocator) Lookup(u syntax.URI, done func([]resolve.Target, error)) {
	f.asked = append(f.asked, u.String())
	done(f.ts, f.err)
}
func (f *fakeLocator) MarkFailed(t resolve.Target) { f.failed = append(f.failed, t) }

func tgt(tr, a string) resolve.Target {
	return resolve.Target{Transport: tr, Addr: netip.MustParseAddrPort(a)}
}

func locRig(t *testing.T, loc *fakeLocator) (*UAC, *fakeClient, *uacApp, *OutCall) {
	t.Helper()
	cl := &fakeClient{}
	u := NewUAC(UACConfig{Contact: "sip:bot@198.51.100.5:5060", Locator: loc}, nil)
	d := NewDialer(fullClient{cl, poster{}}, []*UAC{u})
	app := &uacApp{}
	c, err := d.Invite(InviteOpts{Target: "sip:agent@pbx.example", From: "sip:bot@example.com", To: "sip:agent@pbx.example"}, app)
	if err != nil {
		t.Fatal(err)
	}
	return u, cl, app, c
}

// req: RSV-018
func TestInviteByName(t *testing.T) {
	loc := &fakeLocator{ts: []resolve.Target{tgt("tcp", "192.0.2.9:5060"), tgt("udp", "192.0.2.10:5070")}}
	_, cl, _, c := locRig(t, loc)
	if len(loc.asked) != 1 || loc.asked[0] != "sip:agent@pbx.example" {
		t.Fatalf("asked %v", loc.asked)
	}
	if len(cl.invites) != 1 || cl.invites[0].dst.String() != "192.0.2.10:5070" {
		t.Fatalf("INVITE to %v (the TCP target must be skipped on a UDP stack)", cl.invites)
	}
	if c.opts.NextHop.String() != "192.0.2.10:5070" {
		t.Fatalf("NextHop %v", c.opts.NextHop)
	}
	// no usable target: the call fails with 503
	_, _, app, _ := locRig(t, &fakeLocator{err: errors.New("NXDOMAIN")})
	if len(app.failed) != 1 || app.failed[0] != 503 {
		t.Fatalf("failed %v", app.failed)
	}
	// neither NextHop nor Locator
	d := NewDialer(fullClient{&fakeClient{}, poster{}}, []*UAC{NewUAC(UACConfig{Contact: "sip:b@h"}, nil)})
	if _, err := d.Invite(InviteOpts{Target: "sip:a@pbx.example"}, &uacApp{}); !errors.Is(err, ErrNoNextHop) {
		t.Fatalf("err %v", err)
	}
}

// req: RSV-010, RSV-011
func TestFailoverToNextTarget(t *testing.T) {
	loc := &fakeLocator{ts: []resolve.Target{tgt("udp", "192.0.2.1:5060"), tgt("udp", "192.0.2.2:5060"), tgt("udp", "192.0.2.3:5060")}}
	u, cl, app, c := locRig(t, loc)
	first := cl.invites[0].req
	// 503 from the first: same request, new branch, to the second
	cl.deliver(u, inviteTx(cl), syntax.NewResponse(first, 503, ""))
	if len(cl.invites) != 2 || cl.invites[1].dst.String() != "192.0.2.2:5060" {
		t.Fatalf("after 503: %d invites", len(cl.invites))
	}
	second := cl.invites[1].req
	c1, _ := first.CSeq()
	c2, _ := second.CSeq()
	if c1.Num != c2.Num || branchOf(first) == branchOf(second) {
		t.Fatalf("CSeq %d/%d branches %s %s", c1.Num, c2.Num, branchOf(first), branchOf(second))
	}
	if len(loc.failed) != 1 || loc.failed[0].Addr.String() != "192.0.2.1:5060" {
		t.Fatalf("marked %v", loc.failed)
	}
	// timeout of the second: the third
	u.OnTimeout(cl.txs[branchOf(second)])
	if len(cl.invites) != 3 || cl.invites[2].dst.String() != "192.0.2.3:5060" {
		t.Fatalf("after timeout: %d", len(cl.invites))
	}
	// the third answers: in-dialog requests go there (RSV-011, the transaction keeps its server)
	third := cl.invites[2].req
	ok := syntax.NewResponse(third, 200, "")
	ok.EnsureToTag("rt")
	ok.Headers.Add("Contact", "<sip:agent@pbx.example>") // a name: in-dialog requests use the server that answered
	cl.deliver(u, cl.txs[branchOf(third)], ok)
	if len(app.answered) != 1 || c.dlg.NextHop().String() != "192.0.2.3:5060" {
		t.Fatalf("answered %d, next hop %v", len(app.answered), c.dlg.NextHop())
	}
	if len(app.failed) != 0 || u.Stats.Failover.Load() != 2 {
		t.Fatalf("failed %v failover %d", app.failed, u.Stats.Failover.Load())
	}
	// a 486 is not a reason to try elsewhere
	loc2 := &fakeLocator{ts: []resolve.Target{tgt("udp", "192.0.2.1:5060"), tgt("udp", "192.0.2.2:5060")}}
	u2, cl2, app2, _ := locRig(t, loc2)
	cl2.deliver(u2, inviteTx(cl2), syntax.NewResponse(cl2.invites[0].req, 486, ""))
	if len(cl2.invites) != 1 || len(app2.failed) != 1 || app2.failed[0] != 486 {
		t.Fatalf("486: invites %d failed %v", len(cl2.invites), app2.failed)
	}
	// the last target failing ends the call
	u3, cl3, app3, _ := locRig(t, &fakeLocator{ts: []resolve.Target{tgt("udp", "192.0.2.1:5060")}})
	cl3.deliver(u3, inviteTx(cl3), syntax.NewResponse(cl3.invites[0].req, 503, ""))
	if len(app3.failed) != 1 || app3.failed[0] != 503 {
		t.Fatalf("last target: %v", app3.failed)
	}
}
