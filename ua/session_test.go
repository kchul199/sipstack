package ua

import (
	"strings"
	"testing"
	"time"

	"sipstack/syntax"
)

func hdr(m *syntax.Message, name string) string { v, _ := m.Headers.Get(name); return v }

// srvWith answers an INVITE and ACKs it; the dialog is returned with the 2xx.
func srvWith(t *testing.T, cfg ServerConfig, extra string) (*env, *Server, *updApp, *Dialog, *syntax.Message) {
	t.Helper()
	e, s, a := newUpdServer(t, cfg)
	a.onInvite = func(c *Call) { _, _ = c.Accept("", nil) }
	if !strings.Contains(extra, "Allow:") { // callers list UPDATE unless a test says otherwise
		extra = "Allow: INVITE, ACK, BYE, UPDATE\r\n" + extra
	}
	tx := &fakeTx{req: invite(t, extra)}
	s.OnRequest(tx, tx.req)
	if last(tx).StatusCode != 200 {
		t.Fatalf("INVITE: %v", codes(tx))
	}
	d := a.invites[0].Dialog
	s.OnStray(inboundOf(ackFor(t, last(tx), "7")))
	return e, s, a, d, last(tx)
}

// req: SST-003, SST-016
func TestSessionTooShort(t *testing.T) {
	_, s, a := newUpdServer(t, ServerConfig{Session: SessionConfig{Expires: 1800 * time.Second, MinSE: 30 * time.Second}})
	tx := &fakeTx{req: invite(t, "Supported: timer\r\nSession-Expires: 60\r\n")}
	s.OnRequest(tx, tx.req)
	r := last(tx)
	if r.StatusCode != 422 || hdr(r, "Min-SE") != "90" || len(a.invites) != 0 {
		t.Fatalf("%v Min-SE %q", codes(tx), hdr(r, "Min-SE"))
	}
	// a higher minimum of our own is used as set
	_, s2, _ := newUpdServer(t, ServerConfig{Session: SessionConfig{Expires: 1800 * time.Second, MinSE: 300 * time.Second}})
	tx2 := &fakeTx{req: invite(t, "Supported: timer\r\nSession-Expires: 200\r\n")}
	s2.OnRequest(tx2, tx2.req)
	if last(tx2).StatusCode != 422 || hdr(last(tx2), "Min-SE") != "300" {
		t.Fatalf("%v", codes(tx2))
	}
	// the timer is off without Expires: the INVITE goes through
	_, s3, a3 := newUpdServer(t, ServerConfig{})
	a3.onInvite = func(c *Call) { _, _ = c.Accept("", nil) }
	tx3 := &fakeTx{req: invite(t, "Supported: timer\r\nSession-Expires: 60\r\n")}
	s3.OnRequest(tx3, tx3.req)
	if last(tx3).StatusCode != 200 || hdr(last(tx3), "Session-Expires") != "" {
		t.Fatalf("%v", codes(tx3))
	}
	// the floor also applies to our own Expires
	_, _, _, _, ok := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 30 * time.Second}}, "Supported: timer\r\n")
	if hdr(ok, "Session-Expires") != "90;refresher=uas" {
		t.Fatalf("Session-Expires %q", hdr(ok, "Session-Expires"))
	}
}

// req: SST-004, SST-005, SST-006
func TestSessionNegotiationInAnswer(t *testing.T) {
	cases := []struct {
		name, extra, wantSE string
		require             bool
	}{
		{"uac refreshes", "Supported: timer\r\nSession-Expires: 1800;refresher=uac\r\n", "900;refresher=uac", true},
		{"uas refreshes", "Supported: timer\r\nSession-Expires: 1800;refresher=uas\r\n", "900;refresher=uas", true},
		{"not above the request", "Supported: timer\r\nSession-Expires: 600\r\n", "600;refresher=uas", true},
		{"no timer in request", "Supported: timer\r\n", "900;refresher=uas", true},
		{"caller without timer support", "", "900;refresher=uas", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, _, _, r := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 900 * time.Second}}, c.extra)
			if got := hdr(r, "Session-Expires"); got != c.wantSE {
				t.Fatalf("Session-Expires %q, want %q", got, c.wantSE)
			}
			if got := hasTag(r, "timer", "Require"); got != c.require {
				t.Fatalf("Require timer %v, want %v", got, c.require)
			}
			if !hasTag(r, "timer", "Supported") {
				t.Fatal("no Supported: timer")
			}
		})
	}
}

// req: SST-012, SST-015
// We are not the refresher: without a refresh the dialog ends before the interval
// runs out, by min(32 s, interval/3).
func TestSessionNonRefresherByes(t *testing.T) {
	e, _, a, d, _ := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 120 * time.Second}}, "Supported: timer\r\nSession-Expires: 120;refresher=uac\r\n")
	e.run(87 * time.Second)
	if len(e.byes) != 0 {
		t.Fatalf("BYE after 87 s: %d", len(e.byes))
	}
	e.run(2 * time.Second) // 120 - 32 = 88 s
	if len(e.byes) != 1 || e.byes[0].Method != "BYE" {
		t.Fatalf("no BYE at 88 s: %d", len(e.byes))
	}
	if d.State != Terminated || len(a.terminated) != 1 || a.terminated[0] != "session timer" {
		t.Fatalf("state %v terminated %v", d.State, a.terminated)
	}
	// short intervals use a third
	e2, _, _, _, _ := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 90 * time.Second}}, "Supported: timer\r\nSession-Expires: 90;refresher=uac\r\n")
	e2.run(59 * time.Second)
	if len(e2.byes) != 0 {
		t.Fatal("BYE before interval - interval/3")
	}
	e2.run(2 * time.Second)
	if len(e2.byes) != 1 {
		t.Fatalf("BYE at 60 s: %d", len(e2.byes))
	}
}

// req: SST-014, SST-010
// The peer refreshes by UPDATE: the answer carries Session-Expires and the timers start over.
func TestSessionPeerRefresh(t *testing.T) {
	e, s, a, d, _ := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 120 * time.Second}}, "Supported: timer\r\nSession-Expires: 120;refresher=uac\r\n")
	tag := d.ID.LocalTag
	a.onUpd = func(u *Update) { _ = u.Accept("", nil) }
	e.run(60 * time.Second)
	tx := &fakeTx{req: updateReq(t, tag, 8, "Supported: timer\r\nSession-Expires: 120;refresher=uac\r\n")}
	s.OnRequest(tx, tx.req)
	r := last(tx)
	if r.StatusCode != 200 || hdr(r, "Session-Expires") != "120;refresher=uac" || !hasTag(r, "timer", "Require") {
		t.Fatalf("%v Session-Expires %q", codes(tx), hdr(r, "Session-Expires"))
	}
	e.run(60 * time.Second) // 120 s after the start, 60 s after the refresh
	if len(e.byes) != 0 {
		t.Fatal("BYE although the peer refreshed")
	}
	e.run(29 * time.Second) // 60 + 88 = 148 s
	if len(e.byes) != 1 {
		t.Fatalf("no BYE after the second interval: %d", len(e.byes))
	}
}

// req: SST-014
func TestSessionPeerRefreshTooShort(t *testing.T) {
	e, s, a, d, _ := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 300 * time.Second}}, "Supported: timer\r\nSession-Expires: 300;refresher=uac\r\n")
	a.onUpd = func(u *Update) { t.Fatal("handler reached") }
	tx := &fakeTx{req: updateReq(t, d.ID.LocalTag, 8, "Session-Expires: 60;refresher=uac\r\n")}
	s.OnRequest(tx, tx.req)
	if last(tx).StatusCode != 422 || hdr(last(tx), "Min-SE") != "90" {
		t.Fatalf("%v", codes(tx))
	}
	_ = e
}

// req: SST-009, SST-010, SST-013
// We are the refresher: an UPDATE at half the interval; the answer renews the timers.
func TestSessionWeRefreshByUpdate(t *testing.T) {
	e, _, a, d, _ := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 120 * time.Second}}, "Supported: timer\r\nAllow: INVITE, ACK, BYE, UPDATE\r\n")
	e.run(59 * time.Second)
	if len(e.byes) != 0 {
		t.Fatal("refresh before half the interval")
	}
	e.run(2 * time.Second)
	if len(e.byes) != 1 || e.byes[0].Method != "UPDATE" {
		t.Fatalf("no UPDATE at 60 s: %d", len(e.byes))
	}
	r := e.byes[0]
	if se := hdr(r, "Session-Expires"); se != "120;refresher=uac" {
		t.Fatalf("Session-Expires %q", se)
	}
	e.tus[0].OnResponse(nil, syntax.NewResponse(r, 200, ""))
	e.run(60 * time.Second) // the next refresh is due 60 s after the first
	if len(e.byes) != 2 || e.byes[1].Method != "UPDATE" {
		t.Fatalf("second refresh missing: %d", len(e.byes))
	}
	// no answer until the interval ends: BYE at 60+60+... the expiry is 120 s after the last 2xx
	e.run(61 * time.Second)
	if len(e.byes) != 3 || e.byes[2].Method != "BYE" || d.State != Terminated || a.terminated[len(a.terminated)-1] != "session timer" {
		t.Fatalf("requests %d state %v", len(e.byes), d.State)
	}
}

// req: SST-011
func TestSessionRefreshFailures(t *testing.T) {
	up := "Supported: timer\r\nAllow: INVITE, ACK, BYE, UPDATE\r\n"
	// 481: the peer lost the dialog, so we hang up
	e, _, a, d, _ := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 120 * time.Second}}, up)
	e.run(61 * time.Second)
	e.tus[0].OnResponse(nil, syntax.NewResponse(e.byes[0], 481, ""))
	if d.State != Terminated || len(a.terminated) == 0 {
		t.Fatalf("state %v after 481", d.State)
	}
	// 422: once more, with the Min-SE of the answer
	e2, _, _, d2, _ := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 120 * time.Second}}, up)
	e2.run(61 * time.Second)
	r422 := syntax.NewResponse(e2.byes[0], 422, "")
	r422.Headers.Add("Min-SE", "150")
	e2.tus[0].OnResponse(nil, r422)
	if len(e2.byes) != 2 || e2.byes[1].Method != "UPDATE" {
		t.Fatalf("no new UPDATE after 422: %d", len(e2.byes))
	}
	if hdr(e2.byes[1], "Min-SE") != "150" {
		t.Fatalf("Min-SE %q", hdr(e2.byes[1], "Min-SE"))
	}
	if se, _, _ := parseSE(e2.byes[1]); se < 150*time.Second {
		t.Fatalf("interval %v below Min-SE", se)
	}
	// a second 422 does not loop
	e2.tus[1].OnResponse(nil, r422)
	if len(e2.byes) != 2 || d2.State == Terminated {
		t.Fatalf("looped: %d requests", len(e2.byes))
	}
	// another error keeps the session
	e3, _, _, d3, _ := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 120 * time.Second}}, up)
	e3.run(61 * time.Second)
	e3.tus[0].OnResponse(nil, syntax.NewResponse(e3.byes[0], 500, ""))
	if d3.State != Confirmed || len(e3.byes) != 1 {
		t.Fatalf("state %v requests %d", d3.State, len(e3.byes))
	}
}

// req: SST-009
// A peer without UPDATE in Allow is made the refresher; we send nothing and end
// the dialog before the interval runs out if it does not refresh (RFC review V2).
func TestSessionNoUpdateNoRefresh(t *testing.T) {
	e, _, _, d, r := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 120 * time.Second}}, "Allow: INVITE, ACK, BYE\r\nSupported: timer\r\n")
	if hdr(r, "Session-Expires") != "120;refresher=uac" {
		t.Fatalf("Session-Expires %q", hdr(r, "Session-Expires"))
	}
	e.run(87 * time.Second)
	if len(e.byes) != 0 {
		t.Fatalf("sent %s without peer UPDATE", e.byes[0].Method)
	}
	e.run(2 * time.Second)
	if len(e.byes) != 1 || e.byes[0].Method != "BYE" || d.State != Terminated {
		t.Fatalf("requests %d state %v", len(e.byes), d.State)
	}
}

// req: SST-015
func TestSessionStopsWithDialog(t *testing.T) {
	e, s, a, d, _ := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 120 * time.Second}}, "Supported: timer\r\nSession-Expires: 120;refresher=uac\r\n")
	bye := &fakeTx{req: mk(t, "BYE", "call-1@192.0.2.10", "ftag", d.ID.LocalTag, "8", "")}
	s.OnRequest(bye, bye.req)
	e.run(300 * time.Second)
	if len(e.byes) != 0 || len(a.terminated) != 1 || a.terminated[0] != "bye" {
		t.Fatalf("requests %d terminated %v", len(e.byes), a.terminated)
	}
}

// req: SST-005
// RFC review F6 / V2: we refresh only with UPDATE. A caller that does not list
// it is made the refresher; one that also lacks timer support gets no timer.
func TestSessionNoUpdateFromPeer(t *testing.T) {
	_, _, _, _, r := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 900 * time.Second}}, "Allow: INVITE, ACK, BYE\r\nSupported: timer\r\n")
	if got := hdr(r, "Session-Expires"); got != "900;refresher=uac" {
		t.Fatalf("Session-Expires %q", got)
	}
	_, _, _, d, r2 := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 900 * time.Second}}, "Allow: INVITE, ACK, BYE\r\n")
	if hdr(r2, "Session-Expires") != "" || d.sess != nil {
		t.Fatalf("timer without a way to refresh: %q", hdr(r2, "Session-Expires"))
	}
}

// req: SST-009
// Review F3: a refresh we send as UAS carries our Min-SE.
func TestUASRefreshCarriesMinSE(t *testing.T) {
	e, _, _, _, _ := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 120 * time.Second, MinSE: 100 * time.Second}}, "Supported: timer\r\n")
	e.run(61 * time.Second)
	if len(e.byes) != 1 || e.byes[0].Method != "UPDATE" {
		t.Fatalf("requests %d", len(e.byes))
	}
	if got := hdr(e.byes[0], "Min-SE"); got != "100" {
		t.Fatalf("Min-SE %q", got)
	}
}
