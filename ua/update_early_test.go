package ua

import (
	"testing"

	"sipstack/syntax"
)

type earlyApp struct {
	app
	fn func(u *Update)
}

func (a *earlyApp) OnEarlyUpdate(u *Update) { a.fn(u) }

func earlyUpdate(t *testing.T, toTag string, cseq, extra string) *syntax.Message {
	return mk(t, "UPDATE", "call-1@192.0.2.10", "ftag", toTag, cseq, "Contact: <sip:alice@203.0.113.50:5070>\r\n"+extra)
}

// ringing starts an incoming call with a reliable 183 and PRACKs it.
func ringing(t *testing.T, s *Server, a *app, body bool) (*Call, string) {
	t.Helper()
	var call *Call
	a.onInvite = func(c *Call) {
		call = c
		if body {
			_ = c.Reliable(183, "application/sdp", []byte("v=0\r\n"))
		} else {
			_ = c.Reliable(183, "", nil)
		}
	}
	tx := &fakeTx{req: invite(t, "Supported: 100rel\r\n")}
	s.OnRequest(tx, tx.req)
	to, _ := tx.resp[0].To()
	return call, to.Tag()
}

// req: UPD-013
// rfc-gap D2 (RFC 3311 §5.1): an UPDATE while the call rings reaches the app
// through EarlyUpdateHandler; its 200 carries our Contact, and its Contact is
// the remote target once the call is answered.
func TestEarlyUpdateReachesApp(t *testing.T) {
	a := &earlyApp{}
	var got *Update
	a.fn = func(u *Update) { got = u; _ = u.Accept("", nil) }
	_, s := newServer(t, &a.app, ServerConfig{Supported: []string{"100rel"}})
	s.app = a
	s.allow = s.allow + ", UPDATE"
	c, tag := ringing(t, s, &a.app, false)
	px := &fakeTx{req: prack(t, tag, 8, "1 7 INVITE")}
	s.OnRequest(px, px.req)
	ux := &fakeTx{req: earlyUpdate(t, tag, "9", "")}
	s.OnRequest(ux, ux.req)
	if got == nil || got.Call != c || got.Dialog != nil || last(ux).StatusCode != 200 || hdr(last(ux), "Contact") == "" {
		t.Fatalf("early UPDATE: %v", codes(ux))
	}
	d, err := c.Accept("", nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.RemoteTarget.Host != "203.0.113.50" || d.RemoteTarget.Port != 5070 {
		t.Fatalf("target %v", d.RemoteTarget)
	}
	if s.Stats.EarlyUpdateIn.Load() != 1 {
		t.Fatalf("stats %d", s.Stats.EarlyUpdateIn.Load())
	}
}

// req: UPD-013, UPD-014
// Without the handler: no body gives 200 from the stack, an offer gets 488.
// An offer while our reliable answer is not PRACKed waits (500 Retry-After);
// a lower CSeq gets 500; an unknown early dialog gets 481.
func TestEarlyUpdateRules(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{Supported: []string{"100rel"}})
	s.allow = s.allow + ", UPDATE"
	_, tag := ringing(t, s, a, true) // 183 with SDP, not PRACKed yet
	sdpHdr := "Content-Type: application/sdp\r\n"
	off := &fakeTx{req: earlyUpdate(t, tag, "8", sdpHdr)}
	off.req.Body = []byte("v=0\r\n")
	s.OnRequest(off, off.req)
	if r := last(off); r.StatusCode != 500 || hdr(r, "Retry-After") == "" {
		t.Fatalf("offer before PRACK: %v", codes(off))
	}
	px := &fakeTx{req: prack(t, tag, 9, "1 7 INVITE")}
	s.OnRequest(px, px.req)
	plain := &fakeTx{req: earlyUpdate(t, tag, "10", "")}
	s.OnRequest(plain, plain.req)
	if last(plain).StatusCode != 200 {
		t.Fatalf("no body, no handler: %v", codes(plain))
	}
	off2 := &fakeTx{req: earlyUpdate(t, tag, "11", sdpHdr)}
	off2.req.Body = []byte("v=0\r\n")
	s.OnRequest(off2, off2.req)
	if last(off2).StatusCode != 488 {
		t.Fatalf("offer, no handler: %v", codes(off2))
	}
	low := &fakeTx{req: earlyUpdate(t, tag, "10", "")}
	s.OnRequest(low, low.req)
	if last(low).StatusCode != 500 {
		t.Fatalf("low CSeq: %v", codes(low))
	}
	none := &fakeTx{req: earlyUpdate(t, "nosuchtag", "12", "")}
	s.OnRequest(none, none.req)
	if last(none).StatusCode != 481 {
		t.Fatalf("unknown early dialog: %v", codes(none))
	}
}

// req: UPD-014
// An early UPDATE the app never answers frees its slot when the transaction ends.
func TestEarlyUpdateSlotFreed(t *testing.T) {
	a := &earlyApp{fn: func(*Update) {}} // never answers
	_, s := newServer(t, &a.app, ServerConfig{Supported: []string{"100rel"}})
	s.app = a
	s.allow = s.allow + ", UPDATE"
	c, tag := ringing(t, s, &a.app, false)
	ux := &fakeTx{req: earlyUpdate(t, tag, "8", "")}
	s.OnRequest(ux, ux.req)
	if c.inUp == nil {
		t.Fatal("not pending")
	}
	busy := &fakeTx{req: earlyUpdate(t, tag, "9", "")}
	s.OnRequest(busy, busy.req)
	if last(busy).StatusCode != 500 {
		t.Fatalf("second while pending: %v", codes(busy))
	}
	s.OnTerminated(ux)
	if c.inUp != nil {
		t.Fatal("slot kept")
	}
}

// req: UPD-007, UPD-012
// An app with EarlyUpdateHandler gets UPDATE in Allow; a plain app without a
// session timer does not, and its early UPDATE is not handled.
func TestEarlyUpdateAllow(t *testing.T) {
	e := newEnv()
	s := NewServer(ServerConfig{Contact: "sip:bot@198.51.100.5:5060"}, newUAS(e, Config{}), &earlyApp{fn: func(*Update) {}})
	if !containsTok(s.allow, "UPDATE") {
		t.Fatalf("Allow %q", s.allow)
	}
	a := &app{}
	_, plain := newServer(t, a, ServerConfig{Supported: []string{"100rel"}})
	_, tag := ringing(t, plain, a, false)
	ux := &fakeTx{req: earlyUpdate(t, tag, "8", "")}
	plain.OnRequest(ux, ux.req)
	if c := last(ux).StatusCode; c != 405 {
		t.Fatalf("UPDATE not offered, got %d", c)
	}
}

func containsTok(list, tok string) bool {
	for _, x := range splitComma(list) {
		if x == tok {
			return true
		}
	}
	return false
}

func splitComma(s string) []string {
	var out []string
	cur := ""
	for _, r := range s + "," {
		switch r {
		case ',':
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
		case ' ':
		default:
			cur += string(r)
		}
	}
	return out
}
