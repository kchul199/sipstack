package ua

import (
	"testing"
	"time"

	"sipstack/syntax"
	"sipstack/transport"
)

// The shared in-dialog layer (S1-06) gives the UAS side what only the UAC
// side had: a 491 to our UPDATE is retried once after the glare delay.
//
// req: UPD-009
func TestServerUpdateRetriesAfter491(t *testing.T) {
	e, s, _, d, _ := srvWith(t, ServerConfig{}, "")
	var got []int
	s.Update(d, ReinviteOpts{}, func(c int, _ *syntax.Message) { got = append(got, c) })
	if len(e.byes) != 1 {
		t.Fatalf("sent %d", len(e.byes))
	}
	e.tus[0].OnResponse(nil, syntax.NewResponse(e.byes[0], 491, ""))
	if len(got) != 0 {
		t.Fatalf("491 reported before the retry: %v", got)
	}
	e.run(2100 * time.Millisecond) // we are not the Call-ID owner: 0 to 2 s
	if len(e.byes) != 2 || e.byes[1].Method != "UPDATE" {
		t.Fatalf("no retry after 491: %d", len(e.byes))
	}
	c1, _ := e.byes[0].CSeq()
	c2, _ := e.byes[1].CSeq()
	if c2.Num != c1.Num+1 {
		t.Fatalf("retry CSeq %d after %d", c2.Num, c1.Num)
	}
	// a second 491 is final
	e.tus[1].OnResponse(nil, syntax.NewResponse(e.byes[1], 491, ""))
	if len(got) != 1 || got[0] != 491 || d.upd != nil {
		t.Fatalf("callbacks %v slot %v", got, d.upd)
	}
	e.run(5 * time.Second)
	if len(e.byes) != 2 {
		t.Fatalf("third UPDATE: %d", len(e.byes))
	}
}

// Before S1-06, a session refresh that found an UPDATE of the app in flight
// was reported as failed and the UAS sent BYE. Now the refresh waits for the
// expiry timer instead, and the app's UPDATE answer does not end the call.
//
// req: SST-010
func TestServerRefreshWhileAppUpdateKeepsCall(t *testing.T) {
	e, s, _, d, _ := srvWith(t, ServerConfig{Session: SessionConfig{Expires: 120 * time.Second}}, "Supported: timer\r\n")
	e.run(59 * time.Second)
	s.Update(d, ReinviteOpts{}, func(int, *syntax.Message) {}) // the app's UPDATE, left open
	e.run(2 * time.Second)                                     // the refresh is due now
	for _, r := range e.byes {
		if r.Method == "BYE" {
			t.Fatal("BYE while an UPDATE was in flight")
		}
	}
	if d.State != Confirmed {
		t.Fatalf("state %v", d.State)
	}
	// the app's UPDATE succeeds; the session still ends at expiry if nothing refreshed it
	e.tus[0].OnResponse(nil, syntax.NewResponse(e.byes[0], 200, ""))
	if d.State != Confirmed {
		t.Fatalf("state after the 200: %v", d.State)
	}
}

// The dialog ending aborts an UPDATE of ours on either side: fn gets 0 once
// and a late answer is ignored.
//
// req: UPD-008
func TestUpdateAbortedWhenDialogEnds(t *testing.T) {
	e, s, _, d, _ := srvWith(t, ServerConfig{}, "")
	var got []int
	s.Update(d, ReinviteOpts{}, func(c int, _ *syntax.Message) { got = append(got, c) })
	abortUpdate(d)
	e.tus[0].OnResponse(nil, syntax.NewResponse(e.byes[0], 200, ""))
	if len(got) != 1 || got[0] != 0 || d.upd != nil {
		t.Fatalf("callbacks %v", got)
	}
}

// No answer to our UPDATE (timeout or transport error) ends the dialog on
// both sides (UPD-010), through the transaction user the UPDATE was sent with.
//
// req: UPD-010
func TestUpdateTimeoutEndsDialog(t *testing.T) {
	for _, fail := range []string{"timeout", "transport"} {
		e, s, a, d, _ := srvWith(t, ServerConfig{}, "")
		var got []int
		s.Update(d, ReinviteOpts{}, func(c int, _ *syntax.Message) { got = append(got, c) })
		if fail == "timeout" {
			e.tus[0].OnTimeout(nil)
		} else {
			e.tus[0].OnTransportError(nil, nil)
		}
		if len(got) != 1 || got[0] != 0 || d.State != Terminated || len(a.terminated) != 1 {
			t.Fatalf("%s: callbacks %v state %v terminated %v", fail, got, d.State, a.terminated)
		}
		e.tus[0].OnTimeout(nil) // a second failure report changes nothing
		if len(got) != 1 {
			t.Fatalf("%s: reported twice", fail)
		}
	}
}

// The UAS side sends its own re-INVITE (S1-06, needed by the B2BUA for hold,
// B2B-012): CSeq from the dialog, the 2xx is ACKed with that CSeq, a 491 is
// retried after the glare delay, and the peer's re-INVITE meanwhile gets 491.
//
// req: UAC-010, UAC-011, UAS-014
func TestServerReinvite(t *testing.T) {
	e, s, a, d, _ := srvWith(t, ServerConfig{}, "")
	var got []int
	s.Reinvite(d, ReinviteOpts{ContentType: SDPType, Body: []byte("v=0\r\n")}, func(c int, _ *syntax.Message) { got = append(got, c) })
	if len(e.byes) != 1 || e.byes[0].Method != "INVITE" {
		t.Fatalf("sent %d", len(e.byes))
	}
	re := e.byes[0]
	cs, _ := re.CSeq()
	if cs.Num != 1 || re.RequestURI.String() != d.RemoteTarget.String() {
		t.Fatalf("CSeq %v target %s", cs, re.RequestURI.String())
	}
	if ct, _ := re.Headers.Get("Contact"); ct == "" || string(re.Body) != "v=0\r\n" {
		t.Fatalf("Contact %q body %q", ct, re.Body)
	}
	// the peer's re-INVITE while ours is outstanding: 491
	in := &fakeTx{req: mk(t, "INVITE", d.ID.CallID, d.ID.RemoteTag, d.ID.LocalTag, "8", "Contact: <sip:alice@192.0.2.10>\r\n")}
	s.OnRequest(in, in.req)
	if last(in).StatusCode != 491 {
		t.Fatalf("glare: %v", codes(in))
	}
	// 491 to ours: retried after the glare delay with a new CSeq
	e.tus[0].OnResponse(nil, syntax.NewResponse(re, 491, ""))
	e.run(2100 * time.Millisecond)
	if len(e.byes) != 2 {
		t.Fatalf("no retry: %d", len(e.byes))
	}
	re2 := e.byes[1]
	if c2, _ := re2.CSeq(); c2.Num != 2 {
		t.Fatalf("retry CSeq %v", c2)
	}
	ok := syntax.NewResponse(re2, 200, "")
	ok.Headers.Add("Contact", "<sip:alice@192.0.2.99:5060>")
	e.tus[1].OnResponse(nil, ok)
	if len(got) != 1 || got[0] != 200 || d.reinv != nil {
		t.Fatalf("callbacks %v", got)
	}
	if len(e.acks) != 1 {
		t.Fatalf("acks %d", len(e.acks))
	}
	if acs, _ := e.acks[0].CSeq(); acs.Num != 2 || acs.Method != "ACK" || e.acks[0].RequestURI.String() != "sip:alice@192.0.2.99:5060" {
		t.Fatalf("ACK CSeq %v to %s", acs, e.acks[0].RequestURI.String())
	}
	// a 2xx repeated after the transaction: ACKed again from the stray path
	s.OnStray(transport.Inbound{Msg: ok})
	if len(e.acks) != 2 || s.Stats.ReACK.Load() != 1 {
		t.Fatalf("stray 2xx: acks %d", len(e.acks))
	}
	if d.State != Confirmed || len(a.terminated) != 0 {
		t.Fatalf("state %v", d.State)
	}
}
