package transaction

import (
	"errors"
	"testing"
	"time"

	"sipstack/syntax"
)

func sentCancels(e *env) []*syntax.Message {
	var out []*syntax.Message
	for _, s := range e.tp.sent {
		if isReq("CANCEL")(s.msg) {
			out = append(out, s.msg)
		}
	}
	return out
}

// req: UAC-005
func TestCancelWaitsForProvisional(t *testing.T) {
	e, _, req := newICT(t, false)
	if err := e.m.Cancel("z9hG4bKc1", nil); err != nil {
		t.Fatal(err)
	}
	e.adv(100 * time.Millisecond)
	if n := len(sentCancels(e)); n != 0 {
		t.Fatalf("CANCEL sent before any 1xx: %d", n)
	}
	e.in(respond(req, 180), e.udp())
	if n := len(sentCancels(e)); n != 1 {
		t.Fatalf("CANCEL after 180: %d", n)
	}
	e.in(respond(req, 183), e.udp()) // a second 1xx must not send another
	if n := len(sentCancels(e)); n != 1 {
		t.Fatalf("CANCEL count %d", n)
	}
}

// req: UAC-006
func TestCancelFields(t *testing.T) {
	e, _, req := newICT(t, false)
	e.in(respond(req, 180), e.udp())
	if err := e.m.Cancel("z9hG4bKc1", nil); err != nil {
		t.Fatal(err)
	}
	cs := sentCancels(e)
	if len(cs) != 1 {
		t.Fatalf("CANCEL count %d", len(cs))
	}
	c := cs[0]
	if c.RequestURI.String() != req.RequestURI.String() {
		t.Fatalf("Request-URI %s vs %s", c.RequestURI, req.RequestURI)
	}
	for _, h := range []string{"Call-ID", "From", "To"} {
		a, _ := c.Headers.Get(h)
		b, _ := req.Headers.Get(h)
		if a != b {
			t.Fatalf("%s %q vs %q", h, a, b)
		}
	}
	cv, _ := c.Via()
	rv, _ := req.Via()
	if len(cv) != 1 || cv[0].String() != rv[0].String() {
		t.Fatalf("Via %v vs %v", cv, rv)
	}
	cc, _ := c.CSeq()
	rc, _ := req.CSeq()
	if cc.Num != rc.Num || cc.Method != "CANCEL" {
		t.Fatalf("CSeq %v vs %v", cc, rc)
	}
	// the CANCEL is a client transaction of its own and its 200 reaches the TU
	e.in(respond(c, 200), e.udp())
	if e.tu.n("resp:200") != 1 {
		t.Fatalf("events %v", e.tu.ev)
	}
}

func TestCancelTooLateAndUnknown(t *testing.T) {
	e, _, req := newICT(t, false)
	if err := e.m.Cancel("nope", nil); !errors.Is(err, ErrNoTransaction) {
		t.Fatalf("unknown: %v", err)
	}
	e.in(respond(req, 200), e.udp())
	if err := e.m.Cancel("z9hG4bKc1", nil); !errors.Is(err, ErrTooLate) {
		t.Fatalf("after 2xx: %v", err)
	}
	if n := len(sentCancels(e)); n != 0 {
		t.Fatalf("CANCEL sent too late: %d", n)
	}
	e2, _, req2 := newICT(t, false)
	e2.in(respond(req2, 486), e2.udp())
	if err := e2.m.Cancel("z9hG4bKc1", nil); !errors.Is(err, ErrTooLate) {
		t.Fatalf("after 486: %v", err)
	}
}

// If the INVITE gets its final answer while the CANCEL still waits for a 1xx, nothing is sent.
func TestCancelWaitingDroppedByFinal(t *testing.T) {
	e, _, req := newICT(t, false)
	e.m.Cancel("z9hG4bKc1", nil)
	e.in(respond(req, 486), e.udp())
	if n := len(sentCancels(e)); n != 0 {
		t.Fatalf("CANCEL sent: %d", n)
	}
}

// A cancelled INVITE that never gets its final response ends 64*T1 after the
// CANCEL (§9.1), with a timeout to the TU (FRK-008).
// req: FRK-008
func TestCancelledInviteEndsWithoutFinal(t *testing.T) {
	e, tx, req := newICT(t, false)
	e.in(respond(req, 180), e.udp())
	if err := e.m.Cancel("z9hG4bKc1", nil); err != nil {
		t.Fatal(err)
	}
	e.adv(31 * time.Second)
	if tx.State() != Proceeding || e.tu.n("timeout") != 0 {
		t.Fatalf("ended early: %v %v", tx.State(), e.tu.ev)
	}
	e.adv(2 * time.Second)
	if tx.State() != Terminated || e.tu.n("timeout") < 1 {
		t.Fatalf("not ended: %v %v", tx.State(), e.tu.ev)
	}
}
