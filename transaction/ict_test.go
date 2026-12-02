package transaction

import (
	"testing"
	"time"

	"sipstack/syntax"
)

func newICT(t *testing.T, dstTCP bool) (*env, ClientTx, *syntax.Message) {
	e := newEnv(t, Config{})
	req := request(t, "INVITE", "z9hG4bKc1", "c1", 1)
	dst := e.udp()
	if dstTCP {
		dst = e.tcp()
	}
	tx, err := e.m.NewClient(req, dst, e.tu)
	if err != nil {
		t.Fatal(err)
	}
	return e, tx, req
}

// req: ICT-01
func TestICT01_Start(t *testing.T) {
	e, tx, _ := newICT(t, false)
	wantState(t, tx, Calling)
	if n := e.tp.count(isReq("INVITE")); n != 1 {
		t.Fatalf("sent %d", n)
	}
	if e.w.Active() != 2 { // Timer A and Timer B
		t.Fatalf("active timers %d, want 2", e.w.Active())
	}
}

// req: ICT-02
func TestICT02_TimerA(t *testing.T) {
	e, _, _ := newICT(t, false)
	e.adv(31900 * time.Millisecond)
	eqDurs(t, e.tp.times(isReq("INVITE")), 0, .5, 1.5, 3.5, 7.5, 15.5, 31.5)
}

// req: ICT-03
func TestICT03_TimerB(t *testing.T) {
	e, tx, _ := newICT(t, false)
	e.adv(31900 * time.Millisecond)
	wantState(t, tx, Calling)
	e.adv(100 * time.Millisecond)
	wantState(t, tx, Terminated)
	if e.tu.n("timeout") != 1 || e.tu.n("term") != 1 {
		t.Fatalf("events %v", e.tu.ev)
	}
	e.adv(40 * time.Second)
	if n := e.tp.count(isReq("INVITE")); n != 7 {
		t.Fatalf("retransmission after Terminated: %d sends", n)
	}
}

// req: ICT-04, ICT-07
func TestICT04_Provisional(t *testing.T) {
	e, tx, req := newICT(t, false)
	e.adv(200 * time.Millisecond)
	e.in(respond(req, 180), e.udp())
	wantState(t, tx, Proceeding)
	e.in(respond(req, 183), e.udp())
	wantState(t, tx, Proceeding)
	if e.tu.n("resp:180") != 1 || e.tu.n("resp:183") != 1 {
		t.Fatalf("events %v", e.tu.ev)
	}
	e.adv(60 * time.Second)
	if n := e.tp.count(isReq("INVITE")); n != 1 {
		t.Fatalf("retransmitted after 1xx: %d", n)
	}
	if e.tu.n("timeout") != 0 {
		t.Fatal("Timer B still ran in Proceeding")
	}
}

// req: ICT-05, ICT-10, ICT-11
func TestICT05_Accepted(t *testing.T) {
	e, tx, req := newICT(t, false)
	e.in(respond(req, 200), e.udp())
	wantState(t, tx, Accepted)
	if e.tu.n("resp:200") != 1 {
		t.Fatalf("events %v", e.tu.ev)
	}
	if n := e.tp.count(isReq("ACK")); n != 0 {
		t.Fatalf("transaction sent an ACK for a 2xx: %d", n)
	}
	e.in(respond(req, 200), e.udp()) // retransmission or other fork
	if e.tu.n("resp:200") != 2 {
		t.Fatalf("2xx in Accepted must reach the TU: %v", e.tu.ev)
	}
	e.adv(31900 * time.Millisecond)
	wantState(t, tx, Accepted)
	e.adv(100 * time.Millisecond)
	wantState(t, tx, Terminated)
}

// req: ICT-06, ICT-08, ICT-09
func TestICT06_Completed(t *testing.T) {
	e, tx, req := newICT(t, false)
	e.in(respond(req, 486), e.udp())
	wantState(t, tx, Completed)
	if e.tp.count(isReq("ACK")) != 1 || e.tu.n("resp:486") != 1 {
		t.Fatalf("events %v acks %d", e.tu.ev, e.tp.count(isReq("ACK")))
	}
	e.in(respond(req, 486), e.udp()) // retransmitted final response
	if e.tp.count(isReq("ACK")) != 2 || e.tu.n("resp:486") != 1 {
		t.Fatalf("ACK must be resent without bothering the TU: %v", e.tu.ev)
	}
	e.adv(31900 * time.Millisecond)
	wantState(t, tx, Completed)
	e.adv(100 * time.Millisecond)
	wantState(t, tx, Terminated)
	if e.tu.n("term") != 1 {
		t.Fatalf("events %v", e.tu.ev)
	}
}

// req: ICT-12
func TestICT12_TransportError(t *testing.T) {
	e := newEnv(t, Config{})
	e.tp.fail = errSend
	tx, _ := e.m.NewClient(request(t, "INVITE", "z9hG4bKc1", "c1", 1), e.udp(), e.tu)
	wantState(t, tx, Terminated)
	if e.tu.n("terr") != 1 || e.tu.n("term") != 1 {
		t.Fatalf("events %v", e.tu.ev)
	}
	// later, in a running transaction
	e2, tx2, _ := newICT(t, false)
	e2.tp.fail = errSend
	e2.adv(600 * time.Millisecond) // Timer A tries to resend
	wantState(t, tx2, Terminated)
	if e2.tu.n("terr") != 1 || e2.w.Active() != 0 {
		t.Fatalf("events %v active %d", e2.tu.ev, e2.w.Active())
	}
}

// req: ICT-13
func TestICT13_AckFields(t *testing.T) {
	e, _, req := newICT(t, false)
	resp := respond(req, 486)
	e.in(resp, e.udp())
	var ack *syntax.Message
	for _, s := range e.tp.sent {
		if s.msg.IsRequest && s.msg.Method == "ACK" {
			ack = s.msg
		}
	}
	if ack == nil {
		t.Fatal("no ACK")
	}
	if !ack.RequestURI.Equal(req.RequestURI) {
		t.Errorf("Request-URI %v", ack.RequestURI)
	}
	get := func(m *syntax.Message, h string) string { v, _ := m.Headers.Get(h); return v }
	for _, h := range []string{"Call-ID", "From", "Via"} {
		if get(ack, h) != get(req, h) {
			t.Errorf("%s: %q vs %q", h, get(ack, h), get(req, h))
		}
	}
	if get(ack, "To") != get(resp, "To") {
		t.Errorf("To must come from the response: %q", get(ack, "To"))
	}
	if get(ack, "CSeq") != "1 ACK" {
		t.Errorf("CSeq %q", get(ack, "CSeq"))
	}
	if get(ack, "Route") != get(req, "Route") {
		t.Errorf("Route %q", get(ack, "Route"))
	}
}

// req: TMR-003
func TestTMR003_ReliableTransport(t *testing.T) {
	e, tx, req := newICT(t, true)
	if e.w.Active() != 1 { // only Timer B
		t.Fatalf("active %d", e.w.Active())
	}
	e.adv(20 * time.Second)
	if n := e.tp.count(isReq("INVITE")); n != 1 {
		t.Fatalf("retransmitted on TCP: %d", n)
	}
	e.in(respond(req, 486), e.tcp())
	wantState(t, tx, Terminated) // Timer D = 0
	if e.w.Active() != 0 {
		t.Fatalf("timers left: %d", e.w.Active())
	}
}
