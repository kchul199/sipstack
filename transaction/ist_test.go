package transaction

import (
	"testing"
	"time"

	"sipstack/transport"
)

func newIST(t *testing.T, a func(*env) transport.Addr) (*env, *recTU, ServerTx) {
	e := newEnv(t, Config{})
	addr := e.udp()
	if a != nil {
		addr = a(e)
	}
	e.in(request(t, "INVITE", "z9hG4bKs1", "c1", 1), addr)
	if e.tu.srv == nil {
		t.Fatal("TU got no request")
	}
	return e, e.tu, e.tu.srv
}

// req: IST-01
func TestIST01_Start(t *testing.T) {
	e, tu, tx := newIST(t, nil)
	wantState(t, tx, Proceeding)
	if tu.n("req:INVITE") != 1 || e.tp.count(isResp(100)) != 1 {
		t.Fatalf("events %v, 100s %d", tu.ev, e.tp.count(isResp(100)))
	}
	e2 := newEnv(t, Config{NoAuto100: true})
	e2.in(request(t, "INVITE", "z9hG4bKs1", "c1", 1), e2.udp())
	if e2.tp.count(isResp(100)) != 0 {
		t.Fatal("NoAuto100 ignored")
	}
}

// req: IST-02, MAT-03
func TestIST02_RetransmittedInvite(t *testing.T) {
	e, tu, _ := newIST(t, nil)
	e.in(request(t, "INVITE", "z9hG4bKs1", "c1", 1), e.udp())
	if tu.n("req:INVITE") != 1 || e.tp.count(isResp(100)) != 2 || e.m.Len() != 1 {
		t.Fatalf("events %v 100s %d len %d", tu.ev, e.tp.count(isResp(100)), e.m.Len())
	}
}

// req: IST-03
func TestIST03_Provisional(t *testing.T) {
	e, _, tx := newIST(t, nil)
	if err := tx.Respond(respond(tx.Request(), 180)); err != nil {
		t.Fatal(err)
	}
	wantState(t, tx, Proceeding)
	if e.tp.count(isResp(180)) != 1 {
		t.Fatal("180 not sent")
	}
	e.in(request(t, "INVITE", "z9hG4bKs1", "c1", 1), e.udp())
	if e.tp.count(isResp(180)) != 2 {
		t.Fatal("retransmission must repeat the last provisional response")
	}
}

// req: IST-04, IST-11, IST-12, IST-13, IST-14
func TestIST04_Accepted(t *testing.T) {
	e, tu, tx := newIST(t, nil)
	if err := tx.Respond(respond(tx.Request(), 200)); err != nil {
		t.Fatal(err)
	}
	wantState(t, tx, Accepted)
	before := len(e.tp.sent)
	e.in(request(t, "INVITE", "z9hG4bKs1", "c1", 1), e.udp()) // IST-11
	if len(e.tp.sent) != before || tu.n("req:INVITE") != 1 {
		t.Fatalf("INVITE retransmission in Accepted must be absorbed: %v", tu.ev)
	}
	if err := tx.Respond(respond(tx.Request(), 200)); err != nil { // IST-12
		t.Fatal(err)
	}
	e.adv(20 * time.Second)
	if n := e.tp.count(isResp(200)); n != 2 {
		t.Fatalf("200 sent %d times; the transaction must not retransmit 2xx", n)
	}
	ack := ackFor(tx.Request(), "z9hG4bKs1")
	e.in(ack, e.udp()) // IST-13
	if tu.n("req:ACK") != 1 || tu.n("stray") != 0 {
		t.Fatalf("events %v", tu.ev)
	}
	if err := tx.Respond(respond(tx.Request(), 486)); err == nil {
		t.Fatal("a failure response after 2xx must be refused")
	}
	wantState(t, tx, Accepted)
	e.adv(11900 * time.Millisecond)
	wantState(t, tx, Accepted)
	e.adv(100 * time.Millisecond)
	wantState(t, tx, Terminated) // Timer L = 32s from the first 2xx
	if tu.n("term") != 1 {
		t.Fatalf("events %v", tu.ev)
	}
}

// req: IST-05, IST-06, IST-07, IST-09
func TestIST05_Completed(t *testing.T) {
	e, tu, tx := newIST(t, nil)
	if err := tx.Respond(respond(tx.Request(), 486)); err != nil {
		t.Fatal(err)
	}
	wantState(t, tx, Completed)
	e.in(request(t, "INVITE", "z9hG4bKs1", "c1", 1), e.udp()) // IST-09
	if e.tp.count(isResp(486)) != 2 {
		t.Fatal("final response not resent for INVITE retransmission")
	}
	e.adv(12 * time.Second)
	// sent at 0, immediate resend (IST-09), then G at .5, 1.5, 3.5, 7.5, 11.5
	eqDurs(t, e.tp.times(isResp(486)), 0, 0, .5, 1.5, 3.5, 7.5, 11.5)
	e.adv(20 * time.Second)
	wantState(t, tx, Terminated)
	if tu.n("timeout") != 1 { // IST-07 at 32s
		t.Fatalf("events %v", tu.ev)
	}
}

// req: IST-08, IST-10, MAT-04
func TestIST08_Confirmed(t *testing.T) {
	e, tu, tx := newIST(t, nil)
	tx.Respond(respond(tx.Request(), 486))
	e.adv(700 * time.Millisecond)
	e.in(ackFor(tx.Request(), "z9hG4bKs1"), e.udp())
	wantState(t, tx, Confirmed)
	n := e.tp.count(isResp(486))
	e.adv(4900 * time.Millisecond)
	wantState(t, tx, Confirmed)
	e.adv(100 * time.Millisecond)
	wantState(t, tx, Terminated)
	if e.tp.count(isResp(486)) != n || tu.n("timeout") != 0 {
		t.Fatalf("retransmission continued after ACK: %v", tu.ev)
	}
}

// req: IST-15
func TestIST15_TransportError(t *testing.T) {
	e := newEnv(t, Config{})
	e.tp.fail = errSend
	e.in(request(t, "INVITE", "z9hG4bKs1", "c1", 1), e.udp())
	if e.tu.n("terr") != 1 || e.m.Len() != 0 {
		t.Fatalf("events %v len %d", e.tu.ev, e.m.Len())
	}
}

// req: TMR-003
func TestIST_ReliableTransport(t *testing.T) {
	e, tu, tx := newIST(t, func(e *env) transport.Addr { return e.tcp() })
	tx.Respond(respond(tx.Request(), 486))
	e.adv(20 * time.Second)
	if n := e.tp.count(isResp(486)); n != 1 {
		t.Fatalf("Timer G ran on TCP: %d sends", n)
	}
	e.in(ackFor(tx.Request(), "z9hG4bKs1"), e.tcp())
	wantState(t, tx, Terminated) // Timer I = 0
	if tu.n("term") != 1 {
		t.Fatalf("events %v", tu.ev)
	}
}
