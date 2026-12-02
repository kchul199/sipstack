package transaction

import (
	"testing"
	"time"

	"sipstack/syntax"
)

func newNICT(t *testing.T, tcp bool) (*env, ClientTx, *syntax.Message) {
	e := newEnv(t, Config{})
	req := request(t, "OPTIONS", "z9hG4bKn1", "c2", 1)
	dst := e.udp()
	if tcp {
		dst = e.tcp()
	}
	tx, err := e.m.NewClient(req, dst, e.tu)
	if err != nil {
		t.Fatal(err)
	}
	return e, tx, req
}

// req: NICT-01
func TestNICT01_Start(t *testing.T) {
	e, tx, _ := newNICT(t, false)
	wantState(t, tx, Trying)
	if e.tp.count(isReq("OPTIONS")) != 1 || e.w.Active() != 2 {
		t.Fatalf("sent %d, timers %d", e.tp.count(isReq("OPTIONS")), e.w.Active())
	}
}

// req: NICT-02
func TestNICT02_TimerE(t *testing.T) {
	e, _, _ := newNICT(t, false)
	e.adv(15900 * time.Millisecond)
	eqDurs(t, e.tp.times(isReq("OPTIONS")), 0, .5, 1.5, 3.5, 7.5, 11.5, 15.5)
}

// req: NICT-03, NICT-05
func TestNICT03_ProceedingRetransmits(t *testing.T) {
	e, tx, req := newNICT(t, false)
	e.adv(200 * time.Millisecond)
	e.in(respond(req, 100), e.udp())
	wantState(t, tx, Proceeding)
	if e.tu.n("resp:100") != 1 {
		t.Fatalf("events %v", e.tu.ev)
	}
	e.adv(13 * time.Second)
	ts := e.tp.times(isReq("OPTIONS"))
	// the pending Timer E fires at 0.5s, then every T2
	eqDurs(t, ts, 0, .5, 4.5, 8.5, 12.5)
}

// req: NICT-04
func TestNICT04_TimerF(t *testing.T) {
	e, tx, _ := newNICT(t, false)
	e.adv(31900 * time.Millisecond)
	wantState(t, tx, Trying)
	e.adv(100 * time.Millisecond)
	wantState(t, tx, Terminated)
	if e.tu.n("timeout") != 1 || e.w.Active() != 0 {
		t.Fatalf("events %v active %d", e.tu.ev, e.w.Active())
	}
}

// req: NICT-06, NICT-07, NICT-08
func TestNICT06_Completed(t *testing.T) {
	e, tx, req := newNICT(t, false)
	e.in(respond(req, 200), e.udp())
	wantState(t, tx, Completed)
	n := e.tp.count(isReq("OPTIONS"))
	e.in(respond(req, 200), e.udp()) // retransmission is absorbed
	if e.tu.n("resp:200") != 1 {
		t.Fatalf("events %v", e.tu.ev)
	}
	e.adv(4900 * time.Millisecond)
	wantState(t, tx, Completed)
	e.adv(100 * time.Millisecond)
	wantState(t, tx, Terminated)
	if e.tp.count(isReq("OPTIONS")) != n {
		t.Fatal("retransmitted after final response")
	}
}

// req: NICT-09
func TestNICT09_TransportError(t *testing.T) {
	e, tx, _ := newNICT(t, false)
	e.tp.fail = errSend
	e.adv(600 * time.Millisecond)
	wantState(t, tx, Terminated)
	if e.tu.n("terr") != 1 || e.w.Active() != 0 {
		t.Fatalf("events %v", e.tu.ev)
	}
}

// req: TMR-003
func TestNICT_Reliable(t *testing.T) {
	e, tx, req := newNICT(t, true)
	e.adv(10 * time.Second)
	if e.tp.count(isReq("OPTIONS")) != 1 {
		t.Fatal("Timer E ran on TCP")
	}
	e.in(respond(req, 200), e.tcp())
	wantState(t, tx, Terminated) // Timer K = 0
}

func newNIST(t *testing.T, tcp bool) (*env, ServerTx) {
	e := newEnv(t, Config{})
	a := e.udp()
	if tcp {
		a = e.tcp()
	}
	e.in(request(t, "OPTIONS", "z9hG4bKo1", "c3", 1), a)
	return e, e.tu.srv
}

// req: NIST-01, NIST-02
func TestNIST01_Start(t *testing.T) {
	e, tx := newNIST(t, false)
	wantState(t, tx, Trying)
	if e.tu.n("req:OPTIONS") != 1 || len(e.tp.sent) != 0 {
		t.Fatalf("events %v sent %d", e.tu.ev, len(e.tp.sent))
	}
	e.in(request(t, "OPTIONS", "z9hG4bKo1", "c3", 1), e.udp())
	if e.tu.n("req:OPTIONS") != 1 || len(e.tp.sent) != 0 {
		t.Fatal("retransmission in Trying must be dropped")
	}
}

// req: NIST-03, NIST-05
func TestNIST03_Provisional100(t *testing.T) {
	e, tx := newNIST(t, false)
	if err := tx.Respond(respond(tx.Request(), 100)); err != nil {
		t.Fatal(err)
	}
	wantState(t, tx, Proceeding)
	e.in(request(t, "OPTIONS", "z9hG4bKo1", "c3", 1), e.udp())
	if e.tp.count(isResp(100)) != 2 {
		t.Fatal("last provisional response not resent")
	}
}

// req: NIST-04, NIST-06, NIST-07
func TestNIST04_Final(t *testing.T) {
	e, tx := newNIST(t, false)
	if err := tx.Respond(respond(tx.Request(), 200)); err != nil {
		t.Fatal(err)
	}
	wantState(t, tx, Completed)
	e.in(request(t, "OPTIONS", "z9hG4bKo1", "c3", 1), e.udp())
	if e.tp.count(isResp(200)) != 2 {
		t.Fatal("final response not resent")
	}
	if err := tx.Respond(respond(tx.Request(), 200)); err == nil {
		t.Fatal("second final response accepted")
	}
	e.adv(31900 * time.Millisecond)
	wantState(t, tx, Completed)
	e.adv(100 * time.Millisecond)
	wantState(t, tx, Terminated)
}

// req: NIST-08
func TestNIST08_TransportError(t *testing.T) {
	e, tx := newNIST(t, false)
	e.tp.fail = errSend
	if err := tx.Respond(respond(tx.Request(), 200)); err == nil {
		t.Fatal("no error returned")
	}
	if e.tu.n("terr") != 1 || e.m.Len() != 0 {
		t.Fatalf("events %v", e.tu.ev)
	}
}

// req: NIST-09, NIST-10
func TestNIST09_Delayed100(t *testing.T) {
	e, tx := newNIST(t, false)
	e.adv(3490 * time.Millisecond)
	if e.tp.count(isResp(100)) != 0 {
		t.Fatal("100 sent before T2 was reached")
	}
	e.adv(10 * time.Millisecond)
	if e.tp.count(isResp(100)) != 1 {
		t.Fatalf("100 count %d after 3.5s", e.tp.count(isResp(100)))
	}
	wantState(t, tx, Proceeding)
}

// req: NIST-11
func TestNIST11_ReliableMay100Anytime(t *testing.T) {
	e, tx := newNIST(t, true)
	e.adv(10 * time.Second)
	if len(e.tp.sent) != 0 {
		t.Fatal("transaction sent something on its own on TCP")
	}
	if err := tx.Respond(respond(tx.Request(), 100)); err != nil {
		t.Fatal(err)
	}
	if e.tp.count(isResp(100)) != 1 {
		t.Fatal("100 not sent")
	}
}

// req: NIST-12
func TestNIST12_OnlyProvisional100(t *testing.T) {
	e, tx := newNIST(t, false)
	for _, code := range []int{101, 180, 183, 199} {
		err := tx.Respond(respond(tx.Request(), code))
		if err != ErrProvisional || len(e.tp.sent) != 0 {
			t.Fatalf("%d: err %v sent %d", code, err, len(e.tp.sent))
		}
	}
	wantState(t, tx, Trying)
}

// req: NIST-13
func TestNIST13_NoRequestTimeoutResponse(t *testing.T) {
	e, _ := newNIST(t, false)
	e.adv(120 * time.Second)
	if e.tp.count(isResp(408)) != 0 {
		t.Fatal("408 generated by the transaction")
	}
}
