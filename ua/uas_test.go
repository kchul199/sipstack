package ua

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/internal/shard"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

const t1 = 500 * time.Millisecond

var peer = transport.Addr{Proto: transport.ProtoUDP, Remote: netip.MustParseAddrPort("192.0.2.10:5060")}

type sent struct {
	at  time.Duration
	msg *syntax.Message
}

type env struct {
	clk   *clock.Fake
	wheel *shard.Wheel
	start time.Time
	tpOut []sent
	byes  []*syntax.Message
	byeTo []netip.AddrPort
	tus   []transaction.TU
	acks  []*syntax.Message
}

func newEnv() *env {
	st := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := clock.NewFake(st)
	return &env{clk: c, start: st, wheel: shard.NewWheel(c, 10*time.Millisecond, 4096)}
}

func (e *env) Send(_ context.Context, _ transport.Addr, m *syntax.Message) error {
	e.tpOut = append(e.tpOut, sent{e.clk.Now().Sub(e.start), m.Clone()})
	return nil
}

func (e *env) SendReq(req *syntax.Message, dst netip.AddrPort, tu transaction.TU) error {
	e.tus = append(e.tus, tu)
	e.byes = append(e.byes, req)
	e.byeTo = append(e.byeTo, dst)
	return nil
}

func (e *env) run(d time.Duration) {
	for end := e.clk.Now().Add(d); e.clk.Now().Before(end); {
		e.clk.Advance(10 * time.Millisecond)
		e.wheel.Advance()
	}
}

type reqAdapter struct{ e *env }

// SendACK records ACKs for 2xx answers to our re-INVITEs (S1-06).
func (r reqAdapter) SendACK(req *syntax.Message, dst netip.AddrPort) error {
	r.e.acks = append(r.e.acks, req)
	return nil
}

func (r reqAdapter) Send(req *syntax.Message, dst netip.AddrPort, tu transaction.TU) error {
	return r.e.SendReq(req, dst, tu)
}

type fakeTx struct {
	req  *syntax.Message
	resp []*syntax.Message
}

func (f *fakeTx) Key() transaction.Key            { return transaction.Key{} }
func (f *fakeTx) State() transaction.State        { return transaction.Proceeding }
func (f *fakeTx) Request() *syntax.Message        { return f.req }
func (f *fakeTx) Peer() transport.Addr            { return peer }
func (f *fakeTx) Respond(r *syntax.Message) error { f.resp = append(f.resp, r); return nil }

const inviteTxt = "INVITE sip:bot@example.com SIP/2.0\r\n" +
	"Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK0000.aaaa\r\n" +
	"Max-Forwards: 70\r\n" +
	"From: <sip:alice@example.com>;tag=ftag\r\n" +
	"To: <sip:bot@example.com>\r\n" +
	"Call-ID: call-1@192.0.2.10\r\n" +
	"CSeq: 7 INVITE\r\n" +
	"Contact: <sip:alice@192.0.2.10:5060>\r\n" +
	"%s" +
	"Content-Length: 0\r\n\r\n"

func parse(t *testing.T, s string) *syntax.Message {
	t.Helper()
	m, err := syntax.ParseMessage([]byte(s), syntax.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func invite(t *testing.T, extra string) *syntax.Message {
	return parse(t, strings.Replace(inviteTxt, "%s", extra, 1))
}

func ok200(inv *syntax.Message) *syntax.Message {
	r := syntax.NewResponse(inv, 200, "")
	r.Headers.Add("Contact", "<sip:bot@198.51.100.5:5060>")
	return r
}

func ackFor(t *testing.T, resp *syntax.Message, cseq string) *syntax.Message {
	to, _ := resp.Headers.Get("To")
	return parse(t, "ACK sip:bot@198.51.100.5:5060 SIP/2.0\r\n"+
		"Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK0000.bbbb\r\n"+
		"Max-Forwards: 70\r\nFrom: <sip:alice@example.com>;tag=ftag\r\nTo: "+to+"\r\n"+
		"Call-ID: call-1@192.0.2.10\r\nCSeq: "+cseq+" ACK\r\nContent-Length: 0\r\n\r\n")
}

func newUAS(e *env, c Config) *UAS {
	c.T1 = t1
	return NewUAS(c, e, reqAdapter{e}, e.wheel)
}

func accept(t *testing.T, u *UAS, inv *syntax.Message) (*Dialog, *fakeTx) {
	t.Helper()
	tx := &fakeTx{req: inv}
	d, err := u.Accept(tx, ok200(inv))
	if err != nil {
		t.Fatal(err)
	}
	return d, tx
}

// req: UAS-003, DLG-003
// Accept sends a 200 with a To tag and Contact, and the
// dialog's local tag is that tag.
func TestAcceptSends2xxWithTag(t *testing.T) {
	e := newEnv()
	u := newUAS(e, Config{})
	d, tx := accept(t, u, invite(t, ""))
	if len(tx.resp) != 1 || tx.resp[0].StatusCode != 200 {
		t.Fatalf("responses: %v", tx.resp)
	}
	to, _ := tx.resp[0].To()
	if to.Tag() == "" || to.Tag() != d.ID.LocalTag || d.ID.RemoteTag != "ftag" {
		t.Fatalf("tags: to=%q id=%+v", to.Tag(), d.ID)
	}
	if d.State != Accepted || u.Len() != 1 {
		t.Fatalf("state %v len %d", d.State, u.Len())
	}
}

// req: DLG-014
// retransmissions at 0.5, 1.5, 3.5, 7.5, 11.5 ... (intervals 0.5, 1, 2, 4, 4).
func TestRetransmitSchedule(t *testing.T) {
	e := newEnv()
	u := newUAS(e, Config{})
	accept(t, u, invite(t, ""))
	e.run(12 * time.Second)
	want := []time.Duration{500 * time.Millisecond, 1500 * time.Millisecond, 3500 * time.Millisecond, 7500 * time.Millisecond, 11500 * time.Millisecond}
	if len(e.tpOut) != len(want) {
		t.Fatalf("got %d retransmits, want %d", len(e.tpOut), len(want))
	}
	for i, w := range want {
		if d := e.tpOut[i].at - w; d < -20*time.Millisecond || d > 20*time.Millisecond {
			t.Errorf("retransmit %d at %v, want %v", i, e.tpOut[i].at, w)
		}
	}
}

// req: UAS-004, UAS-016
// the ACK stops the retransmission at once and no BYE follows.
func TestACKStopsRetransmission(t *testing.T) {
	e := newEnv()
	var confirmed int
	u := newUAS(e, Config{OnConfirmed: func(*Dialog) { confirmed++ }})
	d, tx := accept(t, u, invite(t, ""))
	e.run(1700 * time.Millisecond) // two retransmits
	if !u.HandleACK(ackFor(t, tx.resp[0], "7")) {
		t.Fatal("ACK not matched")
	}
	n := len(e.tpOut)
	e.run(40 * time.Second)
	if len(e.tpOut) != n || len(e.byes) != 0 {
		t.Fatalf("after ACK: %d more sends, %d BYE", len(e.tpOut)-n, len(e.byes))
	}
	if d.State != Confirmed || confirmed != 1 || e.wheel.Active() != 0 {
		t.Fatalf("state %v confirmed %d active timers %d", d.State, confirmed, e.wheel.Active())
	}
}

// A repeated ACK (retransmitted by the caller) is absorbed.
func TestDuplicateACK(t *testing.T) {
	e := newEnv()
	u := newUAS(e, Config{})
	_, tx := accept(t, u, invite(t, ""))
	a := ackFor(t, tx.resp[0], "7")
	u.HandleACK(a)
	if !u.HandleACK(a) || u.Duplicates.Load() != 1 || u.Confirmed.Load() != 1 {
		t.Fatalf("dup=%d confirmed=%d", u.Duplicates.Load(), u.Confirmed.Load())
	}
}

// An ACK with the wrong CSeq or an unknown tag does not stop anything.
func TestACKMismatch(t *testing.T) {
	e := newEnv()
	u := newUAS(e, Config{})
	d, tx := accept(t, u, invite(t, ""))
	if u.HandleACK(ackFor(t, tx.resp[0], "8")) {
		t.Fatal("ACK with another CSeq matched")
	}
	bad := ackFor(t, tx.resp[0], "7")
	bad.Headers.Set("To", "<sip:bot@example.com>;tag=other")
	if u.HandleACK(bad) {
		t.Fatal("ACK with another To tag matched")
	}
	if d.State != Accepted || u.Unmatched.Load() != 2 {
		t.Fatalf("state %v unmatched %d", d.State, u.Unmatched.Load())
	}
}

// req: DLG-015
// no ACK in 64*T1 gives exactly one BYE at 32 s, the 2xx stops, the dialog is gone.
func TestAckTimeoutSendsBYE(t *testing.T) {
	e := newEnv()
	var timedOut, ended int
	u := newUAS(e, Config{OnAckTimeout: func(*Dialog) { timedOut++ }, OnTerminated: func(*Dialog) { ended++ }})
	accept(t, u, invite(t, "Record-Route: <sip:proxy.example.net;lr>\r\n"))
	e.run(31 * time.Second)
	if len(e.byes) != 0 {
		t.Fatal("BYE too early")
	}
	e.run(2 * time.Second)
	if len(e.byes) != 1 || timedOut != 1 || ended != 1 || u.Len() != 0 {
		t.Fatalf("byes=%d timedOut=%d ended=%d len=%d", len(e.byes), timedOut, ended, u.Len())
	}
	n := len(e.tpOut)
	e.run(10 * time.Second)
	if len(e.tpOut) != n || e.wheel.Active() != 0 {
		t.Fatal("2xx kept being retransmitted or timers remain")
	}
	b := e.byes[0]
	if b.Method != "BYE" || b.RequestURI.String() != "sip:alice@192.0.2.10:5060" {
		t.Fatalf("BYE: %s %s", b.Method, b.RequestURI)
	}
	if r, _ := b.Headers.Get("Route"); r != "<sip:proxy.example.net;lr>" {
		t.Fatalf("Route %q", r)
	}
	if from, _ := b.From(); from.Tag() == "" || from.Tag() == "ftag" {
		t.Fatalf("BYE From tag %q must be our tag", from.Tag())
	}
	if to, _ := b.To(); to.Tag() != "ftag" {
		t.Fatalf("BYE To tag %q", to.Tag())
	}
	if e.byeTo[0] != peer.Remote {
		t.Fatalf("BYE sent to %v", e.byeTo[0])
	}
}

// req: DLG-006, DLG-007, DLG-008, DLG-010, DLG-011, DLG-012
// route handling of a UAS request.
func TestRouteSets(t *testing.T) {
	e := newEnv()
	u := newUAS(e, Config{})
	inv := invite(t, "Record-Route: <sip:p1.example.net;lr>\r\nRecord-Route: <sip:p2.example.net;lr>\r\n")
	d, _ := accept(t, u, inv)
	if len(d.RouteSet) != 2 || !strings.Contains(d.RouteSet[0], "p1") || !strings.Contains(d.RouteSet[1], "p2") {
		t.Fatalf("route set %v", d.RouteSet)
	}
	r, _ := d.NewRequest("BYE")
	if got := r.Headers.Values("Route"); len(got) != 2 || !strings.Contains(got[0], "p1") {
		t.Fatalf("routes %v", got)
	}
	if r.RequestURI.String() != "sip:alice@192.0.2.10:5060" {
		t.Fatalf("lr: request-URI %s", r.RequestURI)
	}
	// DLG-008: CSeq increases
	r2, _ := d.NewRequest("BYE")
	c1, _ := r.CSeq()
	c2, _ := r2.CSeq()
	if c2.Num != c1.Num+1 {
		t.Fatalf("CSeq %d then %d", c1.Num, c2.Num)
	}

	// strict routing (DLG-011)
	e2 := newEnv()
	u2 := newUAS(e2, Config{})
	d2, _ := accept(t, u2, invite(t, "Record-Route: <sip:strict.example.net>\r\nRecord-Route: <sip:p2.example.net;lr>\r\n"))
	s, _ := d2.NewRequest("BYE")
	if s.RequestURI.String() != "sip:strict.example.net" {
		t.Fatalf("strict: request-URI %s", s.RequestURI)
	}
	rt := s.Headers.Values("Route")
	if len(rt) != 2 || !strings.Contains(rt[0], "p2") || !strings.Contains(rt[1], "alice@192.0.2.10") {
		t.Fatalf("strict routes %v", rt)
	}

	// no route set (DLG-012)
	e3 := newEnv()
	u3 := newUAS(e3, Config{})
	d3, _ := accept(t, u3, invite(t, ""))
	n, _ := d3.NewRequest("BYE")
	if _, has := n.Headers.Get("Route"); has {
		t.Fatal("Route header without a route set")
	}
}

// req: DLG-013
// ending a dialog leaves the store as it was.
func TestEndRemovesDialog(t *testing.T) {
	e := newEnv()
	u := newUAS(e, Config{})
	d, tx := accept(t, u, invite(t, ""))
	u.HandleACK(ackFor(t, tx.resp[0], "7"))
	if u.Lookup(tx.resp[0]) != d {
		t.Fatal("dialog not found by its tags")
	}
	u.End(d)
	if u.Lookup(tx.resp[0]) != nil {
		t.Fatal("dialog found after End")
	}
	u.End(d) // idempotent
	if u.Len() != 0 || u.Live() != 0 || e.wheel.Active() != 0 {
		t.Fatalf("len %d live %d timers %d", u.Len(), u.Live(), e.wheel.Active())
	}
}

// LIM: the dialog store is bounded.
func TestDialogLimit(t *testing.T) {
	e := newEnv()
	u := newUAS(e, Config{MaxDialogs: 2})
	for i := 0; i < 2; i++ {
		inv := invite(t, "")
		inv.Headers.Set("Call-ID", "c"+string(rune('a'+i)))
		accept(t, u, inv)
	}
	inv := invite(t, "")
	inv.Headers.Set("Call-ID", "cz")
	if _, err := u.Accept(&fakeTx{req: inv}, ok200(inv)); err != ErrTooMany {
		t.Fatalf("err %v", err)
	}
	if u.Refused.Load() != 1 {
		t.Fatal("refusal not counted")
	}
}

func TestAcceptRejectsBadInput(t *testing.T) {
	e := newEnv()
	u := newUAS(e, Config{})
	inv := invite(t, "")
	if _, err := u.Accept(&fakeTx{req: inv}, syntax.NewResponse(inv, 180, "")); err != ErrNotAccept {
		t.Fatalf("1xx: %v", err)
	}
	if _, err := u.Accept(&fakeTx{req: inv}, syntax.NewResponse(inv, 200, "")); err == nil {
		t.Fatal("2xx without Contact accepted")
	}
	if u.Len() != 0 {
		t.Fatal("failed Accept left a dialog")
	}
}

func inboundOf(m *syntax.Message) transport.Inbound {
	return transport.Inbound{Msg: m, Src: peer}
}
