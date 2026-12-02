package ua

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"sipstack/internal/shard"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

var nextHop = netip.MustParseAddrPort("192.0.2.1:5060")

type sentReq struct {
	req *syntax.Message
	dst netip.AddrPort
}

// fakeClient records what the UAC asks of the stack.
type fakeClient struct {
	n       int
	invites []sentReq // SendRef
	byes    []sentReq // Send is used by Hangup paths through SendRef too; split by method
	acks    []sentReq
	cancels []transaction.Ref
	txs     map[string]*fakeCTx
	tus     map[string]transaction.TU // branch -> the TU the request was sent with
}

type fakeCTx struct{ req *syntax.Message }

func (f *fakeCTx) Key() transaction.Key     { return transaction.Key{} }
func (f *fakeCTx) State() transaction.State { return transaction.Proceeding }
func (f *fakeCTx) Request() *syntax.Message { return f.req }

func (f *fakeClient) Send(req *syntax.Message, dst netip.AddrPort, tu transaction.TU) error {
	_, err := f.SendRef(req, dst, tu)
	return err
}

func (f *fakeClient) SendRef(req *syntax.Message, dst netip.AddrPort, tu transaction.TU) (transaction.Ref, error) {
	f.n++
	branch := "z9hG4bKfake" + strconv.Itoa(f.n)
	r := req.Clone()
	r.Headers.Prepend("Via", "SIP/2.0/UDP 198.51.100.5:5060;branch="+branch)
	if f.txs == nil {
		f.txs = map[string]*fakeCTx{}
	}
	f.txs[branch] = &fakeCTx{req: r}
	if f.tus == nil {
		f.tus = map[string]transaction.TU{}
	}
	f.tus[branch] = tu
	if r.Method == "BYE" {
		f.byes = append(f.byes, sentReq{r, dst})
	} else {
		f.invites = append(f.invites, sentReq{r, dst})
	}
	return transaction.Ref{Branch: branch}, nil
}

func (f *fakeClient) Cancel(ref transaction.Ref, tu transaction.TU, errFn func(error)) error {
	f.cancels = append(f.cancels, ref)
	return nil
}

func (f *fakeClient) SendACK(req *syntax.Message, dst netip.AddrPort) error {
	f.acks = append(f.acks, sentReq{req, dst})
	return nil
}

type uacApp struct {
	ringing  []int
	early    []bool
	answered []*Dialog
	failed   []int
	reasons  []string
	ended    []string
}

func (a *uacApp) OnRinging(c *OutCall, code int, early bool) {
	a.ringing = append(a.ringing, code)
	a.early = append(a.early, early)
}
func (a *uacApp) OnAnswered(c *OutCall, d *Dialog, r *syntax.Message) {
	a.answered = append(a.answered, d)
}
func (a *uacApp) OnFailed(c *OutCall, code int, reason string) {
	a.failed = append(a.failed, code)
	a.reasons = append(a.reasons, reason)
}
func (a *uacApp) OnEnded(c *OutCall, reason string) { a.ended = append(a.ended, reason) }

type poster struct{}

func (poster) Post(callID string, fn func()) error { fn(); return nil }

type fullClient struct {
	*fakeClient
	poster
}

func newUAC(t *testing.T) (*UAC, *fakeClient, *uacApp, *OutCall) {
	t.Helper()
	cl := &fakeClient{}
	u := NewUAC(UACConfig{Contact: "sip:bot@198.51.100.5:5060"}, nil)
	d := NewDialer(fullClient{cl, poster{}}, []*UAC{u})
	app := &uacApp{}
	c, err := d.Invite(InviteOpts{Target: "sip:bob@example.com", From: "sip:alice@example.com", To: "sip:bob@example.com", NextHop: nextHop}, app)
	if err != nil {
		t.Fatal(err)
	}
	return u, cl, app, c
}

func inviteTx(cl *fakeClient) *fakeCTx { return cl.txs["z9hG4bKfake1"] }

// resp builds a response to the INVITE with a To tag, Contact and Record-Routes.
func resp(cl *fakeClient, code int, tag string, rr ...string) *syntax.Message {
	r := syntax.NewResponse(inviteTx(cl).req, code, "")
	if tag != "" {
		r.EnsureToTag(tag)
		r.Headers.Add("Contact", "<sip:bob@203.0.113.7:5060>")
	}
	for _, x := range rr {
		r.Headers.Add("Record-Route", x)
	}
	return r
}

// req: UAC-001
func TestInviteFields(t *testing.T) {
	_, cl, _, c := newUAC(t)
	if len(cl.invites) != 1 {
		t.Fatalf("invites %d", len(cl.invites))
	}
	r := cl.invites[0].req
	if r.Method != "INVITE" || r.RequestURI.String() != "sip:bob@example.com" || cl.invites[0].dst != nextHop {
		t.Fatalf("%s %s -> %v", r.Method, r.RequestURI, cl.invites[0].dst)
	}
	for _, h := range []string{"From", "To", "Call-ID", "CSeq", "Contact", "Max-Forwards"} {
		if _, ok := r.Headers.Get(h); !ok {
			t.Fatalf("missing %s", h)
		}
	}
	if mf, _ := r.Headers.Get("Max-Forwards"); mf != "70" {
		t.Fatalf("Max-Forwards %q", mf)
	}
	if from, _ := r.From(); from.Tag() == "" {
		t.Fatal("From without tag")
	}
	if cs, _ := r.CSeq(); cs.Num != 1 || cs.Method != "INVITE" {
		t.Fatalf("CSeq %v", cs)
	}
	if id, _ := r.CallID(); id != c.CallID {
		t.Fatalf("Call-ID %q vs %q", id, c.CallID)
	}
	// every call gets its own tag and Call-ID
	_, cl2, _, c2 := newUAC(t)
	f1, _ := r.From()
	f2, _ := cl2.invites[0].req.From()
	if f1.Tag() == f2.Tag() || c.CallID == c2.CallID {
		t.Fatal("tag or Call-ID repeated")
	}
}

// req: UAC-002, DLG-001
func TestRingingAndEarlyDialog(t *testing.T) {
	u, cl, app, c := newUAC(t)
	tx := inviteTx(cl)
	u.OnResponse(tx, resp(cl, 100, ""))
	u.OnResponse(tx, resp(cl, 180, "rt1"))
	u.OnResponse(tx, resp(cl, 183, "rt1"))
	if len(app.ringing) != 2 || app.ringing[0] != 180 || app.ringing[1] != 183 || app.early[0] || !app.early[1] {
		t.Fatalf("events %v %v", app.ringing, app.early)
	}
	if len(u.dlgs) != 1 {
		t.Fatalf("early dialogs %d", len(u.dlgs))
	}
	for _, d := range u.dlgs {
		if d.State != Early || d.ID.RemoteTag != "rt1" || d.RemoteTarget.String() != "sip:bob@203.0.113.7:5060" {
			t.Fatalf("dialog %+v", d)
		}
	}
	if c.State() != CallRinging {
		t.Fatalf("state %v", c.State())
	}
}

// req: UAC-003, DLG-002, DLG-005, DLG-007, DLG-008
func TestAnswer(t *testing.T) {
	u, cl, app, c := newUAC(t)
	tx := inviteTx(cl)
	u.OnResponse(tx, resp(cl, 180, "rt1"))
	u.OnResponse(tx, resp(cl, 200, "rt1", "<sip:p2.example.net;lr>", "<sip:p1.example.net;lr>"))
	if len(app.answered) != 1 || c.State() != CallAnswered {
		t.Fatalf("answered %d state %v", len(app.answered), c.State())
	}
	d := app.answered[0]
	if d.State != Confirmed || len(u.dlgs) != 1 {
		t.Fatalf("state %v dialogs %d (Early must become Confirmed, not a second dialog)", d.State, len(u.dlgs))
	}
	if len(d.RouteSet) != 2 || !strings.Contains(d.RouteSet[0], "p1") { // reversed
		t.Fatalf("route set %v", d.RouteSet)
	}
	if len(cl.acks) != 1 {
		t.Fatalf("acks %d", len(cl.acks))
	}
	a := cl.acks[0].req
	if cs, _ := a.CSeq(); cs.Num != 1 || cs.Method != "ACK" {
		t.Fatalf("ACK CSeq %v", cs)
	}
	if a.RequestURI.String() != "sip:bob@203.0.113.7:5060" {
		t.Fatalf("ACK Request-URI %s", a.RequestURI)
	}
	if rt := a.Headers.Values("Route"); len(rt) != 2 || !strings.Contains(rt[0], "p1") {
		t.Fatalf("ACK routes %v", rt)
	}
	if to, _ := a.To(); to.Tag() != "rt1" {
		t.Fatalf("ACK To tag %q", to.Tag())
	}
	if cl.acks[0].dst != nextHop {
		t.Fatalf("ACK to %v", cl.acks[0].dst)
	}
	bye, _ := d.NewRequest("BYE")
	if cs, _ := bye.CSeq(); cs.Num != 2 {
		t.Fatalf("BYE CSeq %d", cs.Num)
	}
}

// req: UAC-004, DLG-013
func TestFailure(t *testing.T) {
	u, cl, app, _ := newUAC(t)
	tx := inviteTx(cl)
	u.OnResponse(tx, resp(cl, 180, "rt1"))
	u.OnResponse(tx, resp(cl, 486, "rt1"))
	if len(app.failed) != 1 || app.failed[0] != 486 {
		t.Fatalf("failed %v", app.failed)
	}
	if len(u.dlgs) != 0 {
		t.Fatalf("early dialog left: %d", len(u.dlgs))
	}
	u.OnTerminated(tx)
	if len(u.calls) != 0 || u.Live() != 0 {
		t.Fatalf("calls %d live %d", len(u.calls), u.Live())
	}
}

// req: UAC-012
func TestTimeout(t *testing.T) {
	u, cl, app, _ := newUAC(t)
	tx := inviteTx(cl)
	u.OnTimeout(tx)
	u.OnTerminated(tx)
	if len(app.failed) != 1 || app.failed[0] != 0 || app.reasons[0] != "timeout" {
		t.Fatalf("failed %v %v", app.failed, app.reasons)
	}
	if u.Live() != 0 {
		t.Fatalf("live %d", u.Live())
	}
}

// req: DLG-016
func TestRepeated2xxIsAckedAgain(t *testing.T) {
	u, cl, app, _ := newUAC(t)
	tx := inviteTx(cl)
	ok := resp(cl, 200, "rt1")
	u.OnResponse(tx, ok)
	for i := 0; i < 3; i++ { // through the transaction (Accepted state)
		u.OnResponse(tx, ok)
	}
	u.OnTerminated(tx)
	for i := 0; i < 2; i++ { // after it ended: stray
		if !u.HandleStray(ok) {
			t.Fatal("stray 2xx not handled")
		}
	}
	if len(cl.acks) != 1+3+2 || len(app.answered) != 1 {
		t.Fatalf("acks %d answered %d", len(cl.acks), len(app.answered))
	}
	other := resp(cl, 200, "unknown")
	if u.HandleStray(other) {
		t.Fatal("2xx of an unknown dialog was ACKed")
	}
}

// req: DLG-004, DLG-017, FRK-010
func TestForkedAnswers(t *testing.T) {
	u, cl, app, c := newUAC(t)
	tx := inviteTx(cl)
	u.OnResponse(tx, resp(cl, 200, "forkA"))
	u.OnResponse(tx, resp(cl, 200, "forkB"))
	if len(app.answered) != 1 || c.Dialog().ID.RemoteTag != "forkA" {
		t.Fatalf("answered %d", len(app.answered))
	}
	if len(cl.acks) != 2 || len(cl.byes) != 1 {
		t.Fatalf("acks %d byes %d", len(cl.acks), len(cl.byes))
	}
	if to, _ := cl.byes[0].req.To(); to.Tag() != "forkB" {
		t.Fatalf("BYE for tag %q", to.Tag())
	}
	if len(u.dlgs) != 2 {
		t.Fatalf("dialogs %d", len(u.dlgs))
	}
	// the BYE of the second fork ends it quietly; the first stays
	u.OnResponse(cl.txs["z9hG4bKfake2"], syntax.NewResponse(cl.byes[0].req, 200, ""))
	if len(u.dlgs) != 1 || len(app.ended) != 0 {
		t.Fatalf("dialogs %d ended %v", len(u.dlgs), app.ended)
	}
}

// req: UAC-005, UAC-006
func TestCancelBeforeAnswer(t *testing.T) {
	u, cl, app, c := newUAC(t)
	if err := c.Cancel(); err != nil {
		t.Fatal(err)
	}
	if len(cl.cancels) != 1 || cl.cancels[0].Branch != "z9hG4bKfake1" {
		t.Fatalf("cancels %v", cl.cancels)
	}
	tx := inviteTx(cl)
	u.OnResponse(tx, resp(cl, 487, "rt1"))
	if len(app.failed) != 1 || app.failed[0] != 487 || u.Stats.Cancelled.Load() != 1 {
		t.Fatalf("failed %v cancelled %d", app.failed, u.Stats.Cancelled.Load())
	}
}

// req: UAC-007
func TestCancelLosesRaceWith2xx(t *testing.T) {
	u, cl, app, c := newUAC(t)
	c.Cancel()
	u.OnResponse(inviteTx(cl), resp(cl, 200, "rt1"))
	if len(cl.acks) != 1 || len(cl.byes) != 1 {
		t.Fatalf("acks %d byes %d", len(cl.acks), len(cl.byes))
	}
	if len(app.answered) != 0 || len(app.failed) != 1 || app.failed[0] != 487 {
		t.Fatalf("answered %d failed %v", len(app.answered), app.failed)
	}
}

// req: UAC-008
func TestUACHangup(t *testing.T) {
	u, cl, app, c := newUAC(t)
	u.OnResponse(inviteTx(cl), resp(cl, 200, "rt1"))
	if err := c.Hangup(); err != nil {
		t.Fatal(err)
	}
	if len(cl.byes) != 1 || len(cl.cancels) != 0 {
		t.Fatalf("byes %d cancels %d", len(cl.byes), len(cl.cancels))
	}
	if cs, _ := cl.byes[0].req.CSeq(); cs.Num != 2 || cs.Method != "BYE" {
		t.Fatalf("BYE CSeq %v", cs)
	}
	if from, _ := cl.byes[0].req.From(); from.Tag() == "" || from.Tag() == "rt1" {
		t.Fatalf("BYE From tag %q must be ours", from.Tag())
	}
	u.OnResponse(cl.txs["z9hG4bKfake2"], syntax.NewResponse(cl.byes[0].req, 200, ""))
	if len(app.ended) != 1 || c.State() != CallEnded || len(u.dlgs) != 0 {
		t.Fatalf("ended %v state %v dialogs %d", app.ended, c.State(), len(u.dlgs))
	}
}

// req: UAC-008 (BYE from the other side, through the server)
func TestRemoteBye(t *testing.T) {
	u, cl, app, _ := newUAC(t)
	u.OnResponse(inviteTx(cl), resp(cl, 200, "rt1"))
	e := newEnv()
	uas := NewUAS(Config{T1: t1}, e, reqAdapter{e}, e.wheel)
	s := NewServer(ServerConfig{Contact: "sip:bot@198.51.100.5:5060"}, uas, &app2{})
	s.SetUAC(u)
	callID, _ := inviteTx(cl).req.CallID()
	from, _ := inviteTx(cl).req.From()
	bye := mk(t, "BYE", callID, "rt1", from.Tag(), "9", "")
	tx := &fakeTx{req: bye}
	s.OnRequest(tx, bye)
	if got := codes(tx); len(got) != 1 || got[0] != 200 {
		t.Fatalf("BYE answered %v", got)
	}
	if len(app.ended) != 1 || app.ended[0] != "remote bye" || len(u.dlgs) != 0 {
		t.Fatalf("ended %v dialogs %d", app.ended, len(u.dlgs))
	}
	// a BYE for an unknown dialog is still 481
	bad := mk(t, "BYE", callID, "rt1", from.Tag(), "10", "")
	tx2 := &fakeTx{req: bad}
	s.OnRequest(tx2, bad)
	if got := codes(tx2); got[0] != 481 {
		t.Fatalf("after end: %v", got)
	}
}

type app2 struct{}

func (*app2) OnInvite(*Call)               {}
func (*app2) OnCancelled(*Call)            {}
func (*app2) OnTerminated(*Dialog, string) {}

// The call limit holds.
func TestUACLimit(t *testing.T) {
	cl := &fakeClient{}
	u := NewUAC(UACConfig{Contact: "sip:bot@198.51.100.5:5060", MaxCalls: 1}, nil)
	d := NewDialer(fullClient{cl, poster{}}, []*UAC{u})
	app := &uacApp{}
	o := InviteOpts{Target: "sip:bob@example.com", From: "sip:a@example.com", To: "sip:bob@example.com", NextHop: nextHop}
	d.Invite(o, app)
	d.Invite(o, app)
	if len(cl.invites) != 1 || len(app.failed) != 1 || app.reasons[0] != ErrNoCapacity.Error() {
		t.Fatalf("invites %d failed %v", len(cl.invites), app.reasons)
	}
}

var _ = shard.Index
var _ transport.Addr

// deliver hands resp to the transaction user the request of tx was sent with,
// as the stack does: the UAC for the first INVITE and BYE, the request's own
// state for re-INVITE and UPDATE (S1-06).
func (f *fakeClient) deliver(u *UAC, tx *fakeCTx, resp *syntax.Message) {
	if tu := f.tus[branchOf(tx.req)]; tu != nil {
		tu.OnResponse(tx, resp)
		return
	}
	u.OnResponse(tx, resp)
}
