package transaction

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/internal/shard"
	"sipstack/syntax"
	"sipstack/transport"
)

type sentMsg struct {
	at  time.Duration
	dst transport.Addr
	msg *syntax.Message
}

type fakeTP struct {
	e    *env
	sent []sentMsg
	fail error
}

func (f *fakeTP) Start(ctx context.Context, h transport.Handler) error { return nil }
func (f *fakeTP) Stop(ctx context.Context) error                       { return nil }
func (f *fakeTP) Send(ctx context.Context, dst transport.Addr, m *syntax.Message) error {
	if f.fail != nil {
		return f.fail
	}
	f.sent = append(f.sent, sentMsg{at: f.e.elapsed(), dst: dst, msg: m.Clone()})
	return nil
}

// count counts sent messages matching pred.
func (f *fakeTP) count(pred func(*syntax.Message) bool) int {
	n := 0
	for _, s := range f.sent {
		if pred(s.msg) {
			n++
		}
	}
	return n
}
func isReq(method string) func(*syntax.Message) bool {
	return func(m *syntax.Message) bool { return m.IsRequest && string(m.Method) == method }
}
func isResp(code int) func(*syntax.Message) bool {
	return func(m *syntax.Message) bool { return !m.IsRequest && m.StatusCode == code }
}
func (f *fakeTP) times(pred func(*syntax.Message) bool) []time.Duration {
	var out []time.Duration
	for _, s := range f.sent {
		if pred(s.msg) {
			out = append(out, s.at)
		}
	}
	return out
}

type recTU struct {
	ev    []string
	reqs  []*syntax.Message
	resps []*syntax.Message
	stray []transport.Inbound
	srv   ServerTx
	// onReq lets a test answer inside the callback.
	onReq      func(tx ServerTx, req *syntax.Message)
	panicOnReq bool
}

func (r *recTU) OnRequest(tx ServerTx, req *syntax.Message) {
	r.srv = tx
	r.ev = append(r.ev, "req:"+string(req.Method))
	r.reqs = append(r.reqs, req)
	if r.panicOnReq {
		panic("boom")
	}
	if r.onReq != nil {
		r.onReq(tx, req)
	}
}
func (r *recTU) OnResponse(tx ClientTx, resp *syntax.Message) {
	r.ev = append(r.ev, fmt.Sprintf("resp:%d", resp.StatusCode))
	r.resps = append(r.resps, resp)
}
func (r *recTU) OnTimeout(tx Tx)                 { r.ev = append(r.ev, "timeout") }
func (r *recTU) OnTransportError(tx Tx, e error) { r.ev = append(r.ev, "terr") }
func (r *recTU) OnTerminated(tx Tx)              { r.ev = append(r.ev, "term") }
func (r *recTU) OnStray(in transport.Inbound) {
	r.ev = append(r.ev, "stray")
	r.stray = append(r.stray, in)
}
func (r *recTU) n(ev string) int {
	c := 0
	for _, e := range r.ev {
		if e == ev {
			c++
		}
	}
	return c
}

type cancelTU struct {
	recTU
	cancels []ServerTx
	targets []ServerTx
}

func (c *cancelTU) OnCancel(cancel ServerTx, target ServerTx) {
	c.ev = append(c.ev, "cancel")
	c.cancels = append(c.cancels, cancel)
	c.targets = append(c.targets, target)
}

type env struct {
	t   *testing.T
	clk *clock.Fake
	w   *shard.Wheel
	tp  *fakeTP
	tu  *recTU
	m   *Manager
	t0  time.Time
}

func newEnv(t *testing.T, cfg Config) *env { return newEnvTU(t, cfg, &recTU{}) }

func newEnvTU(t *testing.T, cfg Config, tu TU) *env {
	e := &env{t: t}
	e.t0 = time.Unix(1_700_000_000, 0)
	e.clk = clock.NewFake(e.t0)
	e.w = shard.NewWheel(e.clk, 10*time.Millisecond, 0)
	e.tp = &fakeTP{e: e}
	if r, ok := tu.(*recTU); ok {
		e.tu = r
	} else if c, ok := tu.(*cancelTU); ok {
		e.tu = &c.recTU
	}
	if cfg.RetransGap == 0 {
		cfg.RetransGap = -1 // the RFC behaviour tests send retransmissions back to back; amp_test.go covers the gap
	}
	e.m = NewManager(cfg, 0, e.tp, e.w, e.clk, tu)
	return e
}

func (e *env) elapsed() time.Duration { return e.clk.Now().Sub(e.t0) }

// adv moves virtual time in 10ms steps and fires due timers.
func (e *env) adv(d time.Duration) {
	for n := int(d / (10 * time.Millisecond)); n > 0; n-- {
		e.clk.Advance(10 * time.Millisecond)
		e.w.Advance()
	}
}

func (e *env) udp() transport.Addr {
	return transport.Addr{Proto: transport.ProtoUDP, Remote: netip.MustParseAddrPort("10.0.0.2:5060")}
}
func (e *env) tcp() transport.Addr {
	return transport.Addr{Proto: transport.ProtoTCP, Remote: netip.MustParseAddrPort("10.0.0.2:5060"), Conn: 1}
}
func (e *env) in(m *syntax.Message, a transport.Addr) {
	e.m.HandleInbound(transport.Inbound{Msg: m, Src: a, At: e.clk.Now()})
}

const crlf = "\r\n"

func mkMsg(t testing.TB, s string) *syntax.Message {
	t.Helper()
	m, err := syntax.ParseMessage([]byte(strings.ReplaceAll(s, "\n", crlf)), syntax.Limits{})
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, s)
	}
	return m
}

func request(t testing.TB, method, branch, callID string, cseq int) *syntax.Message {
	return mkMsg(t, fmt.Sprintf("%s sip:bob@biloxi.com SIP/2.0\nVia: SIP/2.0/UDP pc33.atlanta.com:5060;branch=%s\nMax-Forwards: 70\nTo: <sip:bob@biloxi.com>\nFrom: <sip:alice@atlanta.com>;tag=1928\nCall-ID: %s\nCSeq: %d %s\nRoute: <sip:proxy.example.com;lr>\n\n", method, branch, callID, cseq, method))
}

func respond(req *syntax.Message, code int) *syntax.Message {
	r := syntax.NewResponse(req, code, "")
	if code > 100 {
		r.EnsureToTag("t1")
	}
	return r
}

func ackFor(inv *syntax.Message, branch string) *syntax.Message {
	vias, _ := inv.Via()
	return mkMsg(testingT{}, fmt.Sprintf("ACK sip:bob@biloxi.com SIP/2.0\nVia: SIP/2.0/UDP %s:%d;branch=%s\nMax-Forwards: 70\nTo: <sip:bob@biloxi.com>;tag=t1\nFrom: <sip:alice@atlanta.com>;tag=1928\nCall-ID: c1\nCSeq: 1 ACK\n\n", vias[0].Host, vias[0].Port, branch))
}

var errSend = errors.New("send failed")

func sec(f float64) time.Duration { return time.Duration(f * float64(time.Second)) }

func eqDurs(t *testing.T, got []time.Duration, want ...float64) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("times: got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != sec(want[i]) {
			t.Fatalf("times: got %v, want %v", got, want)
		}
	}
}

func wantState(t *testing.T, tx Tx, s State) {
	t.Helper()
	if tx.State() != s {
		t.Fatalf("state %v, want %v", tx.State(), s)
	}
}

// testingT lets helpers without a *testing.T parse messages; failures panic.
type testingT struct{ testing.TB }

func (testingT) Helper()                   {}
func (testingT) Fatalf(f string, a ...any) { panic(fmt.Sprintf(f, a...)) }
