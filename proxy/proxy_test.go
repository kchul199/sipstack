package proxy

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"sipstack/internal/shard"
	"sipstack/resolve"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// ---- doubles: stack, transactions, timers ----

type sent struct {
	req *syntax.Message
	hop transaction.Hop
	ref transaction.Ref
}

type fakeStack struct {
	n           int
	sent        []*sent
	cancels     []string
	stateless   []*syntax.Message
	statelessTo []transport.Addr
}

func (f *fakeStack) SendHop(in *syntax.Message, h transaction.Hop, _ transaction.TU) (transaction.Ref, error) {
	f.n++
	req := in.Clone()
	br := fmt.Sprintf("z9hG4bK0.%016d", f.n)
	if h.Tag != "" {
		br += "." + h.Tag
	}
	host, port := splitHostPort(h.SentBy)
	v := syntax.Via{Protocol: "SIP", Version: "2.0", Transport: h.Dst.Proto.String(), Host: host, Port: port,
		Params: []syntax.Param{{Name: "branch", Value: br, HasValue: true}}}
	req.Headers.Prepend("Via", v.String())
	ref := transaction.Ref{Branch: br}
	f.sent = append(f.sent, &sent{req: req, hop: h, ref: ref})
	return ref, nil
}

func (f *fakeStack) Cancel(ref transaction.Ref, _ transaction.TU, _ func(error)) error {
	f.cancels = append(f.cancels, ref.Branch)
	return nil
}

func (f *fakeStack) SendStateless(m *syntax.Message, dst transport.Addr) error {
	f.stateless = append(f.stateless, m)
	f.statelessTo = append(f.statelessTo, dst)
	return nil
}

type fakeServer struct {
	key   transaction.Key
	req   *syntax.Message
	resps []*syntax.Message
	done  bool
}

func (s *fakeServer) Key() transaction.Key     { return s.key }
func (s *fakeServer) State() transaction.State { return transaction.Proceeding }
func (s *fakeServer) Request() *syntax.Message { return s.req }
func (s *fakeServer) Respond(r *syntax.Message) error {
	if s.done {
		return transaction.ErrBadState
	}
	s.resps = append(s.resps, r)
	return nil
}
func (s *fakeServer) codes() []int {
	var out []int
	for _, r := range s.resps {
		out = append(out, r.StatusCode)
	}
	return out
}

type fakeClient struct {
	key transaction.Key
	req *syntax.Message
}

func (c fakeClient) Key() transaction.Key     { return c.key }
func (c fakeClient) State() transaction.State { return transaction.Proceeding }
func (c fakeClient) Request() *syntax.Message { return c.req }

type fakeTimer struct {
	w       *fakeSched
	at      time.Duration
	fn      func()
	stopped bool
}

func (t *fakeTimer) Stop() bool { s := !t.stopped; t.stopped = true; return s }

type fakeSched struct {
	now    time.Duration
	timers []*fakeTimer
}

func (s *fakeSched) AfterFunc(d time.Duration, fn func()) shard.Timer {
	t := &fakeTimer{w: s, at: s.now + d, fn: fn}
	s.timers = append(s.timers, t)
	return t
}

func (s *fakeSched) adv(d time.Duration) {
	end := s.now + d
	for {
		sort.SliceStable(s.timers, func(i, j int) bool { return s.timers[i].at < s.timers[j].at })
		var next *fakeTimer
		for _, t := range s.timers {
			if !t.stopped && t.at <= end {
				next = t
				break
			}
		}
		if next == nil {
			break
		}
		next.stopped = true
		s.now = next.at
		next.fn()
	}
	s.now = end
}

// ---- rig ----

const me = "10.0.0.1:5060"

type rig struct {
	t     *testing.T
	p     *Proxy
	st    *fakeStack
	sched *fakeSched
	route []Target
	code  int
}

func newRig(t *testing.T, mod func(*Config)) *rig {
	g := &rig{t: t, st: &fakeStack{}, sched: &fakeSched{}}
	cfg := Config{Ifaces: []Iface{{Proto: transport.ProtoUDP, SentBy: me}}, Domains: []string{"example.com"}, RecordRoute: true,
		Locator: resolve.New(resolve.Config{DNS: &resolve.Client{}, Transports: []string{resolve.UDP, resolve.TCP}}),
		Route:   func(*syntax.Message) ([]Target, int) { return g.route, g.code }}
	if mod != nil {
		mod(&cfg)
	}
	g.p = New(cfg, g.st, g.sched)
	return g
}

func uri(s string) syntax.URI {
	u, err := syntax.ParseURI(s)
	if err != nil {
		panic(err)
	}
	return u
}

func parse(t *testing.T, s string) *syntax.Message {
	t.Helper()
	m, err := syntax.ParseMessage([]byte(strings.ReplaceAll(s, "\n", "\r\n")), syntax.Limits{})
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, s)
	}
	return m
}

var cseqN = 0

func (g *rig) req(method, ruri, extra string) *syntax.Message {
	cseqN++
	mf := "Max-Forwards: 70\n"
	if strings.Contains(extra, "Max-Forwards") {
		mf = ""
	}
	s := fmt.Sprintf("%s %s SIP/2.0\nVia: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bKup%d\n%sFrom: <sip:alice@x>;tag=a1\nTo: <sip:bob@example.com>\nCall-ID: c-%d@x\nCSeq: 1 %s\nContact: <sip:alice@10.0.0.9>\n%sContent-Length: 0\n\n",
		method, ruri, cseqN, mf, cseqN, method, extra)
	return parse(g.t, s)
}

// in hands a request to the proxy as the stack would.
func (g *rig) in(m *syntax.Message) *fakeServer {
	v, _ := m.Via()
	s := &fakeServer{key: transaction.Key{Branch: v[0].Branch(), Method: m.Method}, req: m}
	g.p.OnRequest(s, m)
	return s
}

// resp is the response of the branch's peer to its request.
func (g *rig) resp(s *sent, code int, extra string) {
	r := syntax.NewResponse(s.req, code, "")
	if code > 100 {
		r.EnsureToTag(fmt.Sprintf("t%d", len(s.ref.Branch)))
	}
	for _, h := range strings.Split(extra, "\n") {
		if k, v, ok := strings.Cut(h, ": "); ok {
			r.Headers.Add(k, v)
		}
	}
	g.p.OnResponse(fakeClient{key: transaction.Key{Branch: s.ref.Branch, Method: s.req.Method}, req: s.req}, r)
}

func (g *rig) end(s *sent) {
	g.p.OnTerminated(fakeClient{key: transaction.Key{Branch: s.ref.Branch, Method: s.req.Method}})
}

func hdr(m *syntax.Message, h string) string { v, _ := m.Headers.Get(h); return v }

// ---- tests ----

// A request for our domain goes to the policy's target: Request-URI, one
// less Max-Forwards, Record-Route, our Via with a loop tag; 100 stays here,
// 180 and 200 go up; the ACK and BYE follow the route (stateless ACK).
// req: PRX-004, PRX-005, PRX-007, PRX-009, PRX-013, PRX-017
func TestForward(t *testing.T) {
	g := newRig(t, nil)
	g.route = []Target{{URI: uri("sip:bob@10.0.0.2:5070")}}
	s := g.in(g.req("INVITE", "sip:bob@example.com", ""))
	if len(g.st.sent) != 1 {
		t.Fatalf("sent %d", len(g.st.sent))
	}
	out := g.st.sent[0]
	if out.req.RequestURI.String() != "sip:bob@10.0.0.2:5070" || hdr(out.req, "Max-Forwards") != "69" ||
		hdr(out.req, "Record-Route") != "<sip:"+me+";lr>" || hdr(out.req, "Max-Breadth") != "60" {
		t.Fatalf("forwarded:\n%s", out.req.Bytes())
	}
	if out.hop.Dst.Remote.String() != "10.0.0.2:5070" || out.hop.Tag == "" || out.hop.SentBy != me {
		t.Fatalf("hop %+v", out.hop)
	}
	g.resp(out, 100, "")
	g.resp(out, 180, "")
	g.resp(out, 200, "")
	g.resp(out, 200, "") // retransmission through the accepted transaction
	if c := s.codes(); fmt.Sprint(c) != "[180 200 200]" {
		t.Fatalf("up %v", c)
	}
	if v, _ := s.resps[1].Via(); len(v) != 1 || v[0].Host != "10.0.0.9" {
		t.Fatalf("our Via left on the response: %v", v)
	}
	// the ACK for the 2xx, with our Record-Route as Route
	ack := parse(t, "ACK sip:bob@10.0.0.2:5070 SIP/2.0\nVia: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bKack1\nMax-Forwards: 70\nRoute: <sip:"+me+";lr>\nFrom: <sip:alice@x>;tag=a1\nTo: <sip:bob@example.com>;tag=b\nCall-ID: c-ack@x\nCSeq: 1 ACK\nContent-Length: 0\n\n")
	g.p.OnStray(transport.Inbound{Msg: ack})
	if len(g.st.stateless) != 1 || g.st.statelessTo[0].Remote.String() != "10.0.0.2:5070" || g.st.stateless[0].Headers.Count("Route") != 0 {
		t.Fatalf("ACK: %v", g.st.statelessTo)
	}
	if v, _ := g.st.stateless[0].Via(); len(v) != 2 || !g.p.ourVia(v[0]) {
		t.Fatal("ACK without our Via")
	}
	g.p.OnStray(transport.Inbound{Msg: ack})
	if hdr(g.st.stateless[0], "Via") != hdr(g.st.stateless[1], "Via") {
		t.Fatal("ACK retransmission got another branch")
	}
	// a BYE from the callee to the caller's Contact, routed through us
	bye := parse(t, "BYE sip:alice@10.0.0.9 SIP/2.0\nVia: SIP/2.0/UDP 10.0.0.2:5070;branch=z9hG4bKbye1\nMax-Forwards: 70\nRoute: <sip:"+me+";lr>\nFrom: <sip:bob@example.com>;tag=b\nTo: <sip:alice@x>;tag=a1\nCall-ID: c-bye@x\nCSeq: 2 BYE\nContent-Length: 0\n\n")
	bs := g.in(bye)
	if len(g.st.sent) != 2 || g.st.sent[1].hop.Dst.Remote.String() != "10.0.0.9:5060" || g.st.sent[1].req.Headers.Count("Record-Route") != 0 {
		t.Fatalf("BYE: %+v", g.st.sent[1].hop)
	}
	g.resp(g.st.sent[1], 200, "")
	if fmt.Sprint(bs.codes()) != "[200]" {
		t.Fatal(bs.codes())
	}
	// contexts go when their transactions end
	g.end(out)
	g.p.OnTerminated(s)
	g.end(g.st.sent[1])
	if g.p.Contexts() != 0 || g.p.Stats().Contexts.Load() != 0 {
		t.Fatalf("contexts %d", g.p.Contexts())
	}
	if g.p.Stats().Absorbed100.Load() != 1 || g.p.Stats().Stateless.Load() != 2 {
		t.Fatal("counters")
	}
}

// §16.3 checks and the refusals of the proxy itself.
// req: PRX-001, PRX-015, PRX-018
func TestValidate(t *testing.T) {
	g := newRig(t, func(c *Config) { c.MaxContexts = 1 })
	g.route = []Target{{URI: uri("sip:bob@10.0.0.2")}}
	m := g.req("INVITE", "sip:bob@example.com", "")
	m.RequestURI = syntax.URI{Scheme: "urn", Opaque: "x"}
	cases := []struct {
		m    *syntax.Message
		want int
	}{
		{m, 416},
		{g.req("INVITE", "sip:bob@example.com", "Max-Forwards: 0\n"), 483},
		{g.req("OPTIONS", "sip:bob@example.com", "Max-Forwards: 0\n"), 200},
		{g.req("INVITE", "sip:bob@example.com", "Proxy-Require: foo\n"), 420},
		{g.req("INVITE", "sip:bob@example.com", "Max-Breadth: 0\n"), 440},
		{g.req("INVITE", "sip:bob@example.com", ""), 0}, // takes the only context
		{g.req("INVITE", "sip:bob@example.com", ""), 503},
	}
	for i, c := range cases {
		s := g.in(c.m)
		got := 0
		if len(s.resps) > 0 {
			got = s.resps[0].StatusCode
		}
		if got != c.want {
			t.Fatalf("case %d: %d, want %d", i, got, c.want)
		}
		if got == 420 && hdr(s.resps[0], "Unsupported") != "foo" {
			t.Fatal("420 without Unsupported")
		}
		if got == 503 && hdr(s.resps[0], "Retry-After") == "" {
			t.Fatal("503 without Retry-After")
		}
		if got > 100 {
			if to, _ := s.resps[0].To(); to.Tag() == "" {
				t.Fatalf("case %d: no To tag", i)
			}
		}
	}
	// no target: 480, or the policy's code
	g2 := newRig(t, nil)
	if s := g2.in(g2.req("INVITE", "sip:nobody@example.com", "")); fmt.Sprint(s.codes()) != "[480]" {
		t.Fatal(s.codes())
	}
	g2.code = 404
	if s := g2.in(g2.req("INVITE", "sip:nobody@example.com", "")); fmt.Sprint(s.codes()) != "[404]" {
		t.Fatal(s.codes())
	}
	// an OPTIONS keepalive to the proxy itself
	if s := g2.in(g2.req("OPTIONS", "sip:"+me, "")); fmt.Sprint(s.codes()) != "[200]" || len(g2.st.sent) != 0 {
		t.Fatal(s.codes())
	}
}

// Our Via with the same loop hash is a loop (482); with another (the
// Request-URI changed) a spiral that goes on.
// req: PRX-002
func TestLoopAndSpiral(t *testing.T) {
	g := newRig(t, nil)
	g.route = []Target{{URI: uri("sip:bob@10.0.0.2")}}
	g.in(g.req("INVITE", "sip:bob@example.com", ""))
	first := g.st.sent[0].req
	// the same request comes back to us unchanged: a loop
	back := first.Clone()
	back.RequestURI = uri("sip:bob2@example.com") // the next hop sent it back for another user
	back.Headers.Prepend("Via", "SIP/2.0/UDP 10.0.0.7;branch=z9hG4bKother")
	back.Headers.Set("Max-Forwards", "68")
	s := g.in(back)
	// the R-URI differs from the one first received, so it is a spiral
	if len(s.resps) != 0 || len(g.st.sent) != 2 {
		t.Fatalf("spiral refused: %v", s.codes())
	}
	loop := g.req("INVITE", "sip:bob@example.com", "")
	loop.Headers.Add("Via", "SIP/2.0/UDP "+me+";branch=z9hG4bK0.0000000000000001."+loopHash(loop))
	if s := g.in(loop); fmt.Sprint(s.codes()) != "[482]" {
		t.Fatalf("loop: %v", s.codes())
	}
	if g.p.Stats().Loops482.Load() != 1 {
		t.Fatal("not counted")
	}
}

// Route handling: our Record-Route in the Request-URI (strict router before
// us) is replaced by the last Route; our top Route goes; a strict router next
// gets the Request-URI and the old one goes to the end of Route.
// req: PRX-003, PRX-006
func TestRoutes(t *testing.T) {
	g := newRig(t, nil)
	r := g.req("BYE", "sip:"+me, "Route: <sip:alice@10.0.0.9:5080>\n")
	r.Headers.Set("To", "<sip:bob@example.com>;tag=b")
	g.in(r)
	if out := g.st.sent[0]; out.req.RequestURI.String() != "sip:alice@10.0.0.9:5080" || out.req.Headers.Count("Route") != 0 {
		t.Fatalf("strict: %s", out.req.Bytes())
	}
	r = g.req("BYE", "sip:alice@10.0.0.9", "Route: <sip:"+me+";lr>, <sip:10.0.0.5:5090>, <sip:10.0.0.6;lr>\n")
	r.Headers.Set("To", "<sip:bob@example.com>;tag=b")
	g.in(r)
	out := g.st.sent[1]
	routes := out.req.Headers.Values("Route")
	if out.req.RequestURI.String() != "sip:10.0.0.5:5090" || len(routes) != 2 || routes[1] != "<sip:alice@10.0.0.9>" ||
		out.hop.Dst.Remote.String() != "10.0.0.5:5090" {
		t.Fatalf("next strict router: %s %v %v", out.req.RequestURI, routes, out.hop.Dst)
	}
	r = g.req("BYE", "sip:alice@10.0.0.9", "Route: <sip:10.0.0.6:5095;lr>\n")
	r.Headers.Set("To", "<sip:bob@example.com>;tag=b")
	g.in(r)
	if out := g.st.sent[2]; out.hop.Dst.Remote.String() != "10.0.0.6:5095" || out.req.RequestURI.String() != "sip:alice@10.0.0.9" {
		t.Fatal("loose route")
	}
}

// Parallel forking: same q at once, Max-Breadth shared; the first 2xx goes
// up and cancels the rest; a later 2xx goes up too.
// req: FRK-001, FRK-003, FRK-009, PRX-015
func TestParallelFork(t *testing.T) {
	g := newRig(t, nil)
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}, {URI: uri("sip:b@10.0.0.3")}, {URI: uri("sip:c@10.0.0.4"), Q: 0.5}}
	s := g.in(g.req("INVITE", "sip:bob@example.com", "Max-Breadth: 3\n"))
	if len(g.st.sent) != 2 || hdr(g.st.sent[0].req, "Max-Breadth") != "2" || hdr(g.st.sent[1].req, "Max-Breadth") != "1" {
		t.Fatalf("parallel group: %d", len(g.st.sent))
	}
	if g.st.sent[0].ref.Branch == g.st.sent[1].ref.Branch {
		t.Fatal("same branch")
	}
	a, b := g.st.sent[0], g.st.sent[1]
	g.resp(a, 180, "")
	g.resp(b, 180, "")
	g.resp(a, 200, "")
	if fmt.Sprint(g.st.cancels) != "["+b.ref.Branch+"]" {
		t.Fatalf("cancels %v", g.st.cancels)
	}
	g.resp(b, 200, "") // crossed the CANCEL: goes up as well
	g.resp(b, 487, "")
	if fmt.Sprint(s.codes()) != "[180 180 200 200]" || len(g.st.sent) != 2 {
		t.Fatalf("up %v, sent %d (the q 0.5 target must not be tried)", s.codes(), len(g.st.sent))
	}
}

// Serial forking by q: the next target after a failure; the answer is the
// lowest class, 503 becomes 500; 6xx stops the search.
// req: FRK-001, FRK-002, FRK-004, FRK-005, PRX-010, PRX-011
func TestSerialFork(t *testing.T) {
	g := newRig(t, nil)
	g.route = []Target{{URI: uri("sip:c@10.0.0.4"), Q: 0.2}, {URI: uri("sip:a@10.0.0.2"), Q: 0.9},
		{URI: uri("sip:x@10.0.0.8;transport=sctp"), Q: 0.5}}
	s := g.in(g.req("INVITE", "sip:bob@example.com", ""))
	if len(g.st.sent) != 1 || g.st.sent[0].req.RequestURI.User != "a" {
		t.Fatal("q order")
	}
	g.resp(g.st.sent[0], 503, "")
	// the sctp target cannot go (503 of our own), so c is next
	if len(g.st.sent) != 2 || g.st.sent[1].req.RequestURI.User != "c" {
		t.Fatalf("next: %d", len(g.st.sent))
	}
	g.resp(g.st.sent[1], 486, "")
	if fmt.Sprint(s.codes()) != "[486]" {
		t.Fatalf("best %v", s.codes())
	}
	// only 503s: 500
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}}
	s = g.in(g.req("INVITE", "sip:bob@example.com", ""))
	g.resp(g.st.sent[2], 503, "")
	if fmt.Sprint(s.codes()) != "[500]" {
		t.Fatal(s.codes())
	}
	// 603 on the first: no more targets
	g.route = []Target{{URI: uri("sip:a@10.0.0.2"), Q: 1}, {URI: uri("sip:b@10.0.0.3"), Q: 0.5}}
	s = g.in(g.req("INVITE", "sip:bob@example.com", ""))
	n := len(g.st.sent)
	g.resp(g.st.sent[n-1], 603, "")
	if len(g.st.sent) != n || fmt.Sprint(s.codes()) != "[603]" {
		t.Fatalf("after 603: sent %d, %v", len(g.st.sent)-n, s.codes())
	}
	// serial timeout: the group is cancelled and the next one starts
	g3 := newRig(t, func(c *Config) { c.SerialTimeout = 5 * time.Second })
	g3.route = []Target{{URI: uri("sip:a@10.0.0.2"), Q: 1}, {URI: uri("sip:b@10.0.0.3"), Q: 0.5}}
	s = g3.in(g3.req("INVITE", "sip:bob@example.com", ""))
	g3.resp(g3.st.sent[0], 180, "")
	g3.sched.adv(5 * time.Second)
	if len(g3.st.cancels) != 1 {
		t.Fatal("no CANCEL at the serial timeout")
	}
	g3.resp(g3.st.sent[0], 487, "")
	if len(g3.st.sent) != 2 {
		t.Fatal("next group not started")
	}
	g3.resp(g3.st.sent[1], 200, "")
	if fmt.Sprint(s.codes()) != "[180 200]" {
		t.Fatal(s.codes())
	}
}

// Parallel 6xx cancels the others; 401 and 407 challenges are merged.
// req: FRK-004, FRK-005
func TestChooseAndMerge(t *testing.T) {
	g := newRig(t, nil)
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}, {URI: uri("sip:b@10.0.0.3")}}
	s := g.in(g.req("INVITE", "sip:bob@example.com", ""))
	g.resp(g.st.sent[0], 600, "")
	if len(g.st.cancels) != 1 {
		t.Fatal("6xx did not cancel")
	}
	g.resp(g.st.sent[1], 487, "")
	if fmt.Sprint(s.codes()) != "[600]" {
		t.Fatal(s.codes())
	}
	s = g.in(g.req("INVITE", "sip:bob@example.com", ""))
	g.resp(g.st.sent[2], 401, "WWW-Authenticate: Digest realm=\"a\", nonce=\"1\"")
	g.resp(g.st.sent[3], 407, "Proxy-Authenticate: Digest realm=\"b\", nonce=\"2\"")
	r := s.resps[0]
	if r.StatusCode != 401 || r.Headers.Count("WWW-Authenticate") != 1 || r.Headers.Count("Proxy-Authenticate") != 1 {
		t.Fatalf("merged:\n%s", r.Bytes())
	}
	// table of the choice
	for _, c := range []struct {
		codes []int
		want  int
	}{{[]int{486, 302, 500}, 302}, {[]int{500, 404, 480}, 404}, {[]int{500, 603, 302}, 603}, {[]int{504, 503}, 504}} {
		x := &rctx{p: g.p}
		for _, code := range c.codes {
			x.finals = append(x.finals, &final{resp: &syntax.Message{StatusCode: code}})
		}
		if got := x.best().resp.StatusCode; got != c.want {
			t.Fatalf("%v: %d", c.codes, got)
		}
	}
}

// CANCEL from upstream: 200 to it, CANCEL on every branch, 487 goes up.
// req: PRX-014
func TestUpstreamCancel(t *testing.T) {
	g := newRig(t, nil)
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}, {URI: uri("sip:b@10.0.0.3")}}
	inv := g.req("INVITE", "sip:bob@example.com", "")
	s := g.in(inv)
	g.resp(g.st.sent[0], 180, "")
	cancel, _ := syntax.NewCANCEL(inv)
	cs := &fakeServer{key: transaction.Key{Branch: s.key.Branch, Method: "CANCEL"}, req: cancel}
	g.p.OnCancel(cs, s)
	if fmt.Sprint(cs.codes()) != "[200]" || len(g.st.cancels) != 2 {
		t.Fatalf("cancel: %v %v", cs.codes(), g.st.cancels)
	}
	g.resp(g.st.sent[0], 487, "")
	g.p.OnTimeout(fakeClient{key: transaction.Key{Branch: g.st.sent[1].ref.Branch, Method: "INVITE"}}) // b never rang
	if fmt.Sprint(s.codes()) != "[180 487]" {
		t.Fatal(s.codes())
	}
	// a CANCEL for no INVITE here goes on by its Request-URI
	other := g.req("CANCEL", "sip:bob@10.0.0.2", "")
	g.p.OnCancel(&fakeServer{key: transaction.Key{Branch: "z9hG4bKx", Method: "CANCEL"}, req: other}, nil)
	if last := g.st.sent[len(g.st.sent)-1]; last.req.Method != "CANCEL" || last.hop.Dst.Remote.String() != "10.0.0.2:5060" {
		t.Fatal("stray CANCEL not forwarded")
	}
}

// Timer C: a branch that rings past it is cancelled; each 1xx restarts it;
// one that never answers counts as 408.
// req: FRK-007, FRK-002
func TestTimerC(t *testing.T) {
	g := newRig(t, func(c *Config) { c.TimerC = 3 * time.Minute })
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}}
	s := g.in(g.req("INVITE", "sip:bob@example.com", ""))
	b := g.st.sent[0]
	g.resp(b, 180, "")
	g.sched.adv(2 * time.Minute)
	g.resp(b, 183, "")
	g.sched.adv(2 * time.Minute)
	if len(g.st.cancels) != 0 {
		t.Fatal("1xx did not restart Timer C")
	}
	g.sched.adv(time.Minute + time.Second)
	if len(g.st.cancels) != 1 {
		t.Fatal("no CANCEL at Timer C")
	}
	g.resp(b, 487, "")
	if fmt.Sprint(s.codes()) != "[180 183 487]" {
		t.Fatal(s.codes())
	}
	// silence: Timer C counts as 408, the next target goes
	g.route = []Target{{URI: uri("sip:a@10.0.0.2"), Q: 1}, {URI: uri("sip:b@10.0.0.3"), Q: 0.5}}
	s = g.in(g.req("INVITE", "sip:bob@example.com", ""))
	g.sched.adv(3*time.Minute + time.Second)
	if len(g.st.sent) != 3 {
		t.Fatal("no next target after a silent branch")
	}
	g.resp(g.st.sent[2], 404, "")
	if fmt.Sprint(s.codes()) != "[404]" {
		t.Fatal(s.codes())
	}
	// only a 100 came: that is a provisional response too, so Timer C sends
	// CANCEL and the branch ends with its 487, not with a made-up 408 that
	// left the client transaction in Proceeding (rfc review R1)
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}}
	s = g.in(g.req("INVITE", "sip:bob@example.com", ""))
	b = g.st.sent[len(g.st.sent)-1]
	cancels := len(g.st.cancels)
	g.resp(b, 100, "")
	g.sched.adv(3*time.Minute + time.Second)
	if len(g.st.cancels) != cancels+1 {
		t.Fatal("no CANCEL at Timer C after a 100")
	}
	if len(s.resps) != 0 {
		t.Fatalf("answered before the 487: %v", s.codes())
	}
	g.resp(b, 487, "")
	if fmt.Sprint(s.codes()) != "[487]" {
		t.Fatal(s.codes())
	}
}

// A non-INVITE whose branches all time out gets no 408 from us (RFC 4320).
// req: PRX-012
func TestNoOwn408ForNonInvite(t *testing.T) {
	g := newRig(t, nil)
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}}
	s := g.in(g.req("OPTIONS", "sip:bob@example.com", ""))
	g.p.OnTimeout(fakeClient{key: transaction.Key{Branch: g.st.sent[0].ref.Branch, Method: "OPTIONS"}})
	if len(s.resps) != 0 {
		t.Fatalf("sent %v", s.codes())
	}
	// an INVITE that times out does get 408
	s = g.in(g.req("INVITE", "sip:bob@example.com", ""))
	g.p.OnTimeout(fakeClient{key: transaction.Key{Branch: g.st.sent[1].ref.Branch, Method: "INVITE"}})
	if fmt.Sprint(s.codes()) != "[408]" {
		t.Fatal(s.codes())
	}
}

// Responses: our Via goes, a response with no Via left or a stray one not
// ours is dropped; a stray one with our Via goes on by the next Via.
// req: PRX-008
func TestResponseVia(t *testing.T) {
	g := newRig(t, nil)
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}}
	s := g.in(g.req("INVITE", "sip:bob@example.com", ""))
	out := g.st.sent[0]
	r := syntax.NewResponse(out.req, 180, "")
	r.Headers.SetValues("Via", r.Headers.Values("Via")[:1]) // only ours
	g.p.OnResponse(fakeClient{key: transaction.Key{Branch: out.ref.Branch, Method: "INVITE"}}, r)
	if len(s.resps) != 0 || g.p.Stats().StrayDropped.Load() != 1 {
		t.Fatal("response with only our Via forwarded")
	}
	stray := syntax.NewResponse(out.req, 200, "")
	g.p.OnStray(transport.Inbound{Msg: stray})
	if len(g.st.stateless) != 1 || g.st.statelessTo[0].Remote.String() != "10.0.0.9:5060" {
		t.Fatal("stray 2xx with our Via not sent on")
	}
	other := g.req("INVITE", "sip:x@y", "")
	g.p.OnStray(transport.Inbound{Msg: syntax.NewResponse(other, 200, "")})
	if len(g.st.stateless) != 1 || g.p.Stats().StrayDropped.Load() != 2 {
		t.Fatal("stray not ours forwarded")
	}
}

// Changing transport: two Record-Route values, the outbound one on top.
// req: PRX-016
func TestDoubleRecordRoute(t *testing.T) {
	g := newRig(t, func(c *Config) {
		c.Ifaces = []Iface{{Proto: transport.ProtoUDP, SentBy: me}, {Proto: transport.ProtoTCP, SentBy: "10.0.0.1:5060"}}
	})
	g.route = []Target{{URI: uri("sip:a@10.0.0.2;transport=tcp")}}
	g.in(g.req("INVITE", "sip:bob@example.com", ""))
	out := g.st.sent[0]
	rr := out.req.Headers.Values("Record-Route")
	if out.hop.Dst.Proto != transport.ProtoTCP || len(rr) != 2 || rr[0] != "<sip:10.0.0.1:5060;lr;transport=tcp>" || rr[1] != "<sip:"+me+";lr>" {
		t.Fatalf("%v %v", out.hop.Dst.Proto, rr)
	}
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}}
	g.in(g.req("INVITE", "sip:bob@example.com", ""))
	if n := g.st.sent[1].req.Headers.Count("Record-Route"); n != 1 {
		t.Fatalf("same transport: %d", n)
	}
}

// A 3xx recursed on when the branch cap leaves no room for its contacts:
// the context still answers (408, §16.7 step 6) and goes away (rfc review R2).
// req: FRK-006, FRK-011
func TestRecurseAtCapStillAnswers(t *testing.T) {
	g := newRig(t, func(c *Config) { c.Recurse3xx = true; c.MaxBranches = 1 })
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}}
	s := g.in(g.req("INVITE", "sip:bob@example.com", ""))
	g.resp(g.st.sent[0], 302, "Contact: <sip:z@10.0.0.7>")
	if len(g.st.sent) != 1 {
		t.Fatal("went past the branch cap")
	}
	if fmt.Sprint(s.codes()) != "[408]" {
		t.Fatalf("answer %v", s.codes())
	}
	g.end(g.st.sent[0])
	if n := g.p.cfg.Stats.Contexts.Load(); n != 0 {
		t.Fatalf("contexts left %d", n)
	}
}

// 3xx recursion by policy; the branch cap.
// req: FRK-006, FRK-011
func TestRecurseAndCap(t *testing.T) {
	g := newRig(t, func(c *Config) { c.Recurse3xx = true })
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}}
	s := g.in(g.req("INVITE", "sip:bob@example.com", ""))
	g.resp(g.st.sent[0], 302, "Contact: <sip:z@10.0.0.7>")
	if len(g.st.sent) != 2 || g.st.sent[1].req.RequestURI.String() != "sip:z@10.0.0.7" {
		t.Fatal("no recursion")
	}
	g.resp(g.st.sent[1], 200, "")
	if fmt.Sprint(s.codes()) != "[200]" {
		t.Fatal(s.codes())
	}
	g2 := newRig(t, func(c *Config) { c.Parallel = true })
	g2.route = []Target{{URI: uri("sip:a@10.0.0.2")}}
	s = g2.in(g2.req("INVITE", "sip:bob@example.com", ""))
	g2.resp(g2.st.sent[0], 302, "Contact: <sip:z@10.0.0.7>")
	if fmt.Sprint(s.codes()) != "[302]" {
		t.Fatal("3xx without recursion")
	}
	for i := 0; i < 12; i++ {
		g2.route = append(g2.route, Target{URI: uri(fmt.Sprintf("sip:u%d@10.0.1.%d", i, i+1))})
	}
	g2.in(g2.req("INVITE", "sip:bob@example.com", ""))
	if n := len(g2.st.sent) - 1; n != 10 {
		t.Fatalf("branches %d", n)
	}
}

// req: PRX-024
func TestCollect(t *testing.T) {
	var names []string
	(&Stats{}).Collect(func(name, _, _ string, _ float64, labels ...string) { names = append(names, name+fmt.Sprint(labels)) })
	all := strings.Join(names, " ")
	for _, n := range []string{"sip_proxy_forwarded_total", "sip_proxy_responses_total", "sip_proxy_branches_total", "sip_proxy_refused_total[code 482]",
		"sip_proxy_refused_total[code 483]", "sip_proxy_refused_total[code 440]", "sip_proxy_contexts"} {
		if !strings.Contains(all, n) {
			t.Fatalf("%s missing in %s", n, all)
		}
	}
}

var _ = netip.Addr{}

// The locator answers off the shard; when the shard queue is full the answer
// is posted again a moment later instead of being dropped, so the branch is
// sent and the context does not hang (security review S5).
// req: PRX-018
func TestLocatedRetriedWhenShardFull(t *testing.T) {
	run := make(chan func(), 1)
	fails := 3
	var mu sync.Mutex
	g := newRig(t, func(c *Config) {
		c.Post = func(_ string, fn func()) error {
			mu.Lock()
			defer mu.Unlock()
			if fails > 0 {
				fails--
				return errors.New("queue full")
			}
			run <- fn
			return nil
		}
	})
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}}
	g.in(g.req("INVITE", "sip:bob@example.com", ""))
	select {
	case fn := <-run:
		fn() // on the test goroutine, as on the shard
	case <-time.After(2 * time.Second):
		t.Fatal("locator answer was dropped")
	}
	if len(g.st.sent) != 1 {
		t.Fatalf("branch not sent: %d", len(g.st.sent))
	}
}

// peerServer is a fakeServer that knows its source address.
type peerServer struct {
	*fakeServer
	src netip.AddrPort
}

func (s peerServer) Peer() transport.Addr {
	return transport.Addr{Proto: transport.ProtoUDP, Remote: s.src}
}

// The trust boundary (RFC 3325, security review S1): a source outside
// TrustedPeers loses its PAI and cannot use the proxy as a relay to other
// domains; a trusted one keeps its PAI, which is still not sent to an
// untrusted next hop; Relay opens the relay.
// req: PAI-006, PRX-004
func TestTrustBoundary(t *testing.T) {
	g := newRig(t, func(c *Config) { c.TrustedPeers = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} })
	g.route = []Target{{URI: uri("sip:a@192.0.2.9")}, {URI: uri("sip:b@10.0.0.3")}}
	g.p.cfg.Parallel = true
	untrusted := netip.MustParseAddrPort("203.0.113.5:5060")
	trusted := netip.MustParseAddrPort("192.0.2.1:5060")
	send := func(src netip.AddrPort, ruri string) *fakeServer {
		m := g.req("INVITE", ruri, "P-Asserted-Identity: <sip:+8210@pbx>\n")
		s := &fakeServer{key: transaction.Key{Branch: fmt.Sprint("z9hG4bKpeer", len(g.st.sent), ruri), Method: "INVITE"}, req: m}
		g.p.OnRequest(peerServer{s, src}, m)
		return s
	}
	// untrusted, to another domain: 403, nothing sent
	n := len(g.st.sent)
	if s := send(untrusted, "sip:x@elsewhere.example"); fmt.Sprint(s.codes()) != "[403]" || len(g.st.sent) != n {
		t.Fatalf("relay: %v", s.codes())
	}
	// untrusted, to our domain: forwarded without PAI
	send(untrusted, "sip:bob@example.com")
	for _, x := range g.st.sent[n:] {
		if x.req.Headers.Count("P-Asserted-Identity") != 0 {
			t.Fatal("PAI from an untrusted source went on")
		}
	}
	// trusted: PAI kept toward the trusted hop only
	n = len(g.st.sent)
	send(trusted, "sip:bob@example.com")
	got := map[string]int{}
	for _, x := range g.st.sent[n:] {
		got[x.hop.Dst.Remote.Addr().String()] = x.req.Headers.Count("P-Asserted-Identity")
	}
	if got["192.0.2.9"] != 1 || got["10.0.0.3"] != 0 {
		t.Fatalf("PAI per hop %v", got)
	}
	g.p.cfg.Relay = true
	n = len(g.st.sent)
	send(untrusted, "sip:x@192.0.2.50")
	if len(g.st.sent) != n+1 {
		t.Fatal("Relay did not open the relay")
	}
}

// twoLoc answers every lookup with two UDP targets and records failures.
type twoLoc struct{ failed []netip.AddrPort }

func (l *twoLoc) Lookup(_ syntax.URI, done func([]resolve.Target, error)) {
	done([]resolve.Target{
		{Transport: resolve.UDP, Addr: netip.MustParseAddrPort("192.0.2.1:5060")},
		{Transport: resolve.UDP, Addr: netip.MustParseAddrPort("192.0.2.2:5060")},
	}, nil)
}
func (l *twoLoc) MarkFailed(t resolve.Target) { l.failed = append(l.failed, t.Addr) }

// A branch whose server answers 503, fails to send, or times out before any
// response moves to the next address of the DNS answer with a new branch,
// and the failed one is marked (RFC 3263 §4.3, RSV-010; rfc review R3). After
// a 1xx it stays.
// req: RSV-010, PRX-011
func TestNextServer(t *testing.T) {
	loc := &twoLoc{}
	g := newRig(t, func(c *Config) { c.Locator = loc })
	g.route = []Target{{URI: uri("sip:a@pbx.example")}}
	s := g.in(g.req("INVITE", "sip:bob@example.com", ""))
	first := g.st.sent[0]
	g.resp(first, 503, "")
	if len(g.st.sent) != 2 || g.st.sent[1].hop.Dst.Remote.String() != "192.0.2.2:5060" || g.st.sent[1].ref.Branch == first.ref.Branch {
		t.Fatalf("no next server after 503: %d sent", len(g.st.sent))
	}
	if len(loc.failed) != 1 || loc.failed[0].String() != "192.0.2.1:5060" || len(s.resps) != 0 {
		t.Fatalf("failed %v, answered %v", loc.failed, s.codes())
	}
	// the last server times out: that is the answer (408)
	g.p.OnTimeout(fakeClient{key: transaction.Key{Branch: g.st.sent[1].ref.Branch, Method: "INVITE"}})
	if fmt.Sprint(s.codes()) != "[408]" {
		t.Fatal(s.codes())
	}
	// after a 1xx a 503 is the branch's answer
	s = g.in(g.req("INVITE", "sip:bob@example.com", ""))
	b := g.st.sent[len(g.st.sent)-1]
	n := len(g.st.sent)
	g.resp(b, 180, "")
	g.resp(b, 503, "")
	if len(g.st.sent) != n {
		t.Fatal("moved on after a 1xx")
	}
	if fmt.Sprint(s.codes()) != "[180 500]" { // PRX-010: our 503 goes up as 500
		t.Fatal(s.codes())
	}
}

// Among 4xx answers, one the caller can act on (401, 407, 415, 420, 484)
// is chosen over another 4xx (§16.7 6; rfc review R7).
// req: FRK-005
func TestPrefer4xx(t *testing.T) {
	g := newRig(t, nil)
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}, {URI: uri("sip:b@10.0.0.3")}}
	g.p.cfg.Parallel = true
	s := g.in(g.req("INVITE", "sip:bob@example.com", ""))
	g.resp(g.st.sent[0], 404, "")
	g.resp(g.st.sent[1], 407, "Proxy-Authenticate: Digest realm=\"x\", nonce=\"n\"")
	if fmt.Sprint(s.codes()) != "[407]" {
		t.Fatal(s.codes())
	}
	if s.resps[0].Headers.Count("Proxy-Authenticate") != 1 {
		t.Fatal("challenge lost")
	}
}

// Max-Breadth smaller than a parallel group: the targets past it are tried
// after, serially, instead of being dropped (RFC 5393 §5.3.3; rfc review R8).
// req: PRX-015
func TestBreadthRestGoesSerially(t *testing.T) {
	g := newRig(t, nil)
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}, {URI: uri("sip:b@10.0.0.3")}, {URI: uri("sip:c@10.0.0.4")}}
	g.p.cfg.Parallel = true
	s := g.in(g.req("INVITE", "sip:bob@example.com", "Max-Breadth: 1\n"))
	if len(g.st.sent) != 1 {
		t.Fatalf("sent %d at once", len(g.st.sent))
	}
	g.resp(g.st.sent[0], 486, "")
	if len(g.st.sent) != 2 || g.st.sent[1].req.RequestURI.String() != "sip:b@10.0.0.3" {
		t.Fatalf("no serial try of the rest: %d", len(g.st.sent))
	}
	g.resp(g.st.sent[1], 486, "")
	g.resp(g.st.sent[2], 200, "")
	if fmt.Sprint(s.codes()) != "[200]" {
		t.Fatal(s.codes())
	}
}

// fromServer is a fakeServer with the full transport address of its request.
type fromServer struct {
	*fakeServer
	from transport.Addr
}

func (s fromServer) Peer() transport.Addr { return s.from }

// A multi-homed proxy with two UDP interfaces: a request that comes in on
// one and leaves on the other gets two Record-Routes, the outgoing one on
// top (RFC 5658; rfc review R13); in and out on the same one get one.
// req: PRX-016
func TestDoubleRecordRouteMultiHomed(t *testing.T) {
	outside := Iface{Proto: transport.ProtoUDP, SentBy: "203.0.113.1:5060", Local: netip.MustParseAddrPort("203.0.113.1:5060")}
	inside := Iface{Proto: transport.ProtoUDP, SentBy: "10.0.0.1:5060", Local: netip.MustParseAddrPort("10.0.0.1:5060"), Nets: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	g := newRig(t, func(c *Config) {
		c.Ifaces = []Iface{outside, inside}
		c.Domains = append(c.Domains, "example.com")
	})
	in := func(local netip.AddrPort) {
		m := g.req("INVITE", "sip:bob@example.com", "")
		s := &fakeServer{key: transaction.Key{Branch: fmt.Sprint("z9hG4bKmh", len(g.st.sent)), Method: "INVITE"}, req: m}
		g.p.OnRequest(fromServer{s, transport.Addr{Proto: transport.ProtoUDP, Remote: netip.MustParseAddrPort("198.51.100.7:5060"), Local: local}}, m)
	}
	g.route = []Target{{URI: uri("sip:a@10.0.0.2")}}
	in(outside.Local)
	rr := g.st.sent[0].req.Headers.Values("Record-Route")
	if len(rr) != 2 || rr[0] != "<sip:10.0.0.1:5060;lr>" || rr[1] != "<sip:203.0.113.1:5060;lr>" {
		t.Fatalf("outside to inside: %v (hop via %s)", rr, g.st.sent[0].hop.SentBy)
	}
	in(inside.Local)
	if rr := g.st.sent[1].req.Headers.Values("Record-Route"); len(rr) != 1 {
		t.Fatalf("inside to inside: %v", rr)
	}
}

// A proxy listening on 0.0.0.0 is also 127.0.0.1 and any of its addresses on
// that port: such a Request-URI is ours, not a next hop (security review S9).
// req: PRX-004
func TestSelfOnWildcard(t *testing.T) {
	g := newRig(t, func(c *Config) {
		c.Ifaces = []Iface{{Proto: transport.ProtoUDP, SentBy: "proxy.example.com:5060", Local: netip.MustParseAddrPort("0.0.0.0:5060")}}
	})
	for s, want := range map[string]bool{"sip:x@127.0.0.1": true, "sip:x@127.0.0.1:5070": false, "sip:x@proxy.example.com": true, "sip:x@10.9.9.9": false} {
		if got := g.p.self(uri(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

// Defaults: Timer C 185 s (more than 3 minutes, §16.6 11), Max-Breadth 60,
// 10 branches, 5000 contexts per shard (function review F12).
// req: FRK-007, PRX-015, FRK-011, PRX-018
func TestConfigDefaults(t *testing.T) {
	var c Config
	c.defaults()
	if c.TimerC != 185*time.Second || c.MaxBreadth != 60 || c.MaxBranches != 10 || c.MaxContexts != 5000 {
		t.Fatalf("%+v", c)
	}
}

// With ForkCleanup, a second 2xx from another branch still goes up, and the
// proxy ACKs and BYEs that dialog itself along the route below it; a
// retransmission is not cleaned twice. Without it nothing is sent.
// req: CMP-001
func TestForkCleanup(t *testing.T) {
	answer := func(g *rig, s *sent, tag, contact, rr string) {
		r := syntax.NewResponse(s.req, 200, "")
		r.EnsureToTag(tag)
		r.Headers.Add("Contact", contact)
		for _, v := range strings.Split(rr, ",") {
			if v != "" {
				r.Headers.Add("Record-Route", v)
			}
		}
		g.p.OnResponse(fakeClient{key: transaction.Key{Branch: s.ref.Branch, Method: s.req.Method}, req: s.req}, r)
	}
	for _, on := range []bool{true, false} {
		g := newRig(t, func(c *Config) { c.ForkCleanup = on })
		g.route = []Target{{URI: uri("sip:a@10.0.0.2")}, {URI: uri("sip:b@10.0.0.3")}}
		s := g.in(g.req("INVITE", "sip:bob@example.com", ""))
		a, b := g.st.sent[0], g.st.sent[1]
		answer(g, a, "ta", "<sip:a@10.0.0.2>", "<sip:"+me+";lr>")
		// b's answer passed a proxy below us (10.0.0.7) that record-routed
		answer(g, b, "tb", "<sip:b@10.0.0.3:5080>", "<sip:10.0.0.7;lr>,<sip:"+me+";lr>")
		answer(g, b, "tb", "<sip:b@10.0.0.3:5080>", "<sip:10.0.0.7;lr>,<sip:"+me+";lr>") // retransmission
		if fmt.Sprint(s.codes()) != "[200 200 200]" {
			t.Fatalf("on=%v: up %v", on, s.codes())
		}
		var acks, byes []*syntax.Message
		for _, m := range g.st.stateless {
			if m.Method == "ACK" {
				acks = append(acks, m)
			}
		}
		for _, x := range g.st.sent[2:] {
			if x.req.Method == "BYE" {
				byes = append(byes, x.req)
			}
		}
		if !on {
			if len(acks)+len(byes) != 0 {
				t.Fatalf("cleanup off but sent %d ACK %d BYE", len(acks), len(byes))
			}
			continue
		}
		if len(acks) != 1 || len(byes) != 1 {
			t.Fatalf("ACK %d BYE %d", len(acks), len(byes))
		}
		ack, bye := acks[0], byes[0]
		to, _ := bye.To()
		cs, _ := bye.CSeq()
		acs, _ := ack.CSeq()
		if !strings.HasPrefix(string(bye.Bytes()), "BYE sip:") || !strings.HasPrefix(string(ack.Bytes()), "ACK sip:") {
			t.Fatalf("not requests:\n%s\n%s", bye.Bytes(), ack.Bytes())
		}
		if to.Tag() != "tb" || bye.RequestURI.String() != "sip:b@10.0.0.3:5080" || hdr(bye, "Route") != "<sip:10.0.0.7;lr>" ||
			cs.Num != acs.Num+1 || acs.Method != "ACK" || g.p.cfg.Stats.CleanedUp.Load() != 1 {
			t.Fatalf("BYE:\n%s\nACK:\n%s", bye.Bytes(), ack.Bytes())
		}
		if v, _ := ack.Via(); len(v) != 1 || v[0].Branch() == "" {
			t.Fatalf("ACK Via %v", v)
		}
		if g.st.statelessTo[len(g.st.statelessTo)-1].Remote.String() != "10.0.0.7:5060" {
			t.Fatalf("ACK went to %v, not the next proxy", g.st.statelessTo)
		}
	}
}

type mixedLocator struct{ ts []resolve.Target }

func (m mixedLocator) Lookup(_ syntax.URI, done func([]resolve.Target, error)) { done(m.ts, nil) }

// A sips request goes only to TLS targets, with the next hop's domain to
// check and a sips Record-Route (never transport=tls); without a TLS target
// the branch fails (500 upstream) and nothing is sent in the clear.
// req: TLS-012, TLS-017, TLS-018, TLS-019
func TestSipsForwarding(t *testing.T) {
	ts := []resolve.Target{{Transport: "udp", Addr: netip.MustParseAddrPort("10.0.0.2:5060")}, {Transport: "tls", Addr: netip.MustParseAddrPort("10.0.0.2:5061")}}
	tlsIf := func(c *Config) {
		c.Ifaces = append(c.Ifaces, Iface{Proto: transport.ProtoTLS, SentBy: "10.0.0.1:5061"})
		c.Locator = mixedLocator{ts}
	}
	g := newRig(t, tlsIf)
	g.route = []Target{{URI: uri("sips:bob@pbx.example.com")}}
	g.in(g.req("INVITE", "sips:bob@example.com", ""))
	if len(g.st.sent) != 1 {
		t.Fatalf("sent %d", len(g.st.sent))
	}
	out := g.st.sent[0]
	if out.hop.Dst.Proto != transport.ProtoTLS || out.hop.Dst.Name != "pbx.example.com" || out.hop.Dst.Remote.Port() != 5061 {
		t.Fatalf("hop %+v", out.hop.Dst)
	}
	if rr := out.req.Headers.Values("Record-Route"); len(rr) == 0 || rr[0] != "<sips:10.0.0.1:5061;lr>" || strings.Contains(strings.Join(rr, ","), "transport=tls") {
		t.Fatalf("Record-Route %v", rr)
	}
	// no TLS target: the branch fails as 503, which goes up as 500 (§16.7, PRX-010); nothing is sent
	g2 := newRig(t, func(c *Config) { tlsIf(c); c.Locator = mixedLocator{ts[:1]} })
	g2.route = []Target{{URI: uri("sips:bob@pbx.example.com")}}
	s := g2.in(g2.req("INVITE", "sips:bob@example.com", ""))
	if len(g2.st.sent) != 0 || fmt.Sprint(s.codes()) != "[500]" {
		t.Fatalf("sent %d, up %v", len(g2.st.sent), s.codes())
	}
	// a sip request may use the UDP target
	g3 := newRig(t, tlsIf)
	g3.route = []Target{{URI: uri("sip:bob@pbx.example.com")}}
	g3.in(g3.req("INVITE", "sip:bob@example.com", ""))
	if g3.st.sent[0].hop.Dst.Proto != transport.ProtoUDP {
		t.Fatalf("sip hop %+v", g3.st.sent[0].hop.Dst)
	}
}
