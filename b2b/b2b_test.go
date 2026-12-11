package b2b

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/internal/shard"
	"sipstack/mctl"
	"sipstack/resolve"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
	"sipstack/ua"
)

// fakeMedia records commands and answers at once, on its own goroutine as
// the mctl adapter does.
type fakeMedia struct {
	mu       sync.Mutex
	log      []string
	failNext bool
	fp       string // DTLS fingerprint the fake media process reports
	failBot  bool
	bot      *mctl.BotArgs
	port     int
	srtp     map[string]*mctl.SRTPArgs // last keys per leg
	dtls     map[string]*mctl.DTLSArgs // last DTLS arguments per leg
	ice      map[string]*mctl.ICEArgs  // last ICE setting per leg
}

func (f *fakeMedia) add(s string) { f.mu.Lock(); f.log = append(f.log, s); f.mu.Unlock() }

func (f *fakeMedia) has(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, l := range f.log {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeMedia) Alloc(mid, _ string, fn func(netip.Addr, int, error)) {
	f.mu.Lock()
	fail := f.failNext
	f.failNext = false
	f.port += 2
	port := 40000 + f.port
	f.mu.Unlock()
	f.add("alloc " + mid)
	go func() {
		if fail {
			fn(netip.Addr{}, 0, errors.New("no_ports"))
			return
		}
		fn(netip.MustParseAddr("192.0.2.50"), port, nil)
	}()
}
func (f *fakeMedia) Start(mid string, p Params, mode string, bot *mctl.BotArgs, fn func(error)) {
	f.add(fmt.Sprintf("start %s %s %d %s", mid, p.Remote, p.PT, mode))
	f.mu.Lock()
	if f.srtp == nil {
		f.srtp = map[string]*mctl.SRTPArgs{}
	}
	f.srtp[mid] = p.SRTP
	if f.ice == nil {
		f.ice = map[string]*mctl.ICEArgs{}
	}
	f.ice[mid] = p.ICE
	if f.dtls == nil {
		f.dtls = map[string]*mctl.DTLSArgs{}
	}
	f.dtls[mid] = p.DTLS
	failBot := f.failBot
	if bot != nil {
		f.bot = bot
	}
	f.mu.Unlock()
	if mode == "bot" && failBot {
		go fn(errors.New("bot_unavailable"))
		return
	}
	go fn(nil)
}
func (f *fakeMedia) TransferResult(mid string, ok bool, code int, reason string) {
	f.add(fmt.Sprintf("result %s %v %d", mid, ok, code))
}
func (f *fakeMedia) Send(mid string, on bool) { f.add(fmt.Sprintf("send %s %v", mid, on)) }
func (f *fakeMedia) Update(mid string, p Params, hold bool) {
	f.add(fmt.Sprintf("update %s hold=%v", mid, hold))
	f.mu.Lock()
	if f.srtp == nil {
		f.srtp = map[string]*mctl.SRTPArgs{}
	}
	f.srtp[mid] = p.SRTP
	if f.ice == nil {
		f.ice = map[string]*mctl.ICEArgs{}
	}
	f.ice[mid] = p.ICE
	if f.dtls == nil {
		f.dtls = map[string]*mctl.DTLSArgs{}
	}
	f.dtls[mid] = p.DTLS
	f.mu.Unlock()
}
func (f *fakeMedia) Bridge(a, b string, fn func(error)) { f.add("bridge " + a + " " + b); go fn(nil) }
func (f *fakeMedia) Release(mid, reason string)         { f.add("release " + mid + " " + reason) }
func (f *fakeMedia) Shutdown(mid string, d time.Duration) {
	f.add(fmt.Sprintf("shutdown %s %v", mid, d))
}
func (f *fakeMedia) Record(mid string, on bool) { f.add(fmt.Sprintf("record %s %v", mid, on)) }

func (f *fakeMedia) Fingerprint(string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fp
}
func (f *fakeMedia) Farewell(mid string, fn func(time.Duration, error)) {
	f.add("farewell " + mid)
	go fn(100*time.Millisecond, nil)
}

func freePort(t *testing.T) int {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p := c.LocalAddr().(*net.UDPAddr).Port
	_ = c.Close()
	return p
}

type lateStack struct{ st **transaction.Stack }

func (l lateStack) Send(r *syntax.Message, d netip.AddrPort, t transaction.TU) error {
	return (*l.st).Send(r, d, t)
}
func (l lateStack) SendACK(r *syntax.Message, d netip.AddrPort) error { return (*l.st).SendACK(r, d) }

type rigTU struct {
	*ua.Server
	b *B2B
}

type rig struct {
	t      *testing.T
	media  *fakeMedia
	st     *transaction.Stack
	tus    []*rigTU
	port   int
	caller *net.UDPConn
	agent  *net.UDPConn
}

// newB2B runs a B2BUA on a real stack on loopback, as cmd/vbgw does, with
// the agent at a local socket (or echo mode when agent is false).
func newB2B(t *testing.T, agent bool) *rig { return newB2BRenew(t, agent, 0) }

func newB2BRenew(t *testing.T, agent bool, renew time.Duration) *rig {
	return newB2BWith(t, agent, renew, nil)
}

func newB2BWith(t *testing.T, agent bool, renew time.Duration, mod func(*Config)) *rig {
	t.Helper()
	g := &rig{t: t}
	g.caller, _ = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	g.agent, _ = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	t.Cleanup(func() { _ = g.caller.Close(); _ = g.agent.Close() })
	// freePort closes its probe socket before the stack binds the port, so
	// a test running in parallel (another package) can take it in between:
	// the port is picked again then (CI flake of TestSRTPRequiredBridge,
	// PR #17, "address already in use").
	for try := 1; ; try++ {
		err := g.start(agent, renew, mod)
		if err == nil {
			return g
		}
		if !errors.Is(err, syscall.EADDRINUSE) || try == 5 {
			t.Fatal(err)
		}
	}
}

// start builds the stack on a fresh free port and starts it.
func (g *rig) start(agent bool, renew time.Duration, mod func(*Config)) error {
	t := g.t
	g.media, g.port = &fakeMedia{}, freePort(t)
	adv := fmt.Sprintf("127.0.0.1:%d", g.port)
	tp := transport.NewUDP(transport.UDPConfig{Listen: netip.MustParseAddrPort(adv), Clock: clock.Real{}})
	mids := &MidSource{Epoch: 5}
	var uacs []*ua.UAC
	g.tus = make([]*rigTU, 2)
	post := func(id string, fn func()) error { return g.st.Post(id, fn) }
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	g.st = transaction.NewStack(transaction.StackConfig{Shards: 2, Tick: 10 * time.Millisecond, SentBy: adv,
		NewTU: func(i int, sched shard.Scheduler) transaction.TU {
			x := &rigTU{}
			cfg := Config{Media: g.media, Mids: mids, Post: post, PostShard: func(i int, fn func()) error { return g.st.PostShard(i, fn) }, Shard: i, Shards: 2, Host: "127.0.0.1", Renew: renew}
			if agent {
				target := fmt.Sprintf("sip:1002@%s", g.agent.LocalAddr())
				cfg.Target = func(*ua.Call) (string, string, bool) { return target, "sip:vbgw@" + adv, true }
			}
			if mod != nil {
				mod(&cfg)
			}
			x.b = New(cfg)
			uas := ua.NewUAS(ua.Config{Shard: i, OnACK: x.b.OnACK}, tp, lateStack{&g.st}, sched)
			x.Server = ua.NewServer(ua.ServerConfig{Contact: "sip:vbgw@" + adv}, uas, x.b)
			u := ua.NewUAC(ua.UACConfig{Contact: "sip:vbgw@" + adv, Shard: i, Locator: resolve.New(resolve.Config{DNS: &resolve.Client{}, Transports: []string{resolve.UDP}}), TrustedPeers: trusted}, sched)
			x.SetUAC(u)
			uacs = append(uacs, u)
			g.tus[i] = x
			return x
		}}, tp, clock.Real{}, nil)
	d := ua.NewDialer(g.st, uacs)
	xs := ua.NewShards(2, post)
	peers := []*B2B{g.tus[0].b, g.tus[1].b}
	for i, x := range g.tus {
		x.b.SetDialer(d)
		x.b.SetServer(x.Server)
		x.b.SetPeers(peers)
		xs.Set(i, x.Server)
	}
	if err := g.st.Start(context.Background()); err != nil {
		return err
	}
	t.Cleanup(func() { _ = g.st.Stop(context.Background()) })
	return nil
}

func (g *rig) b2bOf(callID string) *B2B { return g.tus[shard.Index(callID, 2)].b }

func sdpBody(port int, dir string) string {
	return fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0 101\r\n"+
		"a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=%s\r\n", port, dir)
}

func (g *rig) send(c *net.UDPConn, to string, msg string) {
	a, _ := net.ResolveUDPAddr("udp", to)
	if _, err := c.WriteToUDP([]byte(msg), a); err != nil {
		g.t.Fatal(err)
	}
}

func (g *rig) callerReq(method string, cseq int, toTag, extra, body string) string {
	sp := g.caller.LocalAddr().String()
	h := fmt.Sprintf("%s sip:bot@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bKc%s%d\r\nMax-Forwards: 70\r\n"+
		"From: <sip:caller@x>;tag=f1\r\nTo: <sip:bot@x>%s\r\nCall-ID: call-1@x\r\nCSeq: %d %s\r\nContact: <sip:caller@%s>\r\n%s",
		method, g.port, sp, method, cseq, toTag, cseq, method, sp, extra)
	if body != "" {
		return h + fmt.Sprintf("Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}
	return h + "Content-Length: 0\r\n\r\n"
}

func reply(req string, code int, extra, body string) string {
	lines := strings.Split(req, "\r\n")
	var keep []string
	to := ""
	for _, l := range lines[1:] {
		k := strings.ToLower(strings.SplitN(l, ":", 2)[0])
		switch k {
		case "via", "from", "call-id", "cseq":
			keep = append(keep, l)
		case "to":
			to = l
			if !strings.Contains(l, ";tag=") {
				to += ";tag=ag1"
			}
		}
	}
	out := fmt.Sprintf("SIP/2.0 %d X\r\n%s\r\n%s\r\n%s", code, strings.Join(keep, "\r\n"), to, extra)
	return out + fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body)
}

func recv(t *testing.T, c *net.UDPConn, want string) (string, *net.UDPAddr) {
	t.Helper()
	b := make([]byte, 8000)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_ = c.SetReadDeadline(deadline)
		n, from, err := c.ReadFromUDP(b)
		if err != nil {
			break
		}
		m := string(b[:n])
		if strings.HasPrefix(m, want) {
			return m, from
		}
	}
	t.Fatalf("no %q", want)
	return "", nil
}

func hdr(m, name string) string {
	re := regexp.MustCompile(`(?mi)^` + name + `: *([^\r\n]*)`)
	if x := re.FindStringSubmatch(m); x != nil {
		return x[1]
	}
	return ""
}

func toTag(m string) string {
	return regexp.MustCompile(`;tag=[^;\r\n>]*`).FindString(hdr(m, "To"))
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

// connect runs a call up to the agent's 200 and the caller's ACK.
func (g *rig) connect(t *testing.T) (inv, bInv, ok string, from *net.UDPAddr) {
	t.Helper()
	inv = g.callerReq("INVITE", 1, "", "P-Asserted-Identity: <tel:+15550100>\r\nX-Secret: internal\r\n", sdpBody(30000, "sendrecv"))
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), inv)
	bInv, from = recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(bInv, 180, "", ""))
	g.send(g.agent, from.String(), reply(bInv, 180, "", ""))
	g.send(g.agent, from.String(), reply(bInv, 200, "Contact: <sip:1002@"+g.agent.LocalAddr().String()+">\r\nContent-Type: application/sdp\r\n", sdpBody(31000, "sendrecv")))
	recv(t, g.agent, "ACK")
	recv(t, g.caller, "SIP/2.0 180")
	ok, _ = recv(t, g.caller, "SIP/2.0 200")
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("ACK", 1, toTag(ok), "", ""))
	waitFor(t, "send on A after the ACK", func() bool { return g.media.has("send c-5-1 true") == 1 })
	return inv, bInv, ok, from
}

// req: B2B-002, B2B-003, B2B-004, B2B-005, B2B-006, B2B-009, B2B-011
func TestBridgeCall(t *testing.T) {
	g := newB2B(t, true)
	_, bInv, ok, from := g.connect(t)
	bID := hdr(bInv, "Call-ID")
	if bID == "call-1@x" || shard.Index(bID, 2) != shard.Index("call-1@x", 2) {
		t.Fatalf("B Call-ID %q", bID)
	}
	if strings.Contains(bInv, g.caller.LocalAddr().String()) || hdr(bInv, "X-Secret") != "" || hdr(bInv, "P-Asserted-Identity") != "<tel:+15550100>" {
		t.Fatalf("headers across: %s", bInv)
	}
	if !strings.Contains(bInv, "c=IN IP4 192.0.2.50") || !strings.Contains(ok, "c=IN IP4 192.0.2.50") {
		t.Fatal("SDP not rewritten to our media address")
	}
	waitFor(t, "bridge", func() bool { return g.media.has("bridge c-5-1 c-5-2") == 1 })
	if g.media.has("start c-5-2 127.0.0.1:31000 0 bridge_only") != 1 || g.media.has("start c-5-1 127.0.0.1:30000 0 bridge_only") != 1 {
		t.Fatalf("media: %v", g.media.log)
	}
	// the caller hangs up: the agent gets BYE, media is released, the table empties
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("BYE", 2, toTag(ok), "", ""))
	bye, _ := recv(t, g.agent, "BYE")
	g.send(g.agent, from.String(), reply(bye, 200, "", ""))
	waitFor(t, "release", func() bool { return g.media.has("release") == 2 })
	waitFor(t, "table empty", func() bool { return g.b2bOf("call-1@x").Table.Len() == 0 })
}

// The B leg's Max-Forwards is A's less one, and a call that arrives with 1
// left is refused with 483 instead of placing a B leg (RFC 7332 §3; rfc
// review R12).
// req: B2B-003
func TestBLegMaxForwards(t *testing.T) {
	g := newB2B(t, true)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	inv, _ := recv(t, g.agent, "INVITE")
	if hdr(inv, "Max-Forwards") != "69" {
		t.Fatalf("Max-Forwards %q", hdr(inv, "Max-Forwards"))
	}
	g2 := newB2B(t, true)
	req := strings.Replace(g2.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")), "Max-Forwards: 70", "Max-Forwards: 1", 1)
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), req)
	recv(t, g2.caller, "SIP/2.0 483")
}

// B's 401/407, 503 and 420/421 mean something else on A's side: A gets
// 403 and 500 (rfc review R6, function review F7); other codes go on as
// they are.
// req: B2B-007
func TestAgentStatusMapping(t *testing.T) {
	for _, c := range []struct{ b, a int }{{407, 403}, {401, 403}, {503, 500}, {420, 500}, {421, 500}, {486, 486}, {603, 603}} {
		if got := aStatus(c.b); got != c.a {
			t.Errorf("%d -> %d, want %d", c.b, got, c.a)
		}
	}
	g := newB2B(t, true)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	bInv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(bInv, 407, "Proxy-Authenticate: Digest realm=\"pbx\", nonce=\"n\"\r\n", ""))
	if m, _ := recv(t, g.caller, "SIP/2.0 403"); m == "" {
		t.Fatal("407 of B not answered with 403 to A")
	}
}

// req: B2B-007, B2B-009
func TestAgentFailsAndAgentHangsUp(t *testing.T) {
	g := newB2B(t, true)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	bInv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(bInv, 486, "", ""))
	if m, _ := recv(t, g.caller, "SIP/2.0 486"); m == "" {
		t.Fatal("486 not passed on")
	}
	waitFor(t, "release after failure", func() bool { return g.media.has("release") == 2 })

	g2 := newB2B(t, true)
	_, bInv2, _, from2 := g2.connect(t)
	// the agent hangs up: the caller gets BYE
	bye := fmt.Sprintf("BYE sip:vbgw@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bKab1\r\nMax-Forwards: 70\r\n"+
		"From: %s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: 9 BYE\r\nContent-Length: 0\r\n\r\n",
		g2.port, g2.agent.LocalAddr(), hdr(reply(bInv2, 200, "", ""), "To"), hdr(bInv2, "From"), hdr(bInv2, "Call-ID"))
	g2.send(g2.agent, from2.String(), bye)
	recv(t, g2.caller, "BYE")
}

// req: B2B-008
func TestCallerCancels(t *testing.T) {
	g := newB2B(t, true)
	inv := g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv"))
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), inv)
	bInv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(bInv, 180, "", ""))
	recv(t, g.caller, "SIP/2.0 180")
	cancel := strings.Replace(strings.Replace(inv, "INVITE sip:", "CANCEL sip:", 1), "CSeq: 1 INVITE", "CSeq: 1 CANCEL", 1)
	cancel = cancel[:strings.Index(cancel, "Content-Type:")] + "Content-Length: 0\r\n\r\n"
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), cancel)
	recv(t, g.caller, "SIP/2.0 487")
	c, _ := recv(t, g.agent, "CANCEL")
	g.send(g.agent, from.String(), reply(c, 200, "", ""))
	g.send(g.agent, from.String(), reply(bInv, 487, "", ""))
	waitFor(t, "release", func() bool { return g.media.has("release") == 2 })
}

// req: B2B-010, B2B-012
func TestHoldAndSilence(t *testing.T) {
	g := newB2B(t, true)
	_, _, ok, from := g.connect(t)
	// hold from the caller reaches the agent as sendonly; its recvonly comes back
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 3, toTag(ok), "", strings.Replace(sdpBody(30000, "sendonly"), "o=- 1 1", "o=- 1 2", 1)))
	re, _ := recv(t, g.agent, "INVITE")
	if !strings.Contains(re, "a=sendonly") {
		t.Fatal("direction not passed")
	}
	g.send(g.agent, from.String(), reply(re, 200, "Contact: <sip:1002@"+g.agent.LocalAddr().String()+">\r\nContent-Type: application/sdp\r\n", strings.Replace(sdpBody(31000, "recvonly"), "o=- 1 1", "o=- 1 2", 1)))
	h200, _ := recv(t, g.caller, "SIP/2.0 200")
	if !strings.Contains(h200, "a=recvonly") {
		t.Fatal("answer direction")
	}
	waitFor(t, "hold on A", func() bool { return g.media.has("update c-5-1 hold=true") == 1 })
	// a silent leg ends both sides
	b := g.b2bOf("call-1@x")
	_ = g.st.Post("call-1@x", func() { b.OnMediaEvent("call-1@x", "c-5-2", "rx_silence", json.RawMessage(`{}`)) })
	recv(t, g.caller, "BYE")
	recv(t, g.agent, "BYE")
}

// quiet reads c for d and returns the messages starting with want.
func quiet(c *net.UDPConn, want string, d time.Duration) int {
	b := make([]byte, 8000)
	n := 0
	_ = c.SetReadDeadline(time.Now().Add(d))
	for {
		k, _, err := c.ReadFromUDP(b)
		if err != nil {
			return n
		}
		if strings.HasPrefix(string(b[:k]), want) {
			n++
		}
	}
}

// A second 180 from the agent is not passed to the caller again (B2B-005;
// function review F9).
// req: B2B-005
func TestNoSecond180(t *testing.T) {
	g := newB2B(t, true)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	bInv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(bInv, 180, "", ""))
	recv(t, g.caller, "SIP/2.0 180")
	g.send(g.agent, from.String(), reply(bInv, 180, "", ""))
	if n := quiet(g.caller, "SIP/2.0 180", 300*time.Millisecond); n != 0 {
		t.Fatalf("second 180 passed on (%d)", n)
	}
}

// A re-INVITE the other side answers with 491 gets 491 too; a resume after
// hold reaches the other side as sendrecv (B2B-012; function review F9).
// req: B2B-012
func TestReinvite491AndResume(t *testing.T) {
	g := newB2B(t, true)
	_, _, ok, from := g.connect(t)
	agentCT := "Contact: <sip:1002@" + g.agent.LocalAddr().String() + ">\r\nContent-Type: application/sdp\r\n"
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 3, toTag(ok), "", strings.Replace(sdpBody(30000, "sendonly"), "o=- 1 1", "o=- 1 2", 1)))
	re, _ := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(re, 491, "", ""))
	recv(t, g.caller, "SIP/2.0 491")
	recv(t, g.agent, "ACK")
	// hold, then resume
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 4, toTag(ok), "", strings.Replace(sdpBody(30000, "sendonly"), "o=- 1 1", "o=- 1 3", 1)))
	re, _ = recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(re, 200, agentCT, strings.Replace(sdpBody(31000, "recvonly"), "o=- 1 1", "o=- 1 3", 1)))
	h, _ := recv(t, g.caller, "SIP/2.0 200")
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("ACK", 4, toTag(h), "", ""))
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 5, toTag(ok), "", strings.Replace(sdpBody(30000, "sendrecv"), "o=- 1 1", "o=- 1 4", 1)))
	re, _ = recv(t, g.agent, "INVITE")
	if !strings.Contains(re, "a=sendrecv") || strings.Contains(re, "a=sendonly") {
		t.Fatalf("resume not passed as sendrecv:\n%s", re)
	}
}

// A 481 to a request passed to the other leg means that dialog is gone:
// both legs end (B2B-010 "481"; function review F9).
// req: B2B-010
func TestOther481EndsBoth(t *testing.T) {
	g := newB2B(t, true)
	_, _, ok, from := g.connect(t)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 3, toTag(ok), "", strings.Replace(sdpBody(30000, "sendonly"), "o=- 1 1", "o=- 1 2", 1)))
	re, _ := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(re, 481, "", ""))
	recv(t, g.caller, "SIP/2.0 481")
	recv(t, g.caller, "BYE")
}

// Over the leg limit no B leg is placed and the caller gets 503 with
// Retry-After: our own overload, not mapped like a B failure (B2B-016;
// function review F9).
// req: B2B-016
func TestLegLimit503(t *testing.T) {
	g := newB2BWith(t, true, 0, func(c *Config) { c.MaxLegs = 1 }) // the A leg fills its shard
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	r, _ := recv(t, g.caller, "SIP/2.0 503")
	if hdr(r, "Retry-After") == "" {
		t.Fatalf("503 without Retry-After:\n%s", r)
	}
	if n := quiet(g.agent, "INVITE", 200*time.Millisecond); n != 0 {
		t.Fatal("a B leg was placed over the limit")
	}
}

// echo mode and a media failure
func TestEchoAndMediaFailure(t *testing.T) {
	g := newB2B(t, false)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	recv(t, g.caller, "SIP/2.0 200")
	waitFor(t, "echo start", func() bool { return g.media.has("start c-5-1 127.0.0.1:30000 0 echo") == 1 })
	g2 := newB2B(t, false)
	g2.media.mu.Lock()
	g2.media.failNext = true
	g2.media.mu.Unlock()
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), g2.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	recv(t, g2.caller, "SIP/2.0 503")
	// no SDP offer: 488 (v0 needs an early offer)
	g3 := newB2B(t, false)
	g3.send(g3.caller, fmt.Sprintf("127.0.0.1:%d", g3.port), g3.callerReq("INVITE", 1, "", "", ""))
	recv(t, g3.caller, "SIP/2.0 488")
}

// While the agent rings the media lease is renewed; if the media process
// still gives the ports up, both legs end (lab 20261202-101859).
// req: MCT-006, B2B-010
func TestLongRingRenewsAndMediaReleased(t *testing.T) {
	g := newB2BRenew(t, true, 30*time.Millisecond)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	bInv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(bInv, 180, "", ""))
	recv(t, g.caller, "SIP/2.0 180")
	waitFor(t, "renewals of both legs", func() bool { return g.media.has("alloc c-5-1") >= 3 && g.media.has("alloc c-5-2") >= 3 })
	b := g.b2bOf("call-1@x")
	_ = g.st.Post("call-1@x", func() { b.OnMediaEvent("call-1@x", "c-5-1", "released", json.RawMessage(`{"reason":"lease"}`)) })
	recv(t, g.caller, "SIP/2.0 503")
	c, _ := recv(t, g.agent, "CANCEL")
	g.send(g.agent, from.String(), reply(c, 200, "", ""))
	g.send(g.agent, from.String(), reply(bInv, 487, "", ""))
	waitFor(t, "release", func() bool { return g.media.has("release") == 2 })
	n := g.media.has("alloc")
	time.Sleep(100 * time.Millisecond)
	if g.media.has("alloc") != n {
		t.Fatal("renewals go on after the end")
	}
}

func botRig(t *testing.T) *rig {
	return newB2BWith(t, false, 0, func(c *Config) { c.Bot = true })
}

// connectBot runs a call to the bot up to the caller's ACK.
func (g *rig) connectBot(t *testing.T) string {
	t.Helper()
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "P-Asserted-Identity: <tel:+15550100>\r\n", sdpBody(30000, "sendrecv")))
	recv(t, g.caller, "SIP/2.0 180") // while the bot engine is reached
	ok, _ := recv(t, g.caller, "SIP/2.0 200")
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("ACK", 1, toTag(ok), "", ""))
	waitFor(t, "send after ACK", func() bool { return g.media.has("send c-5-1 true") == 1 })
	return ok
}

func (g *rig) event(callID, mid, op, args string) {
	b := g.b2bOf(callID)
	_ = g.st.Post(callID, func() { b.OnMediaEvent(callID, mid, op, json.RawMessage(args)) })
}

// The bot answers: 180, start with mode bot and the caller's fields, then
// 200 (D-28); the bot hangs up: BYE and release with bot_hangup.
// req: VBG-001, VBG-007, VBG-010
func TestBotAnswersAndHangsUp(t *testing.T) {
	g := botRig(t)
	g.connectBot(t)
	if g.media.has("start c-5-1 127.0.0.1:30000 0 bot") != 1 {
		t.Fatalf("media: %v", g.media.log)
	}
	g.media.mu.Lock()
	bot := g.media.bot
	g.media.mu.Unlock()
	// the rig trusts no PAI sender: the number comes from From (PAI-002)
	if bot == nil || bot.To != "bot" || bot.From != "caller" || bot.CallerIDSource != "from" || bot.Direction != "inbound" {
		t.Fatalf("bot fields %v", bot)
	}
	g.event("call-1@x", "c-5-1", "bot_hangup", `{"reason":"done"}`)
	bye, from := recv(t, g.caller, "BYE")
	g.send(g.caller, from.String(), reply(bye, 200, "", ""))
	waitFor(t, "release bot_hangup", func() bool { return g.media.has("release c-5-1 bot_hangup") == 1 })

	// no bot engine: 503 after the 180 (VBG-010 default policy)
	g2 := botRig(t)
	g2.media.mu.Lock()
	g2.media.failBot = true
	g2.media.mu.Unlock()
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), g2.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	recv(t, g2.caller, "SIP/2.0 503")
}

// The bot's bridge transfer: the agent refuses (the caller stays with the
// bot, which hears 486), then a second try connects and the legs bridge.
// req: VBG-006, B2B-007
func TestBotBridgeTransfer(t *testing.T) {
	g := botRig(t)
	g.connectBot(t)
	agent := g.agent.LocalAddr().String()
	g.event("call-1@x", "c-5-1", "bot_transfer", `{"target":"sip:1002@`+agent+`","mode":"bridge"}`)
	inv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(inv, 180, "", ""))
	g.send(g.agent, from.String(), reply(inv, 486, "", ""))
	waitFor(t, "result 486", func() bool { return g.media.has("result c-5-1 false 486") == 1 })
	waitFor(t, "B media released", func() bool { return g.media.has("release c-5-2 ") == 1 })
	if g.media.has("release c-5-1") != 0 {
		t.Fatal("the caller's leg went with the failed transfer")
	}
	g.event("call-1@x", "c-5-1", "bot_transfer", `{"target":"sip:1002@`+agent+`","mode":"bridge"}`)
	inv, from = recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(inv, 200, "Contact: <sip:1002@"+agent+">\r\nContent-Type: application/sdp\r\n", sdpBody(31000, "sendrecv")))
	recv(t, g.agent, "ACK")
	waitFor(t, "bridge (the media process gives the bot its result)", func() bool { return g.media.has("bridge c-5-1 c-5-3") == 1 })
}

// A refused REFER goes back to the bot; nothing else changes.
// req: VBG-006
func TestBotReferRefused(t *testing.T) {
	g := botRig(t)
	g.connectBot(t)
	g.event("call-1@x", "c-5-1", "bot_transfer", `{"target":"1002","mode":"refer"}`)
	ref, from := recv(t, g.caller, "REFER")
	if !strings.Contains(hdr(ref, "Refer-To"), "sip:1002@") {
		t.Fatalf("Refer-To %q", hdr(ref, "Refer-To"))
	}
	g.send(g.caller, from.String(), reply(ref, 603, "", ""))
	waitFor(t, "result 603", func() bool { return g.media.has("result c-5-1 false 603") == 1 })
}

// The bot's attended transfer: we call the agent first, then REFER the
// caller with a Refer-To that replaces our call to the agent; on the
// NOTIFY 200 the bot hears ok and we hang up the caller's leg.
// req: VBG-006, RFR-016
func TestBotAttendedTransfer(t *testing.T) {
	g := botRig(t)
	ok := g.connectBot(t)
	agent := g.agent.LocalAddr().String()
	g.event("call-1@x", "c-5-1", "bot_transfer", `{"target":"sip:1002@`+agent+`","mode":"attended"}`)
	inv, from := recv(t, g.agent, "INVITE")
	bID := hdr(inv, "Call-ID")
	g.send(g.agent, from.String(), reply(inv, 200, "Contact: <sip:1002@"+agent+">\r\nContent-Type: application/sdp\r\n", sdpBody(31000, "sendrecv")))
	recv(t, g.agent, "ACK")
	ref, rfrom := recv(t, g.caller, "REFER")
	rt := hdr(ref, "Refer-To")
	if !strings.Contains(rt, "sip:1002@"+agent+"?Replaces=") || !strings.Contains(rt, strings.ReplaceAll(bID, "@", "%40")+"%3Bto-tag%3Dag1%3Bfrom-tag%3D") {
		t.Fatalf("Refer-To %s", rt)
	}
	g.send(g.caller, rfrom.String(), reply(ref, 202, "", ""))
	// the caller's side reports the new call answered
	sp := g.caller.LocalAddr().String()
	notify := fmt.Sprintf("NOTIFY sip:vbgw@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bKnot1\r\nMax-Forwards: 70\r\n"+
		"From: <sip:caller@x>;tag=f1\r\nTo: <sip:bot@x>%s\r\nCall-ID: call-1@x\r\nCSeq: 5 NOTIFY\r\nContact: <sip:caller@%s>\r\n"+
		"Event: refer\r\nSubscription-State: terminated;reason=noresource\r\nContent-Type: message/sipfrag\r\nContent-Length: 16\r\n\r\nSIP/2.0 200 OK\r\n",
		g.port, sp, toTag(ok), sp)
	g.send(g.caller, rfrom.String(), notify)
	recv(t, g.caller, "SIP/2.0 200") // to the NOTIFY
	bye, bfrom := recv(t, g.caller, "BYE")
	g.send(g.caller, bfrom.String(), reply(bye, 200, "", ""))
	waitFor(t, "result ok", func() bool { return g.media.has("result c-5-1 true 200") == 1 })
	waitFor(t, "release transferred", func() bool { return g.media.has("release c-5-1 transferred") == 1 })
}

// A bot may transfer only to the caller's side or to TransferHosts, and
// never with URI headers (security review S2): other targets get a 403
// result and no INVITE or REFER goes out.
// req: VBG-006
func TestBotTransferTargetPolicy(t *testing.T) {
	g := botRig(t)
	g.connectBot(t)
	for i, target := range []string{"sip:1900@10.9.9.9", "sip:1002@127.0.0.1?Call-Info=x"} {
		g.event("call-1@x", "c-5-1", "bot_transfer", `{"target":"`+target+`","mode":"bridge"}`)
		want := i + 1
		waitFor(t, "refused "+target, func() bool { return g.media.has("result c-5-1 false 403") == want })
	}
	if n := g.b2bOf("call-1@x").Stats.TransfersRefused.Load(); n != 2 {
		t.Fatalf("refused %d", n)
	}
}

// VBG-010 policy: with BotLostTarget set, a call whose bot engine is lost
// is bridged there instead of ended; when that fails too, the call ends
// (function review F4).
// req: VBG-010
func TestBotLostPolicy(t *testing.T) {
	g := botRig(t)
	agent := g.agent.LocalAddr().String() // known only once the rig exists
	for _, x := range g.tus {
		x.b.cfg.BotLostTarget = "sip:1002@" + agent
	}
	g.connectBot(t)
	g.event("call-1@x", "c-5-1", "bot_lost", `{"cause":"closed"}`)
	inv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(inv, 486, "", ""))
	bye, bfrom := recv(t, g.caller, "BYE")
	g.send(g.caller, bfrom.String(), reply(bye, 200, "", ""))
	waitFor(t, "release media_error", func() bool { return g.media.has("release c-5-1 media_error") == 1 })
}

// VBG-007 policy: with BotHangupTarget set, a call whose bot hangs up is
// bridged there; the agent answers and the legs bridge (D-38).
// req: VBG-007
func TestBotHangupPolicy(t *testing.T) {
	g := botRig(t)
	agent := g.agent.LocalAddr().String()
	for _, x := range g.tus {
		x.b.cfg.BotHangupTarget = "sip:1002@" + agent
	}
	g.connectBot(t)
	g.event("call-1@x", "c-5-1", "bot_hangup", `{"reason":"done"}`)
	inv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(inv, 200, "Contact: <sip:1002@"+agent+">\r\nContent-Type: application/sdp\r\n", sdpBody(31000, "sendrecv")))
	recv(t, g.agent, "ACK")
	waitFor(t, "bridge", func() bool { return g.media.has("bridge c-5-1 c-5-2") == 1 })
	if g.media.has("release c-5-1") != 0 {
		t.Fatal("the caller's leg ended")
	}
}

// After an attended transfer fails (the caller's side rejects the REFER),
// the consultation call is dropped and the bot can transfer again: the
// second try places a new call to the agent instead of failing with 503
// (design review D2: the old B leg stayed active in the leg table).
// req: VBG-006, B2B-007
func TestBotAttendedTransferRetryAfterFailure(t *testing.T) {
	g := botRig(t)
	g.connectBot(t)
	agent := g.agent.LocalAddr().String()
	g.event("call-1@x", "c-5-1", "bot_transfer", `{"target":"sip:1002@`+agent+`","mode":"attended"}`)
	inv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(inv, 200, "Contact: <sip:1002@"+agent+">\r\nContent-Type: application/sdp\r\n", sdpBody(31000, "sendrecv")))
	recv(t, g.agent, "ACK")
	ref, rfrom := recv(t, g.caller, "REFER")
	g.send(g.caller, rfrom.String(), reply(ref, 603, "", ""))
	waitFor(t, "result 603", func() bool { return g.media.has("result c-5-1 false 603") == 1 })
	bye, bfrom := recv(t, g.agent, "BYE") // the consultation call is dropped
	g.send(g.agent, bfrom.String(), reply(bye, 200, "", ""))
	g.event("call-1@x", "c-5-1", "bot_transfer", `{"target":"sip:1002@`+agent+`","mode":"attended"}`)
	inv2, _ := recv(t, g.agent, "INVITE")
	if hdr(inv2, "Call-ID") == hdr(inv, "Call-ID") {
		t.Fatal("second transfer reused the first Call-ID")
	}
	if g.media.has("result c-5-1 false 503") != 0 {
		t.Fatal("second transfer refused with 503")
	}
}

// A PBX moves the caller of a bot call to a new dialog with an INVITE
// carrying Replaces, on another shard: the new leg is answered with the same
// media, the media process is pointed at the new caller, the old leg gets
// BYE, the bot session goes on; the bot hanging up then ends the new leg.
// req: RFR-017, RFR-019, RFR-020, XSH-001
func TestBotCallReplaced(t *testing.T) {
	g := botRig(t)
	ok := g.connectBot(t)
	newID := "moved-1@x"
	for shard.Index(newID, 2) == shard.Index("call-1@x", 2) {
		newID = "m" + newID
	}
	c2, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer c2.Close()
	sp := c2.LocalAddr().String()
	repl := "call-1@x" + strings.Replace(toTag(ok), ";tag=", ";to-tag=", 1) + ";from-tag=f1"
	body := sdpBody(32000, "sendrecv")
	inv := fmt.Sprintf("INVITE sip:bot@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bKrep1\r\nMax-Forwards: 70\r\n"+
		"From: <sip:caller@x>;tag=f2\r\nTo: <sip:bot@x>\r\nCall-ID: %s\r\nCSeq: 1 INVITE\r\nContact: <sip:caller2@%s>\r\n"+
		"Replaces: %s\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", g.port, sp, newID, sp, repl, len(body), body)
	g.send(c2, fmt.Sprintf("127.0.0.1:%d", g.port), inv)
	ok2, from2 := recv(t, c2, "SIP/2.0 200")
	if !strings.Contains(ok2, "c=IN IP4 192.0.2.50") || !strings.Contains(ok2, "m=audio 40002 ") {
		t.Fatalf("new leg not answered with the same media: %s", ok2)
	}
	ack := fmt.Sprintf("ACK sip:vbgw@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bKrep2\r\nMax-Forwards: 70\r\n"+
		"From: <sip:caller@x>;tag=f2\r\nTo: <sip:bot@x>%s\r\nCall-ID: %s\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n", g.port, sp, toTag(ok2), newID)
	g.send(c2, from2.String(), ack)
	bye, bfrom := recv(t, g.caller, "BYE") // the old A leg goes (RFR-019)
	g.send(g.caller, bfrom.String(), reply(bye, 200, "", ""))
	waitFor(t, "media pointed at the new caller", func() bool { return g.media.has("update c-5-1") >= 1 })
	if g.media.has("release") != 0 {
		t.Fatal("the bot session must go on")
	}
	g.event("call-1@x", "c-5-1", "bot_hangup", `{"reason":"done"}`)
	bye2, b2from := recv(t, c2, "BYE")
	g.send(c2, b2from.String(), reply(bye2, 200, "", ""))
	waitFor(t, "release bot_hangup", func() bool { return g.media.has("release c-5-1 bot_hangup") == 1 })

	// the replaced dialog again, now that it ended a moment ago: 603 (RFC 3891 §3)
	g.send(c2, fmt.Sprintf("127.0.0.1:%d", g.port), strings.Replace(strings.Replace(inv, newID, "x"+newID, 1), "branch=z9hG4bKrep1", "branch=z9hG4bKrep3", 1))
	recv(t, c2, "SIP/2.0 603")
}

// A Replaces from another device than the one the A leg talks to is
// refused with 403 and the call stays (RFC 3891 §7; security review S8).
// req: RFR-020
func TestReplacesFromOtherDeviceRefused(t *testing.T) {
	g := botRig(t)
	ok := g.connectBot(t)
	c2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Skip("no 127.0.0.2 on this host")
	}
	defer c2.Close()
	sp := c2.LocalAddr().String()
	repl := "call-1@x" + strings.Replace(toTag(ok), ";tag=", ";to-tag=", 1) + ";from-tag=f1"
	body := sdpBody(32000, "sendrecv")
	inv := fmt.Sprintf("INVITE sip:bot@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bKrepx\r\nMax-Forwards: 70\r\n"+
		"From: <sip:caller@x>;tag=f2\r\nTo: <sip:bot@x>\r\nCall-ID: other-1@x\r\nCSeq: 1 INVITE\r\nContact: <sip:caller2@%s>\r\n"+
		"Replaces: %s\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", g.port, sp, sp, repl, len(body), body)
	g.send(c2, fmt.Sprintf("127.0.0.1:%d", g.port), inv)
	recv(t, c2, "SIP/2.0 403")
	if g.media.has("release") != 0 {
		t.Fatal("the replaced call went")
	}
	var n uint64
	for _, x := range g.tus {
		n += x.b.Stats.ReplacesRefused.Load()
	}
	if n != 1 {
		t.Fatalf("refused %d", n)
	}
}

// An agent that rings too long is cancelled and the caller gets 408.
// req: B2B-015
func TestRingTimeout(t *testing.T) {
	g := newB2BWith(t, true, 0, func(c *Config) { c.RingTimeout = 150 * time.Millisecond })
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	inv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(inv, 180, "", ""))
	c, _ := recv(t, g.agent, "CANCEL")
	g.send(g.agent, from.String(), reply(c, 200, "", ""))
	g.send(g.agent, from.String(), reply(inv, 487, "", ""))
	recv(t, g.caller, "SIP/2.0 408")
	waitFor(t, "release", func() bool { return g.media.has("release") == 2 })
}

// Each leg keeps its own session timer: the caller's refresh (UPDATE) is
// answered on A and not passed to B; the caller's Session-Expires is not
// copied to the B INVITE.
// req: B2B-013
func TestSessionTimerPerLeg(t *testing.T) {
	g := newB2B(t, true)
	inv := g.callerReq("INVITE", 1, "", "Supported: timer\r\nSession-Expires: 1800;refresher=uac\r\n", sdpBody(30000, "sendrecv"))
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), inv)
	bInv, from := recv(t, g.agent, "INVITE")
	if strings.Contains(hdr(bInv, "Session-Expires"), "1800") {
		t.Fatalf("the caller's timer crossed: %q", hdr(bInv, "Session-Expires"))
	}
	g.send(g.agent, from.String(), reply(bInv, 200, "Contact: <sip:1002@"+g.agent.LocalAddr().String()+">\r\nContent-Type: application/sdp\r\n", sdpBody(31000, "sendrecv")))
	recv(t, g.agent, "ACK")
	ok, _ := recv(t, g.caller, "SIP/2.0 200")
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("ACK", 1, toTag(ok), "", ""))
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("UPDATE", 2, toTag(ok), "Session-Expires: 1800;refresher=uac\r\n", ""))
	if m, _ := recv(t, g.caller, "SIP/2.0 "); !strings.HasPrefix(m, "SIP/2.0 200") || !strings.Contains(hdr(m, "CSeq"), "UPDATE") {
		t.Fatalf("UPDATE answer: %s", strings.SplitN(m, "\r\n", 2)[0]+" "+hdr(m, "CSeq"))
	}
	_ = g.agent.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 4000)
	for {
		n, _, err := g.agent.ReadFromUDP(buf)
		if err != nil {
			break // nothing more reached the agent: good
		}
		if strings.HasPrefix(string(buf[:n]), "UPDATE") {
			t.Fatal("the caller's refresh reached the agent")
		}
	}
}

// 100rel is per leg: a reliable 180 from the agent gets our PRACK on B; the
// caller, who did not ask for 100rel, gets a plain 180.
// req: B2B-014
func TestReliableProvisionalPerLeg(t *testing.T) {
	g := newB2B(t, true)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	bInv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(bInv, 180, "Require: 100rel\r\nRSeq: 1\r\nContact: <sip:1002@"+g.agent.LocalAddr().String()+">\r\n", ""))
	pr, _ := recv(t, g.agent, "PRACK")
	if hdr(pr, "RAck") != "1 1 INVITE" {
		t.Fatalf("RAck %q", hdr(pr, "RAck"))
	}
	r180, _ := recv(t, g.caller, "SIP/2.0 180")
	if strings.Contains(hdr(r180, "Require"), "100rel") || hdr(r180, "RSeq") != "" {
		t.Fatal("the caller got a reliable 180 it did not ask for")
	}
}

// A bridged call whose agent leg went away without its hangup reaching the
// caller is ended by the sweep after OrphanAfter and counted (B2B-018); the
// leg counters move (B2B-019).
// req: B2B-018, B2B-019
func TestOrphanSweep(t *testing.T) {
	g := newB2BWith(t, true, 0, func(c *Config) { c.OrphanAfter = time.Second })
	g.connect(t)
	b := g.b2bOf("call-1@x")
	done := make(chan struct{})
	_ = g.st.Post("call-1@x", func() {
		for _, st := range b.st { // the B leg is lost without a word
			st.b, st.bDlg = nil, nil
		}
		now := time.Now()
		b.Sweep(now)                             // first seen
		b.Sweep(now.Add(500 * time.Millisecond)) // not yet
		if b.Stats.Orphans.Load() != 0 {
			t.Error("cleaned too early")
		}
		b.Sweep(now.Add(1100 * time.Millisecond))
		close(done)
	})
	<-done
	bye, from := recv(t, g.caller, "BYE")
	g.send(g.caller, from.String(), reply(bye, 200, "", ""))
	if b.Stats.Orphans.Load() != 1 || b.Stats.BAttempts.Load() != 1 || b.Stats.BAnswered.Load() != 1 {
		t.Fatalf("orphans %d attempts %d answered %d", b.Stats.Orphans.Load(), b.Stats.BAttempts.Load(), b.Stats.BAnswered.Load())
	}
	waitFor(t, "table empty", func() bool { return b.Table.Len() == 0 })

	// the sweeper does the same by itself, once a second on each shard
	g3 := newB2BWith(t, true, 0, func(c *Config) { c.OrphanAfter = 200 * time.Millisecond }) // swept on the second tick
	g3.connect(t)
	b3 := g3.b2bOf("call-1@x")
	_ = g3.st.Post("call-1@x", func() {
		for _, st := range b3.st {
			st.b, st.bDlg = nil, nil
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, x := range g3.tus {
		x.b.StartSweeper(ctx)
	}
	bye, from = recv(t, g3.caller, "BYE")
	g3.send(g3.caller, from.String(), reply(bye, 200, "", ""))
	waitFor(t, "swept", func() bool { return b3.Stats.Orphans.Load() == 1 })

	// a failed agent is counted by class
	g2 := newB2B(t, true)
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), g2.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	inv, f2 := recv(t, g2.agent, "INVITE")
	g2.send(g2.agent, f2.String(), reply(inv, 603, "", ""))
	recv(t, g2.caller, "SIP/2.0 603")
	if g2.b2bOf("call-1@x").Stats.BFailed6xx.Load() != 1 {
		t.Fatal("6xx not counted")
	}
}

// The drain time is over: Shutdown ends the bridged call with BYE on both
// legs and the table empties (HAA-004).
// req: HAA-004
func TestShutdownEndsCalls(t *testing.T) {
	g := newB2B(t, true)
	_, _, _, from := g.connect(t)
	b := g.b2bOf("call-1@x")
	if b.Table.Calls() != 1 || b.Table.Len() != 2 {
		t.Fatalf("calls %d legs %d", b.Table.Calls(), b.Table.Len())
	}
	ended := make(chan int, 2)
	for _, x := range g.tus {
		x.b.Shutdown(func(n int) { ended <- n })
	}
	if n := <-ended + <-ended; n != 1 {
		t.Fatalf("ended %d", n)
	}
	bye, _ := recv(t, g.agent, "BYE")
	g.send(g.agent, from.String(), reply(bye, 200, "", ""))
	cbye, _ := recv(t, g.caller, "BYE")
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), reply(cbye, 200, "", ""))
	waitFor(t, "table empty", func() bool { return b.Table.Len() == 0 && b.Table.Calls() == 0 })
}

func drainAll(g *rig, soft time.Duration) DrainCount {
	ch := make(chan DrainCount, 2)
	for _, x := range g.tus {
		x.b.Drain(soft, func(n DrainCount) { ch <- n })
	}
	a, b := <-ch, <-ch
	return DrainCount{a.Rejected + b.Rejected, a.Notified + b.Notified, a.HandingOff + b.HandingOff, a.Waiting + b.Waiting}
}

func windAll(g *rig, stage int) int {
	ch := make(chan int, 2)
	for _, x := range g.tus {
		x.b.Wind(stage, func(n int) { ch <- n })
	}
	return <-ch + <-ch
}

// Drain: a bridged agent call is handed to the caller's side with REFER and
// Replaces and we drop out (handed_off).
// req: HAA-003
func TestDrainHandsOffAgentCall(t *testing.T) {
	g := newB2B(t, true)
	_, bInv, ok, _ := g.connect(t)
	if n := drainAll(g, time.Minute); n.HandingOff != 1 {
		t.Fatalf("drain %+v", n)
	}
	ref, rfrom := recv(t, g.caller, "REFER")
	if rt := hdr(ref, "Refer-To"); !strings.Contains(rt, "sip:1002@") || !strings.Contains(rt, "?Replaces="+strings.ReplaceAll(hdr(bInv, "Call-ID"), "@", "%40")) {
		t.Fatalf("Refer-To %s", rt)
	}
	g.send(g.caller, rfrom.String(), reply(ref, 202, "", ""))
	sp := g.caller.LocalAddr().String()
	notify := fmt.Sprintf("NOTIFY sip:vbgw@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bKnot1\r\nMax-Forwards: 70\r\n"+
		"From: <sip:caller@x>;tag=f1\r\nTo: <sip:bot@x>%s\r\nCall-ID: call-1@x\r\nCSeq: 5 NOTIFY\r\nContact: <sip:caller@%s>\r\n"+
		"Event: refer\r\nSubscription-State: terminated;reason=noresource\r\nContent-Type: message/sipfrag\r\nContent-Length: 16\r\n\r\nSIP/2.0 200 OK\r\n",
		g.port, sp, toTag(ok), sp)
	g.send(g.caller, rfrom.String(), notify)
	recv(t, g.caller, "SIP/2.0 200")
	bye, bfrom := recv(t, g.caller, "BYE")
	g.send(g.caller, bfrom.String(), reply(bye, 200, "", ""))
	waitFor(t, "release handed_off", func() bool { return g.media.has("release c-5-1 handed_off") == 1 })
	if g.b2bOf("call-1@x").Stats.HandedOff.Load() != 1 {
		t.Fatal("not counted")
	}
}

// Drain: a bot that hears shutdown and bridges the caller to an agent makes
// an agent call during the drain; it is handed off with REFER and Replaces
// like the ones there at the start (D-36, function review F3).
// req: HAA-003
func TestDrainBotBridgeIsHandedOff(t *testing.T) {
	g := botRig(t)
	g.connectBot(t)
	if n := drainAll(g, time.Minute); n.Notified != 1 {
		t.Fatalf("drain %+v", n)
	}
	agent := g.agent.LocalAddr().String()
	g.event("call-1@x", "c-5-1", "bot_transfer", `{"target":"sip:1002@`+agent+`","mode":"bridge"}`)
	inv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(inv, 200, "Contact: <sip:1002@"+agent+">\r\nContent-Type: application/sdp\r\n", sdpBody(31000, "sendrecv")))
	recv(t, g.agent, "ACK")
	ref, _ := recv(t, g.caller, "REFER")
	if rt := hdr(ref, "Refer-To"); !strings.Contains(rt, "?Replaces="+strings.ReplaceAll(hdr(inv, "Call-ID"), "@", "%40")) {
		t.Fatalf("Refer-To %s", rt)
	}
}

// Drain: an agent call whose hand-off fails stays up past the hard time and
// gets the farewell only at the agent cap: both legs hear it, both get a BYE
// with Reason.
// req: HAA-004
func TestDrainAgentCallFailsHandOff(t *testing.T) {
	g := newB2B(t, true)
	_, _, _, from := g.connect(t)
	drainAll(g, time.Minute)
	ref, rfrom := recv(t, g.caller, "REFER")
	g.send(g.caller, rfrom.String(), reply(ref, 403, "", ""))
	b := g.b2bOf("call-1@x")
	waitFor(t, "hand-off failed", func() bool { return b.Stats.HandoffFailed.Load() == 1 })
	if windAll(g, WindBot) != 0 || windAll(g, WindHard) != 0 {
		t.Fatal("an agent call got the farewell before the agent cap")
	}
	if windAll(g, WindAgent) != 1 {
		t.Fatal("no farewell at the agent cap")
	}
	waitFor(t, "farewell both legs", func() bool { return g.media.has("farewell c-5-1") == 1 && g.media.has("farewell c-5-2") == 1 })
	bye, _ := recv(t, g.agent, "BYE")
	g.send(g.agent, from.String(), reply(bye, 200, "", ""))
	cbye, cfrom := recv(t, g.caller, "BYE")
	g.send(g.caller, cfrom.String(), reply(cbye, 200, "", ""))
	for _, m := range []string{bye, cbye} {
		if hdr(m, "Reason") != ReasonShutdown {
			t.Fatalf("BYE without Reason:\n%s", m)
		}
	}
	waitFor(t, "release", func() bool { return g.media.has("release c-5-1 gateway_shutdown") == 1 })
}

// Drain: a call still ringing at the agent gets 503 + Retry-After (the front
// end tries another node) and the agent a CANCEL; a bot call hears shutdown
// and, still up when the soft time is over, the farewell and a BYE.
// req: HAA-003, HAA-004
func TestDrainRingingAndBotCalls(t *testing.T) {
	g := newB2B(t, true)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	inv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(inv, 180, "", ""))
	recv(t, g.caller, "SIP/2.0 180")
	if n := drainAll(g, time.Minute); n.Rejected != 1 {
		t.Fatalf("drain %+v", n)
	}
	r, _ := recv(t, g.caller, "SIP/2.0 503")
	if hdr(r, "Retry-After") == "" {
		t.Fatal("503 without Retry-After")
	}
	c, _ := recv(t, g.agent, "CANCEL")
	g.send(g.agent, from.String(), reply(c, 200, "", ""))
	g.send(g.agent, from.String(), reply(inv, 487, "", ""))

	bg := botRig(t)
	bg.connectBot(t)
	if n := drainAll(bg, time.Minute); n.Notified != 1 {
		t.Fatalf("bot drain %+v", n)
	}
	waitFor(t, "shutdown to the bot", func() bool { return bg.media.has("shutdown c-5-1 1m0s") == 1 })
	if windAll(bg, WindBot) != 1 {
		t.Fatal("no farewell for the bot call")
	}
	bye, bf := recv(t, bg.caller, "BYE")
	bg.send(bg.caller, bf.String(), reply(bye, 200, "", ""))
	if hdr(bye, "Reason") != ReasonShutdown {
		t.Fatalf("BYE:\n%s", bye)
	}
	waitFor(t, "release", func() bool { return bg.media.has("release c-5-1 gateway_shutdown") == 1 })
}

// With Record, the bridge is recorded at the media process (caller's leg).
// req: ANC-011
func TestBridgeRecorded(t *testing.T) {
	g := newB2BWith(t, true, 0, func(c *Config) { c.Record = true })
	g.connect(t)
	waitFor(t, "record", func() bool { return g.media.has("record c-5-1 true") == 1 })
}

func (f *fakeMedia) DTMF(mid, digits string)    { f.add("dtmf " + mid + " " + digits) }
func (f *fakeMedia) DigitIn(mid, digits string) { f.add("digitin " + mid + " " + digits) }
