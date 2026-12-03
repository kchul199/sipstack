package ua_test

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"sipstack/internal/certs"
	"sipstack/internal/certs/certtest"
	"sipstack/internal/clock"
	"sipstack/internal/shard"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
	"sipstack/ua"
)

type tlsNode struct {
	*node
	tls     *transport.TCP
	udp     *transport.UDP
	tlsAddr netip.AddrPort
	srvs    []*ua.Server
}

// newTLSNode is newNodeSrv with a TLS transport next to UDP; its
// certificate names example.com and 127.0.0.1.
func newTLSNode(t *testing.T, ca *certtest.CA, app ua.Handler, tlsOn bool) *tlsNode {
	t.Helper()
	pair := ca.Issue(t, certtest.Leaf{URIs: []string{"sip:example.com"}, IPs: []string{"127.0.0.1"}}, "")
	store, err := certs.Load(pair.CertFile, pair.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	udp := transport.NewUDP(transport.UDPConfig{Listen: addr, Clock: clock.Real{}})
	tlsAddr := freeTCP(t)
	tl := transport.NewTCP(transport.TCPConfig{Listen: tlsAddr, TLS: &transport.TLSConfig{Cert: store, Roots: ca.Pool}})
	mux := transport.NewMux()
	_ = mux.Add(udp, transport.ProtoUDP)
	_ = mux.Add(tl, transport.ProtoTLS)
	n := &tlsNode{node: &node{addr: addr, appForTest: app}, tls: tl, udp: udp}
	var st *transaction.Stack
	contact := "sip:bot@" + addr.String()
	contactTLS := "sip:bot@" + tlsAddr.String()
	st = transaction.NewStack(transaction.StackConfig{Shards: 2, QueueLen: 256, Tick: 5 * time.Millisecond, SentBy: addr.String(),
		Timers: transaction.Config{T1: 50 * time.Millisecond},
		NewTU: func(i int, sched shard.Scheduler) transaction.TU {
			uas := ua.NewUAS(ua.Config{T1: 50 * time.Millisecond, Shard: i}, mux, stackReq{&st}, sched)
			uac := ua.NewUAC(ua.UACConfig{Contact: contact, ContactTLS: contactTLS, Shard: i, TLS: tlsOn}, sched)
			srv := ua.NewServer(ua.ServerConfig{Contact: contact, ContactTLS: contactTLS}, uas, app)
			srv.SetUAC(uac)
			n.srvs = append(n.srvs, srv)
			n.uas, n.uacs = append(n.uas, uas), append(n.uacs, uac)
			return &tuPair{Server: srv, uac: uac}
		}}, mux, clock.Real{}, nil)
	if err := st.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	n.tlsAddr = tl.LocalAddr()
	st.SetTLSSentBy(n.tlsAddr.String())
	n.st = st
	n.dial = ua.NewDialer(st, n.uacs)
	t.Cleanup(func() { st.Stop(context.Background()) })
	return n
}

func freeTCP(t *testing.T) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).AddrPort()
}

// stackReq lets a UAS use the stack (SendHop included) before it exists.
type stackReq struct{ st **transaction.Stack }

func (r stackReq) Send(m *syntax.Message, d netip.AddrPort, tu transaction.TU) error {
	return (*r.st).Send(m, d, tu)
}
func (r stackReq) SendHop(m *syntax.Message, h transaction.Hop, tu transaction.TU) (transaction.Ref, error) {
	return (*r.st).SendHop(m, h, tu)
}
func (r stackReq) SendACK(m *syntax.Message, d netip.AddrPort) error { return (*r.st).SendACK(m, d) }
func (r stackReq) SendACKTo(m *syntax.Message, d transport.Addr) error {
	return (*r.st).SendACKTo(m, d)
}

// A sips call: the INVITE goes on TLS to a peer proven to be example.com,
// with our TLS address in Via and a sips Contact; the answer's Contact is
// sips too; the in-dialog BYE (either side) stays on TLS; nothing goes on
// UDP.
// req: TLS-006, TLS-017, TLS-018
func TestTLSCallSips(t *testing.T) {
	ca := certtest.NewCA(t, "ca")
	app := &uasApp{mode: "answer", invited: make(chan *ua.Call, 2), cancelled: make(chan struct{}, 1), terminated: make(chan string, 2)}
	callee := newTLSNode(t, ca, app, true)
	caller := newTLSNode(t, ca, &uasApp{invited: make(chan *ua.Call, 1), terminated: make(chan string, 2)}, true)
	ev := &callEvents{ev: make(chan string, 8)}
	o := ua.InviteOpts{Target: "sips:bob@example.com", From: "sips:alice@example.com", To: "sips:bob@example.com", NextHop: callee.tlsAddr}
	oc, err := caller.dial.Invite(o, ev)
	if err != nil {
		t.Fatal(err)
	}
	var c *ua.Call
	select {
	case c = <-app.invited:
	case <-time.After(5 * time.Second):
		t.Fatal("no INVITE")
	}
	v, _ := c.Req.Via()
	ct, _ := c.Req.Headers.Get("Contact")
	if v[0].Transport != "TLS" || v[0].Port != int(caller.tlsAddr.Port()) || !strings.HasPrefix(ct, "<sips:bot@127.0.0.1:") {
		t.Fatalf("Via %v Contact %s", v[0], ct)
	}
	expect(t, ev.ev, "ringing 180")
	expect(t, ev.ev, "answered")
	got := make(chan string, 1)
	_ = caller.st.Post(oc.CallID, func() { d := oc.Dialog(); got <- d.RemoteTarget.Scheme + " " + d.Peer.Proto.String() })
	if g := <-got; g != "sips TLS" {
		t.Fatalf("dialog target and peer: %s", g)
	}
	if err := oc.Hangup(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-app.terminated:
	case <-time.After(5 * time.Second):
		t.Fatal("BYE not received")
	}
	expect(t, ev.ev, "ended bye")
	// the callee hangs up the next call: its BYE reaches our sips Contact on
	// TLS, our certificate checked by IP
	if _, err := caller.dial.Invite(o, ev); err != nil {
		t.Fatal(err)
	}
	c = <-app.invited
	expect(t, ev.ev, "ringing 180")
	expect(t, ev.ev, "answered")
	id, _ := c.Req.CallID()
	if err := callee.st.Post(id, func() { _ = callee.srvs[shard.Index(id, len(callee.srvs))].Hangup(c.Dialog) }); err != nil {
		t.Fatal(err)
	}
	expect(t, ev.ev, "ended remote bye")
	if callee.udp.Stats.RxPackets.Load() != 0 || caller.udp.Stats.RxPackets.Load() != 0 {
		t.Fatalf("UDP used: %d %d", callee.udp.Stats.RxPackets.Load(), caller.udp.Stats.RxPackets.Load())
	}
	if callee.tls.Stats.RxMessages.Load() < 3 { // INVITE, ACK, BYE
		t.Fatalf("TLS rx %d", callee.tls.Stats.RxMessages.Load())
	}
	// a sips target without TLS in the stack is refused, never sent in the clear
	plain := newTLSNode(t, ca, app, false)
	if _, err := plain.dial.Invite(o, ev); err != ua.ErrNoTLS {
		t.Fatalf("sips without TLS: %v", err)
	}
}
