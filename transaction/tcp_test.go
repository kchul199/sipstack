package transaction

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/syntax"
	"sipstack/transport"
)

func tcpStack(t *testing.T, tcp *transport.TCP, tu *e2eTU) *Stack {
	return tcpStackRes(t, tcp, tu, nil)
}

func tcpStackRes(t *testing.T, tcp *transport.TCP, tu *e2eTU, res *transport.DestResolver) *Stack {
	t.Helper()
	cfg := Config{T1: 20 * time.Millisecond, T4: 60 * time.Millisecond}
	s := NewStack(StackConfig{Shards: 2, Tick: 5 * time.Millisecond, Timers: cfg, QueueLen: 1024, Proto: transport.ProtoTCP, Resolver: res},
		tcp, clock.Real{}, func(int) TU { return tu })
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.SetSentBy("127.0.0.1:5060")
	t.Cleanup(func() { s.Stop(context.Background()) })
	return s
}

// req: TCP-007, TCP-013, TCP-014
func TestTCPStack_RequestAndResponseOnOneConnection(t *testing.T) {
	var gotVia string
	var gotConn transport.ConnID
	tuB := &e2eTU{events: make(chan string, 64)}
	tuB.answer = func(tx ServerTx, req *syntax.Message) {
		vs, _ := req.Via()
		gotVia = vs[0].Protocol + "/" + vs[0].Version + "/" + vs[0].Transport
		if p, ok := tx.(interface{ Peer() transport.Addr }); ok {
			gotConn = p.Peer().Conn
		}
		resp := syntax.NewResponse(req, 200, "")
		resp.EnsureToTag("t1")
		tx.Respond(resp)
	}
	tcpB := transport.NewTCP(transport.TCPConfig{Listen: netip.MustParseAddrPort("127.0.0.1:0")})
	tcpA := transport.NewTCP(transport.TCPConfig{})
	tuA := &e2eTU{events: make(chan string, 64)}
	tcpStack(t, tcpB, tuB)
	a := tcpStack(t, tcpA, tuA)
	if err := a.Send(msg(t, "OPTIONS", "tcp1"), tcpB.LocalAddr(), tuA); err != nil {
		t.Fatal(err)
	}
	expect(t, tuB, "req:OPTIONS")
	expect(t, tuA, "resp:200")
	if gotVia != "SIP/2.0/TCP" {
		t.Errorf("Via %q", gotVia)
	}
	if gotConn == 0 {
		t.Error("server transaction has no connection")
	}
	if tcpA.Stats.Dialed.Load() != 1 || tcpB.Stats.Accepted.Load() != 1 || tcpB.Stats.Dialed.Load() != 0 {
		t.Errorf("connections: A dialed %d, B accepted %d dialed %d", tcpA.Stats.Dialed.Load(), tcpB.Stats.Accepted.Load(), tcpB.Stats.Dialed.Load())
	}
	for _, tu := range []*e2eTU{tuA, tuB} { // the first transactions end
		expect(t, tu, "term")
	}
	// a second request reuses the connection (TCP-008) and no Timer-E retransmission is needed (reliable)
	if err := a.Send(msg(t, "OPTIONS", "tcp2"), tcpB.LocalAddr(), tuA); err != nil {
		t.Fatal(err)
	}
	expect(t, tuB, "req:OPTIONS")
	expect(t, tuA, "resp:200")
	if tcpA.Stats.Dialed.Load() != 1 {
		t.Errorf("second request dialed again")
	}
}

// req: TCP-009
func TestTCPStack_ConnectionCloseFailsTransactions(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	conns := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			conns <- c
		}
	}()
	tuA := &e2eTU{events: make(chan string, 64)}
	a := tcpStack(t, transport.NewTCP(transport.TCPConfig{}), tuA)
	if err := a.Send(msg(t, "OPTIONS", "close1"), ln.Addr().(*net.TCPAddr).AddrPort(), tuA); err != nil {
		t.Fatal(err)
	}
	c := <-conns
	buf := make([]byte, 4096)
	c.Read(buf) // the request arrived
	c.Close()   // the peer goes away before it answers
	expect(t, tuA, "terr", "term")
}

// req: TCP-009, TCP-019
func TestTCPStack_DialFailureFailsTransaction(t *testing.T) {
	tcp := transport.NewTCP(transport.TCPConfig{Dial: func(ctx context.Context, r netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("injected")
	}})
	tuA := &e2eTU{events: make(chan string, 64)}
	a := tcpStack(t, tcp, tuA)
	if err := a.Send(msg(t, "OPTIONS", "dial1"), netip.MustParseAddrPort("127.0.0.1:9"), tuA); err != nil {
		t.Fatal(err)
	}
	expect(t, tuA, "terr", "term")
}

// req: TCP-019
func TestTCPStack_WriteFailureFailsTransaction(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				b := make([]byte, 4096)
				for {
					if _, err := c.Read(b); err != nil {
						return
					}
				}
			}()
		}
	}()
	tcp := transport.NewTCP(transport.TCPConfig{Dial: func(ctx context.Context, r netip.AddrPort) (net.Conn, error) {
		c, err := net.Dial("tcp", r.String())
		return failWrite{c}, err
	}})
	tuA := &e2eTU{events: make(chan string, 64)}
	a := tcpStack(t, tcp, tuA)
	if err := a.Send(msg(t, "OPTIONS", "wf1"), ln.Addr().(*net.TCPAddr).AddrPort(), tuA); err != nil {
		t.Fatal(err)
	}
	expect(t, tuA, "terr", "term")
}

type failWrite struct{ net.Conn }

func (failWrite) Write([]byte) (int, error) { return 0, errors.New("injected write failure") }

// req: TCP-015, TCP-017
func TestTCPStack_ResponseAfterConnectionLostGoesToVia(t *testing.T) {
	for _, tc := range []struct{ name, extra string }{
		{"sent-by", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			back, _ := net.Listen("tcp", "127.0.0.1:0") // where the client wants answers
			defer back.Close()
			bp := back.Addr().(*net.TCPAddr).AddrPort().Port()
			release := make(chan struct{})
			var sB *Stack
			tuB := &e2eTU{events: make(chan string, 64)}
			tuB.answer = func(tx ServerTx, req *syntax.Message) {
				go func() { // answer after the request connection is gone
					<-release
					resp := syntax.NewResponse(req, 200, "")
					resp.EnsureToTag("t1")
					sB.Post("via1", func() { tx.Respond(resp) }) // Respond belongs on the shard goroutine
				}()
			}
			tcpB := transport.NewTCP(transport.TCPConfig{Listen: netip.MustParseAddrPort("127.0.0.1:0")})
			sB = tcpStack(t, tcpB, tuB)
			host := "127.0.0.1"
			if tc.extra != "" {
				host = "client.example.invalid" // cannot be resolved here: only maddr gives the way
			}
			c, err := net.Dial("tcp", tcpB.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			req := strings.ReplaceAll(fmt.Sprintf("OPTIONS sip:bob@biloxi.com SIP/2.0\nVia: SIP/2.0/TCP %s:%d;branch=z9hG4bKvia1%s\nMax-Forwards: 70\nTo: <sip:bob@biloxi.com>\nFrom: <sip:alice@atlanta.com>;tag=1\nCall-ID: via1\nCSeq: 1 OPTIONS\nContent-Length: 0\n\n", host, bp, tc.extra), "\n", "\r\n")
			c.Write([]byte(req))
			expect(t, tuB, "req:OPTIONS")
			c.Close()
			time.Sleep(100 * time.Millisecond) // B sees the close
			close(release)
			back.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
			bc, err := back.Accept()
			if err != nil {
				t.Fatalf("no new connection to the Via address: %v", err)
			}
			defer bc.Close()
			bc.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 2048)
			n, err := bc.Read(buf)
			if err != nil || !strings.HasPrefix(string(buf[:n]), "SIP/2.0 200") {
				t.Fatalf("got %q err %v", buf[:n], err)
			}
		})
	}
}

// req: TCP-017
// A Via maddr never redirects the response: the answer goes back to the peer's
// own address and nothing connects to the maddr host (security review S1).
func TestTCPStack_MaddrIsNotFollowed(t *testing.T) {
	back, _ := net.Listen("tcp", "127.0.0.1:0") // the real peer's callback port
	defer back.Close()
	bp := back.Addr().(*net.TCPAddr).AddrPort().Port()
	evil, err := net.Listen("tcp", fmt.Sprintf("127.0.0.2:%d", bp)) // a third party named by maddr, same port
	if err != nil {
		t.Skip("127.0.0.2 not available:", err)
	}
	defer evil.Close()
	release := make(chan struct{})
	var sB *Stack
	tuB := &e2eTU{events: make(chan string, 64)}
	tuB.answer = func(tx ServerTx, req *syntax.Message) {
		go func() {
			<-release
			resp := syntax.NewResponse(req, 200, "")
			resp.EnsureToTag("t1")
			sB.Post("mad1", func() { tx.Respond(resp) })
		}()
	}
	tcpB := transport.NewTCP(transport.TCPConfig{Listen: netip.MustParseAddrPort("127.0.0.1:0")})
	sB = tcpStack(t, tcpB, tuB)
	c, err := net.Dial("tcp", tcpB.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	req := strings.ReplaceAll(fmt.Sprintf("OPTIONS sip:bob@biloxi.com SIP/2.0\nVia: SIP/2.0/TCP 127.0.0.1:%d;branch=z9hG4bKmad1;maddr=127.0.0.2%s\nMax-Forwards: 70\nTo: <sip:bob@biloxi.com>\nFrom: <sip:alice@atlanta.com>;tag=1\nCall-ID: mad1\nCSeq: 1 OPTIONS\nContent-Length: 0\n\n", bp, ""), "\n", "\r\n")
	c.Write([]byte(req))
	expect(t, tuB, "req:OPTIONS")
	c.Close()
	time.Sleep(100 * time.Millisecond)
	close(release)
	evil.(*net.TCPListener).SetDeadline(time.Now().Add(500 * time.Millisecond))
	if ec, err := evil.Accept(); err == nil {
		ec.Close()
		t.Fatal("connected to the maddr host")
	}
	back.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
	bc, err := back.Accept()
	if err != nil {
		t.Fatalf("response did not go to the peer address: %v", err)
	}
	bc.Close()
}

// req: TCP-009
// An INVITE client transaction fails too when the connection closes under it.
func TestTCPStack_ConnectionCloseFailsInvite(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	conns := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			conns <- c
		}
	}()
	tuA := &e2eTU{events: make(chan string, 64)}
	a := tcpStack(t, transport.NewTCP(transport.TCPConfig{}), tuA)
	if err := a.Send(msg(t, "INVITE", "close-inv"), ln.Addr().(*net.TCPAddr).AddrPort(), tuA); err != nil {
		t.Fatal(err)
	}
	c := <-conns
	c.Read(make([]byte, 4096))
	c.Close()
	expect(t, tuA, "terr", "term")
}

// The collectors name every counter they report.
func TestCollectNames(t *testing.T) {
	tuA := &e2eTU{events: make(chan string, 64)}
	tcp := transport.NewTCP(transport.TCPConfig{})
	a := tcpStack(t, tcp, tuA)
	got := map[string]bool{}
	emit := func(name, kind, help string, v float64, labels ...string) { got[name] = true }
	a.Collect(emit)
	tcp.Collect(emit)
	for _, n := range []string{"sip_unrouted_total", "sip_shed_total", "sip_shard_queue_length", "sip_draining", "sip_tcp_connections"} {
		if !got[n] {
			t.Errorf("metric %s missing; have %v", n, got)
		}
	}
}

type fakeNames struct {
	ips   map[string][]netip.Addr
	srv   map[string][]*net.SRV
	calls chan string
}

func (f *fakeNames) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	if r, ok := f.srv[service+"._"+proto+"."+name]; ok {
		return name, r, nil
	}
	return "", nil, errors.New("no SRV")
}

func (f *fakeNames) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	select {
	case f.calls <- host:
	default:
	}
	if a, ok := f.ips[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

// viaNameResponse runs a request whose connection is closed before the answer.
// The Via names a host without a port, so the transport's "received" points at
// port 5060, where nothing listens; the fake DNS has an SRV record that leads
// to the real listener "back".
func viaNameResponse(t *testing.T, withResolver bool) (answered bool, dnsCalls []string) {
	t.Helper()
	back, _ := net.Listen("tcp", "127.0.0.1:0")
	defer back.Close()
	bp := back.Addr().(*net.TCPAddr).AddrPort().Port()
	names := &fakeNames{
		srv:   map[string][]*net.SRV{"sip._tcp.client.example.test": {{Target: "edge.example.test.", Port: bp}}},
		ips:   map[string][]netip.Addr{"edge.example.test": {netip.MustParseAddr("127.0.0.1")}},
		calls: make(chan string, 16),
	}
	var res *transport.DestResolver
	if withResolver {
		res = transport.NewDestResolver(transport.ResolverConfig{Net: names, AllowLoopback: true})
	}
	release := make(chan struct{})
	var sB *Stack
	tuB := &e2eTU{events: make(chan string, 64)}
	tuB.answer = func(tx ServerTx, req *syntax.Message) {
		go func() {
			<-release
			resp := syntax.NewResponse(req, 200, "")
			resp.EnsureToTag("t1")
			sB.Post("dns1", func() { tx.Respond(resp) })
		}()
	}
	tcpB := transport.NewTCP(transport.TCPConfig{Listen: netip.MustParseAddrPort("127.0.0.1:0"), DialTimeout: time.Second})
	sB = tcpStackRes(t, tcpB, tuB, res)
	c, err := net.Dial("tcp", tcpB.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	req := strings.ReplaceAll("OPTIONS sip:bob@biloxi.com SIP/2.0\nVia: SIP/2.0/TCP client.example.test;branch=z9hG4bKdns1\nMax-Forwards: 70\nTo: <sip:bob@biloxi.com>\nFrom: <sip:alice@atlanta.com>;tag=1\nCall-ID: dns1\nCSeq: 1 OPTIONS\nContent-Length: 0\n\n", "\n", "\r\n")
	c.Write([]byte(req))
	expect(t, tuB, "req:OPTIONS")
	c.Close()
	time.Sleep(100 * time.Millisecond)
	close(release)
	back.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
	bc, err := back.Accept()
	if err == nil {
		defer bc.Close()
		bc.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 2048)
		n, rerr := bc.Read(buf)
		answered = rerr == nil && strings.HasPrefix(string(buf[:n]), "SIP/2.0 200")
	}
	for {
		select {
		case h := <-names.calls:
			dnsCalls = append(dnsCalls, h)
		default:
			return
		}
	}
}

// req: TCP-016
// The connection of the request is gone and the "received" address does not
// take the answer either: the Via host is looked up (SRV, then its address)
// and the answer goes to what was found.
func TestTCPStack_ReceivedFailsThenViaNameIsResolved(t *testing.T) {
	ok, calls := viaNameResponse(t, true)
	if !ok || len(calls) != 1 || calls[0] != "edge.example.test" {
		t.Fatalf("answered %v, address lookups %v", ok, calls)
	}
	if ok, _ := viaNameResponse(t, false); ok {
		t.Fatal("the answer was sent without a resolver")
	}
}
