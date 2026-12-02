package transaction

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"sipstack/syntax"
	"sipstack/transport"
)

func tcpNameInvite(t *testing.T) *env {
	t.Helper()
	return newEnv(t, Config{})
}

func newNameEnv(t *testing.T, res *transport.DestResolver) (*env, chan func(), ServerTx) {
	e := tcpNameInvite(t)
	posted := make(chan func(), 4)
	e.m.res = res
	e.m.post = func(f func()) bool { posted <- f; return true }
	req := mkMsg(t, "OPTIONS sip:bob@biloxi.com SIP/2.0\nVia: SIP/2.0/TCP pc33.example.test;branch=z9hG4bKn1\nMax-Forwards: 70\nTo: <sip:bob@biloxi.com>\nFrom: <sip:alice@atlanta.com>;tag=1\nCall-ID: n1\nCSeq: 1 OPTIONS\n\n")
	e.in(req, e.tcp())
	return e, posted, e.tu.srv
}

// req: TCP-016
// No "received" in the Via: the connection is gone, the name is looked up on a
// worker, and the shard sends the answer to the first address that takes it.
func TestServerTxResolvesViaName(t *testing.T) {
	names := &fakeNames{
		srv:   map[string][]*net.SRV{"sip._tcp.pc33.example.test": {{Target: "edge.example.test.", Port: 5071}}},
		ips:   map[string][]netip.Addr{"edge.example.test": {netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11")}},
		calls: make(chan string, 8),
	}
	res := transport.NewDestResolver(transport.ResolverConfig{Net: names})
	e, posted, tx := newNameEnv(t, res)
	e.tp.fail = transport.ErrConnClosed
	if err := tx.Respond(respond(tx.Request(), 200)); err != nil {
		t.Fatalf("Respond: %v", err)
	}
	if len(e.tp.sent) != 0 {
		t.Fatal("sent before the lookup finished")
	}
	var f func()
	select {
	case f = <-posted:
	case <-time.After(2 * time.Second):
		t.Fatal("no lookup result")
	}
	e.tp.fail = nil
	f()
	if len(e.tp.sent) != 1 || e.tp.sent[0].dst.Remote != netip.MustParseAddrPort("192.0.2.10:5071") || e.tp.sent[0].dst.Conn != 0 {
		t.Fatalf("sent %+v", e.tp.sent)
	}
	// a retransmission of the request goes to the same place, with no new lookup
	e.tp.sent = nil
	e.in(mkMsg(t, "OPTIONS sip:bob@biloxi.com SIP/2.0\nVia: SIP/2.0/TCP pc33.example.test;branch=z9hG4bKn1\nMax-Forwards: 70\nTo: <sip:bob@biloxi.com>\nFrom: <sip:alice@atlanta.com>;tag=1\nCall-ID: n1\nCSeq: 1 OPTIONS\n\n"), e.tcp())
	if len(posted) != 0 || res.Stats.Lookups.Load() != 1 {
		t.Fatalf("second lookup: posted %d lookups %d", len(posted), res.Stats.Lookups.Load())
	}
}

// req: TCP-020
// A busy resolver or a failed lookup does not block the shard or crash: the answer is not sent.
func TestServerTxResolverBusyOrFailed(t *testing.T) {
	names := &fakeNames{calls: make(chan string, 8)} // knows nothing
	res := transport.NewDestResolver(transport.ResolverConfig{Net: names})
	e, posted, tx := newNameEnv(t, res)
	e.tp.fail = transport.ErrConnClosed
	tx.Respond(respond(tx.Request(), 200))
	f := <-posted
	e.tp.fail = nil
	f() // lookup failed: nothing is sent, nothing panics
	if len(e.tp.sent) != 0 {
		t.Fatalf("sent %+v", e.tp.sent)
	}
	// resolver with no free worker
	busy := transport.NewDestResolver(transport.ResolverConfig{Net: names, Workers: 1})
	block := make(chan struct{})
	busy.Go(mkVia("hold.example.test"), func([]netip.AddrPort, error) { <-block })
	e2, posted2, tx2 := newNameEnv(t, busy)
	e2.tp.fail = transport.ErrConnClosed
	err := tx2.Respond(respond(tx2.Request(), 200))
	close(block)
	if err == nil || len(posted2) != 0 {
		t.Fatalf("busy resolver: err %v posted %d", err, len(posted2))
	}
}

func mkVia(host string) syntax.Via {
	return syntax.Via{Protocol: "SIP", Version: "2.0", Transport: "TCP", Host: host}
}
