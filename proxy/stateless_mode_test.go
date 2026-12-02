package proxy

import (
	"net/netip"
	"testing"

	"sipstack/resolve"
	"sipstack/syntax"
	"sipstack/transport"
)

type sentTo struct {
	m   *syntax.Message
	dst transport.Addr
}

func statelessRig(t *testing.T, route []Target) (*Stateless, *[]sentTo) {
	var out []sentTo
	cfg := Config{Ifaces: []Iface{{Proto: transport.ProtoUDP, SentBy: me}}, Domains: []string{"example.com"},
		Locator: resolve.New(resolve.Config{DNS: &resolve.Client{}, Transports: []string{resolve.UDP}, Deterministic: true}),
		Route:   func(*syntax.Message) ([]Target, int) { return route, 0 }}
	s := NewStateless(cfg, func(m *syntax.Message, dst transport.Addr) error {
		out = append(out, sentTo{m.Clone(), dst})
		return nil
	})
	return s, &out
}

func inbound(m *syntax.Message) transport.Inbound {
	return transport.Inbound{Msg: m, Src: transport.Addr{Proto: transport.ProtoUDP, Remote: netip.MustParseAddrPort("10.0.0.9:5060")}}
}

func topBranch(m *syntax.Message) string { v, _ := m.Via(); return v[0].Branch() }

// One target, the best by q, always the same; the same request (a
// retransmission), its CANCEL and the ACK of a non-2xx get the same branch;
// the ACK of a 2xx (a new upstream branch) another.
// req: PRX-019, PRX-020, PRX-022
func TestStatelessForward(t *testing.T) {
	s, out := statelessRig(t, []Target{{URI: uri("sip:a@10.0.0.2"), Q: 0.5}, {URI: uri("sip:b@10.0.0.3"), Q: 0.9}, {URI: uri("sip:c@10.0.0.4"), Q: 0.9}})
	g := &rig{t: t}
	inv := g.req("INVITE", "sip:bob@example.com", "")
	s.OnMessage(inbound(inv))
	s.OnMessage(inbound(inv.Clone())) // retransmission
	cancel, _ := syntax.NewCANCEL(inv)
	s.OnMessage(inbound(cancel))
	ack := inv.Clone() // the ACK of a non-2xx: same top Via branch, the To tag of the response
	ack.Method = "ACK"
	ack.Headers.Set("CSeq", "1 ACK")
	ack.Headers.Set("To", "<sip:bob@example.com>;tag=x9")
	s.OnMessage(inbound(ack))
	ack2 := ack.Clone() // the ACK of a 2xx: a new branch upstream
	ack2.Headers.Set("Via", "SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bKnew2xx")
	s.OnMessage(inbound(ack2))
	if len(*out) != 5 {
		t.Fatalf("sent %d", len(*out))
	}
	b0 := topBranch((*out)[0].m)
	for i, o := range (*out)[:5] {
		if o.dst.Remote.String() != "10.0.0.3:5060" || o.m.RequestURI.User != "b" {
			t.Fatalf("message %d to %v %s", i, o.dst.Remote, o.m.RequestURI)
		}
		if b := topBranch(o.m); (i < 4) != (b == b0) {
			t.Fatalf("message %d (%s) branch %s vs %s", i, o.m.Method, b, b0)
		}
	}
	if hdr((*out)[0].m, "Max-Forwards") != "69" || (*out)[2].m.Method != "CANCEL" {
		t.Fatal("forwarded fields")
	}
	if s.Stats().Forwarded.Load() != 5 {
		t.Fatal("not counted")
	}
}

// Responses: our Via goes and it is sent by the next Via (received, rport);
// one without our Via on top is dropped; our own answers go to the sender.
// req: PRX-021, PRX-023
func TestStatelessResponsesAndLocal(t *testing.T) {
	s, out := statelessRig(t, []Target{{URI: uri("sip:a@10.0.0.2")}})
	g := &rig{t: t}
	inv := g.req("INVITE", "sip:bob@example.com", "")
	inv.Headers.Set("Via", "SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bKup1;received=192.0.2.7;rport=6000")
	s.OnMessage(inbound(inv))
	fwd := (*out)[0].m
	r := syntax.NewResponse(fwd, 180, "")
	r.EnsureToTag("t1")
	s.OnMessage(inbound(r))
	if len(*out) != 2 || (*out)[1].dst.Remote.String() != "192.0.2.7:6000" || (*out)[1].m.Headers.Count("Via") != 1 {
		t.Fatalf("response to %v", (*out)[1].dst)
	}
	s.OnMessage(inbound(syntax.NewResponse(inv, 200, ""))) // top Via not ours
	if len(*out) != 2 || s.Stats().StrayDropped.Load() != 1 {
		t.Fatal("foreign response forwarded")
	}
	s.OnMessage(inbound(g.req("INVITE", "sip:bob@example.com", "Max-Forwards: 0\n")))
	if last := (*out)[len(*out)-1]; last.m.StatusCode != 483 || last.dst.Remote.String() != "10.0.0.9:5060" {
		t.Fatalf("483 %d to %v", last.m.StatusCode, last.dst)
	}
}
