package proxy

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"sipstack/sbc"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

func engine(t *testing.T, js string) *sbc.Engine {
	t.Helper()
	r, err := sbc.Parse([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	return sbc.New(r)
}

// The proxy admits INVITEs per trunk: a source of no trunk gets 403, the
// trunk's limit 503 with Retry-After, and the slot comes back when the
// context ends. Inbound headers and numbers are applied before routing;
// the next hop's trunk gets its outbound rules.
// req: SBC-001, SBC-002, SBC-006, SBC-007, SBC-010
func TestProxySBC(t *testing.T) {
	e := engine(t, `{"trunks": [
	  {"name": "up", "sources": ["10.0.0.0/24"], "max_calls": 1, "headers_in": {"strip": ["X-Secret"]},
	   "numbers_in": [{"field": "ruri", "match": "^0(\\d+)$", "replace": "+82$1"}]},
	  {"name": "down", "sources": ["10.0.1.0/24"], "headers_out": {"strip": ["X-Debug"]}, "user_agent": "edge"}]}`)
	g := newRig(t, func(c *Config) { c.SBC = e; c.Relay = true })
	g.route = []Target{{URI: uri("sip:bob@10.0.1.2")}}
	send := func(src string, ruri string) *fakeServer {
		m := g.req("INVITE", ruri, "X-Secret: s\nX-Debug: d\nUser-Agent: inner 1.0\n")
		s := &fakeServer{key: transaction.Key{Branch: fmt.Sprint("z9hG4bKs", len(g.st.sent), ruri, src), Method: "INVITE"}, req: m}
		g.p.OnRequest(peerServer{s, netip.MustParseAddrPort(src)}, m)
		return s
	}
	if s := send("192.0.2.1:5060", "sip:bob@example.com"); fmt.Sprint(s.codes()) != "[403]" {
		t.Fatalf("no trunk: %v", s.codes())
	}
	first := send("10.0.0.5:5060", "sip:0212345678@10.0.1.2")
	out := g.st.sent[len(g.st.sent)-1].req
	if out.RequestURI.User != "+82212345678" || out.Headers.Count("X-Secret") != 0 || out.Headers.Count("X-Debug") != 0 || hdr(out, "User-Agent") != "edge" {
		t.Fatalf("forwarded:\n%s", out.Bytes())
	}
	busy := send("10.0.0.5:5060", "sip:bob@example.com")
	if fmt.Sprint(busy.codes()) != "[503]" || hdr(busy.resps[0], "Retry-After") != "5" {
		t.Fatalf("limit: %v", busy.codes())
	}
	sent := g.st.sent[len(g.st.sent)-1]
	g.resp(sent, 200, "") // the answer frees the slot; the context lives on for Timer L (review F1)
	if e.Calls("up") != 0 {
		t.Fatalf("slot held after the answer: %d", e.Calls("up"))
	}
	g.end(sent)
	g.p.OnTerminated(first)
	if e.Calls("up") != 0 {
		t.Fatalf("slot given back twice or held: %d", e.Calls("up"))
	}
	if s := send("10.0.0.5:5060", "sip:bob@example.com"); len(s.codes()) != 0 {
		t.Fatalf("after release: %v", s.codes())
	}
}

// Topology hiding: the forwarded INVITE carries only our Via and our own
// Record-Route (with a token), no inner header names; the response going
// up gets the Vias and the upstream Record-Route entries back; a BYE from
// the callee unfolds the hidden route; a forged token gets 403.
// req: SBC-016, SBC-017, SBC-019
func TestHideTopology(t *testing.T) {
	g := newRig(t, func(c *Config) { c.HideTopology = true })
	g.route = []Target{{URI: uri("sip:bob@10.0.1.2")}}
	m := parse(t, "INVITE sip:bob@example.com SIP/2.0\n"+
		"Via: SIP/2.0/UDP 10.0.0.8:5060;branch=z9hG4bKinner2\nVia: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bKinner1\n"+
		"Max-Forwards: 70\nRecord-Route: <sip:10.0.0.8;lr>\nFrom: <sip:alice@x>;tag=a1\nTo: <sip:bob@example.com>\n"+
		"Call-ID: hide@x\nCSeq: 1 INVITE\nContact: <sip:alice@10.0.0.9>\nUser-Agent: inner-pbx 1.0\nWarning: 399 10.0.0.8 \"x\"\nContent-Length: 0\n\n")
	s := g.in(m)
	out := g.st.sent[0]
	b := string(out.req.Bytes())
	for _, inner := range []string{"10.0.0.8", "z9hG4bKinner", "inner-pbx", "Warning"} {
		if strings.Contains(b, inner) {
			t.Fatalf("inner %q forwarded:\n%s", inner, b)
		}
	}
	rr := out.req.Headers.Values("Record-Route")
	if v, _ := out.req.Via(); len(rr) != 1 || !strings.Contains(rr[0], ";ht=") || len(v) != 1 || !g.p.ourVia(v[0]) {
		t.Fatalf("RR %v, Via %v", rr, v)
	}
	// the 200 from the callee: Record-Route as the callee echoes it
	r := syntax.NewResponse(out.req, 200, "")
	r.EnsureToTag("b1")
	r.Headers.SetValues("Record-Route", rr) // the callee echoes it (RFC 3261 12.1.1)
	g.p.OnResponse(fakeClient{key: transaction.Key{Branch: out.ref.Branch, Method: "INVITE"}, req: out.req}, r)
	up := s.resps[len(s.resps)-1]
	if v, _ := up.Via(); len(v) != 2 || v[0].Host != "10.0.0.8" {
		t.Fatalf("Vias back: %v", v)
	}
	urr := up.Headers.Values("Record-Route")
	if len(urr) != 2 || strings.Contains(urr[0], "ht=") || urr[1] != "<sip:10.0.0.8;lr>" {
		t.Fatalf("Record-Route up: %v", urr)
	}
	// the callee's BYE: Route is the route set it learned, our entry with the token
	bye := parse(t, "BYE sip:alice@10.0.0.9 SIP/2.0\nVia: SIP/2.0/UDP 10.0.1.2;branch=z9hG4bKbye9\nMax-Forwards: 70\nRoute: "+rr[0]+
		"\nFrom: <sip:bob@example.com>;tag=b1\nTo: <sip:alice@x>;tag=a1\nCall-ID: hide@x\nCSeq: 2 BYE\nContent-Length: 0\n\n")
	g.in(bye)
	fb := g.st.sent[len(g.st.sent)-1]
	if fb.hop.Dst.Remote.Addr().String() != "10.0.0.8" {
		t.Fatalf("BYE went to %v, want the hidden 10.0.0.8:\n%s", fb.hop.Dst.Remote, fb.req.Bytes())
	}
	forged := strings.Replace(rr[0], ";ht=", ";ht=AAAA", 1)
	bad := parse(t, strings.ReplaceAll(strings.Replace(string(bye.Bytes()), rr[0], forged, 1), "\r\n", "\n"))
	bad.Headers.Set("Via", "SIP/2.0/UDP 10.0.1.2;branch=z9hG4bKbye10")
	bs := g.in(bad)
	if fmt.Sprint(bs.codes()) != "[403]" || g.p.Stats().TopologyBad.Load() != 1 {
		t.Fatalf("forged token: %v", bs.codes())
	}
}

// A source of no trunk cannot slip past admission: an INVITE with a forged
// To tag, or a MESSAGE outside a dialog, gets 403; a request of a dialog
// through our Record-Route passes.
// req: SBC-001
func TestProxySBCNoBypass(t *testing.T) {
	e := engine(t, `{"trunks": [{"name": "up", "sources": ["10.0.0.0/24"]}]}`)
	g := newRig(t, func(c *Config) { c.SBC = e; c.Relay = true })
	g.route = []Target{{URI: uri("sip:bob@10.0.1.2")}}
	send := func(m *syntax.Message, src string) *fakeServer {
		s := &fakeServer{key: transaction.Key{Branch: fmt.Sprint("z9hG4bKnb", len(g.st.sent), m.Method, src), Method: m.Method}, req: m}
		g.p.OnRequest(peerServer{s, netip.MustParseAddrPort(src)}, m)
		return s
	}
	forged := g.req("INVITE", "sip:bob@example.com", "")
	forged.Headers.Set("To", "<sip:bob@example.com>;tag=forged")
	if s := send(forged, "192.0.2.9:5060"); fmt.Sprint(s.codes()) != "[403]" {
		t.Fatalf("forged To tag: %v", s.codes())
	}
	msg := g.req("MESSAGE", "sip:bob@example.com", "")
	if s := send(msg, "192.0.2.9:5060"); fmt.Sprint(s.codes()) != "[403]" {
		t.Fatalf("MESSAGE of no trunk: %v", s.codes())
	}
	n := len(g.st.sent)
	bye := g.req("BYE", "sip:bob@10.0.1.2", "Route: <sip:"+me+";lr>\n")
	bye.Headers.Set("To", "<sip:bob@example.com>;tag=b1")
	if s := send(bye, "192.0.2.9:5060"); len(s.codes()) != 0 || len(g.st.sent) != n+1 {
		t.Fatalf("in-dialog BYE through our route: %v", s.codes())
	}
}

// Hiding on a multi-homed proxy: the INVITE leaves with one Record-Route
// (the outside one, token inside), no inner interface address; the 200 going
// up has [outside, inside, upstream] in that order; the callee's BYE skips
// both of our entries and goes to the hidden upstream (review F3).
// req: SBC-016, SBC-017, PRX-016
func TestHideMultiHomed(t *testing.T) {
	outside := Iface{Proto: transport.ProtoUDP, SentBy: "203.0.113.1:5060", Local: netip.MustParseAddrPort("203.0.113.1:5060")}
	inside := Iface{Proto: transport.ProtoUDP, SentBy: "10.0.0.1:5060", Local: netip.MustParseAddrPort("10.0.0.1:5060"), Nets: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	g := newRig(t, func(c *Config) { c.HideTopology = true; c.Ifaces = []Iface{outside, inside} })
	g.route = []Target{{URI: uri("sip:bob@198.51.100.9")}}
	m := parse(t, "INVITE sip:bob@example.com SIP/2.0\nVia: SIP/2.0/UDP 10.0.0.8:5060;branch=z9hG4bKmhh\n"+
		"Max-Forwards: 70\nRecord-Route: <sip:10.0.0.8;lr>\nFrom: <sip:alice@x>;tag=a1\nTo: <sip:bob@example.com>\n"+
		"Call-ID: hidemh@x\nCSeq: 1 INVITE\nContact: <sip:alice@10.0.0.9>\nContent-Length: 0\n\n")
	s := &fakeServer{key: transaction.Key{Branch: "z9hG4bKmhh", Method: "INVITE"}, req: m}
	g.p.OnRequest(fromServer{s, transport.Addr{Proto: transport.ProtoUDP, Remote: netip.MustParseAddrPort("10.0.0.8:5060"), Local: inside.Local}}, m)
	out := g.st.sent[0]
	if b := string(out.req.Bytes()); strings.Contains(b, "10.0.0.1:") || strings.Contains(b, "10.0.0.8") {
		t.Fatalf("inner address forwarded:\n%s", b)
	}
	rr := out.req.Headers.Values("Record-Route")
	if len(rr) != 1 || !strings.Contains(rr[0], "203.0.113.1") || !strings.Contains(rr[0], ";ht=") {
		t.Fatalf("RR out: %v", rr)
	}
	r := syntax.NewResponse(out.req, 200, "")
	r.EnsureToTag("b1")
	r.Headers.SetValues("Record-Route", rr)
	g.p.OnResponse(fakeClient{key: transaction.Key{Branch: out.ref.Branch, Method: "INVITE"}, req: out.req}, r)
	urr := s.resps[len(s.resps)-1].Headers.Values("Record-Route")
	if fmt.Sprint(urr) != "[<sip:203.0.113.1:5060;lr> <sip:10.0.0.1:5060;lr> <sip:10.0.0.8;lr>]" {
		t.Fatalf("RR up: %v", urr)
	}
	bye := parse(t, "BYE sip:alice@10.0.0.9 SIP/2.0\nVia: SIP/2.0/UDP 198.51.100.9;branch=z9hG4bKmhbye\nMax-Forwards: 70\nRoute: "+rr[0]+
		"\nFrom: <sip:bob@example.com>;tag=b1\nTo: <sip:alice@x>;tag=a1\nCall-ID: hidemh@x\nCSeq: 2 BYE\nContent-Length: 0\n\n")
	bs := &fakeServer{key: transaction.Key{Branch: "z9hG4bKmhbye", Method: "BYE"}, req: bye}
	g.p.OnRequest(fromServer{bs, transport.Addr{Proto: transport.ProtoUDP, Remote: netip.MustParseAddrPort("198.51.100.9:5060"), Local: outside.Local}}, bye)
	fb := g.st.sent[len(g.st.sent)-1]
	if fb.hop.Dst.Remote.Addr().String() != "10.0.0.8" || len(bs.codes()) != 0 {
		t.Fatalf("BYE to %v %v:\n%s", fb.hop.Dst.Remote, bs.codes(), fb.req.Bytes())
	}
}

// Inbound number rules on From and To reach the callee; the responses going
// up carry what the caller sent, with the callee's To tag (review F2).
// req: SBC-010
func TestProxyNumbersKeepCallerParties(t *testing.T) {
	e := engine(t, `{"trunks": [{"name": "up", "sources": ["10.0.0.0/24"],
	   "numbers_in": [{"field": "from", "match": "^alice$", "replace": "+8210"}, {"field": "to", "match": "^bob$", "replace": "+8220"}]}]}`)
	g := newRig(t, func(c *Config) { c.SBC = e })
	g.route = []Target{{URI: uri("sip:bob@10.0.1.2")}}
	m := g.req("INVITE", "sip:bob@example.com", "")
	wantFrom, _ := m.Headers.Get("From")
	wantTo, _ := m.Headers.Get("To")
	s := &fakeServer{key: transaction.Key{Branch: "z9hG4bKnum", Method: "INVITE"}, req: m}
	g.p.OnRequest(peerServer{s, netip.MustParseAddrPort("10.0.0.5:5060")}, m)
	out := g.st.sent[len(g.st.sent)-1]
	if f, _ := out.req.From(); f.URI.User != "+8210" {
		t.Fatalf("forwarded From: %s", hdr(out.req, "From"))
	}
	g.resp(out, 180, "")
	up := s.resps[len(s.resps)-1]
	to, _ := up.To()
	if hdr(up, "From") != wantFrom || !strings.HasPrefix(hdr(up, "To"), wantTo+";tag=") || to.Tag() == "" {
		t.Fatalf("up: From %q To %q, want %q %q", hdr(up, "From"), hdr(up, "To"), wantFrom, wantTo)
	}
}
