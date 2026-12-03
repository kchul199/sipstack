// Package proxy is a stateful SIP proxy (RFC 3261 §16) with forking: one
// Proxy per shard is the transaction user of transaction.Stack. A request
// gets a response context (its server transaction and the branches, each a
// client transaction); responses go back through the server transaction.
// Requests are routed by Route and Request-URI; for our own domain a policy
// hook gives the target set. ACKs for 2xx and stray responses go on without a
// transaction (§16.11 rules).
//
// Everything of a context runs on the shard goroutine of its Call-ID: the
// stack starts the branches' client transactions there (same Call-ID) and
// routes their responses there (branch carries the shard).
package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"sipstack/internal/shard"
	"sipstack/obs"
	"sipstack/resolve"
	"sipstack/sbc"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// Sender is the part of transaction.Stack a proxy uses.
type Sender interface {
	SendHop(in *syntax.Message, h transaction.Hop, tu transaction.TU) (transaction.Ref, error)
	Cancel(ref transaction.Ref, tu transaction.TU, errFn func(error)) error
	SendStateless(m *syntax.Message, dst transport.Addr) error
}

// Locator resolves a URI to transport targets (RFC 3263, package resolve).
type Locator interface {
	Lookup(u syntax.URI, done func([]resolve.Target, error))
}

// Target is one member of a target set (§16.5) with its q value (FRK-001).
type Target struct {
	URI syntax.URI
	Q   float64 // 0..1; 0 counts as 1
}

// Iface is one of our listening addresses: its protocol and the host:port
// that goes into our Via and Record-Route (PRX-007, PRX-016).
type Iface struct {
	Proto  transport.Proto
	SentBy string
	// Local is the socket address this interface receives on; a request that
	// came in on it was received here (multi-homed proxies, RFC 5658). Unset:
	// interfaces are told apart by protocol only.
	Local netip.AddrPort
	// Nets are the destinations reached through this interface; a branch to
	// one of them goes out here. Unset: the first interface of the protocol.
	Nets []netip.Prefix
}

// same reports whether two interfaces are one (PRX-016 needs two RRs when not).
func (f Iface) same(g Iface) bool { return f.Proto == g.Proto && f.SentBy == g.SentBy }

// Config of a proxy shard.
type Config struct {
	Ifaces      []Iface  // at least one; the first is the default way out
	Domains     []string // hosts we are responsible for: requests for them go to Route (PRX-004)
	RecordRoute bool     // stay on the path of dialogs (PRX-005, PRX-017)
	// Route gives the target set for a request to one of our domains (location
	// service, fixed table). No targets: code (0 means 480, PRX-004).
	Route func(req *syntax.Message) (targets []Target, code int)
	// Parallel sends to every target at once; otherwise targets go in q
	// order, equal q in parallel (FRK-001).
	Parallel      bool
	Recurse3xx    bool          // add the Contacts of a 3xx to the target set (FRK-006)
	TimerC        time.Duration // INVITE branch timer, more than 3 min (default 185 s, FRK-007)
	SerialTimeout time.Duration // how long one serial group may take (0: Timer C only, FRK-002)
	MaxBreadth    int           // when the request has none (default 60, PRX-015)
	MaxBranches   int           // branches of one request at most (default 10, FRK-011)
	MaxContexts   int           // response contexts per shard (default 5000, PRX-018)
	Locator       Locator
	// TrustedPeers is the trust domain (RFC 3325): P-Asserted-Identity from a
	// source outside it is removed, and none is sent to a next hop outside it
	// (PAI-006, security review S1). Empty: nobody is trusted.
	TrustedPeers []netip.Prefix
	// Relay lets sources outside TrustedPeers send new requests to domains
	// that are not ours. Off, such requests get 403: the proxy is not an open
	// relay (security review S1). In-dialog requests are not affected.
	Relay bool
	// ForkCleanup ends the extra dialogs of a forked INVITE: a 2xx with
	// another To tag than the first goes up as RFC 3261 §16.7 says, and the
	// proxy also sends that dialog an ACK and a BYE (CMP-001, D-43). Some
	// UACs (Asterisk) leave such dialogs open. Off by default: cleaning up is
	// the UAC's job (§13.2.2.4).
	ForkCleanup bool
	// SBC is the trust-boundary policy (M5 F4): INVITE admission, header
	// and number rules per trunk. A proxy keeps no dialog state, so a trunk's
	// max_calls bounds INVITE transactions in progress here; the B2BUA counts
	// calls. Nil or without rules: none.
	SBC *sbc.Engine
	// HideTopology hides the upstream side of a request from where it goes
	// (SBC-016..019): forwarded requests carry only our Via (the others come
	// back on responses from the server transaction), upstream Record-Route
	// entries ride sealed in our own entry and are put back for in-dialog
	// requests and for responses going up, and headers that name inner hosts
	// are removed. Stateful mode only.
	HideTopology bool
	// Sealer keys the topology tokens; the shards of one process share it
	// so a token opens wherever its dialog lands. Nil: New makes one.
	Sealer *sbc.Sealer
	// Post runs fn on the shard of callID (the locator answers on its own
	// goroutine). Nil runs fn at once (tests).
	Post  func(callID string, fn func()) error
	Log   *slog.Logger
	Stats *Stats // shared by the shards; nil: own
}

func (c *Config) defaults() {
	if c.TimerC <= 0 {
		c.TimerC = 185 * time.Second
	}
	if c.MaxBreadth <= 0 {
		c.MaxBreadth = 60
	}
	if c.MaxBranches <= 0 {
		c.MaxBranches = 10
	}
	if c.MaxContexts <= 0 {
		c.MaxContexts = 5000
	}
	if c.Log == nil {
		c.Log = obs.Discard()
	}
	if c.Stats == nil {
		c.Stats = &Stats{}
	}
	if c.Post == nil {
		c.Post = func(_ string, fn func()) error { fn(); return nil }
	}
}

// trustedAddr reports whether a is inside TrustedPeers.
func (p *Proxy) trustedAddr(a netip.Addr) bool {
	a = a.Unmap()
	for _, pre := range p.cfg.TrustedPeers {
		if pre.Contains(a) {
			return true
		}
	}
	return false
}

// admit applies the trust boundary to a new request from src (ok false:
// source unknown) after preprocessing: an untrusted source loses its PAI and
// may not use us as a relay. It returns the status to answer with, or 0.
func (p *Proxy) admit(src netip.Addr, ok bool, req *syntax.Message) int {
	if ok && p.trustedAddr(src) {
		return 0
	}
	if req.Headers.Count("P-Asserted-Identity") > 0 {
		req.Headers.Del("P-Asserted-Identity")
		p.cfg.Stats.PAIStripped.Add(1)
	}
	to, _ := req.To()
	if !p.cfg.Relay && to.Tag() == "" && req.Headers.Count("Route") == 0 && req.Method != "CANCEL" && req.Method != "ACK" && !p.ours(req.RequestURI) {
		p.cfg.Stats.Relay403.Add(1)
		return 403
	}
	return 0
}

// stripOut removes PAI from a request leaving for a hop outside TrustedPeers.
func (p *Proxy) stripOut(req *syntax.Message, dst netip.AddrPort) {
	if req.Headers.Count("P-Asserted-Identity") > 0 && !p.trustedAddr(dst.Addr()) {
		req.Headers.Del("P-Asserted-Identity")
		p.cfg.Stats.PAIStripped.Add(1)
	}
}

// Stats are the proxy counters (PRX-024).
type Stats struct {
	Requests, Forwarded, Branches, Responses, Absorbed100 atomic.Uint64
	Loops482, TooManyHops483, Breadth440, Overload503     atomic.Uint64
	Local, Stateless, StrayDropped, Cancels               atomic.Uint64
	Relay403, PAIStripped                                 atomic.Uint64 // trust boundary (security review S1)
	TopologyBad                                           atomic.Uint64 // in-dialog requests with a topology token that does not open (SBC-018)
	NextServer                                            atomic.Uint64 // branches moved to the next DNS target (RFC 3263 §4.3)
	CleanedUp, CleanupFailed                              atomic.Uint64 // extra forked dialogs ended by us (CMP-001)
	Contexts                                              atomic.Int64
}

// Collect reports the counters (obs.Collector).
func (s *Stats) Collect(emit func(name, kind, help string, value float64, labels ...string)) {
	emit("sip_proxy_requests_total", "counter", "requests received by the proxy", float64(s.Requests.Load()))
	emit("sip_proxy_forwarded_total", "counter", "requests forwarded (one per branch)", float64(s.Forwarded.Load()))
	emit("sip_proxy_branches_total", "counter", "branches started", float64(s.Branches.Load()))
	emit("sip_proxy_responses_total", "counter", "responses forwarded upstream", float64(s.Responses.Load()))
	emit("sip_proxy_absorbed_100_total", "counter", "100 Trying from downstream not forwarded", float64(s.Absorbed100.Load()))
	for _, x := range []struct {
		code string
		v    uint64
	}{{"482", s.Loops482.Load()}, {"483", s.TooManyHops483.Load()}, {"440", s.Breadth440.Load()}, {"503", s.Overload503.Load()}} {
		emit("sip_proxy_refused_total", "counter", "requests refused by the proxy", float64(x.v), "code", x.code)
	}
	emit("sip_proxy_local_total", "counter", "requests answered by the proxy itself", float64(s.Local.Load()))
	emit("sip_proxy_stateless_total", "counter", "messages forwarded without a transaction (ACK for 2xx, stray responses)", float64(s.Stateless.Load()))
	emit("sip_proxy_stray_dropped_total", "counter", "responses dropped (not our Via, or no Via left)", float64(s.StrayDropped.Load()))
	emit("sip_proxy_cancels_total", "counter", "CANCELs sent on branches", float64(s.Cancels.Load()))
	emit("sip_proxy_topology_bad_total", "counter", "in-dialog requests refused: topology token does not open (SBC-018)", float64(s.TopologyBad.Load()))
	emit("sip_proxy_fork_cleanup_total", "counter", "extra dialogs of a forked INVITE the proxy ended with ACK and BYE (CMP-001)", float64(s.CleanedUp.Load()), "result", "sent")
	emit("sip_proxy_fork_cleanup_total", "counter", "extra dialogs of a forked INVITE the proxy ended with ACK and BYE (CMP-001)", float64(s.CleanupFailed.Load()), "result", "failed")
	emit("sip_proxy_contexts", "gauge", "response contexts in progress", float64(s.Contexts.Load()))
}

// Proxy is the proxy of one shard.
type Proxy struct {
	cfg   Config
	snd   Sender
	sched shard.Scheduler
	ctxs  map[transaction.Key]*rctx // by server transaction
	brs   map[string]*branch        // by client transaction branch
	seal  *sbc.Sealer               // HideTopology
}

// New makes the proxy of one shard; snd is the stack (or a test double).
func New(cfg Config, snd Sender, sched shard.Scheduler) *Proxy {
	cfg.defaults()
	p := &Proxy{cfg: cfg, snd: snd, sched: sched, ctxs: map[transaction.Key]*rctx{}, brs: map[string]*branch{}}
	if cfg.HideTopology && cfg.Sealer != nil {
		p.seal = cfg.Sealer
	} else if cfg.HideTopology {
		s, err := sbc.NewSealer()
		if err != nil {
			panic("proxy: no random source for the topology key: " + err.Error())
		}
		p.seal = s
	}
	return p
}

// Stats are the proxy's counters.
func (p *Proxy) Stats() *Stats { return p.cfg.Stats }

// Contexts is the number of response contexts on this shard.
func (p *Proxy) Contexts() int { return len(p.ctxs) }

// OnRequest handles a new request (or an ACK through an accepted INVITE).
func (p *Proxy) OnRequest(tx transaction.ServerTx, req *syntax.Message) {
	if req.Method == "ACK" { // ACK for a 2xx that reused the INVITE's branch
		p.forwardStateless(req)
		return
	}
	p.cfg.Stats.Requests.Add(1)
	p.request(tx, req)
}

// OnCancel answers a CANCEL and cancels the branches of its INVITE (PRX-014).
// A CANCEL with no INVITE here is routed like any request.
func (p *Proxy) OnCancel(cancel, target transaction.ServerTx) {
	p.cfg.Stats.Requests.Add(1)
	if target == nil {
		p.request(cancel, cancel.Request())
		return
	}
	_ = cancel.Respond(p.local(cancel.Request(), 200))
	if c := p.ctxs[target.Key()]; c != nil {
		p.cancelAll(c)
	}
}

// OnStray gets ACKs for 2xx and responses with no transaction (PRX-013).
func (p *Proxy) OnStray(in transport.Inbound) {
	if in.Msg.IsRequest {
		if in.Msg.Method == "ACK" {
			p.forwardStateless(in.Msg)
		}
		return
	}
	p.strayResponse(in.Msg)
}

// local builds a response of our own to req, with a To tag.
func (p *Proxy) local(req *syntax.Message, code int) *syntax.Message {
	r := syntax.NewResponse(req, code, "")
	if code > 100 {
		r.EnsureToTag(newTag())
	}
	return r
}

func newTag() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// self reports whether u names one of our interfaces (host and port).
func (p *Proxy) self(u syntax.URI) bool {
	if u.Scheme != "sip" && u.Scheme != "sips" {
		return false
	}
	ip, _ := netip.ParseAddr(strings.Trim(u.Host, "[]"))
	for _, f := range p.cfg.Ifaces {
		// the socket address counts too: a proxy on 0.0.0.0 that advertises a
		// public name is also 127.0.0.1 and its own IPs; forwarding there
		// would send the request back to itself (security review S9)
		if f.Local.IsValid() && ip.IsValid() {
			up := u.Port
			if up == 0 {
				up = transport.DefaultPort(f.Proto.String())
			}
			la := f.Local.Addr()
			if up == int(f.Local.Port()) && (ip.Unmap() == la.Unmap() || (la.IsUnspecified() && ip.IsLoopback())) {
				return true
			}
		}
		h, port := splitHostPort(f.SentBy)
		if !strings.EqualFold(strings.Trim(u.Host, "[]"), h) {
			continue
		}
		up := u.Port
		if up == 0 {
			up = transport.DefaultPort(f.Proto.String())
		}
		if port == 0 {
			port = transport.DefaultPort(f.Proto.String())
		}
		if up == port {
			return true
		}
	}
	return false
}

// ours reports whether the Request-URI is in a domain we are responsible for.
func (p *Proxy) ours(u syntax.URI) bool {
	if u.Scheme == "tel" {
		return true
	}
	if p.self(u) {
		return true
	}
	h := strings.Trim(u.Host, "[]")
	for _, d := range p.cfg.Domains {
		if strings.EqualFold(d, h) {
			return true
		}
	}
	return false
}

func splitHostPort(s string) (string, int) {
	h, ps, err := net.SplitHostPort(s)
	if err != nil {
		return strings.Trim(s, "[]"), 0
	}
	n, _ := strconv.Atoi(ps)
	return h, n
}

// iface picks our interface for a protocol (the first as fallback).
// inIface is the interface a request came in on: by its socket address when
// interfaces have one, else by protocol (rfc review R13).
func (p *Proxy) inIface(a transport.Addr) Iface {
	if a.Local.IsValid() {
		for _, f := range p.cfg.Ifaces {
			if f.Local.IsValid() && f.Proto == a.Proto && f.Local == a.Local {
				return f
			}
		}
	}
	return p.iface(a.Proto)
}

// outIface is the interface a request to dst leaves on: the one whose Nets
// hold dst, else the first of the protocol.
func (p *Proxy) outIface(dst transport.Addr) Iface {
	ip := dst.Remote.Addr().Unmap()
	for _, f := range p.cfg.Ifaces {
		if f.Proto != dst.Proto {
			continue
		}
		for _, n := range f.Nets {
			if n.Contains(ip) {
				return f
			}
		}
	}
	return p.iface(dst.Proto)
}

func (p *Proxy) iface(proto transport.Proto) Iface {
	for _, f := range p.cfg.Ifaces {
		if f.Proto == proto {
			return f
		}
	}
	return p.cfg.Ifaces[0]
}

func (p *Proxy) supports(t string) (transport.Proto, bool) {
	for _, f := range p.cfg.Ifaces {
		if strings.EqualFold(f.Proto.String(), t) {
			return f.Proto, true
		}
	}
	return 0, false
}

func protoOf(viaTransport string) transport.Proto {
	switch strings.ToUpper(viaTransport) {
	case "TCP":
		return transport.ProtoTCP
	case "TLS":
		return transport.ProtoTLS
	}
	return transport.ProtoUDP
}
