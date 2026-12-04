package proxy

import (
	"hash/fnv"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"sipstack/internal/shard"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// request runs §16.3 to §16.5 for a new request and starts its branches.
func (p *Proxy) request(tx transaction.ServerTx, in *syntax.Message) {
	if code, extra := p.validate(in); code != 0 {
		r := p.local(in, code)
		for i := 0; i+1 < len(extra); i += 2 {
			r.Headers.Add(extra[i], extra[i+1])
		}
		_ = tx.Respond(r)
		return
	}
	if p.looped(in) { // PRX-002
		p.cfg.Stats.Loops482.Add(1)
		_ = tx.Respond(p.local(in, 482))
		return
	}
	tag := loopHash(in)
	req := in.Clone()
	routed, ok := p.preprocess(req)
	if !ok { // PRX-003
		p.cfg.Stats.TopologyBad.Add(1)
		_ = tx.Respond(p.local(in, 403)) // a hiding token that does not open (SBC-018)
		return
	}

	if req.Method == "OPTIONS" && req.RequestURI.User == "" && p.self(req.RequestURI) && req.Headers.Count("Route") == 0 {
		p.cfg.Stats.Local.Add(1) // a keepalive to the proxy itself (dispatcher, HAA-006)
		_ = tx.Respond(p.local(in, 200))
		return
	}
	breadth := p.cfg.MaxBreadth
	if v, ok := req.Headers.Get("Max-Breadth"); ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 {
			_ = tx.Respond(p.local(in, 400))
			return
		}
		breadth = n
	}
	src, known := srcOf(tx)
	if code := p.admit(src, known, req); code != 0 {
		_ = tx.Respond(p.local(in, code))
		return
	}
	trunk, rel, refused := p.sbcIn(tx, src, req, routed)
	if refused != nil {
		_ = tx.Respond(refused)
		return
	}
	done := false // the slot goes with the context; any earlier answer frees it
	defer func() {
		if !done {
			rel()
		}
	}()
	if breadth == 0 { // PRX-015: no breadth left for any branch
		p.cfg.Stats.Breadth440.Add(1)
		_ = tx.Respond(p.local(in, 440))
		return
	}
	targets, code := p.targets(req) // PRX-004
	if len(targets) == 0 {
		if code == 0 {
			code = 480
		}
		_ = tx.Respond(p.local(in, code))
		return
	}
	if len(p.ctxs) >= p.cfg.MaxContexts { // PRX-018
		p.cfg.Stats.Overload503.Add(1)
		r := p.local(in, 503)
		r.Headers.Add("Retry-After", "5")
		_ = tx.Respond(r)
		return
	}
	c := &rctx{p: p, stx: tx, req: req, tag: tag, breadth: breadth, invite: req.Method == "INVITE", trunk: trunk, release: rel}
	if trunk != nil {
		c.aFrom, c.aTo = changedParties(in, req)
	}
	done = true
	c.src, _ = peerOf(tx)
	c.callID, _ = req.CallID()
	c.groups = p.group(targets)
	p.ctxs[tx.Key()] = c
	p.cfg.Stats.Contexts.Add(1)
	c.nextGroup()
}

// validate is §16.3 (PRX-001); a code means answer with it, extra are
// header name/value pairs for that answer.
func (p *Proxy) validate(req *syntax.Message) (int, []string) {
	switch req.RequestURI.Scheme {
	case "sip", "sips", "tel":
	default:
		return 416, nil
	}
	mf, err := req.MaxForwards()
	if err == nil && mf == 0 {
		if req.Method == "OPTIONS" {
			p.cfg.Stats.Local.Add(1)
			return 200, []string{"Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE, PRACK, INFO, REFER, NOTIFY, SUBSCRIBE, MESSAGE"}
		}
		p.cfg.Stats.TooManyHops483.Add(1)
		return 483, nil
	}
	if req.Method != "CANCEL" { // §16.3 5: CANCEL is not checked
		if pr := req.Headers.Values("Proxy-Require"); len(pr) > 0 {
			return 420, []string{"Unsupported", strings.Join(pr, ", ")}
		}
	}
	return 0, nil
}

// loopHash is the part of our branch that tells a loop from a spiral
// (§16.6 8): the fields that a spiral changes (Request-URI) and the ones
// that name the request. The received top Via is left out: on a loop through
// other proxies it differs every pass, which would hide the loop (RFC 5393 §2).
func loopHash(req *syntax.Message) string {
	h := fnv.New64a()
	w := func(s string) { _, _ = h.Write([]byte(s)); _, _ = h.Write([]byte{0}) }
	w(req.RequestURI.String())
	if f, err := req.From(); err == nil {
		w(f.Tag())
	}
	if t, err := req.To(); err == nil {
		w(t.Tag())
	}
	id, _ := req.CallID()
	w(id)
	if cs, err := req.CSeq(); err == nil {
		w(strconv.FormatUint(uint64(cs.Num), 10))
	}
	for _, v := range req.Headers.Values("Proxy-Require") {
		w(v)
	}
	for _, v := range req.Headers.Values("Proxy-Authorization") {
		w(v)
	}
	for _, v := range req.Headers.Values("Route") {
		w(v)
	}
	return strconv.FormatUint(h.Sum64(), 36)
}

// looped: one of the Vias is ours, from an earlier pass of the same request
// (same hash: a loop; another hash: a spiral, which goes on, PRX-002).
func (p *Proxy) looped(req *syntax.Message) bool {
	vias, err := req.Via()
	if err != nil {
		return false
	}
	var tag string
	for _, v := range vias {
		if !p.ourVia(v) {
			continue
		}
		b := v.Branch()
		i := strings.LastIndexByte(b, '.')
		if i < 0 || strings.Count(b, ".") < 2 {
			continue
		}
		if tag == "" {
			tag = loopHash(req)
		}
		if b[i+1:] == tag {
			return true
		}
	}
	return false
}

// ourVia: the Via's sent-by is one of our interfaces and its branch is ours.
func (p *Proxy) ourVia(v syntax.Via) bool {
	if !strings.HasPrefix(v.Branch(), shard.MagicCookie) {
		return false
	}
	for _, f := range p.cfg.Ifaces {
		h, port := splitHostPort(f.SentBy)
		vp := v.Port
		if vp == 0 {
			vp = 5060
		}
		if port == 0 {
			port = 5060
		}
		if strings.EqualFold(strings.Trim(v.Host, "[]"), h) && vp == port {
			return true
		}
	}
	return false
}

// preprocess is §16.4 (PRX-003): a Request-URI that is our Record-Route
// value (the previous hop is a strict router) is replaced by the last Route;
// our own Route values at the top are removed.
func (p *Proxy) preprocess(req *syntax.Message) (routed, ok bool) {
	routes := req.Headers.Values("Route")
	if req.RequestURI.User == "" && p.self(req.RequestURI) && len(routes) > 0 {
		if na, err := syntax.ParseNameAddr(routes[len(routes)-1]); err == nil {
			req.RequestURI = na.URI
			routes = routes[:len(routes)-1]
			req.Headers.SetValues("Route", routes)
			routed = true
		}
	}
	var hidden []string
	for len(routes) > 0 { // both of a double Record-Route (RFC 5658)
		na, err := syntax.ParseNameAddr(routes[0])
		if err != nil || !p.self(na.URI) {
			break
		}
		if tok := uriParam(na.URI, "ht"); tok != "" && p.seal != nil {
			h, err := p.seal.Open(tok) // the upstream route we hid (SBC-017)
			if err != nil {
				return routed, false
			}
			for len(h) > 0 { // our inner interface entry of a double Record-Route
				na, err := syntax.ParseNameAddr(h[0])
				if err != nil || !p.self(na.URI) {
					break
				}
				h = h[1:]
			}
			hidden = h
		}
		routed = true
		routes = routes[1:]
		req.Headers.SetValues("Route", routes)
	}
	if len(hidden) > 0 {
		req.Headers.SetValues("Route", append(hidden, routes...))
	}
	return routed, true
}

// targets is §16.5 (PRX-004): an in-dialog request or one for another domain
// goes to its Request-URI; one for our domain gets the policy's target set.
func (p *Proxy) targets(req *syntax.Message) ([]Target, int) {
	to, _ := req.To()
	if to.Tag() != "" || req.Headers.Count("Route") > 0 || !p.ours(req.RequestURI) || req.Method == "CANCEL" {
		return []Target{{URI: req.RequestURI}}, 0
	}
	if p.cfg.Route == nil {
		return nil, 480
	}
	ts, code := p.cfg.Route(req)
	if len(ts) > p.cfg.MaxBranches { // FRK-011
		ts = ts[:p.cfg.MaxBranches]
	}
	return ts, code
}

// group orders the targets for forking (FRK-001): by q from high to low,
// equal q in parallel; or all at once when Parallel.
func (p *Proxy) group(ts []Target) [][]Target {
	if p.cfg.Parallel {
		return [][]Target{ts}
	}
	q := func(t Target) float64 {
		if t.Q <= 0 {
			return 1
		}
		return t.Q
	}
	s := append([]Target(nil), ts...)
	sort.SliceStable(s, func(i, j int) bool { return q(s[i]) > q(s[j]) })
	var out [][]Target
	for i, t := range s {
		if i > 0 && q(t) == q(s[i-1]) {
			out[len(out)-1] = append(out[len(out)-1], t)
			continue
		}
		out = append(out, []Target{t})
	}
	return out
}

// nextHop is §16.6 6 and 7 (PRX-006) on a request ready to go: with a strict
// router at the top of Route, the Request-URI goes to the end of Route and
// the router becomes the Request-URI. It returns the URI to resolve.
func nextHop(req *syntax.Message) syntax.URI {
	routes := req.Headers.Values("Route")
	if len(routes) == 0 {
		return req.RequestURI
	}
	top, err := syntax.ParseNameAddr(routes[0])
	if err != nil {
		return req.RequestURI
	}
	if top.URI.HasParam("lr") {
		return top.URI
	}
	rest := append(routes[1:len(routes):len(routes)], "<"+req.RequestURI.String()+">")
	req.RequestURI = top.URI
	req.Headers.SetValues("Route", rest)
	return top.URI
}

// srcOf is the address a server transaction's request came from.
func srcOf(tx transaction.ServerTx) (netip.Addr, bool) {
	a, ok := peerOf(tx)
	return a.Remote.Addr(), ok
}

// peerOf is the transport address of a server transaction's request.
func peerOf(tx transaction.ServerTx) (transport.Addr, bool) {
	if p, ok := tx.(interface{ Peer() transport.Addr }); ok {
		return p.Peer(), true
	}
	return transport.Addr{}, false
}

// hopDomain is the name a TLS next hop must prove: the host of the URI we
// resolved (RFC 5922 §4, TLS-012), "" for an IP address.
func hopDomain(u syntax.URI) string {
	h := strings.Trim(u.Host, "[]")
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	return strings.ToLower(h)
}
