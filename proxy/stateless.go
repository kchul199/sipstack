package proxy

import (
	"strconv"

	"sipstack/internal/shard"
	"sipstack/resolve"
	"sipstack/sbc"
	"sipstack/syntax"
	"sipstack/transport"
)

// forwardStateless sends an ACK for a 2xx on by its Route and Request-URI,
// with no transaction (§16.11 rules, PRX-013, PRX-017). Our Via gets a branch
// that the same ACK always gets, so retransmissions look the same downstream.
func (p *Proxy) forwardStateless(in *syntax.Message) {
	if mf, err := in.MaxForwards(); err == nil && mf == 0 {
		return
	}
	req := in.Clone()
	_, _ = p.preprocess(req)
	if mf, err := req.MaxForwards(); err == nil {
		req.Headers.Set("Max-Forwards", strconv.Itoa(mf-1))
	} else {
		req.Headers.Set("Max-Forwards", "70")
	}
	hop := nextHop(req)
	if p.cfg.Locator == nil {
		return
	}
	branch := shard.MagicCookie + "s." + loopHash(in) // stateless: from the request alone (PRX-019 style)
	p.cfg.Locator.Lookup(hop, func(ts []resolve.Target, err error) {
		for _, t := range ts {
			proto, ok := p.supports(t.Transport)
			if !ok || (hop.Scheme == "sips" && proto != transport.ProtoTLS) { // TLS-017
				continue
			}
			f := p.iface(proto)
			h, port := splitHostPort(f.SentBy)
			v := syntax.Via{Protocol: "SIP", Version: "2.0", Transport: proto.String(), Host: h, Port: port,
				Params: []syntax.Param{{Name: "branch", Value: branch, HasValue: true}}}
			if p.seal != nil { // an ACK leaves no response to route back: only our Via goes (SBC-016)
				req.Headers.Del("Via")
				for _, h := range sbc.HiddenHeaders {
					req.Headers.Del(h)
				}
			}
			req.Headers.Prepend("Via", v.String())
			if p.snd.SendStateless(req, transport.Addr{Proto: proto, Remote: t.Addr, Name: hopDomain(hop)}) == nil {
				p.cfg.Stats.Stateless.Add(1)
			}
			return
		}
	})
}

// strayResponse is a response no client transaction of ours matches: when
// the top Via is ours it goes on by the next Via, else it is dropped (PRX-008).
func (p *Proxy) strayResponse(resp *syntax.Message) {
	vias, err := resp.Via()
	if err != nil || len(vias) < 2 || !p.ourVia(vias[0]) {
		p.cfg.Stats.StrayDropped.Add(1)
		return
	}
	r := resp.Clone()
	r.Headers.RemoveFirst("Via")
	p.sendUp(r)
}

// sendUp sends a response (its top Via is the next hop up) without a
// transaction, where that Via says (§18.2.2).
func (p *Proxy) sendUp(resp *syntax.Message) {
	vias, err := resp.Via()
	if err != nil || len(vias) == 0 {
		p.cfg.Stats.StrayDropped.Add(1)
		return
	}
	v := vias[0]
	proto := protoOf(v.Transport)
	dst, err := transport.ResponseDest(v)
	if proto.Reliable() {
		dst, err = transport.StreamDest(v)
	}
	if err != nil {
		p.cfg.Stats.StrayDropped.Add(1)
		return
	}
	if p.snd.SendStateless(resp, transport.Addr{Proto: proto, Remote: dst}) == nil {
		p.cfg.Stats.Stateless.Add(1)
	}
}
