package proxy

import (
	"strconv"

	"sipstack/internal/shard"
	"sipstack/resolve"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// Ending the extra dialogs of a forked INVITE (CMP-001, decision D-43).
// When two branches answer 200, RFC 3261 §16.7 has the proxy pass both up
// and leaves the second dialog to the UAC, which should ACK and BYE it
// (§13.2.2.4). Some UACs do not; with Config.ForkCleanup the proxy does it
// on their behalf. The 2xx still goes up.

// endExtra sends ACK and BYE for the dialog of resp, which answered the
// INVITE of c after the first 2xx.
func (p *Proxy) endExtra(c *rctx, resp *syntax.Message) {
	inv := c.req
	cts, err := resp.Contact()
	if err != nil || len(cts) == 0 || cts[0].URI.IsZero() {
		p.cfg.Stats.CleanupFailed.Add(1)
		return
	}
	cs, err := inv.CSeq()
	if err != nil {
		p.cfg.Stats.CleanupFailed.Add(1)
		return
	}
	routes := p.downstreamRoutes(resp)
	ack := p.inDialog(inv, resp, cts[0].URI, routes, "ACK", cs.Num)
	bye := p.inDialog(inv, resp, cts[0].URI, routes, "BYE", cs.Num+1)
	hop := nextHop(ack)
	send := func(ts []resolve.Target) {
		for _, t := range ts {
			proto, ok := p.supports(t.Transport)
			if !ok {
				continue
			}
			dst := transport.Addr{Proto: proto, Remote: t.Addr}
			out := p.outIface(dst)
			a := ack.Clone()
			a.Headers.Prepend("Via", ourVia(proto, out.SentBy))
			if p.snd.SendStateless(a, dst) != nil {
				break
			}
			if _, err := p.snd.SendHop(bye, transaction.Hop{Dst: dst, SentBy: out.SentBy}, cleanupTU{}); err != nil {
				break
			}
			p.cfg.Stats.CleanedUp.Add(1)
			return
		}
		p.cfg.Stats.CleanupFailed.Add(1)
	}
	if p.cfg.Locator == nil {
		p.cfg.Stats.CleanupFailed.Add(1)
		return
	}
	p.cfg.Locator.Lookup(hop, func(ts []resolve.Target, err error) {
		p.postLocated(c.callID, func() { send(ts) }, 0)
	})
}

// downstreamRoutes is the route set from this proxy towards the UAS: the
// Record-Route entries of resp above our own ones, nearest first.
func (p *Proxy) downstreamRoutes(resp *syntax.Message) []string {
	rrs := resp.Headers.Values("Record-Route")
	var above []string
	for _, rr := range rrs {
		na, err := syntax.ParseNameAddr(rr)
		if err == nil && p.self(na.URI) {
			break
		}
		above = append(above, rr)
	}
	out := make([]string, 0, len(above))
	for i := len(above) - 1; i >= 0; i-- {
		out = append(out, above[i])
	}
	return out
}

// inDialog builds an ACK or BYE of the dialog that resp set up.
func (p *Proxy) inDialog(inv, resp *syntax.Message, target syntax.URI, routes []string, method string, cseq uint32) *syntax.Message {
	m := &syntax.Message{IsRequest: true, Method: syntax.Method(method), RequestURI: target.Clone()}
	for _, h := range []string{"From", "Call-ID"} {
		if v, ok := inv.Headers.Get(h); ok {
			m.Headers.Add(h, v)
		}
	}
	if v, ok := resp.Headers.Get("To"); ok {
		m.Headers.Add("To", v)
	}
	m.Headers.Add("CSeq", strconv.FormatUint(uint64(cseq), 10)+" "+method)
	m.Headers.Add("Max-Forwards", "70")
	for _, r := range routes {
		m.Headers.Add("Route", r)
	}
	if method == "BYE" {
		m.Headers.Add("Reason", `SIP;cause=200;text="forked call answered elsewhere"`)
	}
	m.Headers.Add("Content-Length", "0")
	return m
}

func ourVia(proto transport.Proto, sentBy string) string {
	return "SIP/2.0/" + proto.String() + " " + sentBy + ";branch=" + shard.NewBranch(0) + ";rport"
}

// cleanupTU takes the answer to our BYE: nothing is left to do with it.
type cleanupTU struct{}

func (cleanupTU) OnRequest(transaction.ServerTx, *syntax.Message) {}
func (cleanupTU) OnResponse(transaction.ClientTx, *syntax.Message) {}
func (cleanupTU) OnTimeout(transaction.Tx)                          {}
func (cleanupTU) OnTransportError(transaction.Tx, error)            {}
func (cleanupTU) OnTerminated(transaction.Tx)                       {}
func (cleanupTU) OnStray(transport.Inbound)                         {}
