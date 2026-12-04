package proxy

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"sipstack/sbc"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// sbcIn runs the SBC on a request from src (SBC-001..006, SBC-010): an
// initial INVITE is admitted or refused (refused is the answer to send) and
// gets the trunk's inbound header and number rules; other requests from a
// trunk get its header rules. A source of no trunk may only send what
// belongs to a dialog through us (our Route was on it: routed), ACK and
// CANCEL; and an INVITE that names a dialog but did not come through our
// Route is admitted like a new one, so a forged To tag does not skip
// admission (review S3). release is never nil.
func (p *Proxy) sbcIn(tx transaction.ServerTx, src netip.Addr, req *syntax.Message, routed bool) (*sbc.Trunk, func(), *syntax.Message) {
	none := func() {}
	e := p.cfg.SBC
	if !e.Enabled() {
		return nil, none, nil
	}
	peer, _ := peerOf(tx)
	name := ""
	if peer.Proto == transport.ProtoTLS {
		name = peer.Name // the verified client certificate domain (TLS-016)
	}
	to, _ := req.To()
	inDialog := to.Tag() != "" && routed
	if req.Method != "INVITE" || inDialog {
		t := e.Rules().Match(src, name)
		if t == nil && !inDialog && req.Method != "ACK" && req.Method != "CANCEL" {
			d := e.Admit(src, name, "", time.Now()) // counted as a refusal of no trunk
			if d.Release != nil {
				d.Release()
			}
			return nil, none, p.local(req, 403)
		}
		e.NormalizeIn(t, req)
		return t, none, nil
	}
	from, _ := req.From()
	d := e.Admit(src, name, from.URI.User, time.Now())
	if d.Code != 0 {
		if e.LogOK(src, time.Now()) {
			p.cfg.Log.Info("proxy: refused by policy", "src", src.String(), "code", d.Code, "reason", d.Reason)
		}
		r := p.local(req, d.Code)
		if d.RetryAfter > 0 {
			r.Headers.Add("Retry-After", strconv.Itoa(d.RetryAfter))
		}
		return nil, none, r
	}
	e.NormalizeIn(d.Trunk, req)
	e.Translate(d.Trunk, sbc.In, req)
	return d.Trunk, d.Release, nil
}

// sbcOut applies the outbound policy of the trunk that holds the next hop
// (SBC-007, SBC-008, SBC-013): strip list, User-Agent, and for an initial
// INVITE the outbound number rules.
func (p *Proxy) sbcOut(req *syntax.Message, dst netip.AddrPort) {
	e := p.cfg.SBC
	if !e.Enabled() {
		return
	}
	t := e.Rules().Match(dst.Addr(), "")
	if t == nil {
		return
	}
	e.StripOut(t, req)
	if to, _ := req.To(); req.Method == "INVITE" && to.Tag() == "" {
		e.Translate(t, sbc.Out, req)
	}
}

// hideOut takes the upstream topology off a request about to be forwarded
// (SBC-016, SBC-017, SBC-019): every Via goes (the transaction layer puts
// ours on top; responses get the rest back from the server transaction),
// headers that name inner hosts go, and an initial request's Record-Route
// entries are sealed into a token for our own entry.
func (p *Proxy) hideOut(req *syntax.Message, inner []string) string {
	req.Headers.Del("Via")
	for _, h := range sbc.HiddenHeaders {
		req.Headers.Del(h)
	}
	if !p.cfg.RecordRoute || !recordRoutes(req) {
		return ""
	}
	rr := append(inner, req.Headers.Values("Record-Route")...)
	if len(rr) == 0 {
		return ""
	}
	req.Headers.Del("Record-Route")
	return p.seal.Seal(rr) // inner first: a response gets [out, inner, upstream...]
}

// hideIn puts the hidden topology back on a response going up: the Vias of
// the request as it reached us, and after our own Record-Route entry the
// upstream entries its token holds (without the token: the caller's later
// requests must not unfold them again).
func (p *Proxy) hideIn(c *rctx, resp *syntax.Message) {
	resp.Headers.SetValues("Via", c.req.Headers.Values("Via"))
	for _, h := range sbc.HiddenHeaders {
		resp.Headers.Del(h)
	}
	rr := resp.Headers.Values("Record-Route")
	for i, v := range rr {
		na, err := syntax.ParseNameAddr(v)
		if err != nil || !p.self(na.URI) {
			continue
		}
		tok := uriParam(na.URI, "ht")
		if tok == "" {
			continue
		}
		hidden, err := p.seal.Open(tok)
		if err != nil {
			return
		}
		out := append([]string{}, rr[:i]...)
		out = append(out, withoutParam(v, "ht"))
		out = append(out, hidden...)
		out = append(out, rr[i+1:]...)
		resp.Headers.SetValues("Record-Route", out)
		return
	}
}

// withToken puts ;ht=tok into a Record-Route value (<uri;lr>).
func withToken(v, tok string) string {
	if tok == "" {
		return v
	}
	return strings.TrimSuffix(v, ">") + ";ht=" + tok + ">"
}

// withoutParam removes ;name=... from inside the <> of a value.
func withoutParam(v, name string) string {
	i := strings.Index(v, ";"+name+"=")
	if i < 0 {
		return v
	}
	j := i + 1
	for j < len(v) && v[j] != ';' && v[j] != '>' {
		j++
	}
	return v[:i] + v[j:]
}

func uriParam(u syntax.URI, name string) string {
	for _, p := range u.Params {
		if strings.EqualFold(p.Name, name) {
			return p.Value
		}
	}
	return ""
}

// upward makes a response ready to go up: our Via off, the hidden topology
// back (SBC-016, SBC-017), the source trunk's strip list and Server rule
// (SBC-007, SBC-008). False: no Via is left for it (PRX-008).
func (p *Proxy) upward(c *rctx, resp *syntax.Message) bool {
	if _, ok := resp.Headers.RemoveFirst("Via"); !ok {
		return false
	}
	if p.seal != nil {
		p.hideIn(c, resp)
	}
	if resp.Headers.Count("Via") == 0 {
		return false
	}
	if c.trunk != nil {
		p.cfg.SBC.StripOut(c.trunk, resp)
	}
	return true
}

// changedParties gives the caller's From and To header values (To without a
// tag: the request has none) where the SBC's rules changed them, else "".
func changedParties(in, req *syntax.Message) (from, to string) {
	if a, _ := in.Headers.Get("From"); a != first(req, "From") {
		from = a
	}
	if a, _ := in.Headers.Get("To"); a != first(req, "To") {
		if t, err := in.To(); err == nil && t.Tag() == "" {
			to = a
		}
	}
	return from, to
}

func first(m *syntax.Message, name string) string {
	v, _ := m.Headers.Get(name)
	return v
}
