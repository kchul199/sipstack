package proxy

import (
	"context"
	"errors"
	"hash/fnv"
	"strconv"

	"sipstack/internal/shard"
	"sipstack/resolve"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// Stateless is the stateless proxy (RFC 3261 §16.11, PRX-019..022): it
// keeps nothing between messages. Each request goes to one target, the same
// one every time (deterministic resolver order, RSV-017), with a branch that
// the same request always gets, so retransmissions, its CANCEL and the ACK
// of a non-2xx answer travel like the request itself. Responses go up by
// their next Via. It is the transport's handler directly: no transaction layer.
type Stateless struct {
	p    *Proxy
	send func(m *syntax.Message, dst transport.Addr) error
}

// NewStateless makes a stateless proxy. cfg.Locator should resolve
// deterministically (resolve.Config.Deterministic); cfg.Route gives the
// target set, of which only the best (highest q, first) is used.
func NewStateless(cfg Config, send func(*syntax.Message, transport.Addr) error) *Stateless {
	s := &Stateless{send: send}
	s.p = New(cfg, statelessSender{s}, nil)
	return s
}

// Stats are the proxy's counters.
func (s *Stateless) Stats() *Stats { return s.p.cfg.Stats }

// statelessSender lets the shared helpers (local answers, sendUp) send.
type statelessSender struct{ s *Stateless }

var errStateless = errors.New("proxy: no transactions in stateless mode")

func (x statelessSender) SendHop(*syntax.Message, transaction.Hop, transaction.TU) (transaction.Ref, error) {
	return transaction.Ref{}, errStateless
}
func (x statelessSender) Cancel(transaction.Ref, transaction.TU, func(error)) error {
	return errStateless
}
func (x statelessSender) SendStateless(m *syntax.Message, dst transport.Addr) error {
	return x.s.send(m, dst)
}

// OnMessage handles one message from the transport.
func (s *Stateless) OnMessage(in transport.Inbound) {
	if !in.Msg.IsRequest {
		s.p.strayResponse(in.Msg) // ours on top: on by the next Via; else dropped (PRX-021)
		return
	}
	s.request(in.Msg, in.Src)
}

// OnConnClosed needs nothing: there is no state.
func (s *Stateless) OnConnClosed(transport.ConnID, error) {}

// statelessBranch is the branch the request gets (PRX-019): from its top Via
// branch and sent-by, From tag, Call-ID, CSeq number and Request-URI as
// received. The To tag and the method are left out so that the CANCEL and
// the ACK of a non-2xx response get the INVITE's branch, as the next hop's
// transaction matching needs (§9.1, §17.1.1.3); an ACK for a 2xx has a branch
// of its own upstream, so it gets another here.
func statelessBranch(req *syntax.Message) string {
	h := fnv.New64a()
	w := func(v string) { _, _ = h.Write([]byte(v)); _, _ = h.Write([]byte{0}) }
	if vias, err := req.Via(); err == nil && len(vias) > 0 {
		w(vias[0].Branch())
		w(vias[0].Host + ":" + strconv.Itoa(vias[0].Port))
	}
	if f, err := req.From(); err == nil {
		w(f.Tag())
	}
	id, _ := req.CallID()
	w(id)
	if cs, err := req.CSeq(); err == nil {
		w(strconv.FormatUint(uint64(cs.Num), 10))
	}
	w(req.RequestURI.String())
	return shard.MagicCookie + "sl" + strconv.FormatUint(h.Sum64(), 36)
}

func (s *Stateless) answer(req *syntax.Message, code int, extra ...string) {
	if req.Method == "ACK" {
		return // never answered
	}
	r := s.p.local(req, code)
	for i := 0; i+1 < len(extra); i += 2 {
		r.Headers.Add(extra[i], extra[i+1])
	}
	s.p.sendUp(r)
}

func (s *Stateless) request(in *syntax.Message, from transport.Addr) {
	src := from.Remote.Addr()
	p := s.p
	p.cfg.Stats.Requests.Add(1)
	if code, extra := p.validate(in); code != 0 {
		s.answer(in, code, extra...)
		return
	}
	// No loop check by branch: the branch hashes the top Via, which another
	// hop changes; Max-Forwards (483) ends a loop (§16.11 makes it optional).
	branch := statelessBranch(in)
	req := in.Clone()
	_, _ = p.preprocess(req)
	if req.Method == "OPTIONS" && req.RequestURI.User == "" && p.self(req.RequestURI) && req.Headers.Count("Route") == 0 {
		p.cfg.Stats.Local.Add(1)
		s.answer(in, 200)
		return
	}
	if code := p.admit(src, src.IsValid(), req); code != 0 {
		s.answer(in, code)
		return
	}
	targets, code := s.targets(req)
	if len(targets) == 0 {
		if code == 0 {
			code = 480
		}
		s.answer(in, code)
		return
	}
	best := targets[0] // one target (PRX-020): the highest q, the first of equals
	for _, t := range targets[1:] {
		if q(t) > q(best) {
			best = t
		}
	}
	req.RequestURI = best.URI
	if mf, err := req.MaxForwards(); err == nil {
		req.Headers.Set("Max-Forwards", strconv.Itoa(mf-1))
	} else {
		req.Headers.Set("Max-Forwards", "70")
	}
	hop := nextHop(req)
	if p.cfg.Locator == nil {
		s.answer(in, 503)
		return
	}
	p.cfg.Locator.Lookup(hop, func(ts []resolve.Target, err error) {
		for _, t := range ts {
			proto, ok := p.supports(t.Transport)
			if !ok || (hop.Scheme == "sips" && proto != transport.ProtoTLS) { // TLS-017
				continue
			}
			dst := transport.Addr{Proto: proto, Remote: t.Addr, Name: hopDomain(hop)}
			f := p.outIface(dst)
			if p.cfg.RecordRoute && recordRoutes(req) {
				if in := p.inIface(from); !in.same(f) { // PRX-016 here too (rfc review R13)
					req.Headers.Prepend("Record-Route", rrValue(in))
				}
				req.Headers.Prepend("Record-Route", rrValue(f))
			}
			host, port := splitHostPort(f.SentBy)
			v := syntax.Via{Protocol: "SIP", Version: "2.0", Transport: proto.String(), Host: host, Port: port,
				Params: []syntax.Param{{Name: "branch", Value: branch, HasValue: true}, {Name: "rport"}}}
			req.Headers.Prepend("Via", v.String())
			p.stripOut(req, t.Addr) // PAI-006
			if s.send(req, dst) == nil {
				p.cfg.Stats.Forwarded.Add(1)
				p.cfg.Stats.Stateless.Add(1)
			}
			return
		}
		s.answer(in, 503) // nowhere to send it (PRX-011)
	})
}

// targets: a request for our domain without Route goes by the policy, even
// a CANCEL or an ACK, so it reaches the target its INVITE reached (PRX-022);
// everything else goes to its Request-URI.
func (s *Stateless) targets(req *syntax.Message) ([]Target, int) {
	p := s.p
	if req.Headers.Count("Route") > 0 || !p.ours(req.RequestURI) {
		return []Target{{URI: req.RequestURI}}, 0
	}
	if p.cfg.Route == nil {
		return nil, 480
	}
	return p.cfg.Route(req)
}

func q(t Target) float64 {
	if t.Q <= 0 {
		return 1
	}
	return t.Q
}

// RunStateless starts tp with s as its handler until ctx ends.
func RunStateless(ctx context.Context, tp transport.Transport, s *Stateless) error {
	if err := tp.Start(ctx, s); err != nil {
		return err
	}
	<-ctx.Done()
	return tp.Stop(context.Background())
}
