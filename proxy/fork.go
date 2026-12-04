package proxy

import (
	"strconv"
	"time"

	"sipstack/internal/shard"
	"sipstack/resolve"
	"sipstack/sbc"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// rctx is a response context (§16.7): one request and its branches.
type rctx struct {
	p       *Proxy
	stx     transaction.ServerTx
	req     *syntax.Message // after §16.4
	src     transport.Addr  // where it came from, when the transaction knows
	callID  string
	tag     string // loop hash for our branches
	breadth int
	invite  bool

	groups [][]Target
	next   int
	brs    []*branch
	finals []*final // non-2xx final responses, in arrival order
	serial shard.Timer

	got2xx, got6xx, cancelled, answered, stxDone bool

	firstTag string          // To tag of the first 2xx
	cleaned  map[string]bool // To tags of extra dialogs we ended (CMP-001)

	trunk   *sbc.Trunk // the SBC trunk of the request's source
	release func()     // the admitted INVITE's slot (SBC-002)
	aFrom   string     // From as the caller sent it, when number rules changed it
	aTo     string     // To likewise (without a tag)
}

// final is a candidate final response; made is one we made up for a branch
// (timeout 408, transport error 503) that the peer did not send.
type final struct {
	resp *syntax.Message
	made bool
}

type branch struct {
	c         *rctx
	target    syntax.URI
	ref       transaction.Ref
	sent      bool // the client transaction exists (or is posted)
	live      bool // not terminated yet
	prov      bool // a 1xx other than 100 came
	trying    bool // any 1xx came, 100 included: the client transaction is in Proceeding
	done      bool // final response (or made-up one) taken
	cancelled bool
	timerC    shard.Timer
	breadth   int
	base      *syntax.Message  // the request before its hop: Record-Route and PAI depend on the hop
	alts      []resolve.Target // the DNS answer still to try, the current one first (rfc review R3)
}

// nextGroup starts the next serial group, or answers when there is none.
func (c *rctx) nextGroup() {
	if c.next >= len(c.groups) || c.got6xx || c.cancelled || c.got2xx {
		c.answer()
		return
	}
	g := c.groups[c.next]
	c.next++
	if room := c.p.cfg.MaxBranches - len(c.brs); len(g) > room { // FRK-011
		g = g[:max(room, 0)]
	}
	if len(g) > c.breadth { // PRX-015: each parallel branch needs at least 1
		// the rest go after these, serially (RFC 5393 §5.3.3 allows serial
		// forking; dropping them silently lost targets: rfc review R8)
		rest := append([]Target(nil), g[c.breadth:]...)
		c.groups = append(c.groups[:c.next], append([][]Target{rest}, c.groups[c.next:]...)...)
		g = g[:c.breadth]
	}
	if len(g) == 0 {
		c.answer()
		return
	}
	share, extra := c.breadth/len(g), c.breadth%len(g)
	if d := c.p.cfg.SerialTimeout; d > 0 && c.next < len(c.groups) { // FRK-002
		group := len(c.brs)
		c.serial = c.p.sched.AfterFunc(d, func() {
			c.serial = nil
			for _, b := range c.brs[group:] {
				c.p.cancelBranch(b)
			}
		})
	}
	for i, t := range g {
		b := &branch{c: c, target: t.URI, breadth: share}
		if i < extra {
			b.breadth++
		}
		c.brs = append(c.brs, b)
		c.p.cfg.Stats.Branches.Add(1)
		c.p.start(b)
	}
}

// start builds the branch's request (§16.6), resolves its next hop and sends.
func (p *Proxy) start(b *branch) {
	c := b.c
	req := c.req.Clone()
	req.RequestURI = b.target // PRX-005
	if mf, err := req.MaxForwards(); err == nil {
		req.Headers.Set("Max-Forwards", strconv.Itoa(mf-1))
	} else {
		req.Headers.Set("Max-Forwards", "70")
	}
	req.Headers.Set("Max-Breadth", strconv.Itoa(b.breadth))
	hop := nextHop(req) // PRX-006
	if p.cfg.Locator == nil {
		p.branchFailed(b, 503)
		return
	}
	p.cfg.Locator.Lookup(hop, func(ts []resolve.Target, err error) {
		p.postLocated(c.callID, func() { p.located(b, req, ts) }, 0)
	})
}

// postLocated hands the locator's answer to the shard. A full shard queue
// is retried (every 50 ms, for up to 64*T1) instead of dropping the answer:
// a dropped one left the branch, its context and a CANCEL waiting for 5
// minutes (security review S5).
func (p *Proxy) postLocated(callID string, fn func(), tries int) {
	if err := p.cfg.Post(callID, fn); err == nil {
		return
	}
	if tries == 0 {
		p.cfg.Log.Warn("proxy: shard queue full, locator answer waits")
	}
	if tries >= 640 {
		p.cfg.Log.Error("proxy: locator answer lost (shard queue full for 32 s)")
		return
	}
	time.AfterFunc(50*time.Millisecond, func() { p.postLocated(callID, fn, tries+1) })
}

func (p *Proxy) located(b *branch, req *syntax.Message, ts []resolve.Target) {
	c := b.c
	if b.done {
		return
	}
	if b.cancelled { // cancelled while resolving
		p.branchFinal(b, &final{resp: p.local(c.stx.Request(), 487), made: true})
		return
	}
	b.base = req
	sips := nextHop(req).Scheme == "sips"
	for _, t := range ts {
		if _, yes := p.supports(t.Transport); yes && (!sips || t.Transport == resolve.TLS) { // TLS-017
			b.alts = append(b.alts, t)
		}
	}
	if len(b.alts) == 0 {
		p.branchFailed(b, 503) // PRX-011: no way there counts as 503; a sips one without TLS too (TLS-017)
		return
	}
	p.sendBranch(b)
}

// sendBranch sends the branch's request to its current target b.alts[0]
// with a new client transaction.
func (p *Proxy) sendBranch(b *branch) {
	c := b.c
	t := b.alts[0]
	proto, _ := p.supports(t.Transport)
	dst := transport.Addr{Proto: proto, Remote: t.Addr, Name: hopDomain(nextHop(b.base))}
	req := b.base.Clone()
	out := p.outIface(dst)
	tok := ""
	in := p.inIface(c.inAddr())
	if p.seal != nil {
		var inner []string
		if !in.same(out) {
			inner = []string{rrValue(in)} // the inner interface is hidden too (review F3)
		}
		tok = p.hideOut(req, inner)
	}
	if p.cfg.RecordRoute && recordRoutes(req) {
		if !in.same(out) && p.seal == nil { // PRX-016: one for each side, the outbound one on top
			req.Headers.Prepend("Record-Route", rrValue(in))
		}
		req.Headers.Prepend("Record-Route", withToken(rrValue(out), tok))
	}
	p.sbcOut(req, dst.Remote)
	p.stripOut(req, dst.Remote)                                                                  // PAI-006
	ref, err := p.snd.SendHop(req, transaction.Hop{Dst: dst, SentBy: out.SentBy, Tag: c.tag}, p) // PRX-007
	if err != nil {
		if !p.nextTarget(b) {
			p.branchFailed(b, 503)
		}
		return
	}
	b.ref, b.sent, b.live = ref, true, true
	p.brs[ref.Branch] = b
	p.cfg.Stats.Forwarded.Add(1)
	if c.invite && b.timerC == nil {
		b.timerC = p.sched.AfterFunc(p.cfg.TimerC, func() { p.timerC(b) })
	}
}

// nextTarget moves a branch that failed before any response (503,
// transport error, timeout) to the next address of its DNS answer, with a
// new transaction and branch (RFC 3263 §4.3, RSV-010; rfc review R3). It
// reports whether there was one. The failed address is put last for a
// while when the locator can do that.
func (p *Proxy) nextTarget(b *branch) bool {
	if b.trying || b.done || b.cancelled || len(b.alts) < 2 {
		return false
	}
	if m, ok := p.cfg.Locator.(interface{ MarkFailed(resolve.Target) }); ok {
		m.MarkFailed(b.alts[0])
	}
	if b.sent {
		delete(p.brs, b.ref.Branch) // the old transaction ends on its own
		b.sent, b.live = false, false
	}
	b.alts = b.alts[1:]
	p.cfg.Stats.NextServer.Add(1)
	p.sendBranch(b)
	return true
}

// recordRoutes: initial requests that can make a dialog (or carry one).
func recordRoutes(req *syntax.Message) bool {
	if req.Method == "REGISTER" || req.Method == "CANCEL" {
		return false
	}
	to, _ := req.To()
	return to.Tag() == ""
}

// rrValue is our Record-Route entry for an interface. The TLS one is a sips
// URI: transport=tls is deprecated (RFC 5630 §3.2.2, TLS-019), and a sips
// entry keeps the dialog's later requests on TLS through us (TLS-018).
func rrValue(f Iface) string {
	if f.Proto == transport.ProtoTLS {
		return "<sips:" + f.SentBy + ";lr>"
	}
	u := "<sip:" + f.SentBy + ";lr"
	if f.Proto != transport.ProtoUDP {
		u += ";transport=" + lower(f.Proto.String())
	}
	return u + ">"
}

func lower(s string) string {
	b := []byte(s)
	for i, x := range b {
		if x >= 'A' && x <= 'Z' {
			b[i] = x + 32
		}
	}
	return string(b)
}

// inAddr is where the request came in: the transaction's socket when it
// knows it, else the protocol of the top Via.
func (c *rctx) inAddr() transport.Addr {
	if c.src.Proto != 0 || c.src.Local.IsValid() {
		return c.src
	}
	a := transport.Addr{Proto: transport.ProtoUDP}
	if vias, err := c.stx.Request().Via(); err == nil && len(vias) > 0 {
		a.Proto = protoOf(vias[0].Transport)
	}
	return a
}

// timerC is §16.8 (FRK-007): a branch that rang too long is cancelled; one
// that never answered counts as 408.
func (p *Proxy) timerC(b *branch) {
	b.timerC = nil
	if b.done {
		return
	}
	if b.trying {
		// a provisional response (100 counts: §16.8 says "a provisional
		// response") came: CANCEL it; its 487, or the transaction's cancel
		// guard, ends the branch (rfc review R1: with only a 100 the branch
		// used to get a made-up 408 and its transaction stayed in Proceeding)
		p.cancelBranch(b)
		return
	}
	// nothing came: behave as if a 408 came, and cancel the INVITE so a late
	// 1xx is answered with CANCEL instead of ringing on (the transaction sends
	// it on the first 1xx, or ends at Timer B)
	p.cancelBranch(b)
	p.branchFinal(b, &final{resp: p.local(b.c.stx.Request(), 408), made: true})
}

// OnResponse handles a branch's response (§16.7).
func (p *Proxy) OnResponse(tx transaction.ClientTx, resp *syntax.Message) {
	b := p.brs[tx.Key().Branch]
	if b == nil || tx.Key().Method == "CANCEL" {
		return // the response to our CANCEL
	}
	c := b.c
	if !p.upward(c, resp) { // PRX-008
		p.cfg.Stats.StrayDropped.Add(1)
		return
	}
	code := resp.StatusCode
	if code < 200 {
		b.trying = true
	}
	switch {
	case code == 100: // PRX-009
		p.cfg.Stats.Absorbed100.Add(1)
	case code < 200:
		b.prov = true
		if b.timerC != nil { // FRK-007: every 1xx but 100 restarts Timer C
			b.timerC.Stop()
			b.timerC = p.sched.AfterFunc(p.cfg.TimerC, func() { p.timerC(b) })
		}
		if !c.answered {
			p.up(c, resp)
		}
	case code < 300: // PRX-009, FRK-003: every 2xx goes up, retransmissions too (PRX-013)
		if !b.done {
			b.done = true
			stop(&b.timerC)
		}
		first := !c.got2xx
		c.got2xx, c.answered = true, true
		p.up(c, resp)
		tag := ""
		if to, err := resp.To(); err == nil {
			tag = to.Tag()
		}
		if first {
			c.firstTag = tag
		} else if p.cfg.ForkCleanup && c.invite && tag != c.firstTag && !c.cleaned[tag] {
			if c.cleaned == nil {
				c.cleaned = map[string]bool{}
			}
			c.cleaned[tag] = true
			p.endExtra(c, resp)
		}
		if first {
			for _, o := range c.brs {
				if o != b {
					p.cancelBranch(o)
				}
			}
			stop(&c.serial)
		}
	default:
		if b.done {
			return
		}
		if code == 503 && p.nextTarget(b) { // RFC 3263 §4.3: the next server
			return
		}
		if code >= 300 && code < 400 && p.cfg.Recurse3xx && p.recurse(c, resp) {
			b.done = true
			stop(&b.timerC)
			c.check()
			return
		}
		p.branchFinal(b, &final{resp: resp})
	}
}

// recurse adds the Contacts of a 3xx as a new serial group (FRK-006).
func (p *Proxy) recurse(c *rctx, resp *syntax.Message) bool {
	cs, err := resp.Contact()
	if err != nil || len(cs) == 0 {
		return false
	}
	var ts []Target
	for _, ct := range cs {
		if ct.Star || ct.URI.IsZero() {
			continue
		}
		q, _ := ct.Q()
		ts = append(ts, Target{URI: ct.URI, Q: q})
	}
	if len(ts) == 0 {
		return false
	}
	c.groups = append(c.groups, p.group(ts)...)
	return true
}

// up sends a response through the server transaction; a 2xx after the
// transaction has ended goes on statelessly by its Via (PRX-013).
func (p *Proxy) up(c *rctx, resp *syntax.Message) {
	c.callerParties(resp)
	if resp.StatusCode >= 200 {
		c.freeSlot() // the INVITE is answered: its trunk slot goes back now, not after Timer L (review F1)
	}
	if err := c.stx.Respond(resp); err != nil {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			p.sendUp(resp)
		}
		return
	}
	p.cfg.Stats.Responses.Add(1)
}

// branchFailed: a branch that could not go (no target, transport error).
func (p *Proxy) branchFailed(b *branch, code int) {
	p.branchFinal(b, &final{resp: p.local(b.c.stx.Request(), code), made: true})
}

// branchFinal records a non-2xx final response of a branch.
func (p *Proxy) branchFinal(b *branch, f *final) {
	if b.done {
		return
	}
	b.done = true
	stop(&b.timerC)
	c := b.c
	c.finals = append(c.finals, f)
	if f.resp.StatusCode >= 600 && !f.made { // FRK-004
		c.got6xx = true
		for _, o := range c.brs {
			p.cancelBranch(o)
		}
	}
	c.check()
}

// check moves on when every branch of the context has its final response.
func (c *rctx) check() {
	if c.answered {
		c.p.gc(c)
		return
	}
	for _, b := range c.brs {
		if !b.done {
			return
		}
	}
	stop(&c.serial)
	c.nextGroup()
}

// answer sends the best final response (§16.7 6, FRK-005).
func (c *rctx) answer() {
	if c.answered {
		c.p.gc(c)
		return
	}
	c.answered = true
	best := c.best()
	if best == nil {
		// no final response in the context (every branch recursed on a 3xx
		// and the branch cap left no room): §16.7 step 6 says 408 (rfc review R2)
		best = &final{resp: c.p.local(c.stx.Request(), 408), made: true}
		if !c.invite {
			best.made = false // not a timeout of ours: the client still waits
		}
	}
	switch {
	case best.made && best.resp.StatusCode == 408 && !c.invite:
		// PRX-012: no 408 of ours to a non-INVITE (the client has given up)
	default:
		r := best.resp
		if r.StatusCode == 503 { // PRX-010
			r = c.p.local(c.stx.Request(), 500)
		}
		if r.StatusCode == 401 || r.StatusCode == 407 {
			c.mergeAuth(r)
		}
		c.p.up(c, r)
	}
	c.p.gc(c)
}

func (c *rctx) best() *final {
	if c.cancelled && c.invite { // the caller cancelled: it waits for 487
		for _, f := range c.finals {
			if f.resp.StatusCode == 487 {
				return f
			}
		}
		return &final{resp: c.p.local(c.stx.Request(), 487), made: true}
	}
	var best *final
	for _, f := range c.finals {
		cl := f.resp.StatusCode / 100
		switch {
		case cl == 6:
			return f
		case best == nil:
			best = f
		case cl < best.resp.StatusCode/100: // lowest class; first in the class, a real one before ours
			best = f
		case cl == best.resp.StatusCode/100 && best.made && !f.made:
			best = f
		case cl == 4 && best.resp.StatusCode/100 == 4 && !f.made && preferred4xx(f.resp.StatusCode) && !preferred4xx(best.resp.StatusCode):
			best = f // §16.7 6: a 4xx the caller can act on (rfc review R7)
		}
	}
	return best
}

// preferred4xx: the 4xx responses a client can fix and retry (§16.7 6
// SHOULD): credentials, a supported body or extension, a longer number.
func preferred4xx(code int) bool {
	switch code {
	case 401, 407, 415, 420, 484:
		return true
	}
	return false
}

// mergeAuth puts every challenge of every 401 and 407 into r (§16.7 7).
func (c *rctx) mergeAuth(r *syntax.Message) {
	for _, f := range c.finals {
		if f.resp == r || (f.resp.StatusCode != 401 && f.resp.StatusCode != 407) {
			continue
		}
		for _, h := range []string{"WWW-Authenticate", "Proxy-Authenticate"} {
			for _, v := range f.resp.Headers.Lines(h) {
				r.Headers.Add(h, v)
			}
		}
	}
}

// cancelAll is a CANCEL from upstream: no new branches, cancel the running ones.
func (p *Proxy) cancelAll(c *rctx) {
	c.cancelled = true
	stop(&c.serial)
	for _, b := range c.brs {
		p.cancelBranch(b)
	}
	c.check()
}

// cancelBranch sends CANCEL on a pending INVITE branch (§16.10, FRK-003).
func (p *Proxy) cancelBranch(b *branch) {
	if b.done || b.cancelled {
		return
	}
	b.cancelled = true
	if !b.c.invite || !b.sent {
		return // resolving: located sees it; a non-INVITE finishes by itself
	}
	p.cfg.Stats.Cancels.Add(1)
	_ = p.snd.Cancel(b.ref, p, func(error) {}) // too late or gone: its final response decides
}

// OnTimeout: Timer B or F of a branch, or no answer to our CANCEL (FRK-008).
func (p *Proxy) OnTimeout(tx transaction.Tx) {
	b := p.brs[tx.Key().Branch]
	if b == nil || tx.Key().Method == "CANCEL" {
		return
	}
	if p.nextTarget(b) {
		return
	}
	p.branchFinal(b, &final{resp: p.local(b.c.stx.Request(), 408), made: true})
}

// OnTransportError counts as 503 for that branch (PRX-011).
func (p *Proxy) OnTransportError(tx transaction.Tx, err error) {
	b := p.brs[tx.Key().Branch]
	if b == nil || tx.Key().Method == "CANCEL" {
		return
	}
	if p.nextTarget(b) {
		return
	}
	p.branchFailed(b, 503)
}

// OnTerminated forgets ended transactions; a context goes when its server
// transaction and all its branches have ended.
func (p *Proxy) OnTerminated(tx transaction.Tx) {
	k := tx.Key()
	if b := p.brs[k.Branch]; b != nil && k.Method != "CANCEL" && k.Method == b.c.req.Method {
		delete(p.brs, k.Branch)
		b.live = false
		if !b.done { // ended without a final (should not happen): count it as 408
			p.branchFinal(b, &final{resp: p.local(b.c.stx.Request(), 408), made: true})
		}
		p.gc(b.c)
		return
	}
	if c := p.ctxs[k]; c != nil {
		c.stxDone = true
		if !c.answered {
			c.cancelled = true
			for _, b := range c.brs {
				p.cancelBranch(b)
			}
		}
		p.gc(c)
	}
}

func (p *Proxy) gc(c *rctx) {
	if !c.answered && !c.stxDone {
		return
	}
	for _, b := range c.brs {
		if b.live {
			return
		}
	}
	if !c.stxDone && c.got2xx && c.invite {
		return // the server transaction still passes 2xx retransmissions (Timer L)
	}
	if p.ctxs[c.stx.Key()] == c {
		delete(p.ctxs, c.stx.Key())
		p.cfg.Stats.Contexts.Add(-1)
		c.freeSlot()
	}
}

// callerParties puts back the From and To the caller sent on a response
// going up, when inbound number rules changed them on the way down: the
// caller matches its transaction and dialog on what it sent (RFC 3261
// §8.2.6.2; function review F2).
func (c *rctx) callerParties(resp *syntax.Message) {
	if c.aFrom != "" {
		resp.Headers.Set("From", c.aFrom)
	}
	if c.aTo != "" {
		v := c.aTo
		if to, err := resp.To(); err == nil && to.Tag() != "" {
			v += ";tag=" + to.Tag()
		}
		resp.Headers.Set("To", v)
	}
}

// freeSlot gives back the admitted INVITE's trunk slot, once.
func (c *rctx) freeSlot() {
	if c.release != nil {
		c.release()
		c.release = nil
	}
}

func stop(t *shard.Timer) {
	if *t != nil {
		(*t).Stop()
		*t = nil
	}
}
