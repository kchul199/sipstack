package transaction

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"sipstack/internal/clock"
	"sipstack/internal/shard"
	"sipstack/obs"
	"sipstack/syntax"
	"sipstack/transport"
)

// StackConfig configures a Stack.
type StackConfig struct {
	Shards   int // default 1
	QueueLen int // events per shard queue
	Tick     time.Duration
	Timers   Config
	SentBy   string // host[:port] put into the Via of requests we send
	// TLSSentBy is the Via sent-by of requests that go on TLS (our TLS
	// listening address; TLS-006). Empty: SentBy.
	TLSSentBy string
	Proto     transport.Proto // default UDP
	NoRport   bool            // leave ";rport" out of our Via (TPT-023); default is to ask for it
	Fault     FaultConfig
	// SourceLimit limits messages per source address (request amplification).
	SourceLimit SourceLimit
	// QueueHigh is the queue length from which a shard refuses new
	// out-of-dialog requests with 503 and Retry-After; requests of calls in
	// progress, responses and ACKs still go in. Default: three quarters of
	// QueueLen (decision: M2 OVL watermarks).
	QueueHigh int
	// QueueLow is the queue length under which a refusing shard takes new
	// requests again (OVL-003). Default: two thirds of QueueHigh.
	QueueLow int
	// QueueLight is the queue length from which a shard refuses new
	// out-of-dialog requests of the LightMethods (OVL-002). Default: half of
	// QueueHigh.
	QueueLight int
	// Log receives stack and transaction events (module "transaction" or
	// "stack"). Nil means no output. Message content never goes into it, except
	// through Dump.
	Log *slog.Logger
	// Dump writes masked message dumps (and raw ones if enabled) at Debug level.
	Dump *obs.Dumper
	// NewTU, when set, builds the TU of each shard and replaces the tuFor
	// argument of NewStack. It gets the shard's timer scheduler so that a TU
	// (the UAS core) can run timers on its own shard goroutine without locks.
	NewTU func(shardID int, sched shard.Scheduler) TU
	// Resolver finds the address of a response when the Via names a host and
	// the request's connection is gone (RFC 3263 §5, TCP-016). Nil: such
	// responses are not sent. Requests are not resolved by it.
	Resolver *transport.DestResolver
}

// Stack ties a transport to N shards, each with its own event loop, timer
// wheel and transaction Manager (design chapters 5, 6 and 11). It is the
// transport.Handler.
type Stack struct {
	cfg   StackConfig
	tp    transport.Transport
	clk   clock.Clock
	loops []*shard.Loop
	mgrs  []*Manager

	Unrouted     atomic.Uint64 // messages dropped because their shard queue was full (TPT-013)
	Unidentified atomic.Uint64 // responses without a readable shard id in the branch, dropped (SHD-003, TPT-012)
	RateLimited  atomic.Uint64 // messages dropped by the per-source rate limit
	Blocked      atomic.Uint64 // messages dropped because their source is blocked after repeated panics (FLT-003)
	Panics       atomic.Uint64 // events that panicked and were isolated (FLT-002)
	Refused      atomic.Uint64 // client transactions the shard could not create (limit, bad Via)

	faults   *faults
	limit    *limiter
	draining atomic.Bool
	log      *slog.Logger
}

// QueueLens is the number of queued events per shard (SHD-010).
func (s *Stack) QueueLens() []int {
	out := make([]int, len(s.loops))
	for i, l := range s.loops {
		out[i] = l.QueueLen()
	}
	return out
}

// Absorbed is the number of request retransmissions not answered because the
// previous answer went out less than Config.RetransGap ago.
func (s *Stack) Absorbed() uint64 {
	var n uint64
	for _, m := range s.mgrs {
		n += m.Absorbed.Load()
	}
	return n
}

// Limited is the number of transactions refused for the transaction limit,
// over all shards (LIM-007).
func (s *Stack) Limited() uint64 {
	var n uint64
	for _, m := range s.mgrs {
		n += m.Limited.Load()
	}
	return n
}

// NewStack builds the shards. tuFor returns the TU of each shard.
func NewStack(cfg StackConfig, tp transport.Transport, clk clock.Clock, tuFor func(shardID int) TU) *Stack {
	if cfg.Shards <= 0 {
		cfg.Shards = 1
	}
	if cfg.Proto == 0 {
		cfg.Proto = transport.ProtoUDP
	}
	if cfg.QueueLen <= 0 {
		cfg.QueueLen = 4096
	}
	if cfg.QueueHigh <= 0 {
		cfg.QueueHigh = cfg.QueueLen * 3 / 4
	}
	if cfg.QueueLow <= 0 || cfg.QueueLow >= cfg.QueueHigh {
		cfg.QueueLow = cfg.QueueHigh * 2 / 3
	}
	if cfg.QueueLight <= 0 || cfg.QueueLight > cfg.QueueHigh {
		cfg.QueueLight = max(cfg.QueueHigh/2, 1)
	}
	if cfg.Log == nil {
		cfg.Log = obs.Discard()
	}
	if cfg.Fault.Log == nil {
		lg := obs.For(cfg.Log, "fault", "-", "-", -1)
		cfg.Fault.Log = func(line string) { lg.Error(line) }
	}
	s := &Stack{cfg: cfg, tp: tp, clk: clk, faults: newFaults(cfg.Fault, clk), limit: newLimiter(cfg.SourceLimit, clk)}
	s.log = obs.For(cfg.Log, "stack", "-", "-", -1)
	for i := 0; i < cfg.Shards; i++ {
		l := shard.NewLoop(i, clk, cfg.Tick, cfg.QueueLen)
		l.OnPanic = func(int, any) { s.Panics.Add(1); s.faults.timerPanic() }
		s.loops = append(s.loops, l)
		var tu TU
		if cfg.NewTU != nil {
			tu = cfg.NewTU(i, l.Wheel())
		} else {
			tu = tuFor(i)
		}
		m := NewManager(cfg.Timers, i, tp, l.Wheel(), clk, tu)
		m.SetObs(cfg.Log, cfg.Dump)
		m.res, m.post = cfg.Resolver, l.Post
		m.gate = &shedGate{high: cfg.QueueHigh, low: cfg.QueueLow, light: cfg.QueueLight}
		m.overloaded = func(method string) bool {
			// the gate sees every new request, draining or not, so its state follows the queue
			return m.gate.refuse(method, l.QueueLen()) || s.draining.Load()
		}
		s.mgrs = append(s.mgrs, m)
	}
	return s
}

// Start starts the shard loops and then the transport.
func (s *Stack) Start(ctx context.Context) error {
	for _, l := range s.loops {
		l.Start()
	}
	if err := s.tp.Start(ctx, s); err != nil {
		for _, l := range s.loops { // do not leave the shard goroutines behind (design review R-11)
			l.Stop()
		}
		s.log.Error("stack start failed", "err", err.Error())
		return err
	}
	s.log.Info("stack started", "shards", len(s.loops), "queue_len", s.cfg.QueueLen, "queue_high", s.cfg.QueueHigh,
		"max_transactions", s.mgrs[0].cfg.MaxTransactions)
	return nil
}

// Stop stops the transport first, then the shards.
func (s *Stack) Stop(ctx context.Context) error {
	s.log.Info("stack stopping", "unrouted", s.Unrouted.Load(), "panics", s.Panics.Load())
	err := s.tp.Stop(ctx)
	for _, l := range s.loops {
		l.Stop()
	}
	return err
}

// SetSentBy sets the host[:port] used in our Via. Call it before Send; useful
// when the transport picks its port at Start.
func (s *Stack) SetSentBy(sb string) { s.cfg.SentBy = sb }

// SetTLSSentBy sets the Via sent-by of requests on TLS (TLS-006).
func (s *Stack) SetTLSSentBy(sb string) { s.cfg.TLSSentBy = sb }

// Loops exposes the shard loops (tests, metrics).
func (s *Stack) Loops() []*shard.Loop { return s.loops }

// OnMessage dispatches an inbound message to its shard. Requests go by
// hash(Call-ID); responses go by the shard id in the top Via branch, which is
// O(1), with the Call-ID hash as fallback (design chapter 5).
func (s *Stack) OnMessage(in transport.Inbound) { s.TryMessage(in) }

// TryMessage is OnMessage for stream transports (TCP-011): it returns false,
// and has done nothing, when the shard queue is full, so the transport can stop
// reading that connection and try again later instead of losing the message.
func (s *Stack) TryMessage(in transport.Inbound) bool {
	n := len(s.loops)
	idx := -1
	if !in.Msg.IsRequest {
		if vias, err := in.Msg.Via(); err == nil && len(vias) > 0 {
			if id, ok := shard.ShardOf(vias[0].Branch()); ok && id < n {
				idx = id
			}
		}
	}
	if idx < 0 {
		if !in.Msg.IsRequest {
			s.Unidentified.Add(1)
			return true
		}
		callID, _ := in.Msg.CallID()
		idx = shard.Index(callID, n)
	}
	if s.faults.blocked(in.Src.Remote.Addr()) {
		s.Blocked.Add(1)
		return true
	}
	if !s.limit.allow(in.Src.Remote.Addr()) {
		s.RateLimited.Add(1)
		return true
	}
	m := s.mgrs[idx]
	ok := s.loops[idx].Post(func() {
		defer func() {
			if v := recover(); v != nil {
				s.Panics.Add(1)
				m.Isolate(in.Msg)
				s.faults.panicked(in, v)
				s.loops[idx].Panics.Add(1)
			}
		}()
		m.HandleInbound(in)
		s.faults.ok(in.Src.Remote.Addr())
	})
	if !ok {
		if in.Src.Proto.Reliable() {
			return false // the transport holds the message and retries (TCP-011)
		}
		s.Unrouted.Add(1)
	}
	return true
}

// OnConnClosed fails the transactions that used the connection (TCP-009,
// TCP-019). The shard goroutines do it; the transport's goroutine only posts.
func (s *Stack) OnConnClosed(id transport.ConnID, err error) {
	var remote netip.AddrPort
	var ce *transport.ConnError
	if errors.As(err, &ce) {
		remote = ce.Remote
	}
	for i, m := range s.mgrs {
		m := m
		l := s.loops[i]
		fn := func() { m.ConnClosed(id, remote, err) }
		if !l.Post(fn) { // a close event must not be lost: retry off the transport goroutine
			go func() {
				for k := 0; k < 400 && !l.Post(fn); k++ {
					time.Sleep(5 * time.Millisecond)
				}
			}()
		}
	}
}

// Send starts a client transaction for req. The shard follows from the
// Call-ID; the stack puts its own Via (with a branch carrying that shard id)
// on top of the request.
// SendRef is Send that also says which transaction it started, so the caller
// can Cancel it. The Ref is valid at once, before the transaction exists.
func (s *Stack) SendRef(in *syntax.Message, dst netip.AddrPort, tu TU) (Ref, error) {
	return s.SendHop(in, Hop{Dst: transport.Addr{Remote: dst}}, tu)
}

// Hop says where SendHop sends a request and how our Via looks (proxy,
// PRX-002, PRX-007, PRX-016).
type Hop struct {
	Dst    transport.Addr // Proto 0: the stack's protocol
	SentBy string         // our Via sent-by for that transport ("": the stack's)
	Tag    string         // appended to the branch after a dot (a proxy's loop hash)
}

// SendHop is SendRef with the transport, Via sent-by and a branch tag chosen
// by the caller.
func (s *Stack) SendHop(in *syntax.Message, h Hop, tu TU) (Ref, error) {
	req := in.Clone() // the caller's message stays as it was, also when the queue is full
	callID, err := req.CallID()
	if err != nil {
		return Ref{}, err
	}
	idx := shard.Index(callID, len(s.loops))
	branch := shard.NewBranch(idx)
	if h.Tag != "" {
		branch += "." + h.Tag
	}
	proto := h.Dst.Proto
	if proto == 0 {
		proto = s.cfg.Proto
	}
	// a request near the path MTU goes on TCP when we have it (RFC 3261
	// §18.1.1, RSV-019); if the connection fails it goes again on UDP
	large := proto == transport.ProtoUDP && len(req.Bytes())+120 > LargeRequest && s.has(transport.ProtoTCP)
	if large {
		proto = transport.ProtoTCP
	}
	via := syntax.Via{Protocol: "SIP", Version: "2.0", Transport: proto.String(), Params: []syntax.Param{
		{Name: "branch", Value: branch, HasValue: true},
	}}
	if !s.cfg.NoRport {
		via.Params = append(via.Params, syntax.Param{Name: "rport"})
	}
	sentBy := s.sentByFor(proto)
	if h.SentBy != "" {
		sentBy = h.SentBy
	}
	host, port, err := splitSentBy(sentBy)
	if err != nil {
		return Ref{}, err
	}
	via.Host, via.Port = host, port
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		via.IPv6 = true
	}
	req.Headers.Prepend("Via", via.String())
	to := h.Dst
	to.Proto = proto
	m := s.mgrs[idx]
	if !s.loops[idx].Post(func() {
		if _, err := m.newClient(req, to, tu, large); err != nil {
			// The caller already holds a Ref: tell its TU, or the request is lost
			// without a trace (quality review P0-1).
			s.Refused.Add(1)
			t := tu
			if t == nil {
				t = m.tu
			}
			if t != nil {
				t.OnTransportError(refusedTx{key: Key{Branch: branch, Method: req.Method}, req: req}, err)
			}
		}
	}) {
		return Ref{}, errors.New("transaction: shard queue full")
	}
	return Ref{Branch: branch, Shard: idx}, nil
}

// LargeRequest is the size from which a request for UDP goes on TCP (RFC
// 3261 §18.1.1: within 200 bytes of a 1500-byte MTU, RSV-019).
const LargeRequest = 1300

// has reports whether the transport can send on p (a Mux with that protocol).
func (s *Stack) has(p transport.Proto) bool {
	h, ok := s.tp.(interface{ Has(transport.Proto) bool })
	return ok && h.Has(p)
}

// Send posts a client transaction to the shard of the Call-ID (see SendRef).
func (s *Stack) Send(in *syntax.Message, dst netip.AddrPort, tu TU) error {
	_, err := s.SendRef(in, dst, tu)
	return err
}

// Cancel cancels the INVITE started with SendRef (UAC-005, UAC-006). If no
// 1xx has come yet the CANCEL waits for one. The CANCEL's own response goes to
// tu (nil: the INVITE's TU). A final response already received gives ErrTooLate.
// The error of the shard is reported through tu.OnTransportError only for
// transport failures; ErrNoTransaction and ErrTooLate are reported to errFn if set.
func (s *Stack) Cancel(ref Ref, tu TU, errFn func(error)) error {
	if ref.Shard < 0 || ref.Shard >= len(s.loops) {
		return ErrNoTransaction
	}
	m := s.mgrs[ref.Shard]
	if !s.loops[ref.Shard].Post(func() {
		if err := m.Cancel(ref.Branch, tu); err != nil && errFn != nil {
			errFn(err)
		}
	}) {
		return errors.New("transaction: shard queue full")
	}
	return nil
}

// SendACK sends an ACK for a 2xx, outside any transaction (RFC 3261 §13.2.2.4,
// §17.1.1.3): it gets a new top Via with a fresh branch and goes straight to
// the transport. It may be called from any goroutine.
func (s *Stack) SendACK(in *syntax.Message, dst netip.AddrPort) error {
	return s.SendACKTo(in, transport.Addr{Remote: dst})
}

// sentByFor is our Via sent-by for a transport.
func (s *Stack) sentByFor(p transport.Proto) string {
	if p == transport.ProtoTLS && s.cfg.TLSSentBy != "" {
		return s.cfg.TLSSentBy
	}
	return s.cfg.SentBy
}

// SendACKTo is SendACK on a chosen transport (Proto 0: the stack's), for
// dialogs that run on TLS (TLS-006).
func (s *Stack) SendACKTo(in *syntax.Message, dst transport.Addr) error {
	if dst.Proto == 0 {
		dst.Proto = s.cfg.Proto
	}
	if in.Method != "ACK" {
		return ErrACK
	}
	callID, err := in.CallID()
	if err != nil {
		return err
	}
	req := in.Clone()
	branch := shard.NewBranch(shard.Index(callID, len(s.loops)))
	host, port, err := splitSentBy(s.sentByFor(dst.Proto))
	if err != nil {
		return err
	}
	via := syntax.Via{Protocol: "SIP", Version: "2.0", Transport: dst.Proto.String(), Host: host, Port: port,
		Params: []syntax.Param{{Name: "branch", Value: branch, HasValue: true}}}
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		via.IPv6 = true
	}
	req.Headers.Prepend("Via", via.String())
	return s.tp.Send(context.Background(), dst, req)
}

// SendStateless hands m to the transport as it is, outside any transaction
// (a proxy's ACK for a 2xx and stray responses, PRX-013). It may be called
// from any goroutine. Proto 0 is the stack's protocol.
func (s *Stack) SendStateless(m *syntax.Message, dst transport.Addr) error {
	if dst.Proto == 0 {
		dst.Proto = s.cfg.Proto
	}
	return s.tp.Send(context.Background(), dst, m)
}

// Post runs fn on the shard goroutine that owns callID. It does not block and
// reports an error when the shard queue is full.
func (s *Stack) Post(callID string, fn func()) error {
	if !s.loops[shard.Index(callID, len(s.loops))].Post(fn) {
		return errors.New("transaction: shard queue full")
	}
	return nil
}

// PostShard runs fn on shard i's goroutine, for work that belongs to the
// shard rather than to a call (sweeps, drain). It does not block.
func (s *Stack) PostShard(i int, fn func()) error {
	if i < 0 || i >= len(s.loops) {
		return errors.New("transaction: no such shard")
	}
	if !s.loops[i].Post(fn) {
		return errors.New("transaction: shard queue full")
	}
	return nil
}

func splitSentBy(sb string) (string, int, error) {
	if sb == "" {
		return "", 0, errors.New("transaction: StackConfig.SentBy is empty")
	}
	if ap, err := netip.ParseAddrPort(sb); err == nil {
		return ap.Addr().String(), int(ap.Port()), nil
	}
	if a, err := netip.ParseAddr(sb); err == nil {
		return a.String(), 0, nil
	}
	for i := len(sb) - 1; i >= 0; i-- {
		if sb[i] == ':' {
			p, err := strconv.Atoi(sb[i+1:])
			if err != nil {
				return "", 0, err
			}
			return sb[:i], p, nil
		}
	}
	return sb, 0, nil
}

// Strays is the number of messages no transaction matched, over all shards.
func (s *Stack) Strays() uint64 {
	var n uint64
	for _, m := range s.mgrs {
		n += m.Strays.Load()
	}
	return n
}

// Shed is the number of new requests refused for overload or draining.
func (s *Stack) Shed() uint64 {
	var n uint64
	for _, m := range s.mgrs {
		n += m.Shed.Load()
	}
	return n
}

// Draining reports whether Drain was called.
func (s *Stack) Draining() bool { return s.draining.Load() }

// Drain is the first half of a graceful shutdown (decision D-4). From the call
// on, new out-of-dialog requests are refused with 503 and Retry-After, while
// requests, responses and ACKs of existing transactions keep being handled.
// Drain waits until no transaction is busy (see Manager.Busy) or ctx ends and
// returns how many are still busy. The caller then calls Stop. A typical grace time is 32 s (64*T1),
// the longest an INVITE transaction lives without a response.
func (s *Stack) Drain(ctx context.Context) (remaining int, err error) {
	s.draining.Store(true)
	s.log.Info("draining: new requests are refused")
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		remaining = s.live()
		if remaining == 0 {
			s.log.Info("drained")
			return 0, nil
		}
		select {
		case <-ctx.Done():
			remaining = s.live()
			s.log.Warn("drain ended with busy transactions left", "remaining", remaining)
			return remaining, ctx.Err()
		case <-tick.C:
		}
	}
}

// live counts the busy transactions of all shards by asking each shard goroutine.
func (s *Stack) live() int {
	ch := make(chan int, len(s.loops))
	asked := 0
	for i, l := range s.loops {
		m := s.mgrs[i]
		if l.Post(func() { ch <- m.Busy() }) {
			asked++
		}
	}
	n := 0
	timeout := time.After(time.Second)
	for i := 0; i < asked; i++ {
		select {
		case v := <-ch:
			n += v
		case <-timeout:
			return n + 1 // a shard that does not answer is not idle
		}
	}
	return n
}

// Collect reports the stack's counters (design chapter 12). The signature
// matches obs.Collector so the stack needs no import of obs.
func (s *Stack) Collect(emit func(name, kind, help string, value float64, labels ...string)) {
	emit("sip_unrouted_total", "counter", "Messages dropped because a shard queue was full.", float64(s.Unrouted.Load()))
	emit("sip_unidentified_total", "counter", "Responses dropped: no shard id in the branch.", float64(s.Unidentified.Load()))
	emit("sip_rate_limited_total", "counter", "Messages dropped by the per-source rate limit.", float64(s.RateLimited.Load()))
	emit("sip_absorbed_retransmits_total", "counter", "Request retransmissions answered by silence because the last answer was just sent.", float64(s.Absorbed()))
	emit("sip_blocked_total", "counter", "Messages dropped from sources blocked after repeated panics.", float64(s.Blocked.Load()))
	emit("sip_client_refused_total", "counter", "Client transactions refused by the shard (limit); the TU got OnTransportError.", float64(s.Refused.Load()))
	emit("sip_panics_total", "counter", "Events or timers that panicked and were isolated.", float64(s.Panics.Load()))
	emit("sip_transactions_limited_total", "counter", "Requests refused at the transaction limit.", float64(s.Limited()))
	emit("sip_shed_total", "counter", "New requests refused for overload or draining.", float64(s.Shed()))
	var silent uint64
	for _, m := range s.mgrs {
		silent += m.ShedSilent.Load()
	}
	emit("sip_shed_unanswered_total", "counter", "Refused requests not answered: over the per-source 503 rate (OVL-006).", float64(silent))
	emit("sip_stray_total", "counter", "Messages no transaction matched.", float64(s.Strays()))
	emit("sip_draining", "gauge", "1 while the stack drains.", b2f(s.draining.Load()))
	for i, l := range s.loops {
		sh := strconv.Itoa(i)
		emit("sip_shard_queue_length", "gauge", "Events waiting in a shard queue.", float64(l.QueueLen()), "shard", sh)
		emit("sip_shard_queue_dropped_total", "counter", "Events dropped by a full shard queue.", float64(l.Dropped.Load()), "shard", sh)
		emit("sip_shard_ticks_total", "counter", "Timer wheel ticks.", float64(l.Ticks.Load()), "shard", sh)
	}
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// refusedTx stands for a client transaction that was never created, so the TU
// can find its request in OnTransportError.
type refusedTx struct {
	key Key
	req *syntax.Message
}

func (r refusedTx) Key() Key                 { return r.key }
func (r refusedTx) State() State             { return Terminated }
func (r refusedTx) Request() *syntax.Message { return r.req }
