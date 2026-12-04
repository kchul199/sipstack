package transaction

import (
	"context"
	"errors"
	"log/slog"
	"math/rand"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"sipstack/internal/clock"
	"sipstack/internal/shard"
	"sipstack/obs"
	"sipstack/syntax"
	"sipstack/transport"
)

// Manager owns the transactions of one shard. It is not safe for concurrent
// use: call it only from the shard goroutine (MAT-13).
type Manager struct {
	cfg   Config
	shard int
	tp    transport.Transport
	sched shard.Scheduler
	clk   clock.Clock
	tu    TU                          // default TU: server requests and strays
	res   *transport.DestResolver     // names a response goes to (TCP-016); nil: none
	post  func(func()) bool           // runs a function on this shard's goroutine
	alts  map[netip.AddrPort][]altRec // answers sent to a Via address on a new connection (TCP-016)

	clients map[Key]clientTx
	servers map[Key]serverTx

	// Limited counts requests refused or transactions not created because
	// MaxTransactions was reached (LIM-004, LIM-007). Read it from other
	// goroutines with atomic loads only.
	Limited atomic.Uint64
	// Fallbacks counts large requests sent again on UDP after their TCP
	// connection failed (RSV-019).
	Fallbacks atomic.Uint64

	// Strays counts messages no transaction matched, answers and ACKs for 2xx
	// alike. Each also goes to TU.OnStray (decision D-3: MAT-06 wins, SHD-004
	// counts as well).
	Absorbed atomic.Uint64
	Strays   atomic.Uint64

	// Shed counts new out-of-dialog requests refused because the shard is
	// overloaded or the stack is draining.
	Shed atomic.Uint64
	// ShedSilent counts refusals left unanswered over the per-source 503 rate (OVL-006).
	ShedSilent atomic.Uint64
	// overloaded is set by the Stack: true while new work of that method
	// must be refused. gate is its state (read only by the shard).
	overloaded func(method string) bool
	gate       *shedGate
	refusals   refuseLimit

	log  *slog.Logger // never nil; module "transaction" is added per line
	dump *obs.Dumper  // nil: no dumps
}

// SetObs connects logging and message dumps (design chapter 12). A nil logger
// means no output; a nil dumper means no dumps. Dumps are written only while the
// logger is enabled for Debug.
func (m *Manager) SetObs(log *slog.Logger, d *obs.Dumper) {
	if log == nil {
		log = obs.Discard()
	}
	m.log, m.dump = log, d
}

// lg returns a logger carrying the four required fields for one message.
func (m *Manager) lg(callID, branch string) *slog.Logger {
	return obs.For(m.log, "transaction", callID, branch, m.shard)
}

func (m *Manager) logOn(l slog.Level) bool { return m.log.Enabled(context.Background(), l) }

// dumpMsg writes the masked dump of msg when Debug logging is on.
func (m *Manager) dumpMsg(dir string, msg *syntax.Message) {
	if m.dump == nil || !m.logOn(slog.LevelDebug) {
		return
	}
	callID, _ := msg.CallID()
	m.dump.Dump(m.lg(callID, topBranch(msg)), dir, msg)
}

func topBranch(msg *syntax.Message) string {
	if vs, err := msg.Via(); err == nil && len(vs) > 0 {
		return vs[0].Branch()
	}
	return "-"
}

// inDialog reports whether a request belongs to an established call or ends a
// pending one: it has a To tag, or it is a CANCEL. Such requests may use the
// reserve above MaxTransactions (decision D-1).
func inDialog(req *syntax.Message) bool {
	if req.Method == "CANCEL" {
		return true
	}
	na, err := req.To()
	return err == nil && na.Tag() != ""
}

// full reports whether a new transaction for req must be refused.
func (m *Manager) full(req *syntax.Message) bool {
	limit := m.cfg.MaxTransactions
	if inDialog(req) {
		limit += m.cfg.InDialogReserve
	}
	return m.Len() >= limit
}

func (m *Manager) stray(in transport.Inbound) {
	m.Strays.Add(1)
	if in.Msg != nil && m.logOn(slog.LevelDebug) {
		m.lg(callIDOf(in.Msg), topBranch(in.Msg)).Debug("message matched no transaction", "request", in.Msg.IsRequest)
	}
	m.tu.OnStray(in)
}

// Isolate silently discards the transactions a message maps to, without any
// callback. The Stack calls it after an event panicked, so the state the panic
// left half-changed is not trusted and the next message with the same key
// starts a new transaction (FLT-002).
func (m *Manager) Isolate(msg *syntax.Message) {
	vias, err := msg.Via()
	if err != nil || len(vias) == 0 {
		return
	}
	top := vias[0]
	if msg.IsRequest {
		k := serverKey(msg, top)
		keys := []Key{k}
		if msg.Method == "ACK" || msg.Method == "INVITE" {
			keys = append(keys, Key{Branch: k.Branch, SentBy: k.SentBy, Method: "INVITE"})
		}
		for _, k := range keys {
			if tx := m.servers[k]; tx != nil {
				delete(m.servers, k)
				tx.silence() // stops its timers; the key is free for a new transaction
			}
		}
		return
	}
	if cs, err := msg.CSeq(); err == nil {
		k := Key{Branch: top.Branch(), Method: cs.Method}
		if tx := m.clients[k]; tx != nil {
			delete(m.clients, k)
			tx.silence()
		}
	}
}

type clientTx interface {
	ClientTx
	Peer() transport.Addr
	onResponse(resp *syntax.Message)
	abort(err error)
	silence()
}

type serverTx interface {
	ServerTx
	onRequest(in transport.Inbound)
	abort(err error)
	silence()
}

// NewManager creates the manager of one shard.
func NewManager(cfg Config, shardID int, tp transport.Transport, sched shard.Scheduler, clk clock.Clock, tu TU) *Manager {
	return &Manager{
		cfg: cfg.withDefaults(), shard: shardID, tp: tp, sched: sched, clk: clk, tu: tu,
		clients: map[Key]clientTx{}, servers: map[Key]serverTx{}, log: obs.Discard(),
	}
}

// Busy is the number of transactions that still have work to do for their
// peer or their TU: no final response yet, or an INVITE final response not yet
// acknowledged. Transactions that only wait out a timer to absorb
// retransmissions (Timer D, I, J, K, L, M) are not busy, so Drain does not
// wait the 32 seconds those timers run.
func (m *Manager) Busy() int {
	n := 0
	for _, tx := range m.clients {
		switch tx.State() {
		case Calling, Trying, Proceeding:
			n++
		}
	}
	for _, tx := range m.servers {
		switch st := tx.State(); {
		case st == Trying || st == Proceeding:
			n++
		case st == Completed:
			if _, isIST := tx.(*ist); isIST {
				n++
			}
		}
	}
	return n
}

// Len is the number of live transactions (MAT-12).
func (m *Manager) Len() int { return len(m.clients) + len(m.servers) }

func sentBy(v syntax.Via) string {
	s := strings.ToLower(v.Host)
	if v.Port != 0 {
		s += ":" + strconv.Itoa(v.Port)
	}
	return s
}

// serverKey builds the server transaction key of a request (RFC 3261 §17.2.3).
// Requests whose branch lacks the magic cookie are not matched the RFC 2543
// way; they get a key that also holds Call-ID and CSeq so unrelated requests
// never collide (MAT-11 default policy: accept, match by that key).
func serverKey(req *syntax.Message, top syntax.Via) Key {
	method := req.Method
	if method == "ACK" {
		method = "INVITE"
	}
	branch := top.Branch()
	if !strings.HasPrefix(branch, shard.MagicCookie) || branch == shard.MagicCookie {
		callID, _ := req.CallID()
		cs, _ := req.CSeq()
		branch = "legacy:" + branch + "|" + callID + "|" + strconv.FormatUint(uint64(cs.Num), 10)
	}
	return Key{Branch: branch, SentBy: sentBy(top), Method: method}
}

// NewClient starts a client transaction for req, sent to dst. The request
// must already carry its own top Via with a branch.
func (m *Manager) NewClient(req *syntax.Message, dst transport.Addr, tu TU) (ClientTx, error) {
	return m.newClient(req, dst, tu, false)
}

func (m *Manager) newClient(req *syntax.Message, dst transport.Addr, tu TU, fallback bool) (ClientTx, error) {
	vias, err := req.Via()
	if err != nil || len(vias) == 0 || vias[0].Branch() == "" {
		return nil, ErrNoVia
	}
	if tu == nil {
		tu = m.tu
	}
	if req.Method == "ACK" {
		return nil, ErrACK
	}
	if m.full(req) {
		if n := m.Limited.Add(1); obs.Every(n) {
			m.lg(callIDOf(req), topBranch(req)).Warn("client transaction refused at the limit", "method", string(req.Method), "live", m.Len(), "count", n)
		}
		return nil, ErrLimit
	}
	key := Key{Branch: vias[0].Branch(), Method: req.Method}
	if _, dup := m.clients[key]; dup {
		return nil, ErrBadState
	}
	reliable := dst.Proto.Reliable()
	if req.Method == "INVITE" {
		t := &ict{base: base{m: m, callID: callIDOf(req), key: key, dst: dst, reliable: reliable, fallback: fallback}, req: req, tu: tu}
		m.clients[key] = t
		t.start()
		return t, nil
	}
	t := &nict{base: base{m: m, callID: callIDOf(req), key: key, dst: dst, reliable: reliable, fallback: fallback}, req: req, tu: tu}
	m.clients[key] = t
	t.start()
	return t, nil
}

// Cancel cancels the INVITE client transaction with this branch (UAC-005,
// UAC-006). tu receives the CANCEL's own response; nil means the INVITE's TU.
func (m *Manager) Cancel(branch string, tu TU) error {
	t, ok := m.clients[Key{Branch: branch, Method: "INVITE"}].(*ict)
	if !ok || t == nil {
		return ErrNoTransaction
	}
	return t.cancel(tu)
}

// HandleInbound routes a received message to its transaction (MAT-01..08).
func (m *Manager) HandleInbound(in transport.Inbound) {
	msg := in.Msg
	m.dumpMsg("rx", msg)
	vias, err := msg.Via()
	if err != nil || len(vias) == 0 {
		m.stray(in)
		return
	}
	top := vias[0]
	if !msg.IsRequest {
		cs, err := msg.CSeq()
		if err != nil {
			m.stray(in)
			return
		}
		if tx := m.clients[Key{Branch: top.Branch(), Method: cs.Method}]; tx != nil {
			tx.onResponse(msg)
			return
		}
		m.stray(in)
		return
	}
	key := serverKey(msg, top)
	if tx := m.servers[key]; tx != nil {
		tx.onRequest(in)
		return
	}
	if msg.Method == "ACK" { // no INVITE transaction: ACK for a 2xx (MAT-05)
		m.stray(in)
		return
	}
	if m.overloaded != nil && !inDialog(msg) && m.overloaded(string(msg.Method)) {
		if n := m.Shed.Add(1); obs.Every(n) {
			m.lg(callIDOf(msg), topBranch(msg)).Warn("new request refused: overloaded or draining", "method", string(msg.Method), "count", n)
		}
		// decided here, after the key lookup, so a retransmission of a request in progress is never refused
		m.refuse(in)
		return
	}
	if m.full(msg) {
		if n := m.Limited.Add(1); obs.Every(n) {
			m.lg(callIDOf(msg), topBranch(msg)).Warn("request refused at the transaction limit", "method", string(msg.Method), "live", m.Len(), "count", n)
		}
		m.refuse(in)
		return
	}
	reliable := in.Src.Proto.Reliable()
	dst := in.Src
	if !reliable { // RFC 3261 §18.2.2, RFC 3581: answer where the top Via says (TPT-026)
		if ap, err := transport.ResponseDest(top); err == nil {
			dst.Remote = ap
		}
	}
	b := base{m: m, callID: callIDOf(msg), key: key, dst: dst, reliable: reliable, top: top, server: true}
	if msg.Method == "INVITE" {
		t := &ist{base: b, req: msg}
		m.servers[key] = t
		t.start()
		return
	}
	t := &nist{base: b, req: msg}
	m.servers[key] = t
	t.begin()
	if msg.Method == "CANCEL" {
		if ch, ok := m.tu.(CancelHandler); ok {
			var target ServerTx
			if it := m.servers[Key{Branch: key.Branch, SentBy: key.SentBy, Method: "INVITE"}]; it != nil {
				target = it
			}
			ch.OnCancel(t, target)
			return
		}
	}
	m.tu.OnRequest(t, msg)
}

// base holds what every transaction has.
type base struct {
	m        *Manager
	callID   string
	key      Key
	dst      transport.Addr
	reliable bool
	server   bool       // a server transaction: its responses may take another route when the connection is gone
	top      syntax.Via // the request's top Via (server transactions)
	state    State
	done     bool
	quiet    bool      // set by silence: no TU callbacks
	sentAt   time.Time // when the last message went out
	resolved bool      // the Via name was looked up once for this transaction (TCP-016)
	fallback bool      // sent on TCP only because it is large: UDP if the connection fails (RSV-019)
}

// toUDP moves a large request whose TCP connection failed to UDP (RFC 3261
// §18.1.1, RSV-019): the top Via says UDP, the peer is the same address.
func (b *base) toUDP(req *syntax.Message) bool {
	if !b.fallback {
		return false
	}
	b.fallback = false
	vias, err := req.Via()
	if err != nil || len(vias) == 0 {
		return false
	}
	v := vias[0]
	v.Transport = "UDP"
	req.ReplaceTopVia(v)
	b.dst.Proto, b.dst.Conn, b.reliable = transport.ProtoUDP, 0, false
	b.m.Fallbacks.Add(1)
	return true
}

// Peer is the remote address responses go to (the source of the request).
func (b *base) Peer() transport.Addr { return b.dst }

func (b *base) Key() Key     { return b.key }
func (b *base) State() State { return b.state }

// resendLast answers a retransmitted request with the last response, unless
// that response went out less than RetransGap ago.
func (b *base) resendLast(last *syntax.Message) error {
	if last == nil {
		return nil
	}
	gap := b.m.cfg.RetransGap
	now := b.m.clk.Now()
	if gap > 0 && !b.sentAt.IsZero() && now.Sub(b.sentAt) < gap {
		b.m.Absorbed.Add(1)
		return nil
	}
	return b.send(last)
}

func (b *base) send(msg *syntax.Message) error {
	b.m.dumpMsg("tx", msg)
	b.sentAt = b.m.clk.Now()
	err := b.m.tp.Send(context.Background(), b.dst, msg)
	if err != nil && b.server && b.reliable && errors.Is(err, transport.ErrConnClosed) {
		// the request's connection is gone: answer where its Via says, on a new
		// connection (RFC 3261 §18.2.2: maddr, received, sent-by; TCP-015, TCP-017)
		ap, derr := transport.StreamDest(b.top)
		switch {
		case derr == nil:
			alt := b.dst
			alt.Conn, alt.Remote = 0, ap
			if err = b.m.tp.Send(context.Background(), alt, msg); err == nil {
				b.dst = alt              // later answers and retransmissions follow
				b.m.watchAlt(ap, b, msg) // if this connection fails, the name is tried (TCP-016)
			}
		case errors.Is(derr, transport.ErrNeedResolve):
			if b.resolveSend(msg) { // RFC 3263 §5: the answer goes when the lookup is done
				err = nil
			}
		}
	}
	return err
}

// canResolve tells if the top Via names a host that can be looked up.
func (b *base) canResolve() bool {
	if b.m.res == nil || b.m.post == nil || b.resolved {
		return false
	}
	h := strings.TrimSuffix(strings.TrimPrefix(b.top.Host, "["), "]")
	_, err := netip.ParseAddr(h)
	return err != nil && h != ""
}

// resolveSend looks the Via host up on a worker and sends msg to the first
// address that takes it (RFC 3263 §5, TCP-016). It reports whether the lookup
// was started; it happens once per transaction.
func (b *base) resolveSend(msg *syntax.Message) bool {
	if !b.canResolve() {
		return false
	}
	b.resolved = true
	m := b.m
	if !m.res.Go(b.top, func(addrs []netip.AddrPort, err error) {
		if !m.post(func() { b.sendTo(msg, addrs, err) }) {
			m.lg(b.callID, b.key.Branch).Warn("response lookup result dropped: shard queue full")
		}
	}) {
		m.lg(b.callID, b.key.Branch).Warn("response lookup refused: resolver busy")
		return false
	}
	return true
}

// sendTo runs on the shard when the lookup is done.
func (b *base) sendTo(msg *syntax.Message, addrs []netip.AddrPort, err error) {
	if err != nil { // the transaction may be over by now (Timer J is 0 on TCP); the answer still goes
		b.m.lg(b.callID, b.key.Branch).Warn("response destination lookup failed", "err", err.Error())
		return
	}
	for _, ap := range addrs {
		alt := b.dst
		alt.Conn, alt.Remote = 0, ap
		if b.m.tp.Send(context.Background(), alt, msg) == nil {
			b.dst = alt
			return
		}
	}
	b.m.lg(b.callID, b.key.Branch).Warn("no address of the Via host took the response")
}

// altRec remembers an answer that went to the Via address on a new connection.
type altRec struct {
	b   *base
	msg *syntax.Message
	at  time.Time
}

const maxAlts = 256

// watchAlt notes that msg went to ap on a new connection. If that connection
// fails (ConnClosed with ap), the Via host is looked up (RFC 3263, TCP-016).
// Only answers to a Via with a host name are noted; the table is small and its
// entries expire, because a transaction on TCP may be over long before.
func (m *Manager) watchAlt(ap netip.AddrPort, b *base, msg *syntax.Message) {
	if !b.canResolve() {
		return
	}
	now := m.clk.Now()
	if m.alts == nil {
		m.alts = map[netip.AddrPort][]altRec{}
	}
	n := 0
	for k, l := range m.alts {
		keep := l[:0]
		for _, r := range l {
			if now.Sub(r.at) < 32*time.Second {
				keep = append(keep, r)
			}
		}
		if len(keep) == 0 {
			delete(m.alts, k)
		} else {
			m.alts[k] = keep
			n += len(keep)
		}
	}
	if n >= maxAlts {
		return
	}
	m.alts[ap] = append(m.alts[ap], altRec{b, msg, now})
}

// altFailed runs the lookup for the answers that went to remote.
func (m *Manager) altFailed(remote netip.AddrPort) {
	recs := m.alts[remote]
	if len(recs) == 0 {
		return
	}
	delete(m.alts, remote)
	for _, r := range recs {
		if m.clk.Now().Sub(r.at) < 32*time.Second {
			r.b.resolveSend(r.msg)
		}
	}
}

func (b *base) set(s State) {
	if b.m.logOn(slog.LevelDebug) && b.state != s {
		from := "new"
		if b.state != 0 {
			from = b.state.String()
		}
		b.m.lg(b.callID, b.key.Branch).Debug("transaction state", "method", string(b.key.Method), "from", from, "to", s.String())
	}
	b.state = s
}

// logTimeout and logErr record why a transaction ends without an answer.
func (b *base) logTimeout() {
	b.m.lg(b.callID, b.key.Branch).Info("transaction timed out", "method", string(b.key.Method), "state", b.state.String())
}

func (b *base) logErr(err error) {
	b.m.lg(b.callID, b.key.Branch).Warn("transaction transport error", "method", string(b.key.Method), "state", b.state.String(), "err", err.Error())
}

func callIDOf(m *syntax.Message) string {
	id, err := m.CallID()
	if err != nil {
		return "-"
	}
	return id
}

// refuse answers a request with a stateless 503 and Retry-After (LIM-004).
func (m *Manager) refuse(in transport.Inbound) {
	m.refusals.rate = m.cfg.RefuseRate
	if !m.refusals.allow(in.Src.Remote.Addr(), m.clk.Now()) {
		m.ShedSilent.Add(1)
		return
	}
	Refuse503(m.tp, in, m.cfg.RetryAfter)
}

// Refuse503 answers a request with 503 and a Retry-After of retryAfter seconds
// plus up to half of it as jitter, so refused callers do not all come back
// at the same second. It is used by the Manager at the transaction limit and by
// the Stack for load shedding and draining; it makes no transaction.
func Refuse503(tp transport.Transport, in transport.Inbound, retryAfter int) {
	resp := syntax.NewResponse(in.Msg, 503, "")
	resp.EnsureToTag(transport.RandomTag())
	resp.Headers.Add("Retry-After", strconv.Itoa(retryAfter+rand.Intn(retryAfter/2+1))) //nolint:gosec // Retry-After jitter, not a secret
	dst := in.Src
	if vs, err := in.Msg.Via(); err == nil && len(vs) > 0 && !in.Src.Proto.Reliable() {
		if ap, err := transport.ResponseDest(vs[0]); err == nil {
			dst.Remote = ap
		}
	}
	_ = tp.Send(context.Background(), dst, resp)
}

type silencer interface{ silence() }

// after schedules fn for transaction t. If fn panics the transaction is
// stopped without callbacks, so a panicking TU cannot leave a zombie behind
// that only a restart would remove; the panic itself goes on to the wheel's
// OnPanic handler.
func (m *Manager) after(t silencer, d time.Duration, fn func()) shard.Timer {
	return m.sched.AfterFunc(d, func() {
		defer func() {
			if v := recover(); v != nil {
				t.silence()
				panic(v)
			}
		}()
		fn()
	})
}

// ConnClosed fails the client transactions of this shard that talk over the
// closed connection: those whose peer names the connection, and those that
// were sent to its remote address before a connection existed (TCP-009,
// TCP-019). The TU gets OnTransportError for each. Server transactions stay:
// they answer on a new connection if the Via allows it (TCP-015), and fail
// only when that does not work either.
func (m *Manager) ConnClosed(id transport.ConnID, remote netip.AddrPort, err error) {
	var cs []clientTx
	for _, t := range m.clients {
		a := t.Peer()
		if !a.Proto.Reliable() {
			continue
		}
		if (a.Conn != 0 && a.Conn == id) || (a.Conn == 0 && a.Remote == remote) {
			cs = append(cs, t)
		}
	}
	for _, t := range cs {
		if f, ok := t.(interface{ retryUDP() bool }); ok && f.retryUDP() {
			continue
		}
		t.abort(err)
	}
	m.altFailed(remote)
}
