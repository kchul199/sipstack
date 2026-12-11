package b2b

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"sipstack/mctl"
)

// MediaPool is Media over several media processes (MCT-011, MCT-012,
// MCT-015, HA 1단계). Each process has its own mctl connection that comes
// back by itself. A call goes to the live process with the fewest calls; a
// call's second leg goes where its first is. A process that refuses (draining,
// no ports, limit) is passed over for the next. When a connection is lost and
// not back within Grace, the calls on it end: each gets a "released" event
// with reason media_lost (MCT-009), which ends the call on both sides.
type MediaPool struct {
	Grace   time.Duration // how long a lost connection may take to come back (default 2 s)
	Poll    time.Duration // ask each process for its stats this often (0: never); BotUp uses them
	OnEvent func(callID, mid, op string, args json.RawMessage)
	Nodes   []*MediaNode // each with its Dial; the pool dials again after a loss
	// Log gets a Warn line when a process is lost, comes back, or its calls
	// end for it (service review V11); nil: none.
	Log *slog.Logger

	mu       sync.Mutex
	where    map[string]*MediaNode // mid -> process
	callOf   map[string]string     // mid -> SIP Call-ID
	byCall   map[string]*MediaNode // SIP Call-ID -> process of its first leg
	onCall   map[string]int        // SIP Call-ID -> its legs on that process (O(1) forget: design review D11)
	inflight map[string]int        // mid -> allocs in flight (function review F2)
	gone     map[string]bool       // mids released while an alloc was in flight
	Stats    struct {
		Lost, Reconnects, Synced, Ended, Failovers, NoMedia atomic.Uint64
	}
}

// MediaNode is one media process.
type MediaNode struct {
	Name string
	Dial func(ctx context.Context, onEvt func(*mctl.Conn, *mctl.Msg)) (*mctl.Conn, error)
	mm   MctlMedia
	up   bool // under the pool's lock
	gen  int  // connection generation
	busy int  // calls (mids) on it
	Down atomic.Bool
	bot  atomic.Value // string: the process's bot engine health ("ok", "down", "none")
	full atomic.Bool  // from the last poll: draining or at its call limit (service review V3)
	last atomic.Value // nodeStat: the last poll's answer (ADM-007)
}

// nodeStat is what the last stats poll of a node said.
type nodeStat struct {
	calls    int
	draining bool
	rtt      time.Duration
	at       time.Time
}

var (
	errNoMedia  = errors.New("b2b: no media process available")
	errReleased = errors.New("b2b: leg released before its ports came")
)

// Run connects every node and keeps it connected until ctx ends.
func (p *MediaPool) Run(ctx context.Context) {
	p.where, p.callOf, p.byCall, p.onCall = map[string]*MediaNode{}, map[string]string{}, map[string]*MediaNode{}, map[string]int{}
	p.inflight, p.gone = map[string]int{}, map[string]bool{}
	if p.Grace <= 0 {
		p.Grace = 2 * time.Second
	}
	for _, n := range p.Nodes {
		n.mm.OnEvent = p.fromNode(n)
		n.Down.Store(true)
		go p.keep(ctx, n)
	}
	if p.Poll > 0 {
		go p.poll(ctx)
	}
}

// poll asks each connected process for its stats (bot engine health).
func (p *MediaPool) poll(ctx context.Context) {
	t := time.NewTicker(p.Poll)
	defer t.Stop()
	for {
		for _, n := range p.Nodes {
			c := n.mm.Conn()
			if c == nil || n.Down.Load() {
				continue
			}
			var res struct {
				Bot      string `json:"bot"`
				Calls    int    `json:"calls"`
				MaxCalls int    `json:"max_calls"`
				Draining bool   `json:"draining"`
			}
			qctx, cancel := context.WithTimeout(ctx, time.Second)
			t0 := time.Now()
			if err := c.Do(qctx, mctl.OpStats, "", nil, &res); err == nil {
				n.last.Store(nodeStat{calls: res.Calls, draining: res.Draining, rtt: time.Since(t0), at: time.Now()})
				n.bot.Store(res.Bot)
				// a leg pair needs two: one free slot is not room for a call
				n.full.Store(res.Draining || (res.MaxCalls > 0 && res.Calls+2 > res.MaxCalls))
			}
			cancel()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// BotUp is the number of connected processes whose bot engine answers, from
// the last poll (readiness in bot mode, HAA-002, HAA-005). A process that
// has not answered a poll yet does not count.
func (p *MediaPool) BotUp() int {
	k := 0
	for _, n := range p.Nodes {
		if n.Down.Load() {
			continue
		}
		if b, _ := n.bot.Load().(string); b == "ok" {
			k++
		}
	}
	return k
}

// Accepting is the number of connected media processes that, at the last
// poll, were neither draining nor full (readiness, service review V3). A
// process not polled yet counts as accepting.
func (p *MediaPool) Accepting() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := 0
	for _, n := range p.Nodes {
		if n.up && !n.full.Load() {
			k++
		}
	}
	return k
}

// Up is the number of connected media processes (readiness, HAA).
func (p *MediaPool) Up() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := 0
	for _, n := range p.Nodes {
		if n.up {
			k++
		}
	}
	return k
}

// keep dials, waits for the loss, and starts over.
func (p *MediaPool) keep(ctx context.Context, n *MediaNode) {
	wait := 200 * time.Millisecond
	first := true
	for ctx.Err() == nil {
		c, err := n.Dial(ctx, n.mm.HandleEvent)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = min(2*wait, 2*time.Second) // at most 2 s (before: 1.6 s doubled to 3.2 s)
			continue
		}
		wait = 200 * time.Millisecond
		n.mm.SetConn(c)
		if !first {
			p.Stats.Reconnects.Add(1)
			p.warn("b2b: media process back", "node", n.Name)
		}
		first = false
		p.resync(n, c)
		select {
		case <-c.Done():
		case <-ctx.Done():
			_ = c.Close()
			return
		}
		p.lost(n)
	}
}

// resync marks n up and, after a reconnect, keeps the calls the process
// still has (sync, MCT-010); the others end.
func (p *MediaPool) resync(n *MediaNode, c *mctl.Conn) {
	p.mu.Lock()
	n.up, n.gen = true, n.gen+1
	n.Down.Store(false)
	var mids []string
	for mid, x := range p.where {
		if x == n {
			mids = append(mids, mid)
		}
	}
	p.mu.Unlock()
	if len(mids) == 0 {
		return
	}
	var res struct {
		Calls []string `json:"calls"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := c.Do(ctx, mctl.OpSync, "", mctl.SyncArgs{Calls: mids}, &res)
	kept := map[string]bool{}
	if err == nil {
		for _, id := range res.Calls {
			kept[id] = true
		}
	}
	for _, mid := range mids {
		if kept[mid] {
			p.Stats.Synced.Add(1)
		} else {
			p.endMid(n, mid)
		}
	}
}

// lost marks n down; its calls end unless it is back within Grace.
func (p *MediaPool) lost(n *MediaNode) {
	p.Stats.Lost.Add(1)
	p.warn("b2b: media process lost", "node", n.Name, "grace", p.Grace.String())
	p.mu.Lock()
	n.up = false
	n.Down.Store(true)
	gen := n.gen
	p.mu.Unlock()
	time.AfterFunc(p.Grace, func() {
		p.mu.Lock()
		back := n.up && n.gen > gen
		var mids []string
		if !back {
			for mid, x := range p.where {
				if x == n {
					mids = append(mids, mid)
				}
			}
		}
		p.mu.Unlock()
		if len(mids) > 0 {
			p.warn("b2b: media process stayed away, its calls end", "node", n.Name, "legs", len(mids))
		}
		for _, mid := range mids {
			p.endMid(n, mid)
		}
	})
}

func (p *MediaPool) warn(msg string, args ...any) {
	if p.Log != nil {
		p.Log.Warn(msg, append([]any{"module", "b2b"}, args...)...)
	}
}

// endMid forgets a leg on a lost process and tells its call.
func (p *MediaPool) endMid(n *MediaNode, mid string) {
	p.mu.Lock()
	if p.where[mid] != n {
		p.mu.Unlock()
		return
	}
	callID := p.callOf[mid]
	p.forget(mid)
	p.mu.Unlock()
	p.Stats.Ended.Add(1)
	if p.OnEvent != nil && callID != "" {
		p.OnEvent(callID, mid, "released", json.RawMessage(`{"reason":"media_lost"}`))
	}
}

// forget drops a leg from the maps; the caller holds the lock.
func (p *MediaPool) forget(mid string) {
	n := p.where[mid]
	if n == nil {
		return
	}
	n.busy--
	callID := p.callOf[mid]
	delete(p.where, mid)
	delete(p.callOf, mid)
	if p.byCall[callID] == n {
		if p.onCall[callID]--; p.onCall[callID] <= 0 {
			delete(p.byCall, callID)
			delete(p.onCall, callID)
		}
	}
}

// pick is the process for a new leg of callID, not one of tried.
func (p *MediaPool) pick(callID string, tried map[*MediaNode]bool) *MediaNode {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n := p.byCall[callID]; n != nil && n.up && !tried[n] {
		return n // B with A (MCT-011)
	}
	var best *MediaNode
	for _, n := range p.Nodes {
		if n.up && !tried[n] && (best == nil || n.busy < best.busy) {
			best = n
		}
	}
	return best
}

func movable(err error) bool {
	var e *mctl.Error
	if errors.As(err, &e) {
		return e.Code == mctl.ErrDraining || e.Code == mctl.ErrNoPorts || e.Code == mctl.ErrLimit
	}
	return errors.Is(err, mctl.ErrTimeout) || errors.Is(err, mctl.ErrClosed)
}

// fromNode passes on the events of n's legs. An event for a leg that lives
// on another process is from a late alloc on n that the pool gave up on (it
// moved the leg on, MCT-012): it is dropped and that stray leg released on
// n, or its lease running out would end the call (function review F1).
func (p *MediaPool) fromNode(n *MediaNode) func(callID, mid, op string, a json.RawMessage) {
	return func(callID, mid, op string, a json.RawMessage) {
		p.mu.Lock()
		at := p.where[mid]
		p.mu.Unlock()
		if at != nil && at != n {
			if op != "released" {
				n.mm.Release(mid, "")
			}
			return
		}
		if p.OnEvent != nil {
			p.OnEvent(callID, mid, op, a)
		}
	}
}

// Alloc leases a port pair on a process (MCT-011, MCT-012).
func (p *MediaPool) Alloc(mid, callID string, fn func(netip.Addr, int, error)) {
	if n := p.node(mid); n != nil { // a renewal (lease) goes where the leg is
		n.mm.Alloc(mid, callID, fn)
		return
	}
	p.alloc(mid, callID, map[*MediaNode]bool{}, fn)
}

func (p *MediaPool) alloc(mid, callID string, tried map[*MediaNode]bool, fn func(netip.Addr, int, error)) {
	n := p.pick(callID, tried)
	if n == nil {
		p.Stats.NoMedia.Add(1)
		fn(netip.Addr{}, 0, errNoMedia)
		return
	}
	tried[n] = true
	p.mu.Lock()
	p.inflight[mid]++
	p.mu.Unlock()
	n.mm.Alloc(mid, callID, func(a netip.Addr, port int, err error) {
		p.mu.Lock()
		if p.inflight[mid]--; p.inflight[mid] <= 0 {
			delete(p.inflight, mid)
		}
		gone := p.gone[mid]
		if gone && p.inflight[mid] == 0 {
			delete(p.gone, mid)
		}
		p.mu.Unlock()
		if gone { // released while we waited: the leg is not wanted (function review F2)
			if err == nil {
				n.mm.Release(mid, "")
			}
			fn(netip.Addr{}, 0, errReleased)
			return
		}
		if err != nil {
			if movable(err) && len(tried) < len(p.Nodes) {
				p.Stats.Failovers.Add(1)
				p.alloc(mid, callID, tried, fn) // the next process (MCT-012)
				return
			}
			fn(a, port, err)
			return
		}
		p.mu.Lock()
		if old := p.where[mid]; old == nil { // a renewal of the same leg keeps its place
			p.where[mid], p.callOf[mid] = n, callID
			n.busy++
			if p.byCall[callID] == nil {
				p.byCall[callID] = n
			}
			if p.byCall[callID] == n {
				p.onCall[callID]++
			}
		}
		p.mu.Unlock()
		fn(a, port, nil)
	})
}

func (p *MediaPool) node(mid string) *MediaNode {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n := p.where[mid]; n != nil && n.up {
		return n
	}
	return nil
}

// Fingerprint is the DTLS fingerprint of the process holding mid.
func (p *MediaPool) Fingerprint(mid string) string {
	if n := p.node(mid); n != nil {
		return n.mm.Fingerprint(mid)
	}
	return ""
}

// Start applies the negotiated media on the leg's process.
func (p *MediaPool) Start(mid string, prm Params, mode string, bot *mctl.BotArgs, fn func(error)) {
	if n := p.node(mid); n != nil {
		n.mm.Start(mid, prm, mode, bot, fn)
		return
	}
	fn(errNoMedia)
}

// Send turns sending on or off.
func (p *MediaPool) Send(mid string, on bool) {
	if n := p.node(mid); n != nil {
		n.mm.Send(mid, on)
	}
}

// DTMF plays digits out of the leg as RFC 4733.
func (p *MediaPool) DTMF(mid, digits string) {
	if n := p.node(mid); n != nil {
		n.mm.DTMF(mid, digits)
	}
}

// DigitIn hands digits that came as SIP INFO to the leg's bot.
func (p *MediaPool) DigitIn(mid, digits string) {
	if n := p.node(mid); n != nil {
		n.mm.DigitIn(mid, digits)
	}
}

// Update applies a re-negotiation.
func (p *MediaPool) Update(mid string, prm Params, hold bool) {
	if n := p.node(mid); n != nil {
		n.mm.Update(mid, prm, hold)
	}
}

// Bridge anchors two legs; they are on the same process (MCT-011).
func (p *MediaPool) Bridge(a, b string, fn func(error)) {
	na, nb := p.node(a), p.node(b)
	if na == nil || na != nb {
		fn(errNoMedia)
		return
	}
	na.mm.Bridge(a, b, fn)
}

// TransferResult passes the transfer result to the bot.
func (p *MediaPool) TransferResult(mid string, ok bool, code int, reason string) {
	if n := p.node(mid); n != nil {
		n.mm.TransferResult(mid, ok, code, reason)
	}
}

// Shutdown passes the drain notice to the leg's bot.
func (p *MediaPool) Shutdown(mid string, deadline time.Duration) {
	if n := p.node(mid); n != nil {
		n.mm.Shutdown(mid, deadline)
	}
}

// Farewell plays the farewell on the leg's process.
func (p *MediaPool) Farewell(mid string, fn func(time.Duration, error)) {
	if n := p.node(mid); n != nil {
		n.mm.Farewell(mid, fn)
		return
	}
	fn(0, errNoMedia)
}

// Record turns the recording of the leg's bridge on or off.
func (p *MediaPool) Record(mid string, on bool) {
	if n := p.node(mid); n != nil {
		n.mm.Record(mid, on)
	}
}

// Release frees the leg.
func (p *MediaPool) Release(mid, reason string) {
	p.mu.Lock()
	n := p.where[mid]
	if n == nil && p.inflight[mid] > 0 {
		p.gone[mid] = true // the alloc in flight releases it when it answers
	}
	up := n != nil && n.up
	p.forget(mid)
	p.mu.Unlock()
	if up {
		n.mm.Release(mid, reason)
	}
}

// Busy is the number of legs per process, in Nodes order (metrics, MCT-014).
func (p *MediaPool) Busy() []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]int, len(p.Nodes))
	for i, n := range p.Nodes {
		out[i] = n.busy
	}
	return out
}
