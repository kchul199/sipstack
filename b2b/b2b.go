package b2b

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"sipstack/internal/shard"
	"strings"
	"sync/atomic"
	"time"

	"sipstack/sdp"
	"sipstack/syntax"
	"sipstack/ua"
)

// Config sets the B2BUA of one shard.
type Config struct {
	Server *ua.Server
	Dialer *ua.Dialer // set after the stack exists, before calls arrive
	Media  Media
	Mids   *MidSource
	// Post runs fn on the shard of callID (Stack.Post).
	Post func(callID string, fn func()) error
	// Target picks the B leg for an incoming call (policy, D-20). ok false:
	// no B leg; the call is answered by the bot (Bot) or, without one, by the
	// media process in echo mode.
	Target func(c *ua.Call) (target, from string, ok bool)
	// Bot answers calls without a B leg with the bot engine of the media
	// process (VBG, D-28: 200 once the bot has the start).
	Bot bool
	// From is the B leg From for a bot's bridge transfer (default sip:vbgw@Host).
	From func(c *ua.Call) string
	// Pass lists the headers copied from A to B (B2B-004); default Privacy,
	// Diversion, History-Info, User-to-User. P-Asserted-Identity is copied too
	// and then kept or stripped by the UAC's trust list (PAI-006).
	Pass           []string
	Shard, Shards  int
	Host           string // for B leg Call-IDs
	TelephoneEvent int    // our telephone-event payload type (default 101)
	Log            *slog.Logger
	Renew          time.Duration // media lease renewal while A rings (default 10 s, <0 off)
	RingTimeout    time.Duration // B leg attempt at most this long (default 60 s, B2B-015)
	OrphanAfter    time.Duration // a pair with one live leg is ended after this (default 32 s, B2B-018)
	MaxLegs        int           // legs (A and B) on this shard at most (0: 20000); over it 503 (B2B-016)
	Record         bool          // record every bridge (two-channel WAV at the media process, ANC-013)
	// TransferHosts are the hosts a bot may transfer to, besides the caller's
	// side (the host of A's remote target). A target elsewhere, or with URI
	// headers, is refused: the bot link is not a way to place calls anywhere
	// (security review S2).
	TransferHosts []string
	// BotLostTarget, when set, is where a call goes (bridged, like a bot's
	// bridge transfer) when its bot engine is lost mid-call; empty: the call
	// ends with BYE (VBG-010 policy, function review F4).
	BotLostTarget string
	// BotHangupTarget, when set, is where a call goes (bridged) when its bot
	// ends the session; empty: the call ends with BYE (VBG-007, D-38).
	BotHangupTarget string
}

// B2B joins incoming calls to outgoing ones. It is the ua.Handler of one shard.
type B2B struct {
	cfg    Config
	Table  *Table
	st     map[*Pair]*state
	remote map[string]*remoteA // replacing A legs answered on this shard, by their Call-ID
	peers  []*B2B
	Stats  LegStats
	// draining: Drain ran on this shard (only touched on the shard)
	draining bool
}

// LegStats are the B2BUA's leg counters (B2B-019). Calls in progress are
// Table.Len.
type LegStats struct {
	BAttempts, BAnswered                   atomic.Uint64
	BFailed4xx, BFailed5xx, BFailed6xx     atomic.Uint64
	BNoAnswer, RingTimeouts                atomic.Uint64 // 408: no response, or rang too long
	Orphans, Replaced, MediaLost, BotCalls atomic.Uint64
	// graceful stop (drain.go)
	DrainRejected, BotNotified, HandedOff, HandoffFailed, Farewells atomic.Uint64
	TransfersRefused                                                atomic.Uint64
	ReplacesRefused                                                 atomic.Uint64 // Replaces from another device than the dialog's peer (security review S8) // bot targets outside TransferHosts (security review S2)
}

// Sweep ends pairs left with one live leg for OrphanAfter (B2B-018). It runs
// on the shard; StartSweeper calls it every second.
func (b *B2B) Sweep(now time.Time) {
	after := b.cfg.OrphanAfter
	if after <= 0 {
		after = 32 * time.Second
	}
	for _, st := range b.st {
		if !orphaned(st) {
			st.orphanSince = time.Time{}
			continue
		}
		if st.orphanSince.IsZero() {
			st.orphanSince = now
			continue
		}
		if now.Sub(st.orphanSince) >= after {
			b.Stats.Orphans.Add(1)
			b.lg(st).Info("b2b: orphan pair cleaned")
			b.hangupBoth(st, "orphan")
		}
	}
}

// orphaned: a pair whose caller's leg is gone with nothing left, or a bridged
// call whose agent leg is gone while the caller's stays (a hangup that did not
// reach the other side).
func orphaned(st *state) bool {
	if st.ended || st.moving {
		return false
	}
	if !st.answered() {
		return st.a.Final() && st.b == nil
	}
	return !st.bot && !st.echo && !st.attended && st.b == nil && st.bDlg == nil
}

// shardID is a Call-ID that lands on this B2BUA's shard, for posting work
// that belongs to no call.
func (b *B2B) shardID() string {
	id := "sweep"
	for b.cfg.Shards > 1 && shard.Index(id, b.cfg.Shards) != b.cfg.Shard {
		id += "+"
	}
	return id
}

// Shutdown ends every call on this shard with BYE (the drain time is over,
// HAA-004) and reports how many it ended, on the shard.
func (b *B2B) Shutdown(done func(n int)) {
	b.post(b.shardID(), func() {
		n := 0
		for _, st := range b.st {
			if !st.ended {
				st.endReason = "gateway_shutdown"
				if st.aDlg != nil {
					st.aDlg.ByeReason = ReasonShutdown
				}
				if st.bDlg != nil {
					st.bDlg.ByeReason = ReasonShutdown
				}
				b.hangupBoth(st, "shutdown")
				n++
			}
		}
		for id := range b.remote {
			b.dropRemote(id)
		}
		done(n)
	})
}

// StartSweeper runs Sweep on this B2BUA's shard every second until ctx ends.
func (b *B2B) StartSweeper(ctx context.Context) {
	id := b.shardID()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				b.post(id, func() { b.Sweep(now) })
			}
		}
	}()
}

// remoteA is an A leg that replaced the A leg of a pair on another shard.
type remoteA struct {
	oldID string // the replaced A leg's Call-ID: where the pair lives
	dlg   *ua.Dialog
	midA  string
	neg   *sdp.Negotiator
	caps  sdp.Caps
}

// state is what one pair needs beyond the leg table.
type state struct {
	p           *Pair
	a           *ua.Call
	aDlg        *ua.Dialog
	b           *ua.OutCall
	bDlg        *ua.Dialog
	midA, midB  string
	negA, negB  *sdp.Negotiator
	capsA       sdp.Caps
	capsB       sdp.Caps
	offerA      *sdp.Session
	rang        bool
	echo        bool
	bot         bool   // the bot answers A
	botBridge   bool   // a B leg placed for the bot's bridge (or attended) transfer
	attended    bool   // ... to be handed to the caller with REFER and Replaces
	referred    bool   // that REFER was accepted (202)
	endReason   string // for the bot's end (vbgw-protocol.md 7장)
	ended       bool
	aRemote     string    // A was replaced (RFC 3891): the new A leg lives on the shard of this Call-ID
	moving      bool      // a Replaces INVITE is taking A over
	ringOut     bool      // the B leg rang too long: we cancelled it (B2B-015)
	orphanSince time.Time // first seen with one live leg (B2B-018)
	handoff     int       // drain: 1 the agent call is being handed to the caller's side, 2 that failed
	botLost     bool      // the bot engine is gone; a bridge to BotLostTarget is the call's last chance
	farewell    bool      // drain: the farewell is playing, BYE follows
}

// answered says whether the caller's side is connected: our A dialog, or a
// new one that replaced it on another shard.
func (st *state) answered() bool { return st.aDlg != nil || st.aRemote != "" }

// New builds the B2BUA of one shard.
func New(cfg Config) *B2B {
	if len(cfg.Pass) == 0 {
		cfg.Pass = []string{"P-Asserted-Identity", "Privacy", "Diversion", "History-Info", "User-to-User"}
	}
	if cfg.TelephoneEvent == 0 {
		cfg.TelephoneEvent = 101
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &B2B{cfg: cfg, Table: NewTable(cfg.MaxLegs), st: map[*Pair]*state{}, remote: map[string]*remoteA{}}
}

// SetPeers gives every shard's B2BUA the list of all, in shard order, so a
// Replaces INVITE on one shard can take over a pair on another.
func (b *B2B) SetPeers(all []*B2B) { b.peers = all }

// peer is the B2BUA of the shard of callID, with post running work there.
type peer struct {
	b   *B2B
	own *B2B
}

func (b *B2B) peerOf(callID string) peer {
	if len(b.peers) == 0 {
		return peer{b, b}
	}
	return peer{b.peers[shard.Index(callID, len(b.peers))], b}
}

func (p peer) post(callID string, fn func(*B2B)) { p.own.post(callID, func() { fn(p.b) }) }

// SetDialer gives the B2BUA its UAC front (after the stack is built).
func (b *B2B) SetDialer(d *ua.Dialer) { b.cfg.Dialer = d }

// SetServer gives the B2BUA the Server it is the handler of.
func (b *B2B) SetServer(s *ua.Server) { b.cfg.Server = s }

// stream is the first live audio stream of a description.
type stream struct {
	remote netip.AddrPort
	pt     uint8
	dtmf   uint8
	dir    sdp.Direction
}

func streamOf(s *sdp.Session) (stream, bool) {
	var out stream
	if s == nil {
		return out, false
	}
	for i := range s.Media {
		m := &s.Media[i]
		if m.Type != "audio" || m.Port == 0 {
			continue
		}
		c := s.ConnOf(m)
		if c == nil {
			return out, false
		}
		a, err := netip.ParseAddr(c.Addr)
		if err != nil {
			return out, false
		}
		out.remote, out.dir, out.pt = netip.AddrPortFrom(a, uint16(m.Port)), s.Direction(m), 255
		for _, cd := range m.Codecs() {
			switch {
			case strings.EqualFold(cd.Name, "telephone-event"):
				if out.dtmf == 0 {
					out.dtmf = uint8(cd.PT)
				}
			case out.pt == 255 && (strings.EqualFold(cd.Name, "PCMU") || strings.EqualFold(cd.Name, "PCMA")):
				out.pt = uint8(cd.PT)
			}
		}
		return out, out.pt != 255
	}
	return out, false
}

func holding(d sdp.Direction) bool { return d == sdp.SendOnly || d == sdp.Inactive }

func (b *B2B) post(callID string, fn func()) {
	if err := b.cfg.Post(callID, fn); err != nil {
		b.cfg.Log.Warn("b2b: shard queue full, event lost", "err", err.Error())
	}
}

// OnInvite takes a new incoming call (A leg).
func (b *B2B) OnInvite(c *ua.Call) {
	if r, _, ok := c.Replaces(); ok {
		b.takeOver(c, r)
		return
	}
	callID, _ := c.Req.CallID()
	p, err := b.Table.Open(callID)
	if err != nil {
		_ = c.RejectWith(503, [2]string{"Retry-After", "5"}) // B2B-016
		return
	}
	off, err := c.Offer()
	if err != nil || off == nil {
		b.Table.Remove(p)
		_ = c.Reject(488) // v0: an early offer is required
		return
	}
	st := &state{p: p, a: c, offerA: off, midA: b.cfg.Mids.Next(), negA: sdp.NewNegotiator(uint64(len(callID)) + 1)}
	b.st[p] = st
	target, from, ok := "", "", false
	if b.cfg.Target != nil {
		target, from, ok = b.cfg.Target(c)
	}
	st.echo = !ok
	st.bot = !ok && b.cfg.Bot
	if st.bot {
		b.Stats.BotCalls.Add(1)
	}
	b.renew(st, callID)
	b.cfg.Media.Alloc(st.midA, callID, func(addr netip.Addr, port int, err error) {
		b.post(callID, func() {
			if st.ended {
				return
			}
			if err != nil {
				b.fail(st, 503, "media: "+err.Error())
				return
			}
			st.capsA = sdp.Caps{Addr: addr.String(), Port: port, TelephoneEvent: b.cfg.TelephoneEvent}
			if st.bot {
				b.answerBot(st, callID)
				return
			}
			if st.echo {
				b.answerA(st, "echo")
				return
			}
			b.placeB(st, callID, target, from)
		})
	})
}

// renew re-sends alloc for the legs while A is not answered, so the media
// lease (32 s) does not run out on a long ring (lab 20261202-101859).
func (b *B2B) renew(st *state, callID string) {
	every := b.cfg.Renew
	if every < 0 {
		return
	}
	if every == 0 {
		every = 10 * time.Second
	}
	time.AfterFunc(every, func() {
		b.post(callID, func() {
			if st.ended || (st.answered() && (st.midB == "" || st.bDlg != nil)) {
				return // nothing rings any more
			}
			nop := func(netip.Addr, int, error) {}
			b.cfg.Media.Alloc(st.midA, callID, nop)
			if st.midB != "" {
				b.cfg.Media.Alloc(st.midB, callID, nop)
			}
			b.renew(st, callID)
		})
	})
}

// OnReplaces is the policy for INVITEs with Replaces (RFR-020): only an A
// leg we answered may be replaced (an agent or PBX moving the caller to a
// new dialog), and only by the device that A leg talks to (RFC 3891 §7:
// another device that learned the Call-ID and tags could otherwise take the
// call over; security review S8). Our own B legs and calls we do not know
// are refused (403).
func (b *B2B) OnReplaces(c *ua.Call, target ua.DialogInfo) bool {
	if !target.Found || target.UAC {
		return false
	}
	src := c.Source()
	if target.PeerAddr.IsValid() && src.IsValid() && src != target.PeerAddr {
		b.Stats.ReplacesRefused.Add(1)
		return false
	}
	return true
}

// moveInfo is what the pair's shard lends to the shard of the new A leg.
type moveInfo struct {
	midA string
	caps sdp.Caps
}

// takeOver answers an INVITE that replaces the A leg of a pair (RFC 3891).
// The pair stays on its shard with the bot or the agent; the new leg is
// answered here with the same media and the media process told about the
// new caller. The stack then BYEs the old A dialog (RFR-019).
func (b *B2B) takeOver(c *ua.Call, r ua.Replaces) {
	newID, _ := c.Req.CallID()
	old := r.CallID
	off, err := c.Offer()
	if err != nil || off == nil {
		_ = c.Reject(488)
		return
	}
	b.peerOf(old).post(old, func(y *B2B) {
		mi := y.lendA(old)
		b.post(newID, func() {
			if mi == nil {
				_ = c.Reject(481) // the pair ended meanwhile
				return
			}
			neg := sdp.NewNegotiator(uint64(len(newID)) + 7)
			d, err := c.AcceptSDP(neg, mi.caps)
			if err != nil {
				b.peerOf(old).post(old, func(y *B2B) { y.unlend(old) })
				return
			}
			if s, ok := streamOf(off); ok {
				pt := s.pt
				if a, ok := streamOf(neg.Local()); ok {
					pt = a.pt
				}
				b.cfg.Media.Update(mi.midA, s.remote, pt, s.dtmf, holding(s.dir)) // media now goes to the new caller
			}
			b.remote[newID] = &remoteA{oldID: old, dlg: d, midA: mi.midA, neg: neg, caps: mi.caps}
			b.peerOf(old).post(old, func(y *B2B) { y.attach(old, newID) })
		})
	})
}

func (b *B2B) pairOf(aCallID string) *state {
	p, _ := b.Table.Find(aCallID)
	if p == nil {
		return nil
	}
	st := b.st[p]
	if st == nil || st.ended || st.aDlg == nil {
		return nil
	}
	return st
}

// lendA runs on the pair's shard: the A leg is about to be replaced.
func (b *B2B) lendA(aCallID string) *moveInfo {
	st := b.pairOf(aCallID)
	if st == nil || st.moving || st.aRemote != "" {
		return nil
	}
	st.moving = true
	return &moveInfo{midA: st.midA, caps: st.capsA}
}

func (b *B2B) unlend(aCallID string) {
	if p, _ := b.Table.Find(aCallID); p != nil {
		if st := b.st[p]; st != nil {
			st.moving = false
		}
	}
}

// attach runs on the pair's shard once the new A leg is answered.
func (b *B2B) attach(aCallID, newID string) {
	if p, _ := b.Table.Find(aCallID); p != nil {
		if st := b.st[p]; st != nil && !st.ended {
			st.moving, st.aRemote = false, newID
			b.Stats.Replaced.Add(1)
			b.lg(st).Info("b2b: A leg replaced", "new_call_id", newID)
			return
		}
	}
	// the pair ended in between: hang the new leg up
	b.peerOf(newID).post(newID, func(x *B2B) { x.dropRemote(newID) })
}

// remoteEnded runs on the pair's shard: the replacing A leg hung up.
func (b *B2B) remoteEnded(aCallID, reason string) {
	if p, _ := b.Table.Find(aCallID); p != nil {
		if st := b.st[p]; st != nil && st.aRemote != "" {
			st.aRemote = ""
			if st.endReason == "" && strings.Contains(strings.ToLower(reason), "session") {
				st.endReason = "session_timer"
			}
			b.hangupBoth(st, "a (replacing): "+reason)
		}
	}
}

// dropRemote runs on the replacing leg's shard: hang it up.
func (b *B2B) dropRemote(newID string) {
	if r := b.remote[newID]; r != nil {
		delete(b.remote, newID)
		_ = b.cfg.Server.Hangup(r.dlg)
	}
}

// placeB allocates the B leg's media and sends its INVITE (B2B-002..004, B2B-011).
func (b *B2B) placeB(st *state, aCallID, target, from string) {
	st.midB = b.cfg.Mids.Next()
	bID := CallIDFor(b.cfg.Shard, b.cfg.Shards, b.cfg.Host)
	if _, err := b.Table.AddB(st.p, bID); err != nil {
		b.bFailed(st, 503, err.Error())
		return
	}
	b.cfg.Media.Alloc(st.midB, aCallID, func(addr netip.Addr, port int, err error) {
		b.post(aCallID, func() {
			if st.ended {
				return
			}
			if err != nil {
				b.bFailed(st, 503, "media: "+err.Error())
				return
			}
			st.capsB = sdp.Caps{Addr: addr.String(), Port: port, TelephoneEvent: b.cfg.TelephoneEvent}
			st.negB = sdp.NewNegotiator(uint64(len(bID)) + 7)
			o := ua.InviteOpts{Target: target, From: from, To: target, CallID: bID}
			// the B leg inherits A's Max-Forwards less one: a PBX that routes
			// the agent call back to us cannot loop for ever (RFC 7332 §3; rfc review R12)
			if mf, err := st.a.Req.MaxForwards(); err == nil {
				if mf <= 1 {
					b.bFailed(st, 483, "too many hops")
					return
				}
				o.MaxForwards = mf - 1
			}
			for _, h := range b.cfg.Pass { // only the allowed headers cross (B2B-003, B2B-004)
				for _, v := range st.a.Req.Headers.Lines(h) {
					o.Headers = append(o.Headers, [2]string{h, v})
				}
			}
			if err := o.SetOffer(st.negB, st.capsB); err != nil {
				b.bFailed(st, 500, err.Error())
				return
			}
			oc, err := b.cfg.Dialer.Invite(o, &bHandler{b: b, st: st})
			if err != nil {
				b.bFailed(st, 503, err.Error())
				return
			}
			st.b = oc
			b.Stats.BAttempts.Add(1)
			b.ringLimit(st, oc, aCallID)
		})
	})
}

// handOver ends an attended transfer: the agent answered our consultation
// call, so the caller gets a REFER whose Refer-To replaces that call
// (RFR-016, RFC 3891): the caller's side calls the agent, the agent drops
// our leg, we hang up the caller's leg. If the REFER fails the consultation
// call ends and the caller stays with the bot (VBG-006).
func (b *B2B) handOver(st *state, c *ua.OutCall) {
	target := c.Req.RequestURI.String()
	r := ua.ReplacesFor(st.bDlg)
	err := b.cfg.Server.Refer(st.aDlg, ua.ReferOpts{Target: target, Replaces: &r}, func(ev ua.ReferEvent) {
		if ev.State == ua.ReferAccepted {
			st.referred = true
		}
		if ev.State != ua.ReferDone || st.ended {
			return
		}
		ok := ev.Code >= 200 && ev.Code < 300
		b.cfg.Media.TransferResult(st.midA, ok, ev.Code, "attended")
		if ok {
			st.endReason = "transferred" // our BYE to A follows; the agent ends B (replaced)
			return
		}
		b.dropConsult(st)
	})
	if err != nil {
		b.cfg.Media.TransferResult(st.midA, false, 0, err.Error())
		b.dropConsult(st)
	}
}

// dropConsult hangs up a consultation call that will not be handed over.
func (b *B2B) dropConsult(st *state) {
	if st.b != nil {
		_ = st.b.Hangup()
	}
	// the leg table must see B over too, or the next transfer's AddB is
	// refused (design review D2)
	st.p.Set(st.p.B, Ended, "consultation dropped", 0)
	st.botBridge, st.attended, st.b, st.bDlg = false, false, nil, nil
	if st.midB != "" {
		b.cfg.Media.Release(st.midB, "")
		st.midB = ""
	}
}

// ringLimit cancels a B leg that has not answered within RingTimeout; the
// policy result goes to A (default 408, B2B-015).
func (b *B2B) ringLimit(st *state, oc *ua.OutCall, aCallID string) {
	d := b.cfg.RingTimeout
	if d <= 0 {
		d = 60 * time.Second
	}
	time.AfterFunc(d, func() {
		b.post(aCallID, func() {
			if st.ended || st.b != oc || st.bDlg != nil {
				return // over, replaced, or answered
			}
			st.ringOut = true
			b.Stats.RingTimeouts.Add(1)
			b.lg(st).Info("b2b: B leg ring timeout")
			_ = oc.Cancel()
		})
	})
}

// bFailed ends a B leg that did not connect. Before A is answered the call
// fails with code (B2B-007); during a bot's bridge transfer the caller stays
// with the bot, which hears the result (VBG-006).
func (b *B2B) bFailed(st *state, code int, reason string) {
	if !st.botBridge || !st.answered() {
		b.fail(st, code, reason)
		return
	}
	st.p.Set(st.p.B, Ended, reason, code) // design review D2
	st.botBridge, st.b, st.bDlg = false, nil, nil
	if st.botLost { // no bot to go back to
		if st.midB != "" {
			b.cfg.Media.Release(st.midB, "")
			st.midB = ""
		}
		st.endReason = "media_error"
		b.hangupBoth(st, "bot lost, transfer failed")
		return
	}
	if st.midB != "" {
		b.cfg.Media.Release(st.midB, "")
		st.midB = ""
	}
	b.cfg.Media.TransferResult(st.midA, false, code, reason)
}

// answerA answers the A leg and starts its media (echo, or bridged to B).
func (b *B2B) answerA(st *state, mode string) bool {
	d, err := st.a.AcceptSDP(st.negA, st.capsA)
	if err != nil {
		b.fail(st, 488, err.Error())
		return false
	}
	st.aDlg = d
	sa, ok := streamOf(st.offerA)
	if ans, ok2 := streamOf(st.negA.Local()); ok && ok2 {
		sa.pt = ans.pt // we send what our answer chose
	}
	if !ok || mode == "" { // "" : started already (bot)
		st.p.Set(st.p.A, Connected, "", 0)
		return true
	}
	b.cfg.Media.Start(st.midA, sa.remote, sa.pt, sa.dtmf, mode, nil, func(err error) {
		if err != nil {
			b.post(d.ID.CallID, func() { b.hangupBoth(st, "media start failed") })
		}
	})
	st.p.Set(st.p.A, Connected, "", 0)
	return true
}

// OnACK lets A's media send once the caller's ACK arrived (no RTP before the
// ACK, security review S2). Wire it to ua.Config.OnACK.
func (b *B2B) OnACK(d *ua.Dialog, _ *syntax.Message) {
	if r := b.remote[d.ID.CallID]; r != nil && r.dlg == d {
		b.cfg.Media.Send(r.midA, true)
		return
	}
	if p, _ := b.Table.Find(d.ID.CallID); p != nil {
		if st := b.st[p]; st != nil && st.aDlg == d {
			b.cfg.Media.Send(st.midA, true)
		}
	}
}

// fail ends a pair that has no answered A leg.
func (b *B2B) fail(st *state, code int, reason string) {
	if st.ended {
		return
	}
	if !st.a.Final() {
		if code == 503 { // our own overload (leg limit, no media): the caller may retry elsewhere (B2B-016)
			_ = st.a.RejectWith(503, [2]string{"Retry-After", "5"})
		} else {
			_ = st.a.Reject(code)
		}
	}
	b.lg(st).Info("b2b: call failed", "code", code, "reason", reason)
	b.finish(st)
}

// finish releases media and the table entry once.
func (b *B2B) finish(st *state) {
	if st.ended {
		return
	}
	st.ended = true
	st.p.Set(st.p.A, Ended, "", 0)
	if st.p.B != nil {
		st.p.Set(st.p.B, Ended, "", 0)
	}
	reason := st.endReason
	if reason == "" {
		reason = "caller_hangup"
	}
	b.cfg.Media.Release(st.midA, reason)
	if st.midB != "" {
		b.cfg.Media.Release(st.midB, reason)
	}
	b.Table.Remove(st.p)
	delete(b.st, st.p)
}

// hangupBoth ends both legs (B2B-009, B2B-010).
func (b *B2B) hangupBoth(st *state, reason string) {
	if st.ended {
		return
	}
	if st.b != nil {
		_ = st.b.Hangup()
	}
	if st.aRemote != "" { // the caller's leg is on another shard now
		b.peerOf(st.aRemote).post(st.aRemote, func(x *B2B) { x.dropRemote(st.aRemote) })
	} else if st.aDlg != nil {
		_ = b.cfg.Server.Hangup(st.aDlg)
	} else if !st.a.Final() {
		_ = st.a.Reject(480)
	}
	b.lg(st).Info("b2b: call ended", "reason", reason)
	b.finish(st)
}

// OnCancelled: the caller gave up before the answer; cancel B (B2B-008).
func (b *B2B) OnCancelled(c *ua.Call) {
	callID, _ := c.Req.CallID()
	if p, _ := b.Table.Find(callID); p != nil {
		if st := b.st[p]; st != nil {
			if st.b != nil {
				_ = st.b.Cancel()
			}
			b.finish(st)
		}
	}
}

// OnTerminated: the A dialog ended (BYE, ACK timeout, session timer); end B.
func (b *B2B) OnTerminated(d *ua.Dialog, reason string) {
	if r := b.remote[d.ID.CallID]; r != nil && r.dlg == d { // a replacing A leg: the pair lives elsewhere
		delete(b.remote, d.ID.CallID)
		old := r.oldID
		b.peerOf(old).post(old, func(y *B2B) { y.remoteEnded(old, reason) })
		return
	}
	if p, _ := b.Table.Find(d.ID.CallID); p != nil {
		if st := b.st[p]; st != nil && st.aDlg == d {
			st.aDlg = nil // already over
			if st.moving || st.aRemote != "" {
				return // replaced (RFC 3891): the call goes on with the new A leg
			}
			if st.endReason == "" && strings.Contains(strings.ToLower(reason), "session") {
				st.endReason = "session_timer"
			}
			if st.endReason == "" && st.attended && st.referred {
				st.endReason = "transferred" // the caller's side joined the agent and hung up on us first
			}
			b.hangupBoth(st, "a: "+reason)
		}
	}
}

// OnMediaEvent takes media events posted to the pair's shard: a silent leg
// ends the call on both sides (B2B-010).
func (b *B2B) OnMediaEvent(callID, mid, op string, a json.RawMessage) {
	p, _ := b.Table.Find(callID)
	if p == nil {
		return
	}
	st := b.st[p]
	if st == nil || st.ended {
		return
	}
	switch op {
	case "rx_silence":
		st.endReason = "rx_timeout"
		b.hangupBoth(st, "no media on "+mid)
	case "bot_hangup": // VBG-007: the bot ends the call; to BotHangupTarget if set
		if b.lastResort(st, b.cfg.BotHangupTarget) {
			return
		}
		st.endReason = "bot_hangup"
		b.hangupBoth(st, "bot hangup")
	case "bot_lost": // VBG-010: policy: to BotLostTarget if set, else end the call without notice
		if b.lastResort(st, b.cfg.BotLostTarget) {
			return
		}
		st.endReason = "media_error"
		b.hangupBoth(st, "bot lost")
	case "bot_transfer":
		b.botTransfer(st, a)
	case "released": // the media process gave the ports up (lease) or is gone: the call cannot go on
		if strings.Contains(string(a), "media_lost") {
			b.Stats.MediaLost.Add(1)
		}
		if !st.answered() {
			if st.b != nil {
				_ = st.b.Cancel()
			}
			b.fail(st, 503, "media released "+mid)
			return
		}
		st.endReason = "media_error"
		b.hangupBoth(st, "media released "+mid)
	}
}

// answerBot connects the bot before the 200 (D-28): 180 while the media
// process reaches the bot engine, then the answer; 503 when it cannot.
func (b *B2B) answerBot(st *state, callID string) {
	_ = st.a.Ringing()
	sa, ok := streamOf(st.offerA)
	if !ok {
		b.fail(st, 488, "no usable audio")
		return
	}
	if ans, err := sdp.Answer(st.offerA, st.capsA, 0, 0); err == nil {
		if a, ok := streamOf(ans); ok {
			sa.pt = a.pt // what our answer will choose (AcceptSDP repeats the same)
		}
	}
	id := st.a.CallerID()
	bot := map[string]any{"direction": "inbound", "to": st.a.Req.RequestURI.User, "privacy": id.Restricted}
	if !id.Restricted {
		bot["from"] = id.Number
	}
	switch id.Source {
	case ua.IDPAISIP, ua.IDPAITel:
		bot["caller_id_source"] = "pai"
	default:
		bot["caller_id_source"] = "from"
	}
	b.cfg.Media.Start(st.midA, sa.remote, sa.pt, sa.dtmf, "bot", bot, func(err error) {
		b.post(callID, func() {
			if st.ended {
				return
			}
			if err != nil {
				b.fail(st, 503, "bot: "+err.Error()) // VBG-010 default policy
				return
			}
			b.answerA(st, "")
		})
	})
}

// botTransfer runs the bot's transfer request: REFER, or a B leg bridged to
// the caller (VBG-006). The result goes back to the bot.
func (b *B2B) botTransfer(st *state, raw json.RawMessage) {
	var a struct {
		Target string `json:"target"`
		Mode   string `json:"mode"`
	}
	_ = json.Unmarshal(raw, &a)
	if !st.answered() || a.Target == "" || (st.aDlg == nil && a.Mode != "bridge") {
		b.cfg.Media.TransferResult(st.midA, false, 0, "no call to transfer")
		return
	}
	target := a.Target
	if !strings.HasPrefix(target, "sip:") && !strings.HasPrefix(target, "sips:") && !strings.HasPrefix(target, "tel:") {
		if st.aDlg == nil { // the caller's leg moved to another shard (Replaces): its side is not known here (function review F6)
			b.cfg.Media.TransferResult(st.midA, false, 0, "give the transfer target as a URI")
			return
		}
		target = "sip:" + target + "@" + st.aDlg.RemoteTarget.Host // a number: at the caller's side
	}
	if why := b.transferRefused(st, target); why != "" {
		b.Stats.TransfersRefused.Add(1)
		b.lg(st).Warn("b2b: bot transfer refused", "why", why)
		b.cfg.Media.TransferResult(st.midA, false, 403, why)
		return
	}
	aCallID, _ := st.a.Req.CallID()
	switch a.Mode {
	case "refer":
		err := b.cfg.Server.Refer(st.aDlg, ua.ReferOpts{Target: target}, func(ev ua.ReferEvent) {
			if ev.State != ua.ReferDone || st.ended {
				return
			}
			ok := ev.Code >= 200 && ev.Code < 300
			if ok {
				st.endReason = "transferred" // our BYE follows (RFR-009)
			}
			b.cfg.Media.TransferResult(st.midA, ok, ev.Code, "")
		})
		if err != nil {
			b.cfg.Media.TransferResult(st.midA, false, 0, err.Error())
		}
	case "bridge", "attended":
		if st.b != nil || st.botBridge {
			b.cfg.Media.TransferResult(st.midA, false, 0, "a transfer is in progress")
			return
		}
		from := "sip:vbgw@" + b.cfg.Host
		if b.cfg.From != nil {
			from = b.cfg.From(st.a)
		}
		st.botBridge, st.attended = true, a.Mode == "attended"
		b.placeB(st, aCallID, target, from)
		b.renew(st, aCallID) // B may ring longer than the lease
	default:
		b.cfg.Media.TransferResult(st.midA, false, 0, "unknown mode")
	}
}

// transferRefused says why a bot's transfer target is not allowed ("" if it is).
func (b *B2B) transferRefused(st *state, target string) string {
	if strings.HasPrefix(target, "tel:") {
		return "" // a number: routed at the caller's side
	}
	u, err := syntax.ParseURI(target)
	if err != nil {
		return "bad target"
	}
	if len(u.Headers) > 0 {
		return "target has URI headers"
	}
	if st.aDlg != nil && strings.EqualFold(u.Host, st.aDlg.RemoteTarget.Host) {
		return ""
	}
	for _, h := range b.cfg.TransferHosts {
		if strings.EqualFold(u.Host, h) {
			return ""
		}
	}
	return "target host not allowed"
}

// bHandler is the ua.CallHandler of a B leg.
type bHandler struct {
	b  *B2B
	st *state
}

func (h *bHandler) OnRinging(_ *ua.OutCall, _ int, _ bool) {
	st := h.st
	if st.ended || st.rang {
		return
	}
	st.rang = true // one 180 towards A (B2B-005)
	st.p.Set(st.p.B, Ringing, "", 0)
	if st.answered() {
		return // A is answered already (the bot's bridge transfer)
	}
	st.p.Set(st.p.A, Ringing, "", 0)
	_ = st.a.Ringing()
}

func (h *bHandler) OnAnswered(c *ua.OutCall, d *ua.Dialog, resp *syntax.Message) {
	b, st := h.b, h.st
	if st.ended {
		_ = c.Hangup()
		return
	}
	st.bDlg = d
	b.Stats.BAnswered.Add(1)
	ans, err := ua.TakeAnswer(st.negB, resp)
	sb, ok := streamOf(ans)
	if err != nil || !ok {
		b.hangupBoth(st, "b: no usable answer")
		return
	}
	st.p.Set(st.p.B, Connected, "", 0)
	aCallID, _ := st.a.Req.CallID()
	b.cfg.Media.Start(st.midB, sb.remote, sb.pt, sb.dtmf, "bridge_only", nil, func(err error) {
		b.post(aCallID, func() {
			if err != nil {
				b.hangupBoth(st, "media start failed")
				return
			}
			b.cfg.Media.Send(st.midB, true) // we sent the ACK: B may get media
			if st.ended {
				return
			}
			if st.attended && st.aDlg != nil {
				b.handOver(st, c)
				return
			}
			if st.botBridge && st.answered() { // the bot's bridge transfer: the bridge tells the bot (ok, then end)
				st.endReason = "bridged"
			} else if !b.answerA(st, "bridge_only") {
				return
			}
			b.cfg.Media.Bridge(st.midA, st.midB, func(err error) {
				if err != nil {
					b.post(aCallID, func() { b.hangupBoth(st, "bridge failed") })
					return
				}
				if b.cfg.Record {
					b.cfg.Media.Record(st.midA, true) // channel 1 the caller, 2 the agent
					b.lg(st).Info("b2b: recording", "file", st.midA+".wav")
				}
				// an agent call that began during the drain (the bot handed the
				// caller over after its shutdown notice) is handed off like the
				// ones there at the start (D-36, function review F3)
				b.post(aCallID, func() {
					if b.draining && !st.ended && st.handoff == 0 && st.agentCall() && st.aRemote == "" && st.aDlg != nil {
						b.handOff(st)
					}
				})
			})
		})
	})
}

func (h *bHandler) OnFailed(_ *ua.OutCall, code int, reason string) {
	st := h.st
	if st.ended {
		return
	}
	st.p.Set(st.p.B, Ended, reason, code)
	switch {
	case code == 0 || st.ringOut:
		h.b.Stats.BNoAnswer.Add(1)
	case code >= 600:
		h.b.Stats.BFailed6xx.Add(1)
	case code >= 500:
		h.b.Stats.BFailed5xx.Add(1)
	default:
		h.b.Stats.BFailed4xx.Add(1)
	}
	if code == 0 || st.ringOut {
		code = 408 // no answer from B, or it rang too long (B2B-015)
		st.ringOut = false
	}
	if !st.botBridge || !st.answered() {
		code = aStatus(code) // B's status for A (B2B-007); the bot hears B's own code
	}
	h.b.bFailed(st, code, "b: "+reason)
}

// lastResort bridges a call whose bot is gone (it hung up or was lost) to
// target, if one is set; it reports whether the bridge is under way. If it
// then fails the call ends (no bot to go back to).
func (b *B2B) lastResort(st *state, target string) bool {
	if target == "" || st.b != nil || st.botBridge || !st.answered() {
		return false
	}
	st.botLost = true
	raw, _ := json.Marshal(map[string]string{"target": target, "mode": "bridge"})
	b.botTransfer(st, raw)
	return st.botBridge
}

// lg is the logger for one pair: the A leg's Call-ID and the media call ID
// on every line, so a call can be followed through an incident (service
// review V5, LOG-006).
func (b *B2B) lg(st *state) *slog.Logger {
	cid, _ := st.a.Req.CallID()
	// the field names of obs.For (b2b does not import obs, design chapter 3)
	return b.cfg.Log.With("module", "b2b", "call_id", cid, "branch", "-", "shard", b.cfg.Shard, "mid", st.midA)
}

// aStatus is the status A gets for B's failure. B's status goes on as is,
// except where it would mean something else on A's side (rfc review R6):
// 401/407 are a challenge to us, not to the caller, and carry no challenge
// header for A (RFC 3261 §21.4.2: a 401 MUST have one), so A gets 403; a
// 503 from B would tell the caller's proxy that we are down (§21.5.4), so A
// gets 500, as a proxy does (§16.7).
func aStatus(code int) int {
	switch code {
	case 401, 407:
		return 403
	case 503:
		return 500
	}
	return code
}

func (h *bHandler) OnEnded(c *ua.OutCall, reason string) {
	st := h.st
	if c != st.b {
		return // a consultation call we dropped already
	}
	st.b = nil // over already
	st.p.Set(st.p.B, Ended, reason, 0)
	if st.attended { // replaced at the agent during an attended transfer: wait for the REFER result
		st.bDlg = nil
		if st.midB != "" {
			h.b.cfg.Media.Release(st.midB, "")
			st.midB = ""
		}
		return
	}
	h.b.hangupBoth(st, "b: "+reason)
}

// OnReinvite passes a re-INVITE (hold, resume) of one leg to the other and
// answers it with the other's result (B2B-012).
// OnUpdate answers an UPDATE on its own leg (RFC 3311): a session refresh
// stays on that leg (B2B-013); an offer is answered with that leg's media.
func (b *B2B) OnUpdate(u *ua.Update) {
	d := u.Dialog
	if d == nil {
		_ = u.Reject(481)
		return
	}
	var neg *sdp.Negotiator
	var caps sdp.Caps
	var mid string
	if x := b.remote[d.ID.CallID]; x != nil && x.dlg == d {
		neg, caps, mid = x.neg, x.caps, x.midA
	} else if p, _ := b.Table.Find(d.ID.CallID); p != nil {
		if st := b.st[p]; st != nil && !st.ended {
			switch d {
			case st.aDlg:
				neg, caps, mid = st.negA, st.capsA, st.midA
			case st.bDlg:
				neg, caps, mid = st.negB, st.capsB, st.midB
			}
		}
	}
	if neg == nil {
		_ = u.Reject(481)
		return
	}
	if off, _ := u.Offer(); off == nil {
		_ = u.Accept("", nil) // a refresh (session timer or target)
		return
	}
	if err := u.AcceptSDP(neg, caps); err == nil {
		if s, ok := streamOf(neg.Remote()); ok {
			b.cfg.Media.Update(mid, s.remote, s.pt, s.dtmf, holding(s.dir))
		}
	}
}

func (b *B2B) OnReinvite(r *ua.Reinvite) {
	if x := b.remote[r.Dialog.ID.CallID]; x != nil && x.dlg == r.Dialog { // a replacing A leg: answered here
		if err := r.AcceptSDP(x.neg, x.caps); err == nil {
			if s, ok := streamOf(x.neg.Remote()); ok {
				b.cfg.Media.Update(x.midA, s.remote, s.pt, s.dtmf, holding(s.dir))
			}
		}
		return
	}
	p, _ := b.Table.Find(r.Dialog.ID.CallID)
	st := b.st[p]
	off, _ := r.Offer()
	if st == nil || st.ended || st.echo || st.aDlg == nil || st.bDlg == nil || off == nil {
		var n *sdp.Negotiator
		var caps sdp.Caps
		if st != nil && r.Dialog == st.aDlg {
			n, caps = st.negA, st.capsA
		} else if st != nil && r.Dialog == st.bDlg && st.negB != nil {
			n, caps = st.negB, st.capsB
		}
		if n == nil {
			_ = r.Reject(481)
			return
		}
		if err := r.AcceptSDP(n, caps); err == nil && st != nil && r.Dialog == st.aDlg {
			if s, ok := streamOf(n.Remote()); ok {
				b.cfg.Media.Update(st.midA, s.remote, s.pt, s.dtmf, holding(s.dir))
			}
		}
		return
	}
	fromA := r.Dialog == st.aDlg
	so, ok := streamOf(off)
	if !ok {
		_ = r.Reject(488)
		return
	}
	// the other leg gets our offer with the same direction
	otherNeg, otherCaps, otherMid := st.negB, st.capsB, st.midB
	myNeg, myCaps, myMid := st.negA, st.capsA, st.midA
	if !fromA {
		otherNeg, otherCaps, otherMid, myNeg, myCaps, myMid = st.negA, st.capsA, st.midA, st.negB, st.capsB, st.midB
	}
	oc := otherCaps
	oc.Dir = so.dir
	offer := sdp.NewOffer(oc, 0, 0)
	if err := otherNeg.SendOffer(offer); err != nil {
		_ = r.Reject(491)
		return
	}
	aCallID, _ := st.a.Req.CallID()
	done := func(code int, resp *syntax.Message) {
		if st.ended || r.Final() {
			return
		}
		if code < 200 || code >= 300 {
			otherNeg.Rollback()
			gone := code == 481 || code == 408 || code == 0 // the other dialog is gone or unreachable (RFC 3261 §12.2.1.2)
			if code == 0 {
				code = 500
			}
			_ = r.Reject(code) // 491 stays 491 (B2B-012)
			if gone {
				b.hangupBoth(st, fmt.Sprintf("other leg: %d to a re-INVITE", code)) // B2B-010
			}
			return
		}
		ans, err := ua.TakeAnswer(otherNeg, resp)
		sa, ok := streamOf(ans)
		if err != nil || !ok {
			_ = r.Reject(488)
			return
		}
		b.cfg.Media.Update(otherMid, sa.remote, sa.pt, sa.dtmf, holding(sa.dir))
		if err := r.AcceptSDP(myNeg, myCaps); err == nil {
			b.cfg.Media.Update(myMid, so.remote, so.pt, so.dtmf, holding(so.dir))
		}
	}
	opts := ua.ReinviteOpts{ContentType: ua.SDPType, Body: offer.Bytes(), NoRetry: true} // 491 goes back at once (B2B-012)
	if fromA {
		if err := st.b.Reinvite(opts, done); err != nil {
			otherNeg.Rollback()
			_ = r.Reject(500)
		}
		return
	}
	b.cfg.Server.Reinvite(st.aDlg, opts, done) // done runs on this shard
	_ = aCallID
}
