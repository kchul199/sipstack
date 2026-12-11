package b2b

// The caller's side: the incoming call (A leg), its answer and its end.

import (
	"net/netip"
	"strings"
	"time"

	"sipstack/cdr"
	"sipstack/mctl"
	"sipstack/sdp"
	"sipstack/syntax"
	"sipstack/ua"
)

// OnInvite takes a new incoming call (A leg).
func (b *B2B) OnInvite(c *ua.Call) {
	if r, _, ok := c.Replaces(); ok {
		b.takeOver(c, r)
		return
	}
	pre := &state{}
	if !b.admit(c, pre) {
		return // refused by the SBC policy (SBC-002..004)
	}
	callID, _ := c.Req.CallID()
	p, err := b.Table.Open(callID)
	if err != nil {
		_ = c.RejectWith(503, [2]string{"Retry-After", "5"}) // B2B-016
		release(pre)
		b.emitRefused(c, 503, cdr.Overload, err.Error(), pre.trunk, pre.numbers)
		return
	}
	off, err := c.Offer()
	if err != nil || off == nil {
		b.Table.Remove(p)
		release(pre)
		_ = c.Reject(488) // v0: an early offer is required
		b.emitRefused(c, 488, cdr.Refused, "no offer", pre.trunk, pre.numbers)
		return
	}
	st := &state{p: p, a: c, offerA: off, midA: b.cfg.Mids.Next(), negA: sdp.NewNegotiator(uint64(len(callID)) + 1),
		trunk: pre.trunk, release: pre.release, numbers: pre.numbers}
	st.start = time.Now()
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
			st.capsA = b.caps(st.trunk, addr, port)
			if b.cfg.ICE {
				if cr, err := sdp.NewICECreds(); err == nil {
					st.capsA.ICE = &cr
				}
			}
			if fp := b.cfg.Media.Fingerprint(st.midA); b.cfg.DTLS && fp != "" {
				st.capsA.DTLS = sdp.NewDTLSCaps(fp)
			}
			// an offer we cannot answer (no common codec, or SRTP the policy does
			// not allow) gets 488 before any B leg rings (SRT-013)
			if _, err := sdp.Answer(st.offerA, st.capsA, 0, 0); err != nil {
				b.fail(st, 488, err.Error())
				return
			}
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

// answerA answers the A leg and starts its media (echo, or bridged to B).
func (b *B2B) answerA(st *state, mode string) bool {
	d, err := st.a.AcceptSDP(st.negA, st.capsA)
	if err != nil {
		b.fail(st, 488, err.Error())
		return false
	}
	st.aDlg = d
	if st.answer.IsZero() {
		st.answer = time.Now()
	}
	sa, ok := legOf(st.negA.Local(), st.offerA)
	if ans, ok2 := streamOf(st.negA.Local()); ok && ok2 {
		sa.pt = ans.pt // we send what our answer chose
	}
	if !ok || mode == "" { // "" : started already (bot)
		st.p.Set(st.p.A, Connected, "", 0)
		return true
	}
	b.cfg.Media.Start(st.midA, sa.params(), mode, nil, func(err error) {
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
	if st.code == 0 {
		st.code, st.reason = code, reason
	}
	b.finish(st)
}

// finish releases media and the table entry once.
func (b *B2B) finish(st *state) {
	if st.ended {
		return
	}
	st.ended = true
	release(st)
	st.p.Set(st.p.A, Ended, "", 0)
	if st.p.B != nil {
		st.p.Set(st.p.B, Ended, "", 0)
	}
	reason := st.endReason
	if reason == "" {
		reason = "caller_hangup"
	}
	b.releaseA(st, reason)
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
	if st.reason == "" {
		st.reason = reason
	}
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
			if st.cause == "" {
				st.cause, st.code = cdr.Cancelled, 487
			}
			if c.CancelQ850 != 0 {
				st.q850 = c.CancelQ850 // the caller's cause goes to the CDR and the bot (RSN-001, RSN-002)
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
			if d.PeerQ850 != 0 {
				st.q850 = d.PeerQ850 // the caller's cause outlives the dialog (RSN-002)
			}
			if st.moving || st.aRemote != "" {
				return // replaced (RFC 3891): the call goes on with the new A leg
			}
			if st.endReason == "" && strings.Contains(strings.ToLower(reason), "session") {
				st.endReason = "session_timer"
			}
			if st.endReason == "" && st.xfer == xferAttended && st.referred {
				st.endReason = "transferred" // the caller's side joined the agent and hung up on us first
			}
			b.hangupBoth(st, "a: "+reason)
		}
	}
}

// answerBot connects the bot before the 200 (D-28): 180 while the media
// process reaches the bot engine, then the answer; 503 when it cannot.
func (b *B2B) answerBot(st *state, callID string) {
	_ = st.a.Ringing()
	ans, err := sdp.Answer(st.offerA, st.capsA, 0, 0) // what AcceptSDP will answer: same caps, same key
	if err != nil {
		b.fail(st, 488, err.Error()) // no common codec, or SRTP the policy does not allow (SRT-013)
		return
	}
	sa, ok := legOf(ans, st.offerA)
	if !ok {
		b.fail(st, 488, "no usable audio")
		return
	}
	if a, ok := streamOf(ans); ok {
		sa.pt = a.pt // what our answer chose
	}
	id := st.a.CallerID()
	bot := &mctl.BotArgs{Direction: "inbound", To: st.a.Req.RequestURI.User, Privacy: id.Restricted, CallerIDSource: "from"}
	if !id.Restricted {
		bot.From = id.Number
	}
	if id.Source == ua.IDPAISIP || id.Source == ua.IDPAITel {
		bot.CallerIDSource = "pai"
	}
	bot.DivertedFrom, bot.DiversionWhy = diversionOf(st.a.Req) // VBG-028
	b.cfg.Media.Start(st.midA, sa.params(), "bot", bot, func(err error) {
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

// release frees the call's SBC slot once.
func release(st *state) {
	if st.release != nil {
		st.release()
		st.release = nil
	}
}
