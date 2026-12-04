package b2b

// The B leg: placing it, its responses, its failure and its end.

import (
	"net/netip"
	"time"

	"sipstack/cdr"
	"sipstack/sbc"
	"sipstack/sdp"
	"sipstack/syntax"
	"sipstack/ua"
)

// placeB allocates the B leg's media and sends its INVITE (B2B-002..004, B2B-011).
func (b *B2B) placeB(st *state, aCallID, target, from string) {
	st.midB = b.cfg.Mids.Next()
	bID := CallIDFor(b.cfg.Shard, b.cfg.Shards, b.cfg.Host)
	st.attempt(bID, target)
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
			bt := b.outTrunk(st, target)
			st.bTrunk = bt
			st.capsB = b.caps(bt, addr, port)
			st.negB = sdp.NewNegotiator(uint64(len(bID)) + 7)
			o := ua.InviteOpts{Target: target, From: from, To: target, CallID: bID}
			if b.cfg.ContactFor != nil {
				o.Contact = b.cfg.ContactFor(target) // OUT-003
			}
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
			if bt != nil { // outbound policy of the B leg's trunk (SBC-007, SBC-008, SBC-013)
				applyProfile(&o, sbc.ProfileOf(bt), st.a.Req) // the trunk's equipment (F10)
				o.Headers = b.cfg.SBC.StripOutPairs(bt, o.Headers)
				base := len(st.numbers)
				o.Edit = func(m *syntax.Message) { // runs again for each retry: the changes are set, not added (review D7, F10)
					st.numbers = append(st.numbers[:base:base], b.cfg.SBC.Translate(bt, sbc.Out, m)...)
					b.cfg.SBC.StripOut(bt, m)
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
	st.attemptCode(code)
	if !st.bridging() || !st.answered() {
		b.fail(st, code, reason)
		return
	}
	st.p.Set(st.p.B, Ended, reason, code) // design review D2
	st.xfer, st.b, st.bDlg = xferNone, nil, nil
	if st.botLost { // no bot to go back to
		if st.midB != "" {
			b.cfg.Media.Release(st.midB, "")
			st.midB = ""
		}
		st.endReason, st.cause = "media_error", cdr.BotLost
		b.hangupBoth(st, "bot lost, transfer failed")
		return
	}
	if st.midB != "" {
		b.cfg.Media.Release(st.midB, "")
		st.midB = ""
	}
	b.cfg.Media.TransferResult(st.midA, false, code, reason)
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
	h.st.attemptCode(200)
	b, st := h.b, h.st
	if st.ended {
		_ = c.Hangup()
		return
	}
	st.bDlg = d
	b.Stats.BAnswered.Add(1)
	ans, err := ua.TakeAnswer(st.negB, resp)
	sb, ok := legOf(st.negB.Local(), ans)
	if err != nil || !ok {
		b.hangupBoth(st, "b: no usable answer") // also an answer without the SRTP we required (SRT-013)
		return
	}
	if st.trunk != nil && !st.trunk.PlainBridge && offerSecure(st.offerA) != (sb.srtp != nil) {
		b.cfg.SBC.Refused(st.trunk.Name, sbc.ReasonSRTP) // one leg SRTP, the other plain: not on this trunk (SBC-022)
		b.hangupBoth(st, "b: plain and SRTP legs may not be bridged")
		return
	}
	st.p.Set(st.p.B, Connected, "", 0)
	aCallID, _ := st.a.Req.CallID()
	b.cfg.Media.Start(st.midB, sb.params(), "bridge_only", nil, func(err error) {
		b.post(aCallID, func() {
			if err != nil {
				b.hangupBoth(st, "media start failed")
				return
			}
			b.cfg.Media.Send(st.midB, true) // we sent the ACK: B may get media
			if st.ended {
				return
			}
			if st.xfer == xferAttended && st.aDlg != nil {
				b.handOver(st, c)
				return
			}
			if st.bridging() && st.answered() { // the bot's bridge transfer: the bridge tells the bot (ok, then end)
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

func (h *bHandler) OnFailed(c *ua.OutCall, code int, reason string) {
	st := h.st
	if st.ended {
		return
	}
	st.q850 = c.Q850()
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
	if !st.bridging() || !st.answered() {
		code = aStatus(code) // B's status for A (B2B-007); the bot hears B's own code
	}
	h.b.bFailed(st, code, "b: "+reason)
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
	case 420, 421: // about extensions we asked of B, not of A (review F7)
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
	if d := st.bDlg; d != nil && d.PeerQ850 != 0 {
		st.q850 = d.PeerQ850 // the callee's cause (RSN-002)
	}
	st.p.Set(st.p.B, Ended, reason, 0)
	if st.xfer == xferAttended { // replaced at the agent during an attended transfer: wait for the REFER result
		st.bDlg = nil
		if st.midB != "" {
			h.b.cfg.Media.Release(st.midB, "")
			st.midB = ""
		}
		return
	}
	h.b.hangupBoth(st, "b: "+reason)
}

// offerSecure reports whether an offer's audio is RTP/SAVP: the A leg is
// SRTP when we answer it (the policy was checked before the B leg).
func offerSecure(off *sdp.Session) bool {
	for _, m := range off.Media {
		if m.Type == "audio" && !m.Rejected() {
			return m.Proto == "RTP/SAVP"
		}
	}
	return false
}
