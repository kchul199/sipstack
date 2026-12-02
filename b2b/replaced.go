package b2b

// Replaces of an A leg (RFC 3891): the new A leg may live on another shard.

import (
	"strings"

	"sipstack/sdp"
	"sipstack/ua"
)

// remoteA is an A leg that replaced the A leg of a pair on another shard.
type remoteA struct {
	oldID string // the replaced A leg's Call-ID: where the pair lives
	dlg   *ua.Dialog
	midA  string
	neg   *sdp.Negotiator
	caps  sdp.Caps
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
