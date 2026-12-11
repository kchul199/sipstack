package b2b

// Requests inside a call: UPDATE and re-INVITE passed between the legs.

import (
	"fmt"

	"sipstack/sdp"
	"sipstack/syntax"
	"sipstack/ua"
)

// side is one leg's media: its negotiator, our capabilities and its media call ID.
type side struct {
	neg  *sdp.Negotiator
	caps sdp.Caps
	mid  string
}

// sideOf is the media side of dialog d in the pair (ok false: not one of its legs).
func (st *state) sideOf(d *ua.Dialog) (side, bool) {
	switch {
	case d == nil:
	case d == st.aDlg:
		return side{st.negA, st.capsA, st.midA}, true
	case d == st.bDlg && st.negB != nil:
		return side{st.negB, st.capsB, st.midB}, true
	}
	return side{}, false
}

// OnUpdate answers an UPDATE on its own leg (RFC 3311): a session refresh
// stays on that leg (B2B-013); an offer is answered with that leg's media.
func (b *B2B) OnUpdate(u *ua.Update) {
	d := u.Dialog
	if d == nil {
		_ = u.Reject(481)
		return
	}
	var sd side
	ok := false
	if x := b.remote[d.ID.CallID]; x != nil && x.dlg == d {
		sd, ok = side{x.neg, x.caps, x.midA}, true
	} else if p, _ := b.Table.Find(d.ID.CallID); p != nil {
		if st := b.st[p]; st != nil && !st.ended {
			if off, _ := u.Offer(); d == st.aDlg {
				st.renewICE(off) // an ICE restart (ICE-014)
			}
			sd, ok = st.sideOf(d)
		}
	}
	if !ok {
		_ = u.Reject(481)
		return
	}
	if off, _ := u.Offer(); off == nil {
		_ = u.Accept("", nil) // a refresh (session timer or target)
		return
	}
	if err := u.AcceptSDP(sd.neg, sd.caps); err == nil {
		b.applyRemote(sd)
	}
}

// applyRemote points the side's media at what its negotiator agreed.
func (b *B2B) applyRemote(sd side) {
	if s, ok := legOf(sd.neg.Local(), sd.neg.Remote()); ok {
		b.cfg.Media.Update(sd.mid, s.params(), holding(s.dir))
	}
}

// OnReinvite passes a re-INVITE (hold, resume) of one leg to the other and
// answers it with the other's result (B2B-012). A re-INVITE that has nothing
// to pass (no offer, one leg only, echo) is answered on its own leg.
func (b *B2B) OnReinvite(r *ua.Reinvite) {
	if x := b.remote[r.Dialog.ID.CallID]; x != nil && x.dlg == r.Dialog { // a replacing A leg: answered here
		if err := r.AcceptSDP(x.neg, x.caps); err == nil {
			b.applyRemote(side{x.neg, x.caps, x.midA})
		}
		return
	}
	p, _ := b.Table.Find(r.Dialog.ID.CallID)
	st := b.st[p]
	off, _ := r.Offer()
	if st != nil && r.Dialog == st.aDlg {
		st.renewICE(off) // an ICE restart (ICE-014)
	}
	if st == nil || st.ended || st.echo || st.aDlg == nil || st.bDlg == nil || off == nil {
		b.answerOwn(r, st)
		return
	}
	b.passReinvite(r, st, off)
}

// answerOwn answers a re-INVITE with its own leg's media.
func (b *B2B) answerOwn(r *ua.Reinvite, st *state) {
	if st == nil {
		_ = r.Reject(481)
		return
	}
	sd, ok := st.sideOf(r.Dialog)
	if !ok {
		_ = r.Reject(481)
		return
	}
	if err := r.AcceptSDP(sd.neg, sd.caps); err == nil && r.Dialog == st.aDlg {
		b.applyRemote(sd)
	}
}

// passReinvite sends the other leg an offer with the same direction and
// answers r with the result.
func (b *B2B) passReinvite(r *ua.Reinvite, st *state, off *sdp.Session) {
	so, ok := streamOf(off)
	if !ok {
		_ = r.Reject(488)
		return
	}
	fromA := r.Dialog == st.aDlg
	mine, other := side{st.negA, st.capsA, st.midA}, side{st.negB, st.capsB, st.midB}
	if !fromA {
		mine, other = other, mine
	}
	oc := other.caps
	oc.Dir = so.dir
	offer := sdp.NewOffer(oc, 0, 0)
	sdp.KeepDTLS(offer, other.neg.Local()) // a DTLS leg is re-offered DTLS (DTL-018)
	if err := other.neg.SendOffer(offer); err != nil {
		_ = r.Reject(491)
		return
	}
	done := func(code int, resp *syntax.Message) { b.reinviteDone(r, st, mine, other, so, code, resp) }
	opts := ua.ReinviteOpts{ContentType: ua.SDPType, Body: offer.Bytes(), NoRetry: true} // 491 goes back at once (B2B-012)
	if fromA {
		if err := st.b.Reinvite(opts, done); err != nil {
			other.neg.Rollback()
			_ = r.Reject(500)
		}
		return
	}
	b.cfg.Server.Reinvite(st.aDlg, opts, done) // done runs on this shard
}

// reinviteDone answers the passed re-INVITE r with the other leg's result.
func (b *B2B) reinviteDone(r *ua.Reinvite, st *state, mine, other side, so stream, code int, resp *syntax.Message) {
	if st.ended || r.Final() {
		return
	}
	if code < 200 || code >= 300 {
		other.neg.Rollback()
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
	ans, err := ua.TakeAnswer(other.neg, resp)
	sa, ok := legOf(other.neg.Local(), ans)
	if err != nil || !ok {
		_ = r.Reject(488)
		return
	}
	b.cfg.Media.Update(other.mid, sa.params(), holding(sa.dir))
	if err := r.AcceptSDP(mine.neg, mine.caps); err == nil {
		if s, ok := legOf(mine.neg.Local(), mine.neg.Remote()); ok {
			so.srtp, so.dtls, so.ice = s.srtp, s.dtls, s.ice // the keys, DTLS and ICE of the offer just answered (SRT-016, DTL-018)
		}
		b.cfg.Media.Update(mine.mid, so.params(), holding(so.dir))
	}
}
