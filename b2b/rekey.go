package b2b

import (
	"crypto/rand"

	"sipstack/sdp"
	"sipstack/syntax"
	"sipstack/ua"
)

// rekey re-offers the leg mid with a new SDES key when one of its keys
// nears its limit (SRT-026, RFC 3711 §9.2, RFC 4568 §7.1.4). The answer's
// keys go to the media process; until then the old keys run. One at a
// time: the warnings of a leg's other contexts that come meanwhile are
// covered by it.
func (b *B2B) rekey(st *state, mid string) {
	if st.rekeying || !st.answered() {
		return
	}
	var sd side
	var dlg *ua.Dialog
	switch {
	case mid == st.midA && st.aDlg != nil:
		sd, dlg = side{st.negA, st.capsA, st.midA}, st.aDlg
	case mid == st.midB && st.bDlg != nil && st.negB != nil:
		sd, dlg = side{st.negB, st.capsB, st.midB}, st.bDlg
	default:
		return
	}
	cur, ok := legOf(sd.neg.Local(), sd.neg.Remote())
	if !ok || cur.srtp == nil || sd.caps.SRTP == sdp.SRTPOff {
		return // not an SDES leg
	}
	c := sd.caps
	c.SRTPKey = make([]byte, sdp.SRTPKeyLen)
	_, _ = rand.Read(c.SRTPKey)
	c.SRTP = sdp.SRTPRequired // the offer carries the new key (RTP/SAVP)
	c.Dir = cur.dir
	offer := sdp.NewOffer(c, 0, 0)
	if err := sd.neg.SendOffer(offer); err != nil {
		return // an offer is out already; the next warning tries again
	}
	st.rekeying = true
	b.Stats.Rekeys.Add(1)
	done := func(code int, resp *syntax.Message) { b.rekeyDone(st, sd, c, dlg, code, resp) }
	opts := ua.ReinviteOpts{ContentType: ua.SDPType, Body: offer.Bytes()}
	if dlg == st.aDlg {
		b.cfg.Server.Reinvite(dlg, opts, done)
		return
	}
	if err := st.b.Reinvite(opts, done); err != nil {
		sd.neg.Rollback()
		st.rekeying = false
		b.Stats.RekeyFailed.Add(1)
	}
}

func (b *B2B) rekeyDone(st *state, sd side, c sdp.Caps, dlg *ua.Dialog, code int, resp *syntax.Message) {
	st.rekeying = false
	if st.ended {
		return
	}
	if code < 200 || code >= 300 {
		sd.neg.Rollback()
		b.Stats.RekeyFailed.Add(1) // the old keys go on to their limit (SRT-008)
		return
	}
	ans, err := ua.TakeAnswer(sd.neg, resp)
	s, ok := legOf(sd.neg.Local(), ans)
	if err != nil || !ok || s.srtp == nil {
		b.Stats.RekeyFailed.Add(1)
		return
	}
	c.SRTP = sd.caps.SRTP
	if dlg == st.aDlg {
		st.capsA = c // later answers on this leg use the new key
	} else {
		st.capsB = c
	}
	b.cfg.Media.Update(sd.mid, s.params(), holding(s.dir))
}
