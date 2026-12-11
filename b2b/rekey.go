package b2b

import (
	"bytes"
	"crypto/rand"
	mrand "math/rand/v2"
	"time"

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
	// our last description with the new key: the same m= lines and our own
	// direction, so a held call stays held (RFC 3264 §8, review F3, R10)
	offer, ok := sdp.ReKey(sd.neg.Local(), c.SRTPKey)
	if !ok {
		return
	}
	if err := sd.neg.SendOffer(offer); err != nil {
		b.rekeyLater(st, mid) // another offer is out: try again after it (review F4)
		return
	}
	st.rekeying = true
	b.Stats.Rekeys.Add(1)
	done := func(code int, resp *syntax.Message) { b.rekeyDone(st, sd, c, dlg, cur, code, resp) }
	opts := ua.ReinviteOpts{ContentType: ua.SDPType, Body: offer.Bytes(), NoRetry: true} // a 491 comes back here: rekeyLater retries with a new offer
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

// rekeyGlare is the wait before re-keying again after a 491 or a crossing
// offer (RFC 3261 §14.1: 2.1 to 4 s for the side that did not start the
// call; we use it on both legs). Tests shorten it.
var rekeyGlare = func() time.Duration { return 2100*time.Millisecond + mrand.N(1900*time.Millisecond) } //nolint:gosec // timing jitter, not a secret

// rekeyTriesMax bounds the retries of one re-keying.
const rekeyTriesMax = 3

// rekeyLater tries the re-keying of mid again after the glare wait, at most
// rekeyTriesMax times: the key warning came once and does not come again
// (review F4, R11).
func (b *B2B) rekeyLater(st *state, mid string) {
	if st.rekeyTries >= rekeyTriesMax {
		b.Stats.RekeyFailed.Add(1)
		return
	}
	st.rekeyTries++
	cid, _ := st.a.Req.CallID()
	time.AfterFunc(rekeyGlare(), func() {
		b.post(cid, func() {
			if !st.ended {
				b.rekey(st, mid)
			}
		})
	})
}

func (b *B2B) rekeyDone(st *state, sd side, c sdp.Caps, dlg *ua.Dialog, cur stream, code int, resp *syntax.Message) {
	st.rekeying = false
	if st.ended {
		return
	}
	if code == 491 {
		sd.neg.Rollback()
		b.rekeyLater(st, sd.mid) // glare: again after the wait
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
	st.rekeyTries = 0
	if bytes.Equal(s.srtp.Rx, cur.srtp.Rx) {
		// the peer kept its key: our receive side goes on to its limit
		// (RFC 4568 §7.1.4 lets it; counted so the operator sees it, R11)
		b.Stats.RekeyFailed.Add(1)
	}
	c.SRTP = sd.caps.SRTP
	if dlg == st.aDlg {
		st.capsA = c // later answers on this leg use the new key
	} else {
		st.capsB = c
	}
	b.cfg.Media.Update(sd.mid, s.params(), holding(s.dir))
}
