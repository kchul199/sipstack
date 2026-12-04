package b2b

// DTMF in INFO (M5 F10, CMP-004): a trunk whose profile says dtmf "info"
// sends and takes digits as INFO with application/dtmf-relay. A digit from
// the caller goes to the bot, or across a bridge to the other leg in the
// way that leg's trunk wants (INFO or RFC 4733 from the media process).

import (
	"encoding/json"
	"strings"

	"sipstack/sbc"
	"sipstack/syntax"
	"sipstack/ua"
)

// dtmfMedia is a Media that can play digits out of a leg as RFC 4733 and
// hand digits that came as INFO to the leg's bot (MctlMedia, MediaPool).
type dtmfMedia interface {
	DTMF(mid, digits string)
	DigitIn(mid, digits string)
}

// OnInfo implements ua.InfoHandler.
func (b *B2B) OnInfo(d *ua.Dialog, req *syntax.Message) int {
	ct, _ := req.Headers.Get("Content-Type")
	if !strings.EqualFold(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]), ua.DTMFRelay) {
		return 415
	}
	digit, _, err := ua.ParseDTMFRelay(req.Body)
	if err != nil {
		return 400
	}
	p, _ := b.Table.Find(d.ID.CallID)
	st := b.st[p]
	if st == nil || st.ended {
		return 481
	}
	b.Stats.InfoDigits.Add(1)
	switch {
	case d == st.aDlg && st.bDlg == nil: // the caller, to its bot
		if m, ok := b.cfg.Media.(dtmfMedia); ok {
			m.DigitIn(st.midA, string(digit))
		}
	case d == st.aDlg:
		b.digitTo(st, false, digit)
	case d == st.bDlg:
		b.digitTo(st, true, digit)
	}
	return 200
}

// digitTo sends a digit to the caller (toA) or the B leg, as its trunk's
// profile wants.
func (b *B2B) digitTo(st *state, toA bool, digit byte) {
	d, mid, t := st.bDlg, st.midB, st.bTrunk
	if toA {
		d, mid, t = st.aDlg, st.midA, st.trunk
	}
	if d == nil {
		return
	}
	if sbc.ProfileOf(t).DTMF == "info" {
		if err := b.cfg.Server.SendInfo(d, ua.DTMFRelay, ua.DTMFRelayBody(digit, 100)); err == nil {
			b.Stats.InfoDigitsSent.Add(1)
		}
		return
	}
	if m, ok := b.cfg.Media.(dtmfMedia); ok {
		m.DTMF(mid, string(digit))
	}
}

// onRTPDigit takes a digit the media process heard as RFC 4733 on mid: in
// a bridge to a leg whose trunk takes INFO it goes on as INFO.
func (b *B2B) onRTPDigit(st *state, mid string, a json.RawMessage) {
	var ev struct {
		Digit string `json:"digit"`
	}
	if json.Unmarshal(a, &ev) != nil || len(ev.Digit) != 1 || st.bDlg == nil || st.aDlg == nil {
		return
	}
	toA := mid == st.midB
	t := st.bTrunk
	if toA {
		t = st.trunk
	}
	if sbc.ProfileOf(t).DTMF != "info" {
		return // RFC 4733 crosses the bridge in the media process
	}
	d := st.bDlg
	if toA {
		d = st.aDlg
	}
	if err := b.cfg.Server.SendInfo(d, ua.DTMFRelay, ua.DTMFRelayBody(ev.Digit[0], 100)); err == nil {
		b.Stats.InfoDigitsSent.Add(1)
	}
}
