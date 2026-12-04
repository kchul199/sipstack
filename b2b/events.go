package b2b

// Events of the media process for a pair.

import (
	"encoding/json"
	"sipstack/cdr"
	"sipstack/mctl"
	"strings"
)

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
	case mctl.EvRxSilence:
		st.endReason = "rx_timeout"
		b.hangupBoth(st, "no media on "+mid)
	case mctl.EvBotHangup: // VBG-007: the bot ends the call; to BotHangupTarget if set
		if b.lastResort(st, b.cfg.BotHangupTarget) {
			return
		}
		st.endReason = "bot_hangup"
		b.hangupBoth(st, "bot hangup")
	case mctl.EvBotLost: // VBG-010: policy: to BotLostTarget if set, else end the call without notice
		if b.lastResort(st, b.cfg.BotLostTarget) {
			return
		}
		st.endReason, st.cause = "media_error", cdr.BotLost
		b.hangupBoth(st, "bot lost")
	case mctl.EvBotTransfer:
		b.botTransfer(st, a)
	case mctl.EvDTMF: // in a bridge, to a trunk that takes INFO (CMP-004)
		b.onRTPDigit(st, mid, a)
	case mctl.EvReleased: // the media process gave the ports up (lease) or is gone: the call cannot go on
		if strings.Contains(string(a), "media_lost") {
			b.Stats.MediaLost.Add(1)
		}
		if !st.answered() {
			if st.b != nil {
				_ = st.b.Cancel()
			}
			st.cause = cdr.MediaLost
			b.fail(st, 503, "media released "+mid)
			return
		}
		st.endReason = "media_error"
		b.hangupBoth(st, "media released "+mid)
	}
}
