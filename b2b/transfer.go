package b2b

// Transfers asked by the bot: REFER, bridge, attended, and the last resort.

import (
	"encoding/json"
	"strings"

	"sipstack/syntax"
	"sipstack/ua"
)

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
	st.xfer, st.b, st.bDlg = xferNone, nil, nil
	if st.midB != "" {
		b.cfg.Media.Release(st.midB, "")
		st.midB = ""
	}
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
	st.xferKind, st.xferHost = a.Mode, hostOf(target) // the record's transfer (CDR-001)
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
		if st.b != nil || st.bridging() {
			b.cfg.Media.TransferResult(st.midA, false, 0, "a transfer is in progress")
			return
		}
		from := "sip:vbgw@" + b.cfg.Host
		if b.cfg.From != nil {
			from = b.cfg.From(st.a)
		}
		st.xfer = xferBridge
		if a.Mode == "attended" {
			st.xfer = xferAttended
		}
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

// lastResort bridges a call whose bot is gone (it hung up or was lost) to
// target, if one is set; it reports whether the bridge is under way. If it
// then fails the call ends (no bot to go back to).
func (b *B2B) lastResort(st *state, target string) bool {
	if target == "" || st.b != nil || st.bridging() || !st.answered() {
		return false
	}
	st.botLost = true
	raw, _ := json.Marshal(map[string]string{"target": target, "mode": "bridge"})
	b.botTransfer(st, raw)
	return st.bridging()
}
