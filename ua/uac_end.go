package ua

// Ending outgoing calls: ACK, BYE, CANCEL, transaction failures and the
// clean-up of dialogs (UAC-005..UAC-008, UAC-012).

import (
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// byeInfo remembers what a BYE needs to be sent again after a 401/407.
type byeInfo struct {
	d     *Dialog
	tries int
}

// sendBye sends a BYE for d. c, when set, is told when it ends.
func (u *UAC) sendBye(d *Dialog, c *OutCall) {
	if c != nil { // one BYE per call, whoever asks first (hang-up, timer, failed UPDATE)
		if c.byeOut {
			return
		}
		c.byeOut = true
	}
	owner := c
	if owner == nil {
		owner = &OutCall{CallID: d.ID.CallID, dlg: d, done: true} // fork: no events
		owner.early = map[string]*Dialog{d.ID.RemoteTag: d}
	}
	u.sendByeOwner(d, owner, 0)
}

// sendByeOwner builds and sends one BYE; tries counts the authenticated resends so far.
func (u *UAC) sendByeOwner(d *Dialog, owner *OutCall, tries int) {
	bye, err := d.NewRequest("BYE")
	if err != nil {
		return
	}
	u.addAuth(d, bye)
	ref, err := u.cl.SendRef(bye, d.NextHop(), u)
	if err != nil {
		u.endCall(owner, "bye send failed")
		return
	}
	u.byeTx[ref.Branch] = owner
	u.byeInfo[ref.Branch] = &byeInfo{d: d, tries: tries}
}

// cancelCall runs on the shard: CANCEL before the answer, BYE after (UAC-005..008).
func (u *UAC) cancelCall(c *OutCall) {
	if c.done {
		return
	}
	if c.dlg != nil && c.state == CallAnswered {
		u.sendBye(c.dlg, c)
		return
	}
	if c.state != CallCalling && c.state != CallRinging {
		return
	}
	c.cancel = true
	stopT(&c.ringT)
	if d := u.cancelTimeout(); d > 0 && c.cancelT == nil && u.sched != nil {
		c.cancelT = u.sched.AfterFunc(d, func() { // the 487 never came
			c.cancelT = nil
			if c.done || c.dlg != nil {
				return
			}
			u.Stats.CancelTimeouts.Add(1)
			delete(u.calls, c.ref.Branch)
			u.fail(c, 408, "no answer to CANCEL")
		})
	}
	err := u.cl.Cancel(c.ref, u, func(err error) {
		// too late: the final response was already received, nothing to do
		u.log.Debug("CANCEL not sent", "call_id", c.CallID, "err", err.Error())
	})
	if err != nil {
		u.log.Warn("CANCEL failed", "call_id", c.CallID, "err", err.Error())
	}
}

// endCall finishes a call or fork dialog after its BYE, or after a BYE from the remote.
func (u *UAC) endCall(c *OutCall, reason string) {
	if c.reason != "" {
		reason = c.reason
	}
	if c.dlg != nil {
		u.dropDialog(c.dlg)
	}
	for _, d := range c.early {
		u.dropDialog(d)
	}
	if c.dlg != nil && !c.endedReported() {
		c.state = CallEnded
		c.done = true
		if c.h != nil {
			c.h.OnEnded(c, reason)
		}
	}
}

func (c *OutCall) endedReported() bool { return c.state == CallEnded }

// cseqOf is the CSeq number of the INVITE a response answers; the ACK uses it.
func cseqOf(resp *syntax.Message, d *Dialog) uint32 {
	if cs, err := resp.CSeq(); err == nil {
		return cs.Num
	}
	return d.inviteCSeq
}

func (u *UAC) dropDialog(d *Dialog) {
	d.stopSess()
	abortUpdate(d)
	abortRefer(d)
	abortReinvite(d)
	d.stopInRe()
	if d.State != Terminated {
		d.State = Terminated
	}
	delete(u.dlgs, dlgKey(d.ID))
	u.gone.add(dlgKey(d.ID))
	u.refresh()
}

// remoteBye is called by the Server for a BYE inside one of our dialogs.
func (u *UAC) remoteBye(d *Dialog) {
	if c := d.call; c != nil && c.dlg == d && !c.endedReported() {
		u.endCall(c, "remote bye")
		return
	}
	u.dropDialog(d) // a fork we were about to BYE
}

// HandleStray handles a response that matches no transaction. A repeated 2xx
// for an INVITE after the transaction ended is ACKed again (DLG-016).
func (u *UAC) HandleStray(resp *syntax.Message) bool {
	if resp.IsRequest || resp.StatusCode < 200 || resp.StatusCode > 299 {
		return false
	}
	if cs, err := resp.CSeq(); err != nil || cs.Method != "INVITE" {
		return false
	}
	callID, from, to, ok := ids(resp)
	if !ok {
		return false
	}
	d := u.dlgs[reqKey(callID, to, from)] // response: From is ours, To is the remote tag
	if d == nil || d.State != Confirmed {
		return false
	}
	u.ack(d, cseqOf(resp, d))
	u.Stats.ReACK.Add(1)
	return true
}

// OnTimeout implements transaction.TU.
func (u *UAC) OnTimeout(tx transaction.Tx) { u.txFailed(tx, "timeout") }

// OnTransportError implements transaction.TU.
func (u *UAC) OnTransportError(tx transaction.Tx, err error) { u.txFailed(tx, "transport error") }

func (u *UAC) txFailed(tx transaction.Tx, reason string) {
	ct, ok := tx.(transaction.ClientTx)
	if !ok {
		return
	}
	b := branchOf(ct.Request())
	switch ct.Request().Method {
	case "INVITE": // UAC-012
		if c := u.calls[b]; c != nil && c.dlg == nil {
			delete(u.calls, b)
			if u.nextTarget(c) { // Timer B or a transport error: the next server (RSV-010)
				return
			}
			u.fail(c, 0, reason)
		}
	case "BYE":
		if c := u.byeTx[b]; c != nil {
			delete(u.byeTx, b)
			delete(u.byeInfo, b)
			u.endCall(c, "bye "+reason)
		}
	}
}

// OnTerminated implements transaction.TU: the INVITE transaction is over, so
// the call stops being tracked by branch. Confirmed dialogs stay in the store.
func (u *UAC) OnTerminated(tx transaction.Tx) {
	ct, ok := tx.(transaction.ClientTx)
	if !ok || ct.Request().Method != "INVITE" {
		return
	}
	b := branchOf(ct.Request())
	if c := u.calls[b]; c != nil {
		delete(u.calls, b)
		if c.dlg == nil {
			u.endEarly(c)
		}
	}
	u.refresh()
}

func (u *UAC) OnRequest(transaction.ServerTx, *syntax.Message) {}
func (u *UAC) OnStray(in transport.Inbound) {
	if in.Msg != nil {
		u.HandleStray(in.Msg)
	}
}
