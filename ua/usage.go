package ua

import (
	"math/rand/v2"

	"sipstack/internal/shard"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// In-dialog requests of ours, for either side of a dialog (S1-06). The code
// that sends an UPDATE, takes its answer, retries after 491 and refreshes a
// session timer is written once here. The side that owns the dialog (Server
// for incoming calls, UAC for outgoing ones) supplies what differs through
// dialogOwner: the Contact, credentials, how a lost dialog is ended, and the
// statistics. REFER and NOTIFY (M4 S2) and the B2BUA (S3) use the same layer.

// dialogOwner is what the role-neutral code needs from the side of a dialog.
type dialogOwner interface {
	// ownerReady reports whether d can carry a request of ours now (the call
	// is answered and a sender exists).
	ownerReady(d *Dialog) bool
	ownerContact(d *Dialog) string
	// ownerSend sends req inside d with tu as its transaction user, adding
	// credentials where the side keeps them (UAC-017).
	ownerSend(d *Dialog, req *syntax.Message, tu transaction.TU) error
	// ownerLost ends d after a request of ours found it gone (408, 481, no
	// answer: RFC 3261 §12.2.1.2, UPD-010).
	ownerLost(d *Dialog, reason string)
	// ownerHangup ends d with a BYE of ours (session timer expiry, SST-012).
	ownerHangup(d *Dialog, reason string)
	// ownerACK sends the ACK for a 2xx to our re-INVITE with CSeq number cseq.
	ownerACK(d *Dialog, cseq uint32)
	// ownerReauth adds credentials after a 401/407 to an in-dialog request;
	// false when this side has none or tries ran out (UAC-017).
	ownerReauth(d *Dialog, resp *syntax.Message, tries int) bool
	ownerMaxReinvites() int
	// ownerReinviteRefresh refreshes the session by re-INVITE when the peer
	// does not allow UPDATE (SST-009). false: this side cannot.
	ownerReinviteRefresh(d *Dialog, fn func(int, *syntax.Message)) bool
	ownerSched() shard.Scheduler
	ownerRand() float64
	ownerCount(ev usageEvent)
}

type usageEvent int

const (
	evUpdateOut usageEvent = iota
	evSessRefresh
	evSessBye
	evReinviteOut
	evReinviteOK
	evReACK
	evGlare
)

// updState is an UPDATE of ours in progress (UPD-008). It is the transaction
// user of the UPDATE it sends.
type updState struct {
	own   dialogOwner
	d     *Dialog
	o     ReinviteOpts
	fn    func(code int, resp *syntax.Message)
	tries int
	timer timer
	done  bool
}

// startUpdate sends an UPDATE inside d. fn gets the final code and response,
// or 0 and nil when it could not be sent, timed out or the dialog ended first
// (UPD-008, UPD-010, UPD-011). A 491 is retried once after the glare delay
// (UPD-009).
func startUpdate(own dialogOwner, d *Dialog, o ReinviteOpts, fn func(int, *syntax.Message)) {
	if d == nil || d.State != Confirmed || d.upd != nil || !d.peerUpdate || !own.ownerReady(d) {
		fn(0, nil)
		return
	}
	st := &updState{own: own, d: d, o: o, fn: fn}
	d.upd = st
	st.send()
}

func (st *updState) send() {
	d := st.d
	req, err := buildUpdate(d, st.own.ownerContact(d), st.o)
	if err != nil {
		st.finish(0, nil)
		return
	}
	if err := st.own.ownerSend(d, req, st); err != nil {
		st.finish(0, nil)
		return
	}
	st.own.ownerCount(evUpdateOut)
}

func (st *updState) finish(code int, resp *syntax.Message) {
	if st.done {
		return
	}
	st.done = true
	d := st.d
	if d.upd == st {
		d.upd = nil
	}
	if code >= 200 && code < 300 {
		if cts, err := resp.Contact(); err == nil && len(cts) > 0 { // target refresh (RFC 3311 §5.2)
			d.RemoteTarget = cts[0].URI.Clone()
		}
		if len(st.o.Body) > 0 {
			d.lastCT, d.lastBody = st.o.ContentType, st.o.Body
		}
	}
	if (code == 0 || code == 408 || code == 481) && d.State != Terminated { // UPD-010: the dialog is gone
		st.own.ownerLost(d, "update failed")
	}
	if st.fn != nil {
		st.fn(code, resp)
	}
}

// abort ends the UPDATE when the dialog ends; fn gets 0.
func (st *updState) abort() {
	if st.timer != nil {
		st.timer.Stop()
		st.timer = nil
	}
	if st.done {
		return
	}
	st.done = true
	if st.d.upd == st {
		st.d.upd = nil
	}
	if st.fn != nil {
		st.fn(0, nil)
	}
}

// abortUpdate ends an UPDATE of ours on d, if any.
func abortUpdate(d *Dialog) {
	if d.upd != nil {
		d.upd.abort()
	}
}

// OnResponse implements transaction.TU.
func (st *updState) OnResponse(_ transaction.ClientTx, resp *syntax.Message) {
	code := resp.StatusCode
	switch {
	case code < 200 || st.done:
	case code == 491 && st.tries == 0:
		st.tries++
		st.timer = st.own.ownerSched().AfterFunc(GlareDelay(st.d.uac, st.own.ownerRand()), func() {
			st.timer = nil
			if st.d.upd == st && !st.done {
				st.send()
			}
		})
	default:
		st.finish(code, resp)
	}
}

// OnTimeout implements transaction.TU.
func (st *updState) OnTimeout(transaction.Tx) { st.finish(0, nil) }

// OnTransportError implements transaction.TU.
func (st *updState) OnTransportError(transaction.Tx, error) { st.finish(0, nil) }

// OnRequest, OnTerminated and OnStray implement transaction.TU.
func (st *updState) OnRequest(transaction.ServerTx, *syntax.Message) {}
func (st *updState) OnTerminated(transaction.Tx)                     {}
func (st *updState) OnStray(transport.Inbound)                       {}

// startSessTimer starts the session timer of d (RFC 4028). The negotiation
// that gives interval, refresher and Min-SE is side-specific; running the
// timer is not.
func startSessTimer(own dialogOwner, d *Dialog, st *sessTimer) {
	st.sched = own.ownerSched()
	st.refresh = func() { sessRefresh(own, d, st) }
	st.bye = func() { sessBye(own, d) }
	d.sess = st
	st.arm()
}

// sessRefresh sends our refresh: UPDATE when the peer allows it, else a
// re-INVITE with our last SDP where this side can (SST-009, SST-010).
func sessRefresh(own dialogOwner, d *Dialog, st *sessTimer) {
	if d.State != Confirmed || !own.ownerReady(d) { // no way to refresh: the interval simply runs out
		st.busy = false
		return
	}
	own.ownerCount(evSessRefresh)
	switch {
	case d.peerUpdate && d.upd == nil:
		startUpdate(own, d, ReinviteOpts{}, st.refreshResult)
	case d.reinv == nil && own.ownerReinviteRefresh(d, st.refreshResult):
	default:
		st.busy = false
	}
}

// sessBye ends the session when the interval ran out (SST-012, SST-013).
func sessBye(own dialogOwner, d *Dialog) {
	if d.State == Terminated {
		return
	}
	own.ownerCount(evSessBye)
	own.ownerHangup(d, "session timer")
}

// glareRand is the default random source of the glare back-off.
func glareRand(f func() float64) float64 {
	if f != nil {
		return f()
	}
	return rand.Float64() //nolint:gosec // back-off jitter, not a secret
}
