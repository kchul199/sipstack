package ua

import (
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// reinvState is a re-INVITE of ours that is not finished (UAS-014), on
// either side of a dialog (S1-06). It is the transaction user of the
// re-INVITEs it sends. While it waits for the glare timer after a 491 the
// dialog is not "in progress".
type reinvState struct {
	own     dialogOwner
	d       *Dialog
	o       ReinviteOpts
	fn      func(code int, resp *syntax.Message)
	cseq    uint32
	tries   int  // resends after 491 so far
	authTry int  // resends after 401/407 so far (UAC-017)
	waiting bool // 491 received, glare timer running
	done    bool // final response seen; only retransmitted 2xx can still arrive
	timer   timer
}

// startReinvite sends a re-INVITE inside d (UAC-010). fn gets the final code
// and response, or 0 and nil when it could not be sent, timed out or the
// dialog ended first.
func startReinvite(own dialogOwner, d *Dialog, o ReinviteOpts, fn func(int, *syntax.Message)) {
	if d == nil || d.State != Confirmed || d.reinv != nil || !own.ownerReady(d) {
		fn(0, nil)
		return
	}
	d.reinv = &reinvState{own: own, d: d, o: o, fn: fn}
	d.reinv.send()
}

func (r *reinvState) send() {
	d := r.d
	req, err := d.NewRequest("INVITE")
	if err != nil {
		r.failed()
		return
	}
	if contact := r.own.ownerContact(d); contact != "" {
		req.Headers.Add("Contact", "<"+contact+">")
	}
	req.Headers.Add("Supported", "timer")
	if d.sess != nil {
		d.sess.requestHeaders(req)
	}
	for _, h := range r.o.Headers {
		req.Headers.Add(h[0], h[1])
	}
	if len(r.o.Body) > 0 {
		req.Headers.Add("Content-Type", r.o.ContentType)
		req.Body = r.o.Body
		d.lastCT, d.lastBody = r.o.ContentType, r.o.Body
	}
	r.cseq = d.localCSeq
	if err := r.own.ownerSend(d, req, r); err != nil {
		r.failed()
		return
	}
	r.waiting = false
	r.own.ownerCount(evReinviteOut)
}

// failed ends the re-INVITE without a final answer: fn gets 0.
func (r *reinvState) failed() {
	if r.done {
		return
	}
	r.done = true
	if r.d.reinv == r {
		r.d.reinv = nil
	}
	r.fn(0, nil)
}

func (r *reinvState) finish(code int, resp *syntax.Message) {
	r.done = true
	if r.d.reinv == r {
		r.d.reinv = nil
	}
	r.fn(code, resp)
}

// abortReinvite stops a waiting or outstanding re-INVITE of ours when the
// dialog ends.
func abortReinvite(d *Dialog) {
	r := d.reinv
	if r == nil {
		return
	}
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	r.failed()
}

// OnResponse implements transaction.TU.
func (r *reinvState) OnResponse(_ transaction.ClientTx, resp *syntax.Message) {
	code := resp.StatusCode
	d := r.d
	switch {
	case code < 200:
	case code < 300:
		if cts, err := resp.Contact(); err == nil && len(cts) > 0 {
			d.RemoteTarget = cts[0].URI.Clone() // target refresh, before the ACK is built
		}
		// every 2xx, repeated ones too, gets an ACK with the re-INVITE's CSeq
		r.own.ownerACK(d, r.cseq)
		if r.done {
			r.own.ownerCount(evReACK)
			return
		}
		r.own.ownerCount(evReinviteOK)
		r.finish(code, resp)
	case r.done:
	case code == 491:
		r.own.ownerCount(evGlare)
		if r.o.NoRetry || r.tries >= r.own.ownerMaxReinvites() {
			r.finish(code, resp)
			return
		}
		r.tries++
		r.waiting = true
		delay := GlareDelay(d.uac, r.own.ownerRand()) // we made the Call-ID when d.uac is true
		r.timer = r.own.ownerSched().AfterFunc(delay, func() {
			r.timer = nil
			if r.d.reinv == r && r.waiting && !r.done {
				r.send()
			}
		})
	case code == 401 || code == 407:
		if r.own.ownerReauth(d, resp, r.authTry) {
			r.authTry++
			r.send() // new CSeq, now with credentials (UAC-017)
			return
		}
		r.finish(code, resp)
	default:
		r.finish(code, resp)
	}
}

// OnTimeout implements transaction.TU (UAC-012).
func (r *reinvState) OnTimeout(transaction.Tx) { r.failed() }

// OnTransportError implements transaction.TU.
func (r *reinvState) OnTransportError(transaction.Tx, error) { r.failed() }

// OnRequest, OnTerminated and OnStray implement transaction.TU.
func (r *reinvState) OnRequest(transaction.ServerTx, *syntax.Message) {}
func (r *reinvState) OnTerminated(transaction.Tx)                     {}
func (r *reinvState) OnStray(transport.Inbound)                       {}
