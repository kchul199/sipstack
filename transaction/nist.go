package transaction

import (
	"sipstack/internal/shard"
	"sipstack/syntax"
	"sipstack/transport"
)

// nist is the non-INVITE server transaction (RFC 3261 §17.2.2, RFC 4320 §4).
type nist struct {
	base
	req  *syntax.Message
	last *syntax.Message
	j    shard.Timer
	p100 shard.Timer
	tuT  shard.Timer // waits for the TU's final response
}

func (t *nist) Request() *syntax.Message { return t.req }

// begin enters Trying. On an unreliable transport it arms the timer after
// which the transaction sends 100 itself (NIST-09, NIST-10). RFC 4320 §4.2:
// no 408 is ever generated here (NIST-13).
func (t *nist) begin() {
	t.set(Trying)
	t.tuT = t.m.after(t, t.m.cfg.NonInviteTUTimeout, t.tuExpired)
	if !t.reliable {
		t.p100 = t.m.after(t, t.m.cfg.Provisional100(), func() {
			t.p100 = nil
			if t.state == Trying {
				_ = t.Respond(syntax.NewResponse(t.req, 100, ""))
			}
		})
	}
}

func (t *nist) Respond(resp *syntax.Message) error {
	code := resp.StatusCode
	if code > 100 && code < 200 {
		return ErrProvisional // NIST-12
	}
	if code == 408 {
		return ErrNotAllowed // RFC 4320 §4.2: no 408 to a non-INVITE request
	}
	if t.state != Trying && t.state != Proceeding {
		return ErrBadState
	}
	stopTimer(&t.p100)
	if code >= 200 {
		stopTimer(&t.tuT)
	}
	if err := t.send(resp); err != nil {
		t.fail(err)
		return err
	}
	t.last = resp
	if code < 200 {
		t.set(Proceeding)
		return nil
	}
	t.set(Completed)
	if j := t.m.cfg.JT(t.reliable); j == 0 {
		t.terminate()
	} else {
		t.j = t.m.after(t, j, t.terminate)
	}
	return nil
}

func (t *nist) onRequest(in transport.Inbound) {
	switch t.state {
	case Proceeding, Completed:
		if err := t.resendLast(t.last); err != nil {
			t.fail(err)
		}
	}
	// Trying: the retransmission is dropped (NIST-02).
}

func (t *nist) fail(err error) {
	if t.done {
		return
	}
	t.logErr(err)
	t.m.tu.OnTransportError(t, err)
	t.terminate()
}

func (t *nist) abort(err error) { t.fail(err) }

func (t *nist) terminate() {
	if t.done {
		return
	}
	t.done = true
	stopTimer(&t.j)
	stopTimer(&t.p100)
	stopTimer(&t.tuT)
	t.set(Terminated)
	if t.m.servers[t.key] == serverTx(t) { // a newer transaction may own the key now
		delete(t.m.servers, t.key)
	}
	if !t.quiet {
		t.m.tu.OnTerminated(t)
	}
}

// silence stops the transaction without telling the TU (FLT-002).
func (t *nist) silence() { t.quiet = true; t.terminate() }

// tuExpired runs when the TU never produced a final response.
func (t *nist) tuExpired() {
	t.tuT = nil
	if t.state != Trying && t.state != Proceeding {
		return
	}
	t.logTimeout()
	t.m.tu.OnTimeout(t)
	r := syntax.NewResponse(t.req, 500, "")
	r.EnsureToTag(transport.RandomTag())
	_ = t.Respond(r)
}
