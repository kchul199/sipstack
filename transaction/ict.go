package transaction

import (
	"time"

	"sipstack/internal/shard"
	"sipstack/syntax"
)

// ict is the INVITE client transaction (RFC 3261 §17.1.1, RFC 6026 §8.4).
type ict struct {
	base
	req   *syntax.Message
	tu    TU
	ack   *syntax.Message
	a, b  shard.Timer
	d, mt shard.Timer
	cg    shard.Timer // after a CANCEL: no final response within 64*T1 ends the transaction (§9.1, FRK-008)
	aIval time.Duration

	cancelWanted bool // Cancel was asked before any 1xx: send it on the first 1xx (UAC-005)
	cancelTU     TU
}

func (t *ict) Request() *syntax.Message { return t.req }

func (t *ict) start() {
	t.set(Calling)
	if err := t.send(t.req); err != nil {
		t.fail(err)
		return
	}
	cfg := t.m.cfg
	if !t.reliable {
		t.aIval = cfg.A()
		t.a = t.m.after(t, t.aIval, t.timerA)
	}
	t.b = t.m.after(t, cfg.B(), t.timerB)
}

func (t *ict) timerA() {
	t.a = nil
	if t.state != Calling {
		return
	}
	if err := t.send(t.req); err != nil {
		t.fail(err)
		return
	}
	t.aIval *= 2
	t.a = t.m.after(t, t.aIval, t.timerA)
}

func (t *ict) timerB() {
	t.b = nil
	if t.state != Calling {
		return
	}
	t.logTimeout()
	t.tu.OnTimeout(t)
	t.terminate()
}

func (t *ict) onResponse(resp *syntax.Message) {
	code := resp.StatusCode
	switch t.state {
	case Calling, Proceeding:
		switch {
		case code < 200:
			stopTimer(&t.a)
			stopTimer(&t.b)
			t.set(Proceeding)
			t.tu.OnResponse(t, resp)
			if t.cancelWanted && !t.done {
				t.cancelWanted = false
				if err := t.sendCancel(t.cancelTU); err != nil { // the CANCEL waited for this 1xx and now cannot go
					t.m.lg(t.callID, t.key.Branch).Warn("deferred CANCEL not sent", "err", err.Error())
					tu := t.cancelTU
					if tu == nil {
						tu = t.tu
					}
					tu.OnTransportError(refusedTx{key: Key{Branch: t.key.Branch, Method: "CANCEL"}, req: t.req}, err)
				}
			}
		case code < 300:
			stopTimer(&t.a)
			stopTimer(&t.b)
			t.set(Accepted)
			t.mt = t.m.after(t, t.m.cfg.M(), t.terminate)
			t.tu.OnResponse(t, resp)
		default:
			stopTimer(&t.a)
			stopTimer(&t.b)
			t.set(Completed)
			t.tu.OnResponse(t, resp)
			if t.done {
				return
			}
			ack, err := syntax.NewACKForNon2xx(t.req, resp)
			if err != nil {
				t.fail(err)
				return
			}
			t.ack = ack
			if err := t.send(ack); err != nil {
				t.fail(err)
				return
			}
			if d := t.m.cfg.D(t.reliable); d == 0 {
				t.terminate()
			} else {
				t.d = t.m.after(t, d, t.terminate)
			}
		}
	case Completed:
		if code >= 300 && t.ack != nil {
			if err := t.send(t.ack); err != nil {
				t.fail(err)
			}
		}
	case Accepted:
		if code >= 200 && code < 300 {
			t.tu.OnResponse(t, resp)
		}
	}
}

// cancel sends the CANCEL for this INVITE (RFC 3261 §9.1). Before a 1xx it
// waits for one (UAC-005); after a final response it is too late.
func (t *ict) cancel(tu TU) error {
	switch t.state {
	case Calling:
		t.cancelWanted, t.cancelTU = true, tu
		return nil
	case Proceeding:
		return t.sendCancel(tu)
	}
	return ErrTooLate
}

func (t *ict) sendCancel(tu TU) error {
	c, err := syntax.NewCANCEL(t.req)
	if err != nil {
		return err
	}
	if tu == nil {
		tu = t.tu
	}
	if _, err = t.m.NewClient(c, t.dst, tu); err == nil && t.cg == nil {
		t.cg = t.m.after(t, t.m.cfg.B(), t.cancelGuard)
	}
	return err
}

// cancelGuard ends an INVITE that was cancelled and never got a final
// response (RFC 3261 §9.1: SHOULD be destroyed after 64*T1, FRK-008).
func (t *ict) cancelGuard() {
	t.cg = nil
	if t.state != Proceeding {
		return
	}
	t.logTimeout()
	t.tu.OnTimeout(t)
	t.terminate()
}

func (t *ict) fail(err error) {
	if t.done {
		return
	}
	t.logErr(err)
	t.tu.OnTransportError(t, err)
	t.terminate()
}

func (t *ict) abort(err error) { t.fail(err) }

// retryUDP sends the INVITE again on UDP when it went on TCP for its size
// and the connection failed before any response (RSV-019).
func (t *ict) retryUDP() bool {
	if t.state != Calling || !t.toUDP(t.req) {
		return false
	}
	stopTimer(&t.a)
	stopTimer(&t.b)
	t.start()
	return true
}

func (t *ict) terminate() {
	if t.done {
		return
	}
	t.done = true
	stopTimer(&t.a)
	stopTimer(&t.b)
	stopTimer(&t.d)
	stopTimer(&t.mt)
	stopTimer(&t.cg)
	t.set(Terminated)
	if t.m.clients[t.key] == clientTx(t) { // a newer transaction may own the key now
		delete(t.m.clients, t.key)
	}
	if !t.quiet {
		t.tu.OnTerminated(t)
	}
}

// silence stops the transaction without telling the TU (FLT-002).
func (t *ict) silence() { t.quiet = true; t.terminate() }
