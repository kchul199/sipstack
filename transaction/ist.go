package transaction

import (
	"time"

	"sipstack/internal/shard"
	"sipstack/syntax"
	"sipstack/transport"
)

// ist is the INVITE server transaction (RFC 3261 §17.2.1, RFC 6026 §8.7).
type ist struct {
	base
	req   *syntax.Message
	last  *syntax.Message // last response sent: provisional or final
	g, h  shard.Timer
	tuT   shard.Timer // waits for the TU's final response
	i, l  shard.Timer
	gIval time.Duration
}

func (t *ist) Request() *syntax.Message { return t.req }

func (t *ist) start() {
	t.set(Proceeding)
	if !t.m.cfg.NoAuto100 {
		r := syntax.NewResponse(t.req, 100, "")
		t.last = r
		if err := t.send(r); err != nil {
			t.fail(err)
			return
		}
	}
	t.tuT = t.m.after(t, t.m.cfg.InviteTUTimeout, t.tuExpired)
	t.m.tu.OnRequest(t, t.req)
}

// tuExpired runs when the TU never produced a final response.
func (t *ist) tuExpired() {
	t.tuT = nil
	if t.state != Proceeding {
		return
	}
	t.logTimeout()
	t.m.tu.OnTimeout(t)
	r := syntax.NewResponse(t.req, 500, "")
	r.EnsureToTag(transport.RandomTag())
	_ = t.Respond(r)
}

func (t *ist) Respond(resp *syntax.Message) error {
	code := resp.StatusCode
	cfg := t.m.cfg
	switch t.state {
	case Proceeding:
		if err := t.send(resp); err != nil {
			t.fail(err)
			return err
		}
		t.last = resp
		if code >= 200 {
			stopTimer(&t.tuT)
		}
		switch {
		case code < 200:
		case code < 300:
			t.set(Accepted)
			t.l = t.m.after(t, cfg.L(), t.terminate)
		default:
			t.set(Completed)
			if !t.reliable {
				t.gIval = cfg.T1
				t.g = t.m.after(t, t.gIval, t.timerG)
			}
			t.h = t.m.after(t, cfg.H(), t.timerH)
		}
		return nil
	case Accepted:
		if code >= 200 && code < 300 {
			if err := t.send(resp); err != nil {
				t.fail(err)
				return err
			}
			t.last = resp
			return nil
		}
	}
	return ErrBadState
}

func (t *ist) timerG() {
	t.g = nil
	if t.state != Completed {
		return
	}
	if err := t.send(t.last); err != nil {
		t.fail(err)
		return
	}
	t.gIval *= 2
	if t.gIval > t.m.cfg.T2 {
		t.gIval = t.m.cfg.T2
	}
	t.g = t.m.after(t, t.gIval, t.timerG)
}

func (t *ist) timerH() {
	t.h = nil
	if t.state != Completed {
		return
	}
	t.logTimeout()
	t.m.tu.OnTimeout(t)
	t.terminate()
}

func (t *ist) onRequest(in transport.Inbound) {
	msg := in.Msg
	if msg.Method == "ACK" {
		switch t.state {
		case Completed:
			stopTimer(&t.g)
			stopTimer(&t.h)
			t.set(Confirmed)
			if i := t.m.cfg.I(t.reliable); i == 0 {
				t.terminate()
			} else {
				t.i = t.m.after(t, i, t.terminate)
			}
		case Accepted:
			t.m.tu.OnRequest(t, msg) // IST-13: ACK reaches the TU through the transaction
		}
		return
	}
	// retransmitted INVITE
	switch t.state {
	case Proceeding, Completed:
		if err := t.resendLast(t.last); err != nil {
			t.fail(err)
		}
	}
}

func (t *ist) fail(err error) {
	if t.done {
		return
	}
	t.logErr(err)
	t.m.tu.OnTransportError(t, err)
	t.terminate()
}

func (t *ist) abort(err error) { t.fail(err) }

func (t *ist) terminate() {
	if t.done {
		return
	}
	t.done = true
	stopTimer(&t.tuT)
	stopTimer(&t.g)
	stopTimer(&t.h)
	stopTimer(&t.i)
	stopTimer(&t.l)
	t.set(Terminated)
	if t.m.servers[t.key] == serverTx(t) { // a newer transaction may own the key now
		delete(t.m.servers, t.key)
	}
	if !t.quiet {
		t.m.tu.OnTerminated(t)
	}
}

// silence stops the transaction without telling the TU (FLT-002).
func (t *ist) silence() { t.quiet = true; t.terminate() }
