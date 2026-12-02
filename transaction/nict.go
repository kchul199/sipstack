package transaction

import (
	"time"

	"sipstack/internal/shard"
	"sipstack/syntax"
)

// nict is the non-INVITE client transaction (RFC 3261 §17.1.2).
type nict struct {
	base
	req     *syntax.Message
	tu      TU
	e, f, k shard.Timer
	eIval   time.Duration
}

func (t *nict) Request() *syntax.Message { return t.req }

func (t *nict) start() {
	t.set(Trying)
	if err := t.send(t.req); err != nil {
		t.fail(err)
		return
	}
	cfg := t.m.cfg
	if !t.reliable {
		t.eIval = cfg.T1
		t.e = t.m.after(t, t.eIval, t.timerE)
	}
	t.f = t.m.after(t, cfg.F(), t.timerF)
}

func (t *nict) timerE() {
	t.e = nil
	if t.state != Trying && t.state != Proceeding {
		return
	}
	if err := t.send(t.req); err != nil {
		t.fail(err)
		return
	}
	if t.state == Trying {
		t.eIval *= 2
		if t.eIval > t.m.cfg.T2 {
			t.eIval = t.m.cfg.T2
		}
	} else {
		t.eIval = t.m.cfg.T2
	}
	t.e = t.m.after(t, t.eIval, t.timerE)
}

func (t *nict) timerF() {
	t.f = nil
	if t.state != Trying && t.state != Proceeding {
		return
	}
	t.logTimeout()
	t.tu.OnTimeout(t)
	t.terminate()
}

func (t *nict) onResponse(resp *syntax.Message) {
	code := resp.StatusCode
	switch t.state {
	case Trying, Proceeding:
		if code < 200 {
			t.set(Proceeding)
			t.tu.OnResponse(t, resp)
			return
		}
		stopTimer(&t.e)
		stopTimer(&t.f)
		t.set(Completed)
		t.tu.OnResponse(t, resp)
		if t.done {
			return
		}
		if k := t.m.cfg.K(t.reliable); k == 0 {
			t.terminate()
		} else {
			t.k = t.m.after(t, k, t.terminate)
		}
	case Completed:
		// retransmitted final response: absorbed (NICT-08)
	}
}

func (t *nict) fail(err error) {
	if t.done {
		return
	}
	t.logErr(err)
	t.tu.OnTransportError(t, err)
	t.terminate()
}

func (t *nict) abort(err error) { t.fail(err) }

// retryUDP: as ict.retryUDP (RSV-019).
func (t *nict) retryUDP() bool {
	if t.state != Trying || !t.toUDP(t.req) {
		return false
	}
	stopTimer(&t.e)
	stopTimer(&t.f)
	t.start()
	return true
}

func (t *nict) terminate() {
	if t.done {
		return
	}
	t.done = true
	stopTimer(&t.e)
	stopTimer(&t.f)
	stopTimer(&t.k)
	t.set(Terminated)
	if t.m.clients[t.key] == clientTx(t) { // a newer transaction may own the key now
		delete(t.m.clients, t.key)
	}
	if !t.quiet {
		t.tu.OnTerminated(t)
	}
}

// silence stops the transaction without telling the TU (FLT-002).
func (t *nict) silence() { t.quiet = true; t.terminate() }
