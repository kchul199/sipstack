package b2b

import (
	"time"

	"sipstack/ua"
)

// Graceful stop of a shard's calls (operations-vbgw.md 2장). The gateway has
// stopped taking new calls (503); each call still up is let go the gentlest
// way its state allows:
//
//	not answered yet        503 + Retry-After at once: the front end tries another node
//	with the bot            the bot hears shutdown (deadline soft) and ends or transfers by itself
//	bridged to an agent     REFER with Replaces: the caller's side joins caller and agent
//	                        directly and we drop out; if it fails the call stays (up to the agent cap)
//
// Calls that are still up when their time is over hear the farewell and get
// a BYE with a Reason header (Wind).

// ReasonShutdown is the Reason of our BYE when the drain time is over (RFC 3326).
const ReasonShutdown = `SIP;cause=503;text="gateway shutdown"`

// DrainCount says what Drain did on a shard.
type DrainCount struct {
	Rejected, Notified, HandingOff, Waiting int
}

// Wind stages: which calls get the farewell.
const (
	WindBot   = iota // soft time over: answered calls without an agent leg
	WindHard         // hard time over: all but calls bridged to an agent
	WindAgent        // agent cap over: every call
)

// agentCall: the call is bridged to an agent leg (B answered, not a
// consultation call of an attended transfer).
func (st *state) agentCall() bool {
	return st.bDlg != nil && !st.attended && st.answered()
}

// Drain starts the graceful stop on this shard; done gets the counts, on the shard.
func (b *B2B) Drain(soft time.Duration, done func(DrainCount)) {
	b.post(b.shardID(), func() {
		b.draining = true
		var n DrainCount
		for _, st := range b.st {
			switch {
			case st.ended:
			case !st.answered():
				if st.b != nil {
					_ = st.b.Cancel()
				}
				if !st.a.Final() {
					_ = st.a.RejectWith(503, [2]string{"Retry-After", "5"})
				}
				st.endReason = "gateway_shutdown"
				b.Stats.DrainRejected.Add(1)
				b.finish(st)
				n.Rejected++
			case st.agentCall() && st.aRemote == "" && st.aDlg != nil:
				b.handOff(st)
				n.HandingOff++
			case st.bot && st.b == nil:
				b.cfg.Media.Shutdown(st.midA, soft)
				b.Stats.BotNotified.Add(1)
				n.Notified++
			default:
				n.Waiting++
			}
		}
		done(n)
	})
}

// handOff asks the caller's side to join the caller and the agent directly
// (REFER with Replaces of our agent leg, RFC 3891): it calls the agent with
// Replaces, the agent drops our B leg, and we hang up A when the transfer
// succeeded. A failure leaves the call as it is.
func (b *B2B) handOff(st *state) {
	target := st.b.Req.RequestURI.String()
	r := ua.ReplacesFor(st.bDlg)
	st.handoff = 1
	err := b.cfg.Server.Refer(st.aDlg, ua.ReferOpts{Target: target, Replaces: &r}, func(ev ua.ReferEvent) {
		if ev.State != ua.ReferDone || st.ended {
			return
		}
		if ev.Code >= 200 && ev.Code < 300 {
			st.endReason = "handed_off" // our BYE to A follows; the agent ends B (replaced)
			b.Stats.HandedOff.Add(1)
			return
		}
		st.handoff = 2
		b.Stats.HandoffFailed.Add(1)
	})
	if err != nil {
		st.handoff = 2
		b.Stats.HandoffFailed.Add(1)
	}
}

// Wind plays the farewell to the calls of the stage and hangs them up after
// it with Reason (ReasonShutdown); done gets how many, on the shard.
func (b *B2B) Wind(stage int, done func(n int)) {
	b.post(b.shardID(), func() {
		n := 0
		for _, st := range b.st {
			if st.ended || st.farewell {
				continue
			}
			agent := st.agentCall()
			if (stage == WindBot && (agent || st.b != nil)) || (stage == WindHard && agent) {
				continue
			}
			b.farewell(st)
			n++
		}
		done(n)
	})
}

func (b *B2B) farewell(st *state) {
	st.farewell, st.endReason = true, "gateway_shutdown"
	b.Stats.Farewells.Add(1)
	if !st.answered() || st.aRemote != "" {
		b.hangupBoth(st, "shutdown")
		return
	}
	if st.aDlg != nil {
		st.aDlg.ByeReason = ReasonShutdown
	}
	if st.bDlg != nil {
		st.bDlg.ByeReason = ReasonShutdown
		if st.midB != "" { // the agent hears it too
			b.cfg.Media.Farewell(st.midB, func(time.Duration, error) {})
		}
	}
	aCallID, _ := st.a.Req.CallID()
	b.cfg.Media.Farewell(st.midA, func(d time.Duration, err error) {
		if err != nil {
			d = 0
		}
		time.AfterFunc(d, func() {
			b.post(aCallID, func() { b.hangupBoth(st, "shutdown") })
		})
	})
}
