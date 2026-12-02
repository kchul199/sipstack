package ua

import (
	"errors"

	"sipstack/resolve"
	"sipstack/syntax"
)

// Finding the next hop of an outgoing INVITE by name (RFC 3263 §4, S2-01,
// S2-05). With InviteOpts.NextHop unset, the Request-URI is resolved off the
// shard by UACConfig.Locator; the result comes back with Stack.Post. A 503,
// a timeout or a transport error before any dialog moves the INVITE to the
// next target as a new transaction with the same CSeq (RSV-010).

// Locator resolves a URI off the shard goroutine. *resolve.Resolver is one.
type Locator interface {
	Lookup(u syntax.URI, done func([]resolve.Target, error))
	MarkFailed(t resolve.Target)
}

// ErrNoNextHop is returned when an INVITE has neither NextHop nor a Locator.
var ErrNoNextHop = errors.New("ua: no NextHop and no Locator")

func (u *UAC) transport() string {
	if u.cfg.Transport != "" {
		return u.cfg.Transport
	}
	return resolve.UDP
}

// locate starts the lookup; located runs on the call's shard with the answer.
func (d *Dialer) locate(u *UAC, c *OutCall) error {
	if u.cfg.Locator == nil {
		return ErrNoNextHop
	}
	target, err := syntax.ParseURI(c.opts.Target)
	if err != nil {
		return err
	}
	u.cfg.Locator.Lookup(target, func(ts []resolve.Target, err error) {
		if perr := d.poster.Post(c.CallID, func() { u.located(c, ts, err) }); perr != nil {
			u.Stats.LocateLost.Add(1) // the shard queue is full: the call is dropped here
		}
	})
	return nil
}

func (u *UAC) located(c *OutCall, ts []resolve.Target, err error) {
	if c.done {
		return
	}
	for _, t := range ts { // the stack sends on one transport (RSV-002)
		if t.Transport == u.transport() {
			c.targets = append(c.targets, t)
		}
	}
	if len(c.targets) == 0 {
		u.Stats.LocateFailed.Add(1)
		reason := "no target for the Request-URI"
		if err != nil {
			reason += ": " + err.Error()
		}
		u.fail(c, 503, reason)
		return
	}
	c.opts.NextHop = c.targets[0].Addr
	u.start(c)
}

// nextTarget sends the INVITE to the next resolved target after a failure
// of the current one, before any dialog is confirmed (RSV-010). It reports
// whether it did.
func (u *UAC) nextTarget(c *OutCall) bool {
	if c.dlg != nil || c.done || c.cancel || c.tgt+1 >= len(c.targets) {
		return false
	}
	if u.cfg.Locator != nil {
		u.cfg.Locator.MarkFailed(c.targets[c.tgt])
	}
	c.tgt++
	c.opts.NextHop = c.targets[c.tgt].Addr
	u.Stats.Failover.Add(1)
	c.cseq-- // resendInvite adds one: the new transaction keeps the CSeq (RFC 3263 §4.3)
	return u.resendInvite(c)
}
