package ua

import (
	"errors"

	"sipstack/transport"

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
	target, _ := syntax.ParseURI(c.opts.Target)
	sips := target.Scheme == "sips"
	explicitTLS := !sips && ProtoOfURI(target) == transport.ProtoTLS
	for _, t := range ts { // the transports the stack has (RSV-002)
		if u.usable(t, sips, explicitTLS) {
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
	c.setTarget(0)
	u.start(c)
}

// usable reports whether an INVITE may go to t. sips goes only on TLS
// (TLS-017). A sip URI with transport=tls names TLS (RFC 3263 §4.1, TLS-019),
// so it goes only on TLS and only when the stack has TLS. Other sip URIs go
// on the stack's transport, or on TLS when PreferTLS is set.
func (u *UAC) usable(t resolve.Target, sips, explicitTLS bool) bool {
	tls := t.Transport == resolve.TLS
	switch {
	case sips:
		return tls
	case explicitTLS:
		return tls && u.cfg.TLS
	default:
		return t.Transport == u.transport() || (tls && u.cfg.TLS && u.cfg.PreferTLS)
	}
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
	c.setTarget(c.tgt)
	u.Stats.Failover.Add(1)
	c.cseq-- // resendInvite adds one: the new transaction keeps the CSeq (RFC 3263 §4.3)
	return u.resendInvite(c)
}

// setTarget makes target i the next hop. A TLS peer must prove the domain
// of the Request-URI, not the SRV host it was found at (RFC 5922 §4, TLS-012).
func (c *OutCall) setTarget(i int) {
	t := c.targets[i]
	c.opts.NextHop = t.Addr
	target, _ := syntax.ParseURI(c.opts.Target)
	c.hop = transport.Addr{Remote: t.Addr, Proto: protoOfTarget(t.Transport), Name: domainOf(target)}
}
