package ua

import (
	"time"

	"sipstack/syntax"
)

// ReinviteOpts describes a re-INVITE (UAC-010).
type ReinviteOpts struct {
	ContentType string
	Body        []byte
	Headers     [][2]string
	// NoRetry reports a 491 at once instead of resending after the glare
	// delay: a B2BUA passes it to the leg that asked, whose own glare timer
	// then runs (B2B-012).
	NoRetry bool
}

// GlareDelay is the wait before resending a re-INVITE that got 491
// (RFC 3261 §14.1, UAC-011): the owner of the Call-ID waits 2.1 to 4 s, the
// other side 0 to 2 s. f is a number in [0,1).
func GlareDelay(owner bool, f float64) time.Duration {
	if owner {
		return 2100*time.Millisecond + time.Duration(f*float64(1900*time.Millisecond))
	}
	return time.Duration(f * float64(2*time.Second))
}

// inProgress tells whether a re-INVITE of ours is outstanding, so an incoming
// re-INVITE gets 491 (UAS-014).
func (d *Dialog) reinvInProgress() bool { return d.reinv != nil && !d.reinv.waiting && !d.reinv.done }

// Reinvite sends a re-INVITE on the answered call and reports the final
// result to fn on the shard goroutine: the status code and the response, or 0
// and nil when it could not be sent, timed out or the dialog ended first.
// A 491 is retried after the glare delay up to ReinviteMaxRetries times
// (UAC-010, UAC-011). Safe from any goroutine.
func (c *OutCall) Reinvite(o ReinviteOpts, fn func(code int, resp *syntax.Message)) error {
	return c.d.post(c.CallID, func() { startReinvite(c.uac, c.dlg, o, fn) })
}

// Reinvite sends a re-INVITE inside a dialog of an incoming call, on the shard
// goroutine (S1-06; the B2BUA passes hold and resume on with it, B2B-012).
// fn gets the final code and response, or 0 and nil. A 491 is retried after
// the glare delay up to 3 times.
func (s *Server) Reinvite(d *Dialog, o ReinviteOpts, fn func(code int, resp *syntax.Message)) {
	startReinvite(s, d, o, fn)
}
