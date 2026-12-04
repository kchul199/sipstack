// Package transaction implements the four RFC 3261 §17 transaction state
// machines with the RFC 6026 Accepted state and the RFC 4320 corrections
// (design chapter 6).
package transaction

import "time"

// Config holds the base timers. Every other timer is derived from them
// (TMR-001). Zero fields take the RFC 3261 defaults (TMR-002).
type Config struct {
	T1, T2, T4 time.Duration
	// NoAuto100 stops an INVITE server transaction from sending 100 Trying itself.
	NoAuto100 bool
	// MaxTransactions caps live transactions per shard; 0 means the default
	// DefaultMaxTransactions. Over the cap, new server transactions are refused
	// with 503 and new client transactions fail (LIM-004, LIM-006).
	MaxTransactions int
	// InDialogReserve is how many transactions beyond MaxTransactions are
	// still allowed for requests that belong to an established call (a To tag)
	// and for CANCEL, so BYE can end calls when new INVITEs are being refused
	// (decision D-1, LIM-004/OVL-005). Default: a tenth of MaxTransactions.
	InDialogReserve int
	// RetransGap is the shortest time between two answers to retransmissions of
	// one request. A retransmission that arrives sooner is absorbed, so a
	// request sent N times at once gets one answer, not N (amplification). Legal
	// retransmissions are at least T1 apart. Default T1/4; negative switches it off.
	RetransGap time.Duration
	// RetryAfter is the Retry-After seconds in that 503 (default 5).
	RetryAfter int
	// RefuseRate is the most 503s a shard sends one source address in a
	// second; more refusals of it get no answer (OVL-006). Default 20,
	// negative: no limit.
	RefuseRate int
	// InviteTUTimeout is how long an INVITE server transaction may wait in
	// Proceeding for the TU's final response; NonInviteTUTimeout is the same for
	// a non-INVITE one in Trying or Proceeding. On expiry the TU gets OnTimeout
	// and the transaction answers 500, so a TU that forgot a request cannot
	// leave the transaction behind for ever. Defaults: 5 minutes and 64*T1.
	InviteTUTimeout    time.Duration
	NonInviteTUTimeout time.Duration
}

// DefaultMaxTransactions is the per-shard default of Config.MaxTransactions.
const DefaultMaxTransactions = 50000

func (c Config) withDefaults() Config {
	if c.T1 <= 0 {
		c.T1 = 500 * time.Millisecond
	}
	if c.T2 <= 0 {
		c.T2 = 4 * time.Second
	}
	if c.T4 <= 0 {
		c.T4 = 5 * time.Second
	}
	if c.MaxTransactions <= 0 {
		c.MaxTransactions = DefaultMaxTransactions
	}
	if c.InDialogReserve <= 0 {
		c.InDialogReserve = c.MaxTransactions / 10
	}
	if c.RetransGap == 0 {
		c.RetransGap = c.T1 / 4
	}
	if c.RetryAfter <= 0 {
		c.RetryAfter = 5
	}
	if c.RefuseRate == 0 {
		c.RefuseRate = 20
	}
	if c.InviteTUTimeout <= 0 {
		c.InviteTUTimeout = 5 * time.Minute
	}
	if c.NonInviteTUTimeout <= 0 {
		c.NonInviteTUTimeout = 64 * c.T1
	}
	return c
}

// Timer values, derived from T1, T2 and T4. "Reliable" transports use 0 for
// D, I, J and K, and no retransmission timers (TMR-003).

// A is the first INVITE retransmission interval.
func (c Config) A() time.Duration { return c.T1 }

// B, F, H, J, L and M are 64*T1.
func (c Config) B() time.Duration { return 64 * c.T1 }
func (c Config) F() time.Duration { return 64 * c.T1 }
func (c Config) H() time.Duration { return 64 * c.T1 }
func (c Config) L() time.Duration { return 64 * c.T1 }
func (c Config) M() time.Duration { return 64 * c.T1 }

// D is at least 32 seconds on unreliable transports.
func (c Config) D(reliable bool) time.Duration {
	if reliable {
		return 0
	}
	if d := 64 * c.T1; d > 32*time.Second {
		return d
	}
	return 32 * time.Second
}

// I is T4 on unreliable transports.
func (c Config) I(reliable bool) time.Duration { return zeroIf(reliable, c.T4) }

// J is 64*T1 on unreliable transports.
func (c Config) JT(reliable bool) time.Duration { return zeroIf(reliable, 64*c.T1) }

// K is T4 on unreliable transports.
func (c Config) K(reliable bool) time.Duration { return zeroIf(reliable, c.T4) }

// Provisional100 is how long a non-INVITE server transaction on UDP waits
// for the TU before it sends 100 itself: the time until the client's Timer E
// has reached T2 (0.5+1+2 = 3.5s with the defaults; RFC 4320 §4.1).
func (c Config) Provisional100() time.Duration {
	var d time.Duration
	for iv := c.T1; iv < c.T2; iv *= 2 {
		d += iv
	}
	return d
}

func zeroIf(reliable bool, d time.Duration) time.Duration {
	if reliable {
		return 0
	}
	return d
}
