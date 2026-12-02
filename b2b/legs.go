// Package b2b is the back-to-back user agent: an incoming call (leg A) and
// the call we place for it (leg B) are two dialogs joined by policy, with
// their media anchored in a media process (RFC 7092 §3.3, D-20, D-24;
// B2B-001..020). This file is the leg table; everything runs on the shard
// goroutine of the pair, so there are no locks.
package b2b

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync/atomic"

	"sipstack/internal/shard"
)

// LegState is the state of one leg (B2B-017).
type LegState int

// Leg states in order; a leg only moves forward.
const (
	Trying LegState = iota + 1
	Ringing
	Connected
	Ended
)

func (s LegState) String() string {
	return [...]string{"?", "trying", "ringing", "connected", "ended"}[s]
}

// Side names a leg.
type Side byte

// The two sides.
const (
	A Side = 'A'
	B Side = 'B'
)

// Leg is one side of a pair.
type Leg struct {
	Side   Side
	CallID string
	State  LegState
	Cause  string // why it ended
	Code   int    // final SIP status when it failed or ended
}

// Pair is an A leg and, once placed, its B leg (B2B-001).
type Pair struct {
	A, B *Leg
	// OnState gets each state of each leg once, in order (B2B-017).
	OnState func(p *Pair, l *Leg)
}

// Peer is the other leg.
func (p *Pair) Peer(l *Leg) *Leg {
	if l == p.A {
		return p.B
	}
	return p.A
}

// Set moves l to st; going back or staying is ignored. It reports whether
// the state changed.
func (p *Pair) Set(l *Leg, st LegState, cause string, code int) bool {
	if l == nil || st <= l.State {
		return false
	}
	l.State = st
	if st == Ended {
		l.Cause, l.Code = cause, code
	}
	if p.OnState != nil {
		p.OnState(p, l)
	}
	return true
}

// Done reports whether both legs (or A alone, when no B was placed) ended.
func (p *Pair) Done() bool {
	return p.A.State == Ended && (p.B == nil || p.B.State == Ended)
}

// ErrLimit is returned when the table is full (B2B-016).
var ErrLimit = errors.New("b2b: leg limit reached")

// Stats are the counters of a Table (B2B-019).
type Stats struct {
	Pairs, Refused, BLegs, Removed atomic.Uint64
}

// Table holds the pairs of one shard and finds a leg's pair by Call-ID in
// constant time (B2B-001).
type Table struct {
	max    int
	byCall map[string]*Pair
	live   atomic.Int64
	calls  atomic.Int64
	Stats  Stats
}

// NewTable makes a table for at most max legs (default 20000).
func NewTable(max int) *Table {
	if max <= 0 {
		max = 20000
	}
	return &Table{max: max, byCall: map[string]*Pair{}}
}

// Len is the number of legs in the table, readable from any goroutine.
func (t *Table) Len() int { return int(t.live.Load()) }

// Calls is the number of pairs in the table, readable from any goroutine
// (readiness and drain, HAA-002, HAA-003).
func (t *Table) Calls() int { return int(t.calls.Load()) }

// Open starts a pair for an incoming call.
func (t *Table) Open(aCallID string) (*Pair, error) {
	if len(t.byCall) >= t.max {
		t.Stats.Refused.Add(1)
		return nil, ErrLimit
	}
	p := &Pair{A: &Leg{Side: A, CallID: aCallID, State: Trying}}
	t.byCall[aCallID] = p
	t.live.Store(int64(len(t.byCall)))
	t.calls.Add(1)
	t.Stats.Pairs.Add(1)
	return p, nil
}

// AddB gives p a B leg with callID (from CallIDFor). A pair may place B legs
// one after another (serial targets, B2B-007): the old one must have ended.
func (t *Table) AddB(p *Pair, callID string) (*Leg, error) {
	if p.B != nil && p.B.State != Ended {
		return nil, errors.New("b2b: the B leg is still active")
	}
	if p.B != nil {
		delete(t.byCall, p.B.CallID)
	}
	if len(t.byCall) >= t.max {
		t.Stats.Refused.Add(1)
		return nil, ErrLimit
	}
	p.B = &Leg{Side: B, CallID: callID, State: Trying}
	t.byCall[callID] = p
	t.live.Store(int64(len(t.byCall)))
	t.Stats.BLegs.Add(1)
	return p.B, nil
}

// Find returns the pair and the leg of a Call-ID.
func (t *Table) Find(callID string) (*Pair, *Leg) {
	p := t.byCall[callID]
	if p == nil {
		return nil, nil
	}
	if p.A.CallID == callID {
		return p, p.A
	}
	return p, p.B
}

// Remove drops both legs of p.
func (t *Table) Remove(p *Pair) {
	if t.byCall[p.A.CallID] != p {
		return // removed already
	}
	t.calls.Add(-1)
	delete(t.byCall, p.A.CallID)
	if p.B != nil {
		delete(t.byCall, p.B.CallID)
	}
	t.live.Store(int64(len(t.byCall)))
	t.Stats.Removed.Add(1)
}

// CallIDFor makes a Call-ID for a B leg that lands on shard idx of n, so the
// two legs of a pair share one shard goroutine and need no locks (B2B-002).
// It carries 128 random bits and nothing of the A leg's Call-ID.
func CallIDFor(idx, n int, host string) string {
	var b [16]byte
	for {
		_, _ = rand.Read(b[:]) // crypto/rand: Call-IDs must not be guessable (RFC 3261 §8.1.1.4)
		id := hex.EncodeToString(b[:])
		if host != "" {
			id += "@" + host
		}
		if shard.Index(id, n) == idx {
			return id
		}
	}
}
