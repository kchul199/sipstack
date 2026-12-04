// Package cdr writes one record per call (M5 F5): JSON lines in a
// directory, rotated by size and age, and optionally POSTed in batches to a
// collector. Records leave the shard through a bounded queue; disk and
// network work happen on goroutines of their own, and nothing here can
// stall or fail a call (CDR-005, CDR-009).
package cdr

import (
	"encoding/json"
	"time"

	"sipstack/obs"
)

// Causes: why a call ended, one value per record (CDR-002).
const (
	CallerBye = "caller_bye" // the caller's side hung up
	CalleeBye = "callee_bye" // the B leg hung up
	BFailed   = "b_failed"   // the B leg did not connect
	NoAnswer  = "no_answer"  // the B leg rang out
	Cancelled = "cancelled"  // the caller gave up before the answer
	Refused   = "refused"    // policy or validation refused the call
	Transfer  = "transfer"   // the call left us by a transfer
	BotHangup = "bot_hangup" // the bot ended the call
	BotLost   = "bot_lost"   // the bot engine went away
	MediaLost = "media_lost" // RTP stopped, or the media process failed
	Drain     = "drain"      // the gateway was draining
	Admin     = "admin"      // ended through the admin API (CDR-012)
	Overload  = "overload"   // our own limits (503)
	Timeout   = "timeout"    // a timer ended it (session timer, ACK)
)

// Causes lists every cause, for checks and documentation.
var Causes = []string{CallerBye, CalleeBye, BFailed, NoAnswer, Cancelled, Refused, Transfer,
	BotHangup, BotLost, MediaLost, Drain, Admin, Overload, Timeout}

// Record is one call (CDR-001). Numbers are masked when the record is
// queued, unless the writer keeps raw numbers (CDR-003).
type Record struct {
	CallID    string    `json:"call_id"`
	BCallIDs  []string  `json:"b_call_ids,omitempty"`
	BAttempts []Attempt `json:"b_attempts,omitempty"`
	Node      string    `json:"node,omitempty"`
	Trunk     string    `json:"trunk,omitempty"`
	Start     Time      `json:"start"`
	Answer    Time      `json:"answer,omitzero"`
	End       Time      `json:"end"`
	Duration  int64     `json:"duration_ms"` // answer to end; 0 when never answered
	Cause     string    `json:"cause"`
	SIPCode   int       `json:"sip_code,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Q850      int       `json:"q850,omitempty"` // the Q.850 cause a peer gave (RFC 3326, RSN-002)
	From      string    `json:"from,omitempty"` // user parts
	To        string    `json:"to,omitempty"`
	PAI       string    `json:"pai,omitempty"`
	Numbers   []Number  `json:"numbers,omitempty"` // SBC translations (SBC-014)
	Transfer  *XferInfo `json:"transfer,omitempty"`
	Bot       *BotInfo  `json:"bot,omitempty"`
	Media     *Media    `json:"media,omitempty"`
	Recording string    `json:"record,omitempty"`
}

// Attempt is one B leg the call placed (CDR-011).
type Attempt struct {
	CallID string `json:"call_id"`
	Host   string `json:"host,omitempty"`
	Code   int    `json:"sip_code,omitempty"`
}

// Number is one translated number.
type Number struct {
	Field  string `json:"field"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// XferInfo is the call's transfer.
type XferInfo struct {
	Kind   string `json:"kind"` // bridge, attended, blind
	Host   string `json:"host,omitempty"`
	Result string `json:"result,omitempty"`
}

// BotInfo is the bot side of the call.
type BotInfo struct {
	Engine string `json:"engine,omitempty"`
	End    string `json:"end,omitempty"`
}

// Media is the caller leg's receive quality at the end (CDR-010).
type Media struct {
	Received uint64  `json:"rx_packets"`
	Lost     uint64  `json:"lost_packets"`
	LossPct  float64 `json:"loss_pct"`
	JitterMs float64 `json:"jitter_ms"`
	SRTP     bool    `json:"srtp"`
}

// Time is a UTC instant written as RFC 3339 with milliseconds.
type Time struct{ time.Time }

// MarshalJSON writes 2026-12-03T10:15:00.123Z.
func (t Time) MarshalJSON() ([]byte, error) {
	return json.Marshal(t.UTC().Format("2006-01-02T15:04:05.000Z07:00"))
}

// IsZero lets omitzero leave an unset time out.
func (t Time) IsZero() bool { return t.Time.IsZero() }

// At wraps t.
func At(t time.Time) Time { return Time{t} }

// Finish fills the duration from the answer and end times.
func (r *Record) Finish() {
	if !r.Answer.IsZero() && r.End.After(r.Answer.Time) {
		r.Duration = r.End.Sub(r.Answer.Time).Milliseconds()
	}
}

// mask hides the numbers of r (CDR-003) with the log rules.
func (r *Record) mask(m obs.Masker) {
	r.From, r.To, r.PAI = m.Mask(r.From), m.Mask(r.To), m.Mask(r.PAI)
	for i := range r.Numbers {
		r.Numbers[i].Before = m.Mask(r.Numbers[i].Before)
		r.Numbers[i].After = m.Mask(r.Numbers[i].After)
	}
}
