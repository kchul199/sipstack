package media

import (
	"encoding/binary"
	"errors"
	"time"
)

// Errors of the telephone-event codec.
var (
	ErrEventShort = errors.New("media: telephone-event payload shorter than 4 bytes")
	ErrEventCode  = errors.New("media: not a DTMF event (code over 15)")
	ErrDigit      = errors.New("media: not a DTMF digit")
)

// Event is an RFC 4733 telephone-event payload (DTM-001).
type Event struct {
	Code     uint8 // 0-15
	End      bool
	Volume   uint8 // 0-63, dBm0 below 0
	Duration uint16
}

// ParseEvent reads the first four bytes of a payload (DTM-001, DTM-008).
func ParseEvent(b []byte) (Event, error) {
	if len(b) < 4 {
		return Event{}, ErrEventShort
	}
	if b[0] > 15 {
		return Event{}, ErrEventCode
	}
	return Event{Code: b[0], End: b[1]&0x80 != 0, Volume: b[1] & 0x3f, Duration: binary.BigEndian.Uint16(b[2:])}, nil
}

// AppendTo writes the four payload bytes.
func (e Event) AppendTo(dst []byte) []byte {
	b1 := e.Volume & 0x3f
	if e.End {
		b1 |= 0x80
	}
	dst = append(dst, e.Code, b1)
	return binary.BigEndian.AppendUint16(dst, e.Duration)
}

// DigitToCode maps 0-9, *, #, A-D (also a-d) to event codes 0-15 (DTM-002).
func DigitToCode(d byte) (uint8, error) {
	switch {
	case d >= '0' && d <= '9':
		return d - '0', nil
	case d == '*':
		return 10, nil
	case d == '#':
		return 11, nil
	case d >= 'A' && d <= 'D':
		return 12 + d - 'A', nil
	case d >= 'a' && d <= 'd':
		return 12 + d - 'a', nil
	}
	return 0, ErrDigit
}

// CodeToDigit is the inverse of DigitToCode; A-D come back as capitals.
func CodeToDigit(c uint8) (byte, error) {
	switch {
	case c <= 9:
		return '0' + c, nil
	case c == 10:
		return '*', nil
	case c == 11:
		return '#', nil
	case c <= 15:
		return 'A' + c - 12, nil
	}
	return 0, ErrEventCode
}

// DTMFConfig shapes a sent digit (DTM-009).
type DTMFConfig struct {
	Duration time.Duration // total tone length, default 100 ms, at least 40 ms
	Volume   uint8         // 0-63, default 10 (-10 dBm0)
}

// TimedPacket is a packet and when to send it, counted from the start of the digit.
type TimedPacket struct {
	Packet
	At time.Duration
}

// DTMF plans the packets of one digit (DTM-003, DTM-004): one packet at the
// start and one every 20 ms with growing duration and the same timestamp, then
// three end packets. The packets use the sender's sequence numbers, so they
// continue the audio stream's numbering; the sender's timestamp moves past the
// digit. pt is the negotiated telephone-event payload type (DTM-007).
func (s *Sender) DTMF(pt uint8, digit byte, cfg DTMFConfig) ([]TimedPacket, error) {
	code, err := DigitToCode(digit)
	if err != nil {
		return nil, err
	}
	if cfg.Duration <= 0 {
		cfg.Duration = 100 * time.Millisecond
	}
	if cfg.Duration < 40*time.Millisecond {
		cfg.Duration = 40 * time.Millisecond
	}
	if cfg.Volume == 0 { // 0 means "unset"; 0 dBm0 itself cannot be asked for
		cfg.Volume = 10
	}
	if cfg.Volume > 63 { // the field is 6 bits: do not wrap (review F10)
		cfg.Volume = 63
	}
	const frame = 20 * time.Millisecond
	total := uint16(cfg.Duration / frame * FrameSamples)
	var out []TimedPacket
	ts := s.h.Timestamp
	saved := s.h.PT
	s.h.PT = pt
	s.nextMark = true // the first packet of an event carries the marker bit
	add := func(e Event, at time.Duration) {
		h := s.Next()
		h.Timestamp = ts
		out = append(out, TimedPacket{Packet: Packet{Header: h, Payload: e.AppendTo(nil)}, At: at})
	}
	var n time.Duration
	for d := uint16(FrameSamples); d < total; d += FrameSamples {
		add(Event{Code: code, Volume: cfg.Volume, Duration: d}, n*frame)
		n++
	}
	for i := 0; i < 3; i++ {
		add(Event{Code: code, End: true, Volume: cfg.Volume, Duration: total}, (n+time.Duration(i))*frame)
	}
	s.h.PT = saved
	s.h.Timestamp = ts + uint32(total)
	return out, nil
}

// DTMFReceiver turns telephone-event packets into digits (DTM-005, DTM-006).
// Each event produces OnDigit exactly once, however many of its packets arrive.
type DTMFReceiver struct {
	PT      uint8         // negotiated payload type
	Timeout time.Duration // an event with no packet for this long counts as ended; default 200 ms
	OnDigit func(digit byte)

	Dropped uint64 // packets of our payload type that were not valid DTMF events (DTM-008)

	active bool
	ts     uint32
	code   uint8
	last   time.Time
	done   [8]uint32 // timestamps of the last events delivered, so late copies are ignored
	doneN  int       // how many entries of done are valid
	doneAt int       // next slot to overwrite
}

func (r *DTMFReceiver) isDone(ts uint32) bool {
	for i := 0; i < r.doneN; i++ {
		if r.done[i] == ts {
			return true
		}
	}
	return false
}

// Feed handles one RTP packet. It returns false when the packet is not of the
// telephone-event payload type, so the caller treats it as audio.
func (r *DTMFReceiver) Feed(now time.Time, p *Packet) bool {
	if p.PT != r.PT {
		return false
	}
	e, err := ParseEvent(p.Payload)
	if err != nil {
		r.Dropped++
		return true
	}
	if r.isDone(p.Timestamp) {
		return true // a retransmitted end packet, or a late one after the timeout
	}
	if r.active && r.ts != p.Timestamp {
		r.finish() // the previous event lost its end packets
	}
	if !r.active {
		r.active, r.ts, r.code = true, p.Timestamp, e.Code
	}
	r.last = now
	if e.End {
		r.finish()
	}
	return true
}

// Tick ends an event that went quiet (DTM-006). Call it with the stream's clock.
func (r *DTMFReceiver) Tick(now time.Time) {
	to := r.Timeout
	if to <= 0 {
		to = 200 * time.Millisecond
	}
	if r.active && now.Sub(r.last) >= to {
		r.finish()
	}
}

func (r *DTMFReceiver) finish() {
	r.active = false
	r.done[r.doneAt] = r.ts
	r.doneAt = (r.doneAt + 1) % len(r.done)
	if r.doneN < len(r.done) {
		r.doneN++
	}
	if d, err := CodeToDigit(r.code); err == nil && r.OnDigit != nil {
		r.OnDigit(d)
	}
}
