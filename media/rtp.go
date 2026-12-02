// Package media holds the RTP side of a call: packet codec, G.711, DTMF
// events (RFC 4733), and later the jitter buffer and sessions. It does not
// import the SIP layers.
package media

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
)

// Errors of the RTP codec (RTP-006).
var (
	ErrShort   = errors.New("media: RTP packet too short")
	ErrVersion = errors.New("media: RTP version is not 2")
	ErrPadding = errors.New("media: RTP padding length invalid")
	ErrExt     = errors.New("media: RTP extension longer than the packet")
)

// HeaderLen is the fixed RTP header size.
const HeaderLen = 12

// Header is an RTP header (RFC 3550 §5.1). Padding and the extension are
// handled by Parse, which returns the payload without them.
type Header struct {
	Marker    bool
	PT        uint8
	Seq       uint16
	Timestamp uint32
	SSRC      uint32
	CSRC      []uint32
}

// Packet is a parsed RTP packet; Payload aliases the input buffer.
type Packet struct {
	Header
	Payload []byte
	Padding int // bytes removed from the end
}

// Parse reads an RTP packet (RTP-001, RTP-003..006). It does not allocate
// when the packet has no CSRC list (RTP-012).
func Parse(b []byte, p *Packet) error {
	if len(b) < HeaderLen {
		return ErrShort
	}
	if b[0]>>6 != 2 {
		return ErrVersion
	}
	pad := b[0]&0x20 != 0
	ext := b[0]&0x10 != 0
	cc := int(b[0] & 0x0f)
	off := HeaderLen + 4*cc
	if len(b) < off {
		return ErrShort
	}
	p.Marker = b[1]&0x80 != 0
	p.PT = b[1] & 0x7f
	p.Seq = binary.BigEndian.Uint16(b[2:])
	p.Timestamp = binary.BigEndian.Uint32(b[4:])
	p.SSRC = binary.BigEndian.Uint32(b[8:])
	p.CSRC = p.CSRC[:0]
	for i := 0; i < cc; i++ {
		p.CSRC = append(p.CSRC, binary.BigEndian.Uint32(b[HeaderLen+4*i:]))
	}
	if ext {
		if len(b) < off+4 {
			return ErrShort
		}
		n := 4 * int(binary.BigEndian.Uint16(b[off+2:]))
		if len(b) < off+4+n {
			return ErrExt
		}
		off += 4 + n
	}
	end := len(b)
	p.Padding = 0
	if pad {
		n := int(b[end-1])
		if n == 0 || n > end-off {
			return ErrPadding
		}
		p.Padding = n
		end -= n
	}
	p.Payload = b[off:end]
	return nil
}

// AppendTo writes h and payload to dst (RTP-002, RTP-003).
func (h *Header) AppendTo(dst []byte) []byte {
	b0 := byte(2<<6) | byte(len(h.CSRC)&0x0f)
	b1 := h.PT & 0x7f
	if h.Marker {
		b1 |= 0x80
	}
	dst = append(dst, b0, b1)
	dst = binary.BigEndian.AppendUint16(dst, h.Seq)
	dst = binary.BigEndian.AppendUint32(dst, h.Timestamp)
	dst = binary.BigEndian.AppendUint32(dst, h.SSRC)
	for _, c := range h.CSRC {
		dst = binary.BigEndian.AppendUint32(dst, c)
	}
	return dst
}

// Marshal writes the packet: header, payload, no padding.
func (p *Packet) Marshal(dst []byte) []byte {
	return append(p.Header.AppendTo(dst), p.Payload...)
}

// SeqLess reports whether a comes before b in 16-bit sequence space (RTP-007).
func SeqLess(a, b uint16) bool { return a != b && int16(b-a) > 0 }

// TSLess is SeqLess for 32-bit timestamps.
func TSLess(a, b uint32) bool { return a != b && int32(b-a) > 0 }

// SeqExt extends 16-bit sequence numbers to 32 bits, counting wraps (RFC 3550 App. A.1).
type SeqExt struct {
	started bool
	max     uint16
	cycles  uint32
}

// Extend returns the extended number of seq. Late packets from before the last
// wrap get the previous cycle; the state moves only forward.
func (e *SeqExt) Extend(seq uint16) uint32 {
	if !e.started {
		e.started, e.max = true, seq
		return uint32(seq)
	}
	d := seq - e.max // modular distance
	switch {
	case seq == e.max:
	case d < 1<<15: // ahead of max (possibly wrapping)
		if seq < e.max {
			e.cycles += 1 << 16
		}
		e.max = seq
	default: // behind max
		if seq > e.max && e.cycles > 0 {
			return e.cycles - 1<<16 + uint32(seq)
		}
	}
	return e.cycles + uint32(seq)
}

// Sender produces the headers of an outgoing stream (RTP-008, RTP-009).
type Sender struct {
	h        Header
	step     uint32 // timestamp increment per packet
	nextMark bool
}

// NewSender starts a stream with random SSRC, sequence number and timestamp.
// step is the timestamp increment per packet (160 for 20 ms of 8 kHz audio).
func NewSender(pt uint8, step uint32) *Sender {
	var r [10]byte
	if _, err := rand.Read(r[:]); err != nil {
		// the system source of randomness failed: a fixed start is the lesser evil
		r = [10]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	}
	return &Sender{
		h:        Header{PT: pt, SSRC: binary.BigEndian.Uint32(r[0:]), Seq: binary.BigEndian.Uint16(r[4:]), Timestamp: binary.BigEndian.Uint32(r[6:])},
		step:     step,
		nextMark: true,
	}
}

// SSRC of the stream.
func (s *Sender) SSRC() uint32 { return s.h.SSRC }

// Next returns the header for the next packet and advances. The first packet
// and the first after Resume carry the marker bit.
func (s *Sender) Next() Header {
	h := s.h
	h.Marker = s.nextMark
	s.nextMark = false
	s.h.Seq++
	s.h.Timestamp += s.step
	return h
}

// Resume marks the next packet as the start of a talk spurt (marker bit).
func (s *Sender) Resume() { s.nextMark = true }

// Skip advances the timestamp by n packets without sending, as after silence.
func (s *Sender) Skip(n int) { s.h.Timestamp += s.step * uint32(n) }

// SetPT changes the payload type of following packets.
func (s *Sender) SetPT(pt uint8) { s.h.PT = pt }

// Stats counts what a receiver saw (RTP-010, RTP-011).
type Stats struct {
	SSRC       uint32
	Received   uint64
	Lost       uint64 // expected - received, when positive
	Duplicates uint64
	Reordered  uint64
	Resets     uint64    // SSRC changes
	Jitter     JitterEst // interarrival jitter, RTP clock units (JIT-010)

	seq      SeqExt
	started  bool
	baseExt  uint32
	maxExt   uint32
	prevExp  uint64 // counters at the last report block, for the lost fraction
	prevRecv uint64
	seen     [256]uint32 // recent extended sequence numbers by seq%256, 0 = none (stored +1)
}

// UpdateAt records a packet that arrived at arrival (RTP clock units) and
// keeps the jitter estimate.
func (s *Stats) UpdateAt(h Header, arrival uint32) bool {
	fresh := !s.started || h.SSRC != s.SSRC
	ok := s.Update(h)
	if fresh {
		s.Jitter = JitterEst{}
	}
	if ok {
		s.Jitter.Update(arrival, h.Timestamp)
	}
	return ok
}

// Update records a packet. It returns false when the packet is a duplicate.
func (s *Stats) Update(h Header) bool {
	if !s.started || h.SSRC != s.SSRC {
		if s.started {
			s.Resets++
		}
		*s = Stats{SSRC: h.SSRC, Resets: s.Resets, started: true}
		ext := s.seq.Extend(h.Seq)
		s.baseExt, s.maxExt = ext, ext
		s.seen[h.Seq%256] = ext + 1
		s.Received = 1
		return true
	}
	ext := s.seq.Extend(h.Seq)
	if s.seen[h.Seq%256] == ext+1 {
		s.Duplicates++
		return false
	}
	s.seen[h.Seq%256] = ext + 1
	s.Received++
	if ext > s.maxExt {
		s.maxExt = ext
	} else {
		s.Reordered++
	}
	if exp := uint64(s.maxExt-s.baseExt) + 1; exp > s.Received {
		s.Lost = exp - s.Received
	} else {
		s.Lost = 0
	}
	return true
}
