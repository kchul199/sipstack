package media

import (
	"errors"
	"sync/atomic"
	"time"
)

// Media anchoring between two sessions (B2BUA bridge, ANC-001..010). Packets
// a session receives go to the other session's peer without decoding when
// both legs use the same G.711 law, and with a PCMU<->PCMA table otherwise.
// The outgoing leg writes its own SSRC, sequence numbers and timestamps, so
// its stream stays continuous whatever the source does; a gap in the
// source's timestamps stays a gap (losses are not hidden).

// ErrCodec is returned when the two legs cannot be bridged (ANC-002).
var ErrCodec = errors.New("media: legs use codecs that cannot be bridged")

// RelayStats are per direction: [0] is a to b, [1] is b to a (ANC-010).
type RelayStats struct {
	Forwarded, Transcoded, DTMF, Dropped [2]atomic.Uint64
	Tapped, TapDropped                   [2]atomic.Uint64 // recording tap (ANC-011, ANC-012)
}

// TapFrame is the audio of one packet of one bridge direction, decoded to
// 8 kHz 16-bit PCM (20 ms at the usual ptime, ANC-011).
type TapFrame struct {
	Dir int       // 0: a to b, 1: b to a
	TS  uint32    // RTP timestamp of the source packet (8 kHz)
	At  time.Time // when it arrived
	PCM []int16
}

// tapQueue bounds the frames waiting for the tap callback: 2 s per direction.
const tapQueue = 200

type tapper struct {
	ch   chan TapFrame // never closed: senders may still hold it after a stop
	stop chan struct{}
	done chan struct{}
}

// Relay is a bridge between two sessions.
type Relay struct {
	a, b   *Session
	Stats  RelayStats
	tapA   func(*Packet) bool
	tapB   func(*Packet) bool
	bufs   [2][maxPacketSamples]byte // transcode buffers, one per direction (one receive goroutine each)
	closed atomic.Bool
	tap    atomic.Pointer[tapper]
}

// SetTap starts the recording tap with fn, or stops it (nil). fn runs on a
// goroutine of its own, in arrival order; a slow fn never holds up the relay:
// frames that do not fit the queue are dropped and counted (ANC-012). Stop
// waits until fn has seen the frames already queued.
func (r *Relay) SetTap(fn func(TapFrame)) {
	var t *tapper
	if fn != nil {
		t = &tapper{ch: make(chan TapFrame, 2*tapQueue), stop: make(chan struct{}), done: make(chan struct{})}
		go func() {
			defer close(t.done)
			for {
				select {
				case f := <-t.ch:
					fn(f)
				case <-t.stop:
					for { // what was queued before the stop
						select {
						case f := <-t.ch:
							fn(f)
						default:
							return
						}
					}
				}
			}
		}()
	}
	if old := r.tap.Swap(t); old != nil {
		close(old.stop)
		<-old.done
	}
}

// tapFrame queues the decoded audio of p for the tap, if one is set.
func (r *Relay) tapFrame(dir int, p *Packet) {
	t := r.tap.Load()
	if t == nil || !g711(p.PT) {
		return
	}
	pcm := make([]int16, len(p.Payload))
	if p.PT == 0 {
		DecodeULawFrame(pcm, p.Payload)
	} else {
		DecodeALawFrame(pcm, p.Payload)
	}
	select {
	case t.ch <- TapFrame{Dir: dir, TS: p.Timestamp, At: time.Now(), PCM: pcm}:
		r.Stats.Tapped[dir].Add(1)
	default:
		r.Stats.TapDropped[dir].Add(1)
	}
}

func g711(pt uint8) bool { return pt == 0 || pt == 8 }

// Bridge joins a and b: from now on what one receives is sent to the
// other's peer, and neither sends its own audio. Both keep their address
// filters, latching and receive timeouts (ANC-006, ANC-008).
func Bridge(a, b *Session) (*Relay, error) {
	_, pa, _ := a.Params()
	_, pb, _ := b.Params()
	if !g711(pa) || !g711(pb) {
		return nil, ErrCodec
	}
	r := &Relay{a: a, b: b}
	r.tapA = func(p *Packet) bool { return r.forward(a, b, 0, p) }
	r.tapB = func(p *Packet) bool { return r.forward(b, a, 1, p) }
	for _, s := range []*Session{a, b} {
		s.mu.Lock()
		s.relayHave = false
		s.snd.Resume() // the bridged stream starts a talk spurt
		s.mu.Unlock()
		s.bridged.Store(true)
	}
	a.tap.Store(&r.tapA)
	b.tap.Store(&r.tapB)
	return r, nil
}

// A is the bridge's first session (direction 0 goes from it).
func (r *Relay) A() *Session { return r.a }

// Close ends the bridge; both sessions go back to their own audio.
func (r *Relay) Close() {
	if r.closed.Swap(true) {
		return
	}
	r.a.tap.Store(nil)
	r.b.tap.Store(nil)
	r.a.bridged.Store(false)
	r.b.bridged.Store(false)
	r.SetTap(nil)
}

// forward sends p, received by from, out of to. It always takes the packet:
// a bridged session decodes nothing.
func (r *Relay) forward(from, to *Session, dir int, p *Packet) bool {
	from.mu.Lock()
	fdpt := from.dpt
	from.mu.Unlock()
	to.mu.Lock()
	defer to.mu.Unlock()
	if len(p.Payload) > maxPacketSamples || to.hold || !to.remote.IsValid() || to.remote.Port() == 0 { // ANC-007
		r.Stats.Dropped[dir].Add(1)
		return true
	}
	out := *p
	if fdpt == 0 || p.PT != fdpt { // audio, not an RFC 4733 event
		r.tapFrame(dir, p)
	}
	switch {
	case fdpt != 0 && p.PT == fdpt: // RFC 4733 event: the other leg's payload type (ANC-005)
		if to.dpt == 0 {
			r.Stats.Dropped[dir].Add(1)
			return true
		}
		out.PT = to.dpt
		r.Stats.DTMF[dir].Add(1)
	case p.PT == to.pt: // same law: as is (ANC-001)
		r.Stats.Forwarded[dir].Add(1)
	case g711(p.PT) && g711(to.pt): // PCMU <-> PCMA (ANC-002)
		buf := r.bufs[dir][:len(p.Payload)]
		if p.PT == 0 {
			for i, c := range p.Payload {
				buf[i] = EncodeALaw(DecodeULaw(c))
			}
		} else {
			for i, c := range p.Payload {
				buf[i] = EncodeULaw(DecodeALaw(c))
			}
		}
		out.PT, out.Payload = to.pt, buf
		r.Stats.Transcoded[dir].Add(1)
	default:
		r.Stats.Dropped[dir].Add(1)
		return true
	}
	to.relayHeader(&out)
	to.write(&out)
	return true
}

// relayHeader gives out our stream's SSRC, the next sequence number and a
// timestamp at a fixed offset from the source's (ANC-003, ANC-004). A new
// source SSRC starts a new offset where our stream stands. Called with s.mu held.
func (s *Session) relayHeader(out *Packet) {
	h := s.snd.Next() // our SSRC and next sequence number; the marker after Bridge or Resume
	if !s.relayHave || out.SSRC != s.relaySSRC {
		s.relayOff = h.Timestamp - out.Timestamp
		s.relaySeqOff = h.Seq - out.Seq
		s.relaySSRC, s.relayHave = out.SSRC, true
		h.Marker = true
	}
	h.Timestamp = out.Timestamp + s.relayOff
	// the sequence number follows the source's at a fixed offset too, so
	// reordering, duplicates and loss stay visible downstream (RFC 3550 §7,
	// RFC 7667 §3.2.1; rfc review R9)
	h.Seq = out.Seq + s.relaySeqOff
	if int16(h.Seq+1-s.snd.h.Seq) > 0 { // own frames after Close continue after the newest
		s.snd.h.Seq = h.Seq + 1
	}
	s.snd.h.Timestamp = h.Timestamp + uint32(len(out.Payload)) // own frames after Close continue from here
	h.PT = out.PT
	if out.Marker {
		h.Marker = true
	}
	out.Header = h
}
