package vbg

import (
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config sets up bot sessions (vbgw-protocol.md 9장 for the defaults).
type Config struct {
	URL            string   // one bot engine (used when Targets is nil)
	Targets        *Targets // several, in turn with failover (vbgw-protocol.md 1장)
	Token          string
	ConnectTimeout time.Duration // dial and start (default 3 s, VBG-010)
	PlayFrames     int           // playback queue (default 500 = 10 s, VBG-003)
	BotFrames      int           // queue towards the bot (default 50 = 1 s, VBG-004)
	MaxMessage     int           // default 64 KiB (VBG-019, VBG-023)
	MaxMarks       int           // default 64
	MaxCtlPerSec   int           // default 50 (VBG-009)
	// Dial replaces the network dial (tests).
	Dial func(ctx context.Context, url, token string, max int) (Transport, error)
}

func (c *Config) defaults() {
	if c.ConnectTimeout <= 0 {
		c.ConnectTimeout = 3 * time.Second
	}
	if c.PlayFrames <= 0 {
		c.PlayFrames = 500
	}
	if c.BotFrames <= 0 {
		c.BotFrames = 50
	}
	if c.MaxMessage <= 0 {
		c.MaxMessage = 64 << 10
	}
	if c.MaxMarks <= 0 {
		c.MaxMarks = 64
	}
	if c.MaxCtlPerSec <= 0 {
		c.MaxCtlPerSec = 50
	}
	if c.Dial == nil {
		c.Dial = Dial
	}
}

// Event is what the session reports to the media process, which passes it
// to signalling (mctl events bot_transfer, bot_hangup, bot_lost) or acts on
// it (send_dtmf).
type Event struct {
	Op      string // "bot_transfer", "bot_hangup", "bot_lost", "send_dtmf"
	Target  string
	Mode    string
	Headers map[string]string
	Reason  string
	Digits  string
	DurMs   uint32
}

// Stats are the session's counters (VBG-026), shared by all sessions.
type Stats struct {
	Sessions, ConnectFailed, AuthFailed, Lost                   atomic.Uint64
	TLSFailed                                                   atomic.Uint64 // connect failures in the TLS handshake (BTL-006)
	FramesToBot, DroppedToBot, FramesFromBot, PlayedFrames      atomic.Uint64
	CtlIn, CtlOut, Unknown, Rejected, ProtocolErrors, MarksDone atomic.Uint64
	Live                                                        atomic.Int64 // sessions open now (SOK-002, SOK-006)
}

// Global counters of the process.
var Counters Stats

type item struct {
	pcm  []int16
	mark string
}

// Session is one call's link to the bot engine.
type Session struct {
	cfg     Config
	t       Transport
	onEvent func(Event)

	audio chan []byte // to the bot, bounded; oldest dropped
	ctl   chan *Msg   // to the bot
	fb    int         // bytes of one 20 ms frame: 320 at 8 kHz, 640 at 16 kHz (VBG-029)

	mu     sync.Mutex
	queue  []item // playback queue, frames and marks in order
	frames int    // audio frames in queue
	marks  int
	space  chan struct{} // signalled when the queue shrinks

	done     chan struct{}
	ended    atomic.Bool
	endOnce  sync.Once
	ctlWin   int64
	ctlCount int
}

// Open dials the bot engine and sends start (VBG-001). It returns once start
// is sent, or fails after ConnectTimeout (VBG-010). onEvent runs on the
// session's reader goroutine.
func Open(ctx context.Context, cfg Config, start *Msg, onEvent func(Event)) (*Session, error) {
	cfg.defaults()
	ctx, cancel := context.WithTimeout(ctx, cfg.ConnectTimeout)
	defer cancel()
	type res struct {
		t   Transport
		err error
	}
	ch := make(chan res, 1)
	go func() {
		urls := []string{cfg.URL}
		if cfg.Targets != nil && len(cfg.Targets.URLs) > 0 {
			urls = cfg.Targets.order(time.Now())
		}
		var t Transport
		var err error
		for i, u := range urls { // the next address when one fails, within the connect timeout
			actx, acancel := ctx, context.CancelFunc(func() {})
			if left := len(urls) - i; left > 1 { // a silent address must not use up the time of the others
				if dl, ok := ctx.Deadline(); ok {
					actx, acancel = context.WithTimeout(ctx, max(time.Until(dl)/time.Duration(left), 500*time.Millisecond))
				}
			}
			t, err = cfg.Dial(actx, u, cfg.Token, cfg.MaxMessage)
			acancel()
			if err == nil {
				if cfg.Targets != nil {
					cfg.Targets.ok(u)
				}
				break
			}
			if cfg.Targets != nil {
				cfg.Targets.fail(u, time.Now())
				if i+1 < len(urls) && ctx.Err() == nil {
					cfg.Targets.Stats.Failovers.Add(1)
				}
			}
			if ctx.Err() != nil {
				break
			}
		}
		if err == nil {
			start.Type = TStart
			if start.Audio == nil {
				a := DefaultAudio
				start.Audio = &a
			}
			start.Version = Version
			if start.Privacy {
				start.From = "" // VBG-001
			}
			if err = t.Send(start); err != nil {
				t.Close(1000)
			}
		}
		ch <- res{t, err}
	}()
	var r res
	select {
	case r = <-ch:
	case <-ctx.Done():
		r.err = ctx.Err()
		go func() { // a late connection is closed
			if l := <-ch; l.t != nil {
				l.t.Close(1000)
			}
		}()
	}
	if r.err != nil {
		Counters.ConnectFailed.Add(1)
		if IsAuth(r.err) {
			Counters.AuthFailed.Add(1)
		}
		if IsTLS(r.err) {
			Counters.TLSFailed.Add(1)
		}
		return nil, r.err
	}
	Counters.Sessions.Add(1)
	s := &Session{cfg: cfg, t: r.t, onEvent: onEvent, audio: make(chan []byte, cfg.BotFrames), fb: frameBytes(start.Audio),
		ctl: make(chan *Msg, 64), space: make(chan struct{}, 1), done: make(chan struct{})}
	Counters.Live.Add(1)
	go func() { <-s.done; Counters.Live.Add(-1) }()
	go s.writer()
	go s.reader()
	return s, nil
}

// FromCaller queues one 20 ms frame of the caller's audio for the bot. It
// never blocks: when the queue is full the oldest frame goes (VBG-004).
func (s *Session) FromCaller(pcm []int16) {
	if s.ended.Load() {
		return
	}
	b := make([]byte, s.fb)
	for i, v := range pcm {
		if i >= s.fb/2 {
			break
		}
		binary.LittleEndian.PutUint16(b[2*i:], uint16(v))
	}
	for {
		select {
		case s.audio <- b:
			return
		default:
		}
		select {
		case <-s.audio:
			Counters.DroppedToBot.Add(1)
		default:
		}
	}
}

func (s *Session) send(m *Msg) {
	if s.ended.Load() {
		return
	}
	select {
	case s.ctl <- m:
	default:
		Counters.Rejected.Add(1) // the bot is not reading: drop rather than block media
	}
}

// Shutdown tells the bot the gateway is stopping (0.3): it should end the
// call, or ask for a transfer, within deadline. After it the gateway plays
// its farewell and hangs up. A bot that does not know the message ignores it.
func (s *Session) Shutdown(deadline time.Duration, reason string) {
	s.send(&Msg{Type: TShutdown, DeadlineMs: uint32(deadline / time.Millisecond), Reason: reason})
}

// Digit tells the bot about a caller DTMF digit.
func (s *Session) Digit(d byte, durMs uint32) {
	s.send(&Msg{Type: TDTMF, Digit: string(d), DurationMs: durMs})
}

// TransferResult answers the bot's transfer (VBG-006).
func (s *Session) TransferResult(ok bool, code int, reason string) {
	s.send(&Msg{Type: TTransferResult, OK: ok, SIPCode: uint32(code), Reason: reason})
}

// End sends end and closes the link (VBG-007). Safe to call more than once.
func (s *Session) End(reason string, code int) { s.EndQ(reason, code, 0) }

// EndQ is End with the peer's Q.850 cause (RSN-003, protocol v0.4).
func (s *Session) EndQ(reason string, code, q850 int) {
	s.endOnce.Do(func() {
		s.ended.Store(true)
		select {
		case s.ctl <- &Msg{Type: TEnd, Reason: reason, SIPCode: uint32(code), Q850: uint32(q850)}:
		case <-time.After(200 * time.Millisecond):
			close(s.done)
			s.t.Close(1000)
		}
	})
}

// Ended says whether the session is over.
func (s *Session) Ended() bool { return s.ended.Load() }

func (s *Session) writer() {
	for {
		select {
		case <-s.done:
			return
		case m := <-s.ctl:
			err := s.t.Send(m)
			Counters.CtlOut.Add(1)
			if m.Type == TEnd || err != nil {
				s.stop(err != nil && m.Type != TEnd, 1000)
				return
			}
		case b := <-s.audio:
			if err := s.t.Send(&Msg{Type: TAudio, PCM: b}); err != nil {
				s.stop(true, 1000)
				return
			}
			Counters.FramesToBot.Add(1)
		}
	}
}

// stop closes the link; lost says it broke under us (VBG-010).
func (s *Session) stop(lost bool, code int) {
	select {
	case <-s.done:
		return
	default:
	}
	close(s.done)
	s.t.Close(code)
	s.mu.Lock()
	select {
	case s.space <- struct{}{}:
	default:
	}
	s.mu.Unlock()
	if lost && !s.ended.Swap(true) {
		Counters.Lost.Add(1)
		s.onEvent(Event{Op: "bot_lost", Reason: "connection"})
	}
}

func (s *Session) protocolError(code int, why string) {
	Counters.ProtocolErrors.Add(1)
	if !s.ended.Swap(true) {
		s.onEvent(Event{Op: "bot_lost", Reason: "protocol_error: " + why})
	}
	s.stop(false, code)
}

func (s *Session) reader() {
	for {
		m, err := s.t.Recv()
		if err != nil {
			if errors.Is(err, ErrMessage) {
				s.protocolError(1007, "bad message")
			} else {
				s.stop(true, 1000)
			}
			return
		}
		if s.ended.Load() {
			continue // only end and close are left; drain until the link closes
		}
		if m.Type == TAudio {
			if !s.play(m.PCM) {
				return
			}
			continue
		}
		Counters.CtlIn.Add(1)
		now := time.Now().Unix()
		if now != s.ctlWin {
			s.ctlWin, s.ctlCount = now, 0
		}
		if s.ctlCount++; s.ctlCount > s.cfg.MaxCtlPerSec {
			s.protocolError(1008, "too many control messages") // VBG-009
			return
		}
		switch m.Type {
		case TClear:
			s.clear()
		case TMark:
			if m.Name == "" || len(m.Name) > 64 {
				Counters.Rejected.Add(1)
				continue
			}
			s.addMark(m.Name)
		case TTransfer:
			if m.Target == "" || (m.Mode != "refer" && m.Mode != "bridge" && m.Mode != "attended") {
				s.TransferResult(false, 0, "bad transfer")
				Counters.Rejected.Add(1)
				continue
			}
			s.onEvent(Event{Op: "bot_transfer", Target: m.Target, Mode: m.Mode, Headers: m.Headers})
		case TSendDTMF:
			if m.Digits == "" || len(m.Digits) > 32 || strings.Trim(m.Digits, "0123456789*#ABCD") != "" {
				Counters.Rejected.Add(1)
				continue
			}
			d := m.DurationMs
			if d == 0 || d > 2000 {
				d = 100
			}
			s.onEvent(Event{Op: "send_dtmf", Digits: m.Digits, DurMs: d})
		case THangup:
			r := m.Reason
			if len(r) > 64 {
				r = r[:64]
			}
			s.ended.Store(true)
			s.onEvent(Event{Op: "bot_hangup", Reason: r})
		default:
			Counters.Unknown.Add(1) // VBG-005
		}
	}
}

// play queues the bot's audio. A full queue stops reading (flow control,
// VBG-003): the transport's window then holds the bot back.
func (s *Session) play(pcm []byte) bool {
	if len(pcm) == 0 || len(pcm)%s.fb != 0 || len(pcm) > 16000 {
		s.protocolError(1008, "audio size") // VBG-002
		return false
	}
	for off := 0; off < len(pcm); off += s.fb {
		f := make([]int16, s.fb/2)
		for i := range f {
			f[i] = int16(binary.LittleEndian.Uint16(pcm[off+2*i:]))
		}
		for {
			s.mu.Lock()
			if s.frames < s.cfg.PlayFrames {
				s.queue = append(s.queue, item{pcm: f})
				s.frames++
				s.mu.Unlock()
				break
			}
			s.mu.Unlock()
			select {
			case <-s.space:
			case <-s.done:
				return false
			}
		}
		Counters.FramesFromBot.Add(1)
	}
	return true
}

func (s *Session) addMark(name string) {
	s.mu.Lock()
	if s.marks >= s.cfg.MaxMarks { // the oldest mark is dropped and reported
		for i, it := range s.queue {
			if it.pcm == nil {
				s.queue = append(s.queue[:i], s.queue[i+1:]...)
				s.marks--
				s.send(&Msg{Type: TMark, Name: it.mark, Cleared: true})
				break
			}
		}
	}
	if s.frames == 0 && s.marks == 0 { // nothing left to play: reached at once
		s.mu.Unlock()
		Counters.MarksDone.Add(1)
		s.send(&Msg{Type: TMark, Name: name})
		return
	}
	s.queue = append(s.queue, item{mark: name})
	s.marks++
	s.mu.Unlock()
}

// clear drops the queued audio; dropped marks are reported as cleared.
func (s *Session) clear() {
	s.mu.Lock()
	q := s.queue
	s.queue, s.frames, s.marks = nil, 0, 0
	select {
	case s.space <- struct{}{}:
	default:
	}
	s.mu.Unlock()
	for _, it := range q {
		if it.pcm == nil {
			s.send(&Msg{Type: TMark, Name: it.mark, Cleared: true})
		}
	}
}

// Pull gives the next frame to play into dst. It is the media session's
// Pull hook, called every 20 ms when the session sends (not on hold).
// Marks reached on the way are reported.
func (s *Session) Pull(dst []int16) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.queue) > 0 {
		it := s.queue[0]
		s.queue[0] = item{}
		s.queue = s.queue[1:]
		if it.pcm == nil {
			s.marks--
			Counters.MarksDone.Add(1)
			s.send(&Msg{Type: TMark, Name: it.mark})
			continue
		}
		s.frames--
		select {
		case s.space <- struct{}{}:
		default:
		}
		copy(dst, it.pcm)
		Counters.PlayedFrames.Add(1)
		// a mark right after the last frame is reached with it
		for len(s.queue) > 0 && s.queue[0].pcm == nil {
			s.marks--
			Counters.MarksDone.Add(1)
			s.send(&Msg{Type: TMark, Name: s.queue[0].mark})
			s.queue = s.queue[1:]
		}
		return true
	}
	return false
}

// frameBytes is one 20 ms frame of a: 8000 (also when a says nothing, v0.3)
// or 16000 Hz, 16-bit mono.
func frameBytes(a *AudioFormat) int {
	if a != nil && a.Rate == 16000 {
		return 2 * FrameBytes
	}
	return FrameBytes
}
