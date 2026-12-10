package media

import (
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"sipstack/dtls"
	"sipstack/stun"
)

// Errors of the media session.
var (
	ErrPortsExhausted = errors.New("media: no free RTP port in the range")
	ErrFrameSize      = errors.New("media: a frame must be 160 samples")
	ErrQueueFull      = errors.New("media: send queue full")
	ErrClosed         = errors.New("media: session closed")
	ErrNoRemote       = errors.New("media: remote address not set")
)

// PortPool hands out even RTP ports from [Min, Max] (REL-001, REL-002). The
// RTCP port is the next one.
type PortPool struct {
	Min, Max int
	IP       netip.Addr // local address to bind; default 0.0.0.0

	mu        sync.Mutex
	used      map[int]bool
	next      int
	Exhausted atomic.Uint64
}

// open binds a pair of sockets on a free even port. Ports in use by another
// process are skipped.
func (p *PortPool) open() (rtp, rtcp *net.UDPConn, port int, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used == nil {
		p.used = map[int]bool{}
	}
	lo := p.Min
	if lo%2 == 1 {
		lo++
	}
	if p.next < lo || p.next > p.Max {
		p.next = lo
	}
	ip := p.IP
	if !ip.IsValid() {
		ip = netip.IPv4Unspecified()
	}
	n := (p.Max-lo)/2 + 1
	for i := 0; i < n; i++ {
		port = lo + ((p.next-lo)/2+i)%n*2
		if p.used[port] {
			continue
		}
		a, e1 := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(port))))
		if e1 != nil {
			continue
		}
		b, e2 := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(port+1))))
		if e2 != nil {
			_ = a.Close()
			continue
		}
		p.used[port] = true
		p.next = port + 2
		return a, b, port, nil
	}
	p.Exhausted.Add(1)
	return nil, nil, 0, ErrPortsExhausted
}

func (p *PortPool) release(port int) {
	p.mu.Lock()
	delete(p.used, port)
	p.mu.Unlock()
}

// InUse is the number of ports handed out.
func (p *PortPool) InUse() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.used)
}

// Latch says what to do with media from an address other than the SDP's (REL-007).
type Latch uint8

const (
	LatchDrop   Latch = iota // default: drop it and count it
	LatchFollow              // switch the remote to the new address
)

// Config configures a Session.
type Config struct {
	Pool *PortPool
	// Codec payload type: 0 (PCMU), 8 (PCMA) or 9 (G.722, COD-010).
	PT uint8
	// Wide runs the application side at 16 kHz: OnFrame gets, Send takes and
	// Pull fills 20 ms frames of WideSamples. A G.722 leg passes them as they
	// are; a G.711 leg converts 2:1 (VBG-030). Not with Jitter.
	Wide bool
	// DTMFPT is the telephone-event payload type, 0 when not negotiated.
	DTMFPT uint8
	// Remote is the peer's media address from the SDP.
	Remote netip.AddrPort
	Latch  Latch
	// SuppressSilence stops sending when no frame is queued; otherwise a
	// silence frame is sent (REL-005).
	SuppressSilence bool
	// QueueFrames bounds the send queue (default 16).
	QueueFrames int
	// OnFrame gets each received 20 ms frame (REL-004). It runs on the receive
	// goroutine, and pcm is reused after it returns.
	OnFrame func(pcm []int16)
	// OnDigit gets received DTMF digits (DTM-005).
	OnDigit func(d byte)
	DTMF    DTMFConfig
	// Jitter, when set, delays received audio in a jitter buffer and plays it
	// from the 20 ms Tick instead of on arrival (JIT-011).
	Jitter *JitterConfig
	// RTCPInterval is the mean time between RTCP reports; 0 turns RTCP off
	// (RTC-006). CNAME defaults to "media@<port>".
	RTCPInterval time.Duration
	CNAME        string
	// RxTimeout, when > 0, calls OnRxTimeout once if nothing valid (RTP or RTCP)
	// arrives for that long while receiving is expected (SetWatch). The call
	// is a dead call then: the application should end it (service review V1).
	RxTimeout   time.Duration
	OnRxTimeout func()
	// Pull, when set, is asked for a frame on each send tick when nothing is
	// queued by Send (a bot's playback queue, VBG-003). It runs on the tick
	// goroutine with the session locked: it must not block or call back.
	// It is not asked while on hold, so playback waits (S1 lab note).
	Pull func(dst []int16) bool
	// FillGaps gives OnFrame a silence frame for every 20 ms in which no
	// audio arrived (RTP gone, comfort noise, an unknown payload), from the
	// Tick, so the listener's time axis keeps going (vbgw-protocol.md 3장).
	// Only without a jitter buffer.
	FillGaps bool
	// OnKeyWarn runs when an SDES master key of the leg reaches 90 % of its
	// limit (SRT-008), so signalling can re-key it with a re-INVITE
	// (SRT-026). Not for DTLS-SRTP legs, whose keys outlive no call. It runs
	// on a media goroutine and must not block.
	OnKeyWarn func()
	// Rand returns a number in [0,1) for the report interval; default math/rand.
	Rand func() float64
}

// SessionStats are the counters of a session (REL-007).
type SessionStats struct {
	TxPackets, TxSilence, TxDropped, TxDTMF atomic.Uint64
	RxPackets, RxFrames                     atomic.Uint64
	RxBadAddr, RxBadPT, RxParseErr          atomic.Uint64
	RxLatched, RxTimeouts                   atomic.Uint64
	RxCN                                    atomic.Uint64 // comfort noise (RFC 3389): counted, not played
	ICENominated, ICEConsentLost            atomic.Uint64 // ICE-lite (F9)
	RxFilled                                atomic.Uint64 // silence frames given for gaps (FillGaps)
	RTCPTx, RTCPRx, RTCPBad, RTCPBadAddr    atomic.Uint64
	RTCPBye                                 atomic.Uint64
	// SRTP (SRT-022): packets refused for the tag, replayed, or past the
	// key's limit; key limit warnings
	SRTPAuthFail, SRTPReplay, SRTPKeyLimit, SRTPKeyWarn atomic.Uint64
	// DTLS (DTL-020): datagrams sent and taken, dropped (no association,
	// another path, a refused start), handshakes done and failed, and media
	// held back while waiting for the keys (DTL-012)
	DTLSTx, DTLSRx, DTLSDropped, DTLSDone, DTLSFailed atomic.Uint64
	TxDTLSWait, RxDTLSWait                            atomic.Uint64
	RxNotRTP                                          atomic.Uint64 // first byte outside every RFC 7983 range (DTL-007)
}

// Session is the RTP stream of one call.
type Session struct {
	lastFrame atomic.Int64 // unix ns of the last frame given to OnFrame (FillGaps)
	silence   [WideSamples]int16
	cfg       Config
	rtp       *net.UDPConn
	rtcp      *net.UDPConn
	port      int

	Stats SessionStats

	mu          sync.Mutex // guards remote, snd, dtmf state
	remote      netip.AddrPort
	snd         *Sender
	dtmf        []TimedPacket
	dtmfT0      time.Time
	pullBuf     []int16
	watch       bool      // receiving is expected: the receive timeout runs
	lastRx      time.Time // last valid packet from the peer
	rxFired     bool
	rtcpRemote  netip.AddrPort                     // a=rtcp of the peer (RFC 3605); invalid: RTP port + 1
	cb          atomic.Int32                       // callbacks running now
	hold        bool                               // no sending (call on hold)
	tap         atomic.Pointer[func(*Packet) bool] // relay: takes received packets before decoding (relay.go)
	bridged     atomic.Bool                        // relay: the other leg's packets replace our own audio
	relayOff    uint32                             // relay: our timestamp minus the source's
	relaySSRC   uint32                             // relay: source SSRC the offset belongs to
	relaySeqOff uint16                             // relay: our sequence number minus the source's
	relayHave   bool
	pt          uint8   // codec payload type
	dpt         uint8   // telephone-event payload type, 0 = none
	accept      [3]bool // PCMU (0), PCMA (8) and G.722 (9) we may receive: every codec of the answer (RFC 3264 §6.1)
	cod         codecState
	latched     bool // LatchFollow has taken its one address

	q   chan []int16
	rcv DTMFReceiver
	rmu sync.Mutex // guards rst and the RTCP receive state
	rst Stats
	jit *Jitter
	// RTCP: peer SR bookkeeping (rmu) and our send state (mu)
	srMid   uint32
	srAt    time.Time
	rtt     time.Duration
	nextRep time.Time
	txPk    uint32
	txOct   uint32
	txTS    uint32
	pcm     [WideSamples]int16
	rest    struct { // samples carried over from a packet that is not a multiple of 20 ms
		buf      []int16
		ts, next uint32
		ssrc     uint32
		ok       bool
	}
	done chan struct{}
	wg   sync.WaitGroup
	once sync.Once
	buf  []byte
	sec  atomic.Pointer[srtpState] // SRTP keys and contexts; nil: plain RTP (srtp.go)
	ice  atomic.Pointer[ICE]       // ICE-lite agent; nil: no ICE (ice.go)
	dt   atomic.Pointer[dtlsState] // DTLS-SRTP association; nil: none (dtls.go)
	mux  atomic.Bool               // RTP and RTCP on one port (RFC 5761)
}

// New opens the sockets and starts the receive goroutine. Call Run to start
// the 20 ms send clock, or drive Tick yourself.
func New(cfg Config) (*Session, error) {
	if cfg.Pool == nil {
		return nil, errors.New("media: no port pool")
	}
	if cfg.QueueFrames <= 0 {
		cfg.QueueFrames = 16
	}
	if cfg.Wide && cfg.Jitter != nil {
		return nil, errors.New("media: Wide with a jitter buffer")
	}
	rtp, rtcp, port, err := cfg.Pool.open()
	if err != nil {
		return nil, err
	}
	s := &Session{
		cfg: cfg, rtp: rtp, rtcp: rtcp, port: port, remote: cfg.Remote, pt: cfg.PT, dpt: cfg.DTMFPT,
		snd:  NewSender(cfg.PT, FrameSamples),
		q:    make(chan []int16, cfg.QueueFrames),
		done: make(chan struct{}),
		buf:  make([]byte, 0, HeaderLen+FrameSamples),
	}
	// Count the callbacks that are running, so Close called from inside one of
	// them does not wait for itself (review R6).
	if f := cfg.OnFrame; f != nil {
		s.cfg.OnFrame = func(p []int16) { s.cb.Add(1); defer s.cb.Add(-1); f(p) }
	}
	if f := cfg.OnDigit; f != nil {
		cfg.OnDigit = func(d byte) { s.cb.Add(1); defer s.cb.Add(-1); f(d) }
	}
	if f := cfg.OnRxTimeout; f != nil {
		s.cfg.OnRxTimeout = func() { s.cb.Add(1); defer s.cb.Add(-1); f() }
	}
	s.rcv = DTMFReceiver{PT: cfg.DTMFPT, OnDigit: cfg.OnDigit}
	s.snd.SetPT(cfg.PT)
	if cfg.Jitter != nil {
		s.jit = NewJitter(*cfg.Jitter)
	}
	if cfg.CNAME == "" {
		s.cfg.CNAME = fmt.Sprintf("media@%d", port)
	}
	if cfg.Rand == nil {
		s.cfg.Rand = rand.Float64
	}
	s.wg.Add(2)
	go s.readLoop()
	go s.rtcpLoop()
	return s, nil
}

// Port is the local RTP port; RTCP uses Port()+1.
func (s *Session) Port() int { return s.port }

// LocalAddr is the RTP socket address.
func (s *Session) LocalAddr() netip.AddrPort { return s.rtp.LocalAddr().(*net.UDPAddr).AddrPort() }

// SetCodec sets the negotiated payload types once the answer is known
// (REL-003). dtmfPT 0 means no telephone-event.
func (s *Session) SetCodec(pt, dtmfPT uint8) {
	s.mu.Lock()
	s.pt, s.dpt = pt, dtmfPT
	s.accept = [3]bool{}
	s.acceptPT(pt)
	s.snd.SetPT(pt)
	s.mu.Unlock()
}

func (s *Session) acceptPT(pt uint8) {
	switch pt {
	case 0:
		s.accept[0] = true
	case 8:
		s.accept[1] = true
	case PTG722:
		s.accept[2] = true
	}
}

// AcceptCodecs adds payload types we also receive (PCMU 0, PCMA 8, G.722 9): the peer may
// send any codec we listed in the answer, not only the first (REL-003).
func (s *Session) AcceptCodecs(pts ...uint8) {
	s.mu.Lock()
	for _, pt := range pts {
		s.acceptPT(pt)
	}
	s.mu.Unlock()
}

// Params are the negotiated settings of the session.
func (s *Session) Params() (remote netip.AddrPort, pt, dtmfPT uint8) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.remote, s.pt, s.dpt
}

// SetRemote changes the peer address, for a re-INVITE that moved the media
// (REL-003). A zero address or an invalid one pauses sending.
func (s *Session) SetRemote(a netip.AddrPort) {
	if ice := s.ice.Load(); ice != nil {
		if n := ice.Nominated(); n.IsValid() {
			a = n // the nominated path stands until an ICE restart (design review D3)
		}
	}
	s.mu.Lock()
	if a != s.remote {
		s.latched = false
	}
	s.remote = a
	s.mu.Unlock()
}

// SetWatch says whether the peer is expected to send. While false (hold, or a
// peer that only listens) the receive timeout is off; turning it on starts the
// count afresh.
func (s *Session) SetWatch(on bool) {
	s.mu.Lock()
	if on && !s.watch {
		s.lastRx = time.Now()
	}
	s.watch = on
	s.mu.Unlock()
}

// SetRxTimeout sets the receive timeout after New (a media process learns it
// only when the call starts); 0 turns it off. The count starts afresh.
func (s *Session) SetRxTimeout(d time.Duration) {
	s.mu.Lock()
	s.cfg.RxTimeout = d
	s.lastRx = time.Now()
	s.rxFired = false
	s.mu.Unlock()
}

// SetHold stops (true) or resumes (false) sending, for hold (OAN-009). Receiving continues.
func (s *Session) SetHold(h bool) {
	s.mu.Lock()
	if s.hold && !h {
		s.snd.Resume()
	}
	s.hold = h
	s.mu.Unlock()
	if h { // queued frames are stale now
		for {
			select {
			case <-s.q:
			default:
				return
			}
		}
	}
}

// Send queues one 20 ms frame of 8 kHz PCM (REL-004). The frame is copied.
func (s *Session) Send(pcm []int16) error {
	if len(pcm) != s.appFrame() {
		return ErrFrameSize
	}
	select {
	case <-s.done:
		return ErrClosed
	default:
	}
	f := make([]int16, len(pcm))
	copy(f, pcm)
	select {
	case s.q <- f:
		return nil
	default:
		s.Stats.TxDropped.Add(1)
		return ErrQueueFull
	}
}

// SendDigit plans a DTMF digit; its packets go out on the following ticks and
// replace audio meanwhile (DTM-003).
func (s *Session) SendDigit(d byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dpt == 0 {
		return errors.New("media: telephone-event not negotiated")
	}
	if len(s.dtmf) > 0 {
		return errors.New("media: a digit is still being sent")
	}
	pk, err := s.snd.DTMF(s.dpt, d, s.cfg.DTMF)
	if err != nil {
		return err
	}
	s.dtmf, s.dtmfT0 = pk, time.Time{}
	return nil
}

// Run sends one tick every 20 ms until Close. It uses a real ticker; tests
// call Tick instead.
func (s *Session) Run() {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-s.done:
				return
			case now := <-t.C:
				s.Tick(now)
			}
		}
	}()
}

// Tick makes one send step: the DTMF packets that are due, or else one audio
// frame (or silence, or nothing, REL-005).
func (s *Session) Tick(now time.Time) {
	s.dtlsTick(now)
	s.playout()
	s.fillGap(now)
	s.maybeReport(now)
	s.checkRx(now)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hold || !s.remote.IsValid() || s.remote.Port() == 0 || s.bridged.Load() {
		return
	}
	if len(s.dtmf) > 0 {
		if s.dtmfT0.IsZero() {
			s.dtmfT0 = now
		}
		for len(s.dtmf) > 0 && now.Sub(s.dtmfT0) >= s.dtmf[0].At {
			p := s.dtmf[0].Packet
			s.dtmf = s.dtmf[1:]
			s.write(&p)
			s.Stats.TxDTMF.Add(1)
		}
		if len(s.dtmf) == 0 {
			s.snd.Resume()
		}
		// audio is replaced while a digit goes out
		select {
		case <-s.q:
		default:
		}
		return
	}
	var pcm []int16
	select {
	case pcm = <-s.q:
	default:
	}
	if pcm == nil && s.cfg.Pull != nil {
		if s.pullBuf == nil {
			s.pullBuf = make([]int16, s.appFrame())
		}
		if s.cfg.Pull(s.pullBuf) {
			pcm = s.pullBuf
		}
	}
	if pcm == nil {
		if s.cfg.SuppressSilence {
			s.snd.Skip(1)
			s.snd.Resume()
			return
		}
		pcm = s.silence[:s.appFrame()]
		s.Stats.TxSilence.Add(1)
	}
	p := Packet{Header: s.snd.Next(), Payload: make([]byte, FrameSamples)}
	s.cod.encode(p.Payload, s.pt, pcm, s.cfg.Wide)
	s.write(&p)
}

func (s *Session) write(p *Packet) {
	s.buf = p.Marshal(s.buf[:0])
	out, ok := s.protect(s.buf)
	if !ok {
		s.Stats.TxDropped.Add(1)
		return
	}
	if _, err := s.rtp.WriteToUDPAddrPort(out, s.remote); err == nil {
		s.Stats.TxPackets.Add(1)
		s.txPk++
		s.txOct += uint32(len(p.Payload))
		s.txTS = p.Timestamp
	}
}

func (s *Session) readLoop() {
	defer s.wg.Done()
	b := make([]byte, 1500)
	for {
		_ = s.rtp.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, from, err := s.rtp.ReadFromUDPAddrPort(b)
		now := time.Now()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				s.rcv.Tick(now)
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.handle(now, from, b[:n])
	}
}

// PTComfortNoise is the static payload type of comfort noise (RFC 3389).
const PTComfortNoise = 13

// handle processes one received datagram (REL-007, REL-004).
func (s *Session) handle(now time.Time, from netip.AddrPort, b []byte) {
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	s.mu.Lock()
	rem, pt, dpt, acc := s.remote, s.pt, s.dpt, s.accept
	s.mu.Unlock()
	rem = netip.AddrPortFrom(rem.Addr().Unmap(), rem.Port())
	s.rcv.PT = dpt
	if s.demux(now, from, b) {
		return
	}
	// Without a peer address nothing is accepted: before the negotiation is
	// applied, or while the peer holds with 0.0.0.0, anyone could inject audio and
	// DTMF (security review S10).
	if !rem.IsValid() {
		s.Stats.RxBadAddr.Add(1)
		return
	}
	if from != rem && s.cfg.Latch != LatchFollow {
		s.Stats.RxBadAddr.Add(1)
		return
	}
	b, ok := s.unprotect(b)
	if !ok {
		return
	}
	var p Packet
	if err := Parse(b, &p); err != nil {
		s.Stats.RxParseErr.Add(1)
		return
	}
	isData := p.PT == pt || (p.PT == 0 && acc[0]) || (p.PT == 8 && acc[1]) || (p.PT == PTG722 && acc[2])
	if !isData && !(dpt != 0 && p.PT == dpt) {
		// A peer that sends comfort noise (RFC 3389, PT 13) or another payload we
		// do not play is still alive: from its own address it keeps the receive
		// timeout from firing (rfc-gap D1). It never latches a new address.
		if from == rem {
			s.heard(now)
		}
		if p.PT == PTComfortNoise {
			s.Stats.RxCN.Add(1)
			return
		}
		s.Stats.RxBadPT.Add(1)
		return
	}
	if from != rem { // LatchFollow: the first valid packet decides, once (S9)
		s.mu.Lock()
		if s.latched {
			s.mu.Unlock()
			s.Stats.RxBadAddr.Add(1)
			return
		}
		s.remote, s.latched = from, true
		s.rtcpRemote = netip.AddrPort{} // the SDP's a=rtcp named the old address
		s.mu.Unlock()
		s.Stats.RxLatched.Add(1)
	}
	s.Stats.RxPackets.Add(1)
	s.heard(now)
	s.rmu.Lock()
	s.rst.UpdateAt(p.Header, uint32(now.UnixNano()/125000)) // 8 kHz units
	s.rmu.Unlock()
	if t := s.tap.Load(); t != nil && (*t)(&p) { // bridged: forwarded as is, not decoded (ANC-001)
		return
	}
	if dpt != 0 && s.rcv.Feed(now, &p) {
		return
	}
	n := len(p.Payload)
	if n == 0 || n > maxPacketSamples {
		s.Stats.RxParseErr.Add(1)
		return
	}
	if n%FrameSamples != 0 { // ptime 10, 30, 50 ...: cut the stream into 20 ms frames (rfc-gap, RFC 3551 §4.5)
		s.rechunk(&p)
		return
	}
	if s.jit != nil { // play it from the tick (JIT-011)
		pcm := make([]int16, n)
		s.cod.decode(pcm, p.PT, p.Payload, false)
		s.jit.Push(p.Header, pcm)
		return
	}
	af := s.appFrame()
	for off := 0; off < n; off += FrameSamples {
		s.cod.decode(s.pcm[:af], p.PT, p.Payload[off:off+FrameSamples], s.cfg.Wide)
		s.deliver(p.Header, s.pcm[:af])
	}
}

// maxPacketSamples bounds one packet: 120 ms of G.711.
const maxPacketSamples = 960

// deliver hands one 20 ms frame to the callback, or to the jitter buffer with
// the frame's own timestamp.
func (s *Session) deliver(h Header, f []int16) {
	if s.jit != nil {
		s.jit.Push(h, f)
		return
	}
	s.lastFrame.Store(time.Now().UnixNano())
	s.Stats.RxFrames.Add(1)
	if s.cfg.OnFrame != nil {
		s.cfg.OnFrame(f)
	}
}

// rechunk joins packets whose length is not a multiple of 20 ms into whole
// frames. It needs packets in order: a gap or a new stream drops the samples
// carried over, so a lost packet costs at most one frame more than its own audio.
func (s *Session) rechunk(p *Packet) {
	r := &s.rest
	if !r.ok || p.SSRC != r.ssrc || p.Timestamp != r.next {
		r.buf, r.ts = r.buf[:0], p.Timestamp
	}
	r.ok, r.ssrc, r.next = true, p.SSRC, p.Timestamp+uint32(len(p.Payload))
	start, af := len(r.buf), s.appFrame()
	r.buf = append(r.buf, make([]int16, len(p.Payload)*af/FrameSamples)...)
	s.cod.decode(r.buf[start:], p.PT, p.Payload, s.cfg.Wide)
	off := 0
	for ; off+af <= len(r.buf); off += af {
		h := p.Header
		h.Timestamp = r.ts
		h.Marker = false
		copy(s.pcm[:af], r.buf[off:off+af])
		s.deliver(h, s.pcm[:af])
		r.ts += FrameSamples
	}
	r.buf = append(r.buf[:0], r.buf[off:]...)
}

// fillGap gives a silence frame when no audio frame came for more than two
// frame times (FillGaps). The receive goroutine may deliver at the same time:
// OnFrame must then be safe for that (the media process's is).
func (s *Session) fillGap(now time.Time) {
	if !s.cfg.FillGaps || s.jit != nil || s.cfg.OnFrame == nil || s.bridged.Load() {
		return
	}
	last := s.lastFrame.Load()
	if last == 0 || now.UnixNano()-last < int64(50*time.Millisecond) {
		return
	}
	s.lastFrame.Store(last + int64(20*time.Millisecond))
	s.Stats.RxFilled.Add(1)
	s.cfg.OnFrame(s.silence[:s.appFrame()])
}

// playout gives the callback the next frame of the jitter buffer.
func (s *Session) playout() {
	if s.jit == nil {
		return
	}
	if f, k := s.jit.Pop(); k != PopWait {
		s.Stats.RxFrames.Add(1)
		if s.cfg.OnFrame != nil {
			s.cfg.OnFrame(f)
		}
	}
}

// JitterStats returns the jitter buffer counters (zero without a buffer).
func (s *Session) JitterStats() JitterStats {
	if s.jit == nil {
		return JitterStats{}
	}
	return s.jit.Stats()
}

// RxStats returns a copy of what the RTP receiver saw.
func (s *Session) RxStats() Stats {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	return s.rst
}

// Close stops the goroutines, closes both sockets and gives the port back
// (REL-006, REL-002). It is safe to call more than once.
func (s *Session) Close() error {
	s.once.Do(func() {
		s.sendBye()
		s.closeDTLS()
		close(s.done)
		_ = s.rtp.Close()
		_ = s.rtcp.Close()
		if s.cb.Load() > 0 { // called from a callback: finish in the background
			go func() { s.wg.Wait(); s.cfg.Pool.release(s.port) }()
			return
		}
		s.wg.Wait()
		s.cfg.Pool.release(s.port)
	})
	return nil
}

func (s *Session) String() string { return fmt.Sprintf("media(%d)", s.port) }

// checkRx fires OnRxTimeout once when the peer has been silent too long.
func (s *Session) checkRx(now time.Time) {
	if s.cfg.OnRxTimeout == nil {
		return
	}
	consent := false
	if a := s.ice.Load(); a != nil && a.ConsentLost(now) { // no consent checks for 30 s: as no media (ICE-015)
		consent = true
	}
	s.mu.Lock()
	fire := !s.rxFired && ((s.cfg.RxTimeout > 0 && s.watch && now.Sub(s.lastRx) >= s.cfg.RxTimeout) || consent)
	if fire {
		s.rxFired = true
	}
	s.mu.Unlock()
	if fire {
		if consent {
			s.Stats.ICEConsentLost.Add(1)
		}
		s.Stats.RxTimeouts.Add(1)
		s.cfg.OnRxTimeout()
	}
}

// heard records that something valid arrived from the peer.
func (s *Session) heard(now time.Time) {
	s.mu.Lock()
	s.lastRx, s.rxFired = now, false
	s.mu.Unlock()
}

// demux takes what shares the RTP port without being RTP: STUN by its first
// byte and cookie (RFC 7983 §7, ICE-016) and, with rtcp-mux, RTCP by its
// packet type (RFC 5761 §4). It reports whether it took b.
func (s *Session) demux(now time.Time, from netip.AddrPort, b []byte) bool {
	if stun.IsSTUN(b) {
		s.handleSTUN(now, from, b)
		return true
	}
	switch dtls.Classify(b) {
	case dtls.KindDTLS:
		s.handleDTLS(now, from, b)
		return true
	case dtls.KindOther:
		s.Stats.RxNotRTP.Add(1)
		return true
	}
	if s.mux.Load() && len(b) > 1 && b[0] >= 128 && b[0] <= 191 && b[1] >= 192 && b[1] <= 223 {
		s.handleRTCP(now, from, b)
		return true
	}
	return false
}
