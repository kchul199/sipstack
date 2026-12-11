package media

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"sipstack/dtls"
	"sipstack/srtp"
)

// DTLS-SRTP on a session (DTL-009, DTL-012, DTL-015, DTL-016): the session
// runs the handshake on its RTP port (RFC 5764 §5.1.2, rtcp-mux) and, when
// it finishes, encrypts with the exported keys. Until then nothing is sent
// and received RTP and RTCP are dropped and counted, unless an earlier
// association's keys are still in place (a re-INVITE with a new
// fingerprint keeps media flowing on the old keys, DTL-016).

// DTLSConfig is one DTLS association of a session.
type DTLSConfig struct {
	Role         dtls.Role
	Cert         *dtls.Certificate
	Fingerprints []dtls.Fingerprint // the peer's, from its SDP
	Timeout      time.Duration      // whole handshake (DTL-009); default 10 s
	Limit        *HandshakeLimit    // concurrent handshakes of the process (DTL-021); nil: none
	// OnDone gets nil when the keys are in place, and once an error when
	// the association ends: a failed handshake, the timeout, a fatal alert
	// or close_notify from the peer (dtls.Result names it; DTL-009, DTL-015).
	// It runs on a session goroutine and must not block.
	OnDone func(err error)
}

// ErrDTLSTimeout is a handshake that did not finish in time (DTL-009).
var ErrDTLSTimeout = errors.New("media: dtls handshake timeout")

// HandshakeLimit bounds the handshakes in progress in one process (DTL-021).
type HandshakeLimit struct {
	Max     int64
	n       atomic.Int64
	Refused atomic.Uint64 // associations that had to wait for a slot, once each (DTL-021)
}

func (l *HandshakeLimit) take() bool {
	if l == nil {
		return true
	}
	if l.n.Add(1) > l.Max {
		l.n.Add(-1)
		return false
	}
	return true
}

func (l *HandshakeLimit) give() {
	if l != nil {
		l.n.Add(-1)
	}
}

// InProgress is the number of handshakes holding a slot.
func (l *HandshakeLimit) InProgress() int64 { return l.n.Load() }

type dtlsState struct {
	mu      sync.Mutex
	cfg     DTLSConfig
	conn    *dtls.Conn
	started bool
	slot    bool
	t0      time.Time // when the association was set; the timeout runs from here
	peer    netip.AddrPort
	ended   bool
	waited  bool // refused a slot once: counted once
	took    time.Duration
}

// SetDTLS starts a DTLS association; nil removes it. The client sends its
// first flight once the path is known: at once without ICE, after the
// nomination with ICE (DTL-012).
func (s *Session) SetDTLS(cfg *DTLSConfig) {
	if cfg == nil {
		if old := s.dt.Swap(nil); old != nil {
			old.release()
		}
		return
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	d := &dtlsState{cfg: *cfg, t0: time.Now(), conn: dtls.New(dtls.Config{Role: cfg.Role, Cert: cfg.Cert, PeerFingerprints: cfg.Fingerprints})}
	if old := s.dt.Swap(d); old != nil {
		old.release()
	}
	s.dtlsTick(time.Now()) // a client with a known path starts now (only the DTLS part of Tick: design review D1)
}

// DTLSDone reports a finished handshake.
func (s *Session) DTLSDone() bool {
	d := s.dt.Load()
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.conn.Done()
}

// DTLSTook is how long the finished handshake took (DTL-020).
func (s *Session) DTLSTook() time.Duration {
	d := s.dt.Load()
	if d == nil {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.took
}

func (d *dtlsState) release() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.slot {
		d.cfg.Limit.give()
		d.slot = false
	}
	d.ended = true
}

// dtlsWaiting reports that media must wait for the handshake: a DTLS
// association is set and no SRTP keys are in place yet (DTL-012).
func (s *Session) dtlsWaiting() bool { return s.dt.Load() != nil && s.sec.Load() == nil }

// path is where the handshake goes: the nominated pair with ICE, else the
// SDP address.
func (s *Session) dtlsPath() netip.AddrPort {
	if a := s.ice.Load(); a != nil {
		return a.Nominated()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.remote
}

// dtlsTick starts a client handshake when the path is known, retransmits,
// and ends a handshake past its timeout. From Tick.
func (s *Session) dtlsTick(now time.Time) {
	d := s.dt.Load()
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.ended || d.conn.Done() {
		d.mu.Unlock()
		return
	}
	if now.Sub(d.t0) >= d.cfg.Timeout {
		d.mu.Unlock()
		s.dtlsEnd(d, ErrDTLSTimeout)
		return
	}
	var out [][]byte
	switch {
	case !d.started && d.cfg.Role == dtls.Client:
		if p := s.dtlsPath(); p.IsValid() && p.Port() != 0 && d.take() {
			d.peer, d.started = netip.AddrPortFrom(p.Addr().Unmap(), p.Port()), true
			out = d.conn.Start(now)
		}
	case d.started:
		out = d.conn.Timeout(now)
	}
	peer := d.peer
	d.mu.Unlock()
	s.sendDTLS(out, peer)
}

func (d *dtlsState) take() bool {
	if !d.slot {
		d.slot = d.cfg.Limit.take()
		if !d.slot && !d.waited {
			d.waited = true
			d.cfg.Limit.Refused.Add(1)
		}
	}
	return d.slot
}

func (s *Session) sendDTLS(out [][]byte, to netip.AddrPort) {
	for _, b := range out {
		if _, err := s.rtp.WriteToUDPAddrPort(b, to); err == nil {
			s.Stats.DTLSTx.Add(1)
		}
	}
}

// handleDTLS takes a DTLS datagram from the receive goroutine.
func (s *Session) handleDTLS(now time.Time, from netip.AddrPort, b []byte) {
	d := s.dt.Load()
	if d == nil {
		s.Stats.DTLSDropped.Add(1)
		return
	}
	d.mu.Lock()
	if d.ended {
		d.mu.Unlock()
		s.Stats.DTLSDropped.Add(1)
		return
	}
	if !d.started { // a server: the first ClientHello on the path starts it
		p := s.dtlsPath()
		p = netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
		if d.cfg.Role != dtls.Server || from != p || !d.take() {
			d.mu.Unlock()
			s.Stats.DTLSDropped.Add(1)
			return
		}
		d.peer, d.started = from, true
		d.conn.Start(now)
	}
	if from != d.peer { // the handshake belongs to the path it started on (DTL-012)
		d.mu.Unlock()
		s.Stats.DTLSDropped.Add(1)
		return
	}
	s.Stats.DTLSRx.Add(1)
	wasDone := d.conn.Done()
	out, err := d.conn.Handle(b, from.String(), now)
	done := !wasDone && d.conn.Done()
	if done {
		d.took = now.Sub(d.t0)
	}
	d.mu.Unlock()
	s.sendDTLS(out, from)
	switch {
	case err != nil:
		s.dtlsEnd(d, err)
	case done:
		s.dtlsKeys(d)
	}
}

// dtlsKeys puts the exported keys in place (DTL-006).
func (s *Session) dtlsKeys(d *dtlsState) {
	d.mu.Lock()
	k, _ := d.conn.Keys()
	if d.slot {
		d.cfg.Limit.give()
		d.slot = false
	}
	d.mu.Unlock()
	suite := srtp.AESCM128HMACSHA180
	if k.Profile == dtls.ProfileAES128CMSHA132 {
		suite = srtp.AESCM128HMACSHA132
	}
	if err := s.SetSRTP(&SRTPKeys{Suite: suite, Tx: k.Local, Rx: k.Remote}); err != nil {
		s.dtlsEnd(d, err)
		return
	}
	s.Stats.DTLSDone.Add(1)
	if d.cfg.OnDone != nil {
		s.cb.Add(1)
		defer s.cb.Add(-1)
		d.cfg.OnDone(nil)
	}
}

// dtlsEnd ends an association that failed, once.
func (s *Session) dtlsEnd(d *dtlsState, err error) {
	d.mu.Lock()
	if d.ended {
		d.mu.Unlock()
		return
	}
	d.ended = true
	if d.slot {
		d.cfg.Limit.give()
		d.slot = false
	}
	d.mu.Unlock()
	if s.dt.Load() == d {
		s.sec.Store(nil) // nothing more is sent or received on this leg (DTL-015)
	}
	s.Stats.DTLSFailed.Add(1)
	if d.cfg.OnDone != nil {
		s.cb.Add(1)
		defer s.cb.Add(-1)
		d.cfg.OnDone(err)
	}
}

// closeDTLS sends close_notify when the session ends (DTL-015).
func (s *Session) closeDTLS() {
	d := s.dt.Load()
	if d == nil {
		return
	}
	d.mu.Lock()
	var out [][]byte
	if d.conn.Done() && !d.ended {
		out = d.conn.Close()
	}
	d.ended = true
	if d.slot {
		d.cfg.Limit.give()
		d.slot = false
	}
	peer := d.peer
	d.mu.Unlock()
	s.sendDTLS(out, peer)
}
