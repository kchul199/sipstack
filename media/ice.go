package media

// ICE-lite (RFC 8445 §2.5, M5 F9): we answer the peer's connectivity checks
// on the RTP port, take the path it nominates, and watch its consent
// checks (RFC 7675). We send no checks of our own and are always the
// controlled agent.

import (
	"net/netip"
	"sync"
	"time"

	"sipstack/stun"
)

// ConsentTimeout is how long a nominated path lives without a check
// (RFC 7675 §5.1, ICE-015).
const ConsentTimeout = 30 * time.Second

// ICE is the lite agent of one session.
type ICE struct {
	mu                      sync.Mutex
	localUfrag, localPwd    string
	remoteUfrag, remotePwd  string
	nominated               netip.AddrPort
	lastCheck               time.Time
	Checks, BadAuth, Nomins uint64 // under mu
	RoleConflicts, Unknown  uint64
	Muted                   uint64    // error answers not sent: over errPerSec (ICE-018)
	errSec                  int64     // the second errSent counts in
	errSent                 int       // error answers sent in errSec
}

// errPerSec bounds the error answers to failed checks: a spoofed flood gets
// a few answers a second and then none (ICE-018, security review S7). Each
// stays as small as the request, RFC 8489 §9.1.3 still holds for a real peer.
const errPerSec = 5

// NewICE is an agent with our credentials and the peer's.
func NewICE(localUfrag, localPwd, remoteUfrag, remotePwd string) *ICE {
	return &ICE{localUfrag: localUfrag, localPwd: localPwd, remoteUfrag: remoteUfrag, remotePwd: remotePwd}
}

// Restart takes new credentials on both sides (an ICE restart in a
// re-INVITE, RFC 8445 §9; ICE-014): the nominated path is forgotten and
// media goes to the SDP's default candidate until the peer nominates again.
// The same credentials again change nothing.
func (a *ICE) Restart(localUfrag, localPwd, remoteUfrag, remotePwd string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.localUfrag == localUfrag && a.localPwd == localPwd && a.remoteUfrag == remoteUfrag && a.remotePwd == remotePwd {
		return // the same credentials (a re-INVITE for hold, say): no restart
	}
	a.localUfrag, a.localPwd, a.remoteUfrag, a.remotePwd = localUfrag, localPwd, remoteUfrag, remotePwd
	a.nominated, a.lastCheck = netip.AddrPort{}, time.Time{}
}

// Nominated is the path the peer nominated; invalid before.
func (a *ICE) Nominated() netip.AddrPort {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.nominated
}

// ConsentLost reports whether the nominated path had no check for
// ConsentTimeout (ICE-015).
func (a *ICE) ConsentLost(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.nominated.IsValid() && now.Sub(a.lastCheck) >= ConsentTimeout
}

var iceKnown = []uint16{stun.AttrUsername, stun.AttrMessageIntegrity, stun.AttrPriority, stun.AttrUseCandidate}

// Handle answers one STUN packet from src (ICE-009..011, ICE-015). resp is
// what to send back to src (nil: nothing); nominate is true when this check
// nominated src as the path.
func (a *ICE) Handle(b []byte, src netip.AddrPort, now time.Time) (resp []byte, nominate bool) {
	m, err := stun.Parse(b)
	if err != nil || m.Type != stun.BindingRequest {
		return nil, false // responses and indications: a lite agent sends no requests
	}
	if has, err := m.CheckFingerprint(); has && err != nil {
		return nil, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	fail := func(code int, reason string, integrity bool) []byte {
		if s := now.Unix(); s != a.errSec {
			a.errSec, a.errSent = s, 0
		}
		if a.errSent >= errPerSec {
			a.Muted++
			return nil
		}
		a.errSent++
		w := stun.New(stun.BindingError, m.TxID).ErrorCode(code, reason)
		if integrity {
			w.Integrity([]byte(a.localPwd))
		}
		return w.Fingerprint().Bytes()
	}
	if u := m.Unknown(iceKnown...); len(u) > 0 { // ICE-005
		a.Unknown++
		v := make([]byte, 0, 2*len(u))
		for _, t := range u {
			v = append(v, byte(t>>8), byte(t))
		}
		if fail(420, "", false) == nil { // counts against the same bound
			return nil, false
		}
		w := stun.New(stun.BindingError, m.TxID).ErrorCode(420, "Unknown Attribute").Add(stun.AttrUnknownAttrs, v)
		return w.Fingerprint().Bytes(), false
	}
	user, ok := m.Get(stun.AttrUsername)
	if !ok || !m.Has(stun.AttrMessageIntegrity) {
		a.BadAuth++
		return fail(400, "Bad Request", false), false
	}
	if want := a.localUfrag + ":" + a.remoteUfrag; string(user) != want && !(a.remoteUfrag == "" && len(user) > len(a.localUfrag) && string(user[:len(a.localUfrag)+1]) == a.localUfrag+":") {
		a.BadAuth++
		return fail(401, "Unauthorized", false), false
	}
	if m.CheckIntegrity([]byte(a.localPwd)) != nil { // ICE-003
		a.BadAuth++
		return fail(401, "Unauthorized", false), false
	}
	if m.Has(stun.AttrICEControlled) { // both controlled: the peer must take the controlling role (ICE-010)
		a.RoleConflicts++
		return fail(487, "Role Conflict", true), false
	}
	a.Checks++
	if src == a.nominated {
		a.lastCheck = now // consent (RFC 7675)
	}
	if m.Has(stun.AttrUseCandidate) && src != a.nominated {
		a.nominated, a.lastCheck, nominate = src, now, true
		a.Nomins++
	}
	w := stun.New(stun.BindingSuccess, m.TxID).XORMapped(src).Integrity([]byte(a.localPwd)).Fingerprint()
	return w.Bytes(), nominate
}

// SetICE makes the session an ICE-lite agent (nil: none). Until the peer
// nominates a path, media goes to the SDP's address (ICE-012).
func (s *Session) SetICE(a *ICE) { s.ice.Store(a) }

// ICE is the session's agent, nil without ICE.
func (s *Session) ICE() *ICE { return s.ice.Load() }

// SetRTCPMux sends and takes RTCP on the RTP port (RFC 5761, ICE-013).
func (s *Session) SetRTCPMux(on bool) { s.mux.Store(on) }

// handleSTUN answers a connectivity check and moves the media to the path
// the peer nominates (ICE-011). Without an agent STUN is dropped.
func (s *Session) handleSTUN(now time.Time, from netip.AddrPort, b []byte) {
	a := s.ice.Load()
	if a == nil {
		s.Stats.RxBadAddr.Add(1)
		return
	}
	resp, nominate := a.Handle(b, from, now)
	if resp != nil {
		_, _ = s.rtp.WriteToUDPAddrPort(resp, from)
	}
	if nominate {
		s.mu.Lock()
		s.remote, s.latched = from, true
		s.rtcpRemote = netip.AddrPort{}
		s.mu.Unlock()
		s.Stats.ICENominated.Add(1)
	}
	if resp != nil && from == a.Nominated() {
		s.heard(now) // consent on the nominated path keeps the call alive (ICE-015)
	}
}
