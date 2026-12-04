package media

import (
	"net/netip"
	"testing"
	"time"

	"sipstack/stun"
)

// check builds a connectivity check from the controlling peer.
func check(user, pwd string, use, controlled bool, extra ...uint16) []byte {
	w := stun.New(stun.BindingRequest, [12]byte{byte(len(user)), 1, 2}).Add(stun.AttrUsername, []byte(user)).
		Add(stun.AttrPriority, []byte{0x6e, 0, 1, 0xff})
	if controlled {
		w.Add(stun.AttrICEControlled, make([]byte, 8))
	} else {
		w.Add(stun.AttrICEControlling, make([]byte, 8))
	}
	if use {
		w.Add(stun.AttrUseCandidate, nil)
	}
	for _, t := range extra {
		w.Add(t, []byte{1, 2, 3, 4})
	}
	return w.Integrity([]byte(pwd)).Fingerprint().Bytes()
}

func errCode(t *testing.T, b []byte) int {
	t.Helper()
	m, err := stun.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := m.Get(stun.AttrErrorCode)
	if m.Type == stun.BindingSuccess {
		return 200
	}
	if !ok || len(v) < 4 {
		t.Fatalf("no ERROR-CODE in %x", b)
	}
	return int(v[2])*100 + int(v[3])
}

// The lite agent: a good check gets a success with the source as
// XOR-MAPPED-ADDRESS and our integrity; USE-CANDIDATE nominates; a wrong
// USERNAME or key is 401, a controlled peer 487, an unknown required
// attribute 420; a restart forgets the path and the old credentials.
// req: ICE-002, ICE-003, ICE-005, ICE-009, ICE-010, ICE-011, ICE-014
func TestICEAgent(t *testing.T) {
	a := NewICE("ours", "ourpasswordourpassword12", "theirs", "theirpasswordtheirpass")
	src := netip.MustParseAddrPort("198.51.100.7:50000")
	now := time.Unix(1000, 0)
	resp, nom := a.Handle(check("ours:theirs", "ourpasswordourpassword12", false, false), src, now)
	m, _ := stun.Parse(resp)
	x, _ := m.Get(stun.AttrXORMapped)
	if got, _ := stun.XORMappedAddr(x, m.TxID); m.Type != stun.BindingSuccess || nom || got != src || m.CheckIntegrity([]byte("ourpasswordourpassword12")) != nil {
		t.Fatalf("success: %x nominated %v mapped %v", resp, nom, got)
	}
	if _, nom := a.Handle(check("ours:theirs", "ourpasswordourpassword12", true, false), src, now); !nom || a.Nominated() != src {
		t.Fatal("USE-CANDIDATE did not nominate")
	}
	for _, c := range []struct {
		b    []byte
		code int
	}{
		{check("ours:other", "ourpasswordourpassword12", false, false), 401},
		{check("ours:theirs", "wrong", false, false), 401},
		{check("ours:theirs", "ourpasswordourpassword12", false, true), 487},
		{check("ours:theirs", "ourpasswordourpassword12", false, false, 0x7001), 420},
	} {
		r, _ := a.Handle(c.b, src, now)
		if got := errCode(t, r); got != c.code {
			t.Errorf("want %d, got %d", c.code, got)
		}
	}
	a.Restart("new1", "newpasswordnewpassword12", "them2", "theirnewpasswordtheirn")
	if a.Nominated().IsValid() {
		t.Fatal("path kept over a restart")
	}
	if r, _ := a.Handle(check("ours:theirs", "ourpasswordourpassword12", true, false), src, now); errCode(t, r) != 401 {
		t.Fatal("old credentials after a restart")
	}
	if _, nom := a.Handle(check("new1:them2", "newpasswordnewpassword12", true, false), src, now); !nom {
		t.Fatal("new credentials")
	}
}

// Before nomination media goes to the SDP's address; the nominated path
// takes it; RTCP shares the port with rtcp-mux; STUN and RTP are told
// apart by the first byte; no consent for 30 s is a media loss.
// req: ICE-011, ICE-012, ICE-013, ICE-015, ICE-016
func TestSessionICE(t *testing.T) {
	_, pa := peer(t)
	other, po := peer(t)
	lost := make(chan struct{}, 1)
	s := newSess(t, pool(t, 1), pa, func(c *Config) { c.OnRxTimeout = func() { lost <- struct{}{} } })
	a := NewICE("ours", "ourpasswordourpassword12", "theirs", "theirpasswordtheirpass")
	s.SetICE(a)
	s.SetRTCPMux(true)
	if s.Params(); s.remote != pa {
		t.Fatal("default candidate")
	}
	now := time.Now()
	s.handle(now, po, check("ours:theirs", "ourpasswordourpassword12", true, false))
	_ = other.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 1500)
	n, _, err := other.ReadFromUDPAddrPort(b)
	if err != nil || !stun.IsSTUN(b[:n]) {
		t.Fatalf("no STUN answer: %v", err)
	}
	s.mu.Lock()
	rem, dst := s.remote, s.rtcpDest()
	s.mu.Unlock()
	if rem != po || dst != po || s.Stats.ICENominated.Load() != 1 {
		t.Fatalf("remote %v rtcp %v", rem, dst)
	}
	// RTCP on the RTP port reaches the RTCP handler, not the RTP one
	rr := AppendRR(nil, 99, nil)
	s.handle(now, po, rr)
	if s.Stats.RTCPRx.Load()+s.Stats.RTCPBad.Load() == 0 || s.Stats.RxParseErr.Load() != 0 {
		t.Fatalf("rtcp-mux: rx %d bad %d parse %d", s.Stats.RTCPRx.Load(), s.Stats.RTCPBad.Load(), s.Stats.RxParseErr.Load())
	}
	// consent: checks keep it; 30 s without one ends it
	s.checkRx(now.Add(10 * time.Second))
	if len(lost) != 0 {
		t.Fatal("lost too early")
	}
	s.checkRx(now.Add(ConsentTimeout + time.Second))
	select {
	case <-lost:
	default:
		t.Fatal("consent loss not reported")
	}
	if s.Stats.ICEConsentLost.Load() != 1 {
		t.Fatal("counter")
	}
}

// The same credentials again (a hold re-INVITE) keep the nominated path.
// req: ICE-014
func TestICESameCredentials(t *testing.T) {
	a := NewICE("ours", "ourpasswordourpassword12", "theirs", "theirpasswordtheirpass")
	src := netip.MustParseAddrPort("198.51.100.7:50000")
	a.Handle(check("ours:theirs", "ourpasswordourpassword12", true, false), src, time.Now())
	a.Restart("ours", "ourpasswordourpassword12", "theirs", "theirpasswordtheirpass")
	if a.Nominated() != src {
		t.Fatal("path lost on an unchanged update")
	}
}

// A re-INVITE with the same credentials sets the SDP address again: the
// nominated path stays the media destination; after a restart the SDP
// address is used until the next nomination (design review D3).
// req: ICE-014
func TestICEReinviteKeepsPath(t *testing.T) {
	_, pa := peer(t)
	_, po := peer(t)
	s := newSess(t, pool(t, 1), pa, nil)
	a := NewICE("ours", "ourpasswordourpassword12", "theirs", "theirpasswordtheirpass")
	s.SetICE(a)
	s.handle(time.Now(), po, check("ours:theirs", "ourpasswordourpassword12", true, false))
	a.Restart("ours", "ourpasswordourpassword12", "theirs", "theirpasswordtheirpass") // no restart
	s.SetRemote(pa)
	s.mu.Lock()
	rem := s.remote
	s.mu.Unlock()
	if rem != po {
		t.Fatalf("re-INVITE moved the media to %v, nominated %v", rem, po)
	}
	a.Restart("ours2", "ourpasswordourpassword34", "theirs2", "theirpasswordtheirpas2")
	s.SetRemote(pa)
	s.mu.Lock()
	rem = s.remote
	s.mu.Unlock()
	if rem != pa {
		t.Fatalf("after a restart: %v", rem)
	}
}

// Failed checks get at most errPerSec error answers a second; the rest is
// counted and dropped, and the next second answers again (ICE-018).
// req: ICE-018
func TestICEErrorAnswersBounded(t *testing.T) {
	a := NewICE("ours", "ourpasswordourpassword12", "theirs", "theirpasswordtheirpass")
	src := netip.MustParseAddrPort("192.0.2.7:4000")
	now := time.Unix(1000, 0)
	bad := check("ours:theirs", "wrongpasswordwrongpass", false, false)
	n := 0
	for i := 0; i < 20; i++ {
		if r, _ := a.Handle(bad, src, now); r != nil {
			n++
		}
	}
	if n != errPerSec || a.Muted != 20-errPerSec {
		t.Fatalf("answered %d, muted %d", n, a.Muted)
	}
	if r, _ := a.Handle(bad, src, now.Add(time.Second)); r == nil {
		t.Fatal("next second still silent")
	}
	if r, _ := a.Handle(check("ours:theirs", "ourpasswordourpassword12", false, false), src, now); r == nil {
		t.Fatal("a good check is never muted")
	}
}
