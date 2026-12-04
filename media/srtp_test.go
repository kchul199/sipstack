package media

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"sipstack/srtp"
)

func keyOf(b byte) []byte { return bytes.Repeat([]byte{b}, srtp.MasterLen) }

// Two sessions with each other's keys: audio and RTCP pass encrypted, a
// plain RTP packet injected from the peer's address is dropped, and the
// counters show it.
// req: SRT-020, SRT-022
func TestSessionSRTP(t *testing.T) {
	pl := pool(t, 2)
	got := make(chan int, 64)
	a := newSess(t, pl, netip.AddrPort{}, func(c *Config) {
		c.OnFrame = func(p []int16) { got <- len(p) }
		c.RTCPInterval = 50 * time.Millisecond
	})
	b := newSess(t, pl, a.LocalAddr(), func(c *Config) { c.RTCPInterval = 50 * time.Millisecond })
	a.SetRemote(b.LocalAddr())
	ka := SRTPKeys{Suite: srtp.AESCM128HMACSHA180, Tx: keyOf(1), Rx: keyOf(2)}
	kb := SRTPKeys{Suite: srtp.AESCM128HMACSHA180, Tx: keyOf(2), Rx: keyOf(1)}
	if err := a.SetSRTP(&ka); err != nil {
		t.Fatal(err)
	}
	if err := b.SetSRTP(&kb); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		_ = b.Send(make([]int16, FrameSamples))
		b.Tick(time.Now())
	}
	select {
	case n := <-got:
		if n != FrameSamples {
			t.Fatal(n)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("no frame through SRTP: %+v", a.Stats.SRTPAuthFail.Load())
	}
	// a plain packet from b's address: refused by the tag check
	plain := rtpBytes(0, 999, 160, make([]byte, FrameSamples))
	if _, err := b.rtp.WriteToUDPAddrPort(plain, a.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(2 * time.Second); a.Stats.SRTPAuthFail.Load() == 0 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if a.Stats.SRTPAuthFail.Load() == 0 {
		t.Fatal("plain RTP accepted on an SRTP session")
	}
	time.Sleep(200 * time.Millisecond)
	b.Tick(time.Now())
	deadline := time.Now().Add(2 * time.Second)
	for a.Stats.RTCPRx.Load() == 0 && time.Now().Before(deadline) {
		b.Tick(time.Now())
		time.Sleep(20 * time.Millisecond)
	}
	if a.Stats.RTCPRx.Load() == 0 || a.Stats.RTCPBad.Load() != 0 {
		t.Fatalf("SRTCP rx %d bad %d auth %d", a.Stats.RTCPRx.Load(), a.Stats.RTCPBad.Load(), a.Stats.SRTPAuthFail.Load())
	}
}

// The same keys again keep the contexts; new keys replace them (a re-INVITE
// with a new a=crypto), each direction on its own.
// req: SRT-016
func TestSetSRTPKeepsOrReplaces(t *testing.T) {
	s := newSess(t, pool(t, 1), netip.AddrPort{}, nil)
	k := SRTPKeys{Suite: srtp.AESCM128HMACSHA180, Tx: keyOf(1), Rx: keyOf(2)}
	if err := s.SetSRTP(&k); err != nil {
		t.Fatal(err)
	}
	first := s.sec.Load()
	same := SRTPKeys{Suite: k.Suite, Tx: keyOf(1), Rx: keyOf(2)}
	_ = s.SetSRTP(&same)
	if s.sec.Load() != first {
		t.Fatal("same keys replaced the contexts")
	}
	other := SRTPKeys{Suite: k.Suite, Tx: keyOf(1), Rx: keyOf(3)}
	_ = s.SetSRTP(&other)
	x := s.sec.Load()
	if x == first || x.rxRTP == first.rxRTP {
		t.Fatal("new peer key kept the old receive contexts")
	}
	// only the peer's key changed: our sending contexts (indexes, rollover)
	// go on, or the same key would send the same keystream again (RFC 3711 §9.1)
	if x.txRTP != first.txRTP || x.txRTCP != first.txRTCP || x.txc != first.txc {
		t.Fatal("our sending contexts restarted under the same key")
	}
	ours := SRTPKeys{Suite: k.Suite, Tx: keyOf(4), Rx: keyOf(3)}
	_ = s.SetSRTP(&ours)
	if y := s.sec.Load(); y.txRTP == x.txRTP || y.rxRTP != x.rxRTP {
		t.Fatal("our new key: new sending contexts, the same receiving ones")
	}
	_ = s.SetSRTP(nil)
	if s.SRTP() {
		t.Fatal("still on")
	}
	if err := s.SetSRTP(&SRTPKeys{Suite: k.Suite, Tx: []byte{1}, Rx: keyOf(1)}); err == nil {
		t.Fatal("short key accepted")
	}
}
