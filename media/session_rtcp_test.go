package media

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// peerPair is a remote with an RTP socket on an even port and an RTCP socket on the next one.
func peerPair(t *testing.T) (rtp, rtcp *net.UDPConn, addr netip.AddrPort) {
	t.Helper()
	for p := 43000; p < 44000; p += 2 {
		a, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(lo, uint16(p))))
		if err != nil {
			continue
		}
		b, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(lo, uint16(p+1))))
		if err != nil {
			a.Close()
			continue
		}
		t.Cleanup(func() { a.Close(); b.Close() })
		return a, b, netip.AddrPortFrom(lo, uint16(p))
	}
	t.Fatal("no ports")
	return
}

func readRTCP(t *testing.T, c *net.UDPConn, wait time.Duration) [][]RTCPPacket {
	t.Helper()
	var out [][]RTCPPacket
	b := make([]byte, 1500)
	for {
		c.SetReadDeadline(time.Now().Add(wait))
		n, _, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return out
		}
		ps, err := ParseRTCP(append([]byte(nil), b[:n]...))
		if err != nil {
			t.Fatalf("our RTCP does not parse: %v", err)
		}
		out = append(out, ps)
	}
}

func rtcpSess(t *testing.T, rem netip.AddrPort, rnd float64) *Session {
	return newSess(t, pool(t, 1), rem, func(c *Config) {
		c.RTCPInterval = 100 * time.Millisecond
		c.Rand = func() float64 { return rnd }
		c.CNAME = "bot@test"
		c.SuppressSilence = true
	})
}

// req: RTC-005, RTC-006, RTC-002, RTC-003
// The first report comes after half an interval; with nothing sent it is an RR, then an SR.
func TestRTCPSchedule(t *testing.T) {
	_, pc, pa := peerPair(t)
	s := rtcpSess(t, pa, 0.5) // interval exactly 100 ms
	t0 := time.Now()
	s.Tick(t0) // schedules the first report at +50 ms
	s.Tick(t0.Add(40 * time.Millisecond))
	if got := readRTCP(t, pc, 30*time.Millisecond); len(got) != 0 {
		t.Fatal("report too early")
	}
	s.Tick(t0.Add(60 * time.Millisecond))
	got := readRTCP(t, pc, 100*time.Millisecond)
	if len(got) != 1 || got[0][0].Type != RTCPRR || got[0][1].Type != RTCPSDES || got[0][1].CNAME != "bot@test" {
		t.Fatalf("first report %+v", got)
	}
	s.Tick(t0.Add(100 * time.Millisecond)) // next due at 60+100
	if got := readRTCP(t, pc, 30*time.Millisecond); len(got) != 0 {
		t.Fatal("second report too early")
	}
	s.Send(make([]int16, FrameSamples))
	s.Tick(t0.Add(110 * time.Millisecond)) // sends the audio frame, no report yet
	s.Tick(t0.Add(170 * time.Millisecond)) // the report is due
	got = readRTCP(t, pc, 100*time.Millisecond)
	if len(got) != 1 || got[0][0].Type != RTCPSR || got[0][0].Sender.Packets != 1 || got[0][0].Sender.Octets != 160 {
		t.Fatalf("second report %+v", got)
	}
}

// req: RTC-006
func TestRTCPIntervalRange(t *testing.T) {
	for _, c := range []struct {
		rnd  float64
		want time.Duration
	}{{0, 50 * time.Millisecond}, {0.5, 100 * time.Millisecond}, {0.999, 149 * time.Millisecond}} {
		s := rtcpSess(t, netip.AddrPort{}, c.rnd)
		if d := s.interval(); d < c.want-2*time.Millisecond || d > c.want+2*time.Millisecond {
			t.Errorf("rnd %v: %v want %v", c.rnd, d, c.want)
		}
	}
}

// req: RTC-005
func TestRTCPByeOnClose(t *testing.T) {
	_, pc, pa := peerPair(t)
	s := rtcpSess(t, pa, 0.5)
	s.Close()
	got := readRTCP(t, pc, 100*time.Millisecond)
	if len(got) != 1 || got[0][len(got[0])-1].Type != RTCPBYE {
		t.Fatalf("%+v", got)
	}
}

// req: RTC-010
func TestRTCPNotWhenHeldOrNoRemote(t *testing.T) {
	_, pc, pa := peerPair(t)
	s := rtcpSess(t, pa, 0)
	t0 := time.Now()
	s.SetHold(true)
	s.Tick(t0)
	s.Tick(t0.Add(time.Second))
	s.SetRemote(netip.AddrPort{})
	s.SetHold(false)
	s.Tick(t0.Add(2 * time.Second))
	if got := readRTCP(t, pc, 50*time.Millisecond); len(got) != 0 {
		t.Fatalf("%d reports", len(got))
	}
}

// req: RTC-008, RTC-009
func TestRTCPReceiveFilter(t *testing.T) {
	_, _, pa := peerPair(t)
	s := rtcpSess(t, pa, 0.5)
	good := AppendBye(AppendRR(nil, 9, nil), 9)
	now := time.Now()
	s.handleRTCP(now, rtcpAddr(pa), good)
	s.handleRTCP(now, pa, good)                                     // the RTP port is not the RTCP port
	s.handleRTCP(now, netip.MustParseAddrPort("127.0.0.1:9"), good) // a stranger
	s.handleRTCP(now, rtcpAddr(pa), []byte{1, 2, 3, 4, 5, 6, 7, 8}) // garbage
	if s.Stats.RTCPRx.Load() != 1 || s.Stats.RTCPBadAddr.Load() != 2 || s.Stats.RTCPBad.Load() != 1 || s.Stats.RTCPBye.Load() != 1 {
		t.Fatalf("rx %d badaddr %d bad %d bye %d", s.Stats.RTCPRx.Load(), s.Stats.RTCPBadAddr.Load(), s.Stats.RTCPBad.Load(), s.Stats.RTCPBye.Load())
	}
}

// req: RTC-007
// A report block about us gives the round trip time; a peer SR is remembered for our LSR and DLSR.
func TestRTCPRTTAndLSR(t *testing.T) {
	_, pc, pa := peerPair(t)
	s := rtcpSess(t, pa, 0.5)
	now := time.Unix(1_700_000_000, 0)
	sec, frac := NTPNow(now)
	rr := AppendRR(nil, 77, []ReportBlock{{SSRC: s.snd.SSRC(), LSR: NTPMid(sec, frac), DLSR: 6554}})
	s.handleRTCP(now.Add(250*time.Millisecond), rtcpAddr(pa), rr)
	if d := s.RTT(); d < 148*time.Millisecond || d > 152*time.Millisecond {
		t.Fatalf("rtt %v", d)
	}
	// the peer's SR, then a report from us carries its LSR
	psec, pfrac := NTPNow(now)
	sr := AppendSR(nil, 77, SenderInfo{NTPSec: psec, NTPFrac: pfrac}, nil)
	s.handleRTCP(now, rtcpAddr(pa), sr)
	s.handle(now, pa, rtpBytes(0, 1, 160, make([]byte, 160))) // so there is something to report on
	t0 := now.Add(time.Second)
	s.Tick(t0)
	s.Tick(t0.Add(500 * time.Millisecond))
	got := readRTCP(t, pc, 100*time.Millisecond)
	if len(got) == 0 {
		t.Fatal("no report")
	}
	var blk *ReportBlock
	for _, p := range got[0] {
		if len(p.Reports) > 0 {
			blk = &p.Reports[0]
		}
	}
	if blk == nil || blk.SSRC != 7 || blk.LSR != NTPMid(psec, pfrac) {
		t.Fatalf("block %+v", blk)
	}
}

// req: JIT-011
func TestSessionJitterPlaysFromTick(t *testing.T) {
	_, pa := peer(t)
	n := 0
	s := newSess(t, pool(t, 1), pa, func(c *Config) {
		c.Jitter = &JitterConfig{Depth: 2, Min: 2}
		c.OnFrame = func([]int16) { n++ }
	})
	now := time.Now()
	for i := 0; i < 3; i++ {
		s.handle(now, pa, rtpBytes(0, uint16(i), uint32(160*i), make([]byte, 160)))
	}
	if n != 0 {
		t.Fatal("frames delivered on arrival")
	}
	for i := 0; i < 3; i++ {
		s.Tick(now)
	}
	if n != 3 || s.JitterStats().Played != 3 {
		t.Fatalf("frames %d played %d", n, s.JitterStats().Played)
	}
	// RTCP receive statistics see the packets too
	if st := s.RxStats(); st.Received != 3 {
		t.Fatalf("rx stats %+v", st)
	}
}

// req: JIT-011, REL-008
// 30 ms packets reach the jitter buffer as 20 ms frames with their own timestamps.
func TestSessionJitterWith30msPackets(t *testing.T) {
	_, pa := peer(t)
	n := 0
	s := newSess(t, pool(t, 1), pa, func(c *Config) {
		c.Jitter = &JitterConfig{Depth: 2, Min: 2}
		c.OnFrame = func([]int16) { n++ }
	})
	now := time.Now()
	for i := 0; i < 4; i++ { // 120 ms = 6 frames
		s.handle(now, pa, rtpBytes(0, uint16(i), uint32(240*i), make([]byte, 240)))
	}
	for i := 0; i < 6; i++ {
		s.Tick(now)
	}
	if n != 6 || s.JitterStats().Played != 6 || s.JitterStats().Concealed != 0 {
		t.Fatalf("frames %d played %d", n, s.JitterStats().Played)
	}
}

// req: RTC-011
// RFC 3605: with the peer's a=rtcp set, reports go there and RTCP is accepted
// only from there; port + 1 is no longer it.
func TestRTCPAttributeAddress(t *testing.T) {
	_, pc, pa := peerPair(t) // pc listens on port+1: must get nothing
	other, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	oa := other.LocalAddr().(*net.UDPAddr).AddrPort()
	s := rtcpSess(t, pa, 0.5)
	s.SetRemoteRTCP(oa)
	t0 := time.Now()
	s.Tick(t0)
	s.Tick(t0.Add(60 * time.Millisecond))
	if got := readRTCP(t, other, 100*time.Millisecond); len(got) != 1 {
		t.Fatalf("a=rtcp address got %d reports", len(got))
	}
	if got := readRTCP(t, pc, 30*time.Millisecond); len(got) != 0 {
		t.Fatal("report also went to port + 1")
	}
	good := AppendRR(nil, 9, nil)
	s.handleRTCP(t0, oa, good)
	s.handleRTCP(t0, rtcpAddr(pa), good)
	if s.Stats.RTCPRx.Load() != 1 || s.Stats.RTCPBadAddr.Load() != 1 {
		t.Fatalf("rx %d badaddr %d", s.Stats.RTCPRx.Load(), s.Stats.RTCPBadAddr.Load())
	}
	s.SetRemoteRTCP(netip.AddrPort{}) // back to port + 1
	s.handleRTCP(t0, rtcpAddr(pa), good)
	if s.Stats.RTCPRx.Load() != 2 {
		t.Fatal("port + 1 not used after clearing")
	}
}
