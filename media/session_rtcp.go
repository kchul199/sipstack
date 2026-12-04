package media

import (
	"errors"
	"net"
	"net/netip"
	"time"
)

// interval is the time to the next report: the mean interval times 0.5 to 1.5 (RTC-006).
func (s *Session) interval() time.Duration {
	return time.Duration(float64(s.cfg.RTCPInterval) * (0.5 + s.cfg.Rand()))
}

// rtcpAddr is where the peer's RTCP comes from and goes to: RTP port + 1.
func rtcpAddr(a netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(a.Addr(), a.Port()+1) }

// rtcpDest is where the peer's RTCP goes and comes from: the a=rtcp address of
// its SDP when it gave one (RFC 3605), else the RTP port + 1. Call with s.mu held.
func (s *Session) rtcpDest() netip.AddrPort {
	r := netip.AddrPortFrom(s.remote.Addr().Unmap(), s.remote.Port())
	if s.mux.Load() {
		return r // rtcp-mux: the RTP address (ICE-013)
	}
	if s.rtcpRemote.IsValid() {
		return s.rtcpRemote
	}
	return rtcpAddr(r)
}

// SetRemoteRTCP sets the peer's RTCP address from a=rtcp (RFC 3605). An invalid
// address goes back to the RTP port + 1.
func (s *Session) SetRemoteRTCP(a netip.AddrPort) {
	s.mu.Lock()
	s.rtcpRemote = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
	s.mu.Unlock()
}

// maybeReport sends a report when one is due (RTC-002, RTC-003, RTC-005, RTC-006, RTC-010).
func (s *Session) maybeReport(now time.Time) {
	if s.cfg.RTCPInterval <= 0 {
		return
	}
	s.mu.Lock()
	if s.nextRep.IsZero() {
		s.nextRep = now.Add(s.interval() / 2) // the first one comes early
		s.mu.Unlock()
		return
	}
	if now.Before(s.nextRep) {
		s.mu.Unlock()
		return
	}
	s.nextRep = now.Add(s.interval())
	rem, hold, dst := s.remote, s.hold, s.rtcpDest()
	pk, oct, ts := s.txPk, s.txOct, s.txTS
	s.mu.Unlock()
	if hold || !rem.IsValid() || rem.Port() == 0 {
		return // nothing to report to (RTC-010)
	}
	var blocks []ReportBlock
	s.rmu.Lock()
	if s.rst.started {
		var lsr, dlsr uint32
		if !s.srAt.IsZero() {
			lsr = s.srMid
			dlsr = uint32(now.Sub(s.srAt).Seconds() * 65536)
		}
		blocks = append(blocks, s.rst.Block(lsr, dlsr))
	}
	s.rmu.Unlock()
	ssrc := s.snd.SSRC()
	var b []byte
	if pk > 0 {
		sec, frac := NTPNow(now)
		b = AppendSR(nil, ssrc, SenderInfo{NTPSec: sec, NTPFrac: frac, RTPTime: ts, Packets: pk, Octets: oct}, blocks)
	} else {
		b = AppendRR(nil, ssrc, blocks)
	}
	b = AppendSDES(b, ssrc, s.cfg.CNAME)
	s.sendRTCP(b, dst)
}

// sendRTCP sends a compound packet, protected when SRTP is on.
func (s *Session) sendRTCP(b []byte, dst netip.AddrPort) {
	s.protectRTCP(b, func(out []byte) {
		sock := s.rtcp
		if s.mux.Load() {
			sock = s.rtp
		}
		if _, err := sock.WriteToUDPAddrPort(out, dst); err == nil {
			s.Stats.RTCPTx.Add(1)
		}
	})
}

// sendBye tells the peer we leave (RTC-005). It is best effort.
func (s *Session) sendBye() {
	if s.cfg.RTCPInterval <= 0 {
		return
	}
	s.mu.Lock()
	rem, dst := s.remote, s.rtcpDest()
	s.mu.Unlock()
	if !rem.IsValid() || rem.Port() == 0 {
		return
	}
	ssrc := s.snd.SSRC()
	b := AppendRR(nil, ssrc, nil)
	b = AppendSDES(b, ssrc, s.cfg.CNAME)
	b = AppendBye(b, ssrc)
	s.sendRTCP(b, dst)
}

func (s *Session) rtcpLoop() {
	defer s.wg.Done()
	b := make([]byte, 1500)
	for {
		n, from, err := s.rtcp.ReadFromUDPAddrPort(b)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-s.done:
				return
			default:
			}
			continue
		}
		s.handleRTCP(time.Now(), from, b[:n])
	}
}

// handleRTCP processes one received RTCP datagram (RTC-007, RTC-008, RTC-009).
func (s *Session) handleRTCP(now time.Time, from netip.AddrPort, b []byte) {
	s.mu.Lock()
	rem, want := s.remote, s.rtcpDest()
	s.mu.Unlock()
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	if !rem.IsValid() || from != want {
		s.Stats.RTCPBadAddr.Add(1)
		return
	}
	b, ok := s.unprotectRTCP(b)
	if !ok {
		return
	}
	ps, err := ParseRTCP(b)
	if err != nil {
		s.Stats.RTCPBad.Add(1)
		return
	}
	s.Stats.RTCPRx.Add(1)
	s.heard(now)
	local := s.snd.SSRC()
	arrMid := func() uint32 { sec, frac := NTPNow(now); return NTPMid(sec, frac) }()
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for _, p := range ps {
		switch p.Type {
		case RTCPSR:
			s.srMid, s.srAt = NTPMid(p.Sender.NTPSec, p.Sender.NTPFrac), now
			fallthrough
		case RTCPRR:
			for _, r := range p.Reports {
				if r.SSRC == local {
					if d, ok := RTT(arrMid, r); ok {
						s.rtt = d
					}
				}
			}
		case RTCPBYE:
			s.Stats.RTCPBye.Add(1)
		}
	}
}

// RTT is the last round trip time the peer's reports gave (0 before the first).
func (s *Session) RTT() time.Duration {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	return s.rtt
}
