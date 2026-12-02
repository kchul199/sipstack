// Package bot is the API a call bot uses for the audio of one call: 20 ms PCM
// frames in and out, and DTMF digits (REL-003, REL-004). It joins the SDP
// negotiation to a media.Session.
package bot

import (
	"errors"
	"net/netip"
	"strings"
	"time"

	"sipstack/media"
	"sipstack/sdp"
)

// ErrNoStream: the descriptions have no live audio stream.
var ErrNoStream = errors.New("bot: no audio stream negotiated")

// Handlers are the bot's callbacks. They run on the media receive goroutine
// and must not block; pcm is only valid during the call.
type Handlers struct {
	OnFrame func(pcm []int16) // 20 ms of 8 kHz mono PCM
	OnDigit func(digit byte)  // a DTMF digit, once per event
}

// Params are what a negotiation yields for the media session.
type Params struct {
	Remote netip.AddrPort // where to send; invalid when the peer holds with 0.0.0.0
	RTCP   netip.AddrPort // the peer's a=rtcp (RFC 3605); invalid: RTP port + 1
	PT     uint8          // first codec of the answer: what we send
	Accept []uint8        // every PCMU/PCMA of the answer: what we receive
	DTMFPT uint8          // 0 when telephone-event was not agreed
	Hold   bool           // we must not send (REL-003, OAN-009)
	Listen bool           // the peer is expected to send: silence means a dead call
}

// ParamsOf reads the settings out of the agreed pair: local is our description,
// remote the peer's. The codec is the first one of the answer, which is the
// answerer's choice (REL-003).
func ParamsOf(local, remote *sdp.Session, answer *sdp.Session) (Params, error) {
	var p Params
	lm := firstLive(local)
	rm := firstLive(remote)
	am := firstLive(answer)
	if lm == nil || rm == nil || am == nil {
		return p, ErrNoStream
	}
	for _, c := range am.Codecs() {
		if strings.EqualFold(c.Name, "telephone-event") && p.DTMFPT == 0 {
			p.DTMFPT = uint8(c.PT)
		}
	}
	// PCMU is payload 0, which looks like "unset"; settle it by name instead.
	p.PT = 255
	for _, c := range am.Codecs() {
		if strings.EqualFold(c.Name, "telephone-event") {
			continue
		}
		if strings.EqualFold(c.Name, "PCMU") || strings.EqualFold(c.Name, "PCMA") {
			if p.PT == 255 {
				p.PT = uint8(c.PT)
			}
			p.Accept = append(p.Accept, uint8(c.PT))
		}
	}
	if p.PT == 255 {
		return p, sdp.ErrNoCommonCodec
	}
	if c := remote.ConnOf(rm); c != nil {
		if a, err := netip.ParseAddr(c.Addr); err == nil && !a.IsUnspecified() {
			p.Remote = netip.AddrPortFrom(a, uint16(rm.Port))
			if err := CheckRemote(p.Remote); err != nil {
				return Params{}, err
			}
			if port, addr, ok := rm.RTCP(); ok {
				ra := a
				if addr != "" {
					if x, err := netip.ParseAddr(addr); err == nil {
						ra = x
					}
				}
				p.RTCP = netip.AddrPortFrom(ra, uint16(port))
				if CheckRemote(p.RTCP) != nil { // a bad a=rtcp is ignored, not fatal
					p.RTCP = netip.AddrPort{}
				}
			}
		}
	}
	p.Hold = !sdp.Sending(local, remote)
	p.Listen = sdp.Receiving(local, remote)
	return p, nil
}

// ErrBadRemote: the peer's media address is not somewhere we should send RTP.
var ErrBadRemote = errors.New("bot: unacceptable media address")

// CheckRemote refuses media addresses an INVITE could use to aim our RTP at a
// third party: multicast, broadcast, link-local, and ports below 1024 (DNS, NTP
// and the like). Private and loopback addresses stay allowed; whether a peer
// may name them is the operator's policy (security review S2).
func CheckRemote(a netip.AddrPort) error {
	ip := a.Addr().Unmap()
	if !a.IsValid() || a.Port() < 1024 || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() ||
		(ip.Is4() && ip == netip.AddrFrom4([4]byte{255, 255, 255, 255})) {
		return ErrBadRemote
	}
	return nil
}

// CheckOffer applies CheckRemote to the first live stream of an offer or answer.
func CheckOffer(s *sdp.Session) error {
	m := firstLive(s)
	if m == nil {
		return nil
	}
	if c := s.ConnOf(m); c != nil {
		if a, err := netip.ParseAddr(c.Addr); err == nil && !a.IsUnspecified() {
			return CheckRemote(netip.AddrPortFrom(a, uint16(m.Port)))
		}
	}
	return nil
}

func firstLive(s *sdp.Session) *sdp.Media {
	if s == nil {
		return nil
	}
	for i := range s.Media {
		if !s.Media[i].Rejected() {
			return &s.Media[i]
		}
	}
	return nil
}

// Audio is the bot's handle on a call's media.
type Audio struct {
	S *media.Session
}

// Options are the media settings of a call.
type Options struct {
	SuppressSilence bool
	// Jitter, when set, plays received audio from a jitter buffer at a steady
	// 20 ms pace; otherwise frames arrive as the packets do (JIT-011).
	Jitter *media.JitterConfig
	// RTCPInterval is the mean time between RTCP reports, 0 = no RTCP (RTC-006).
	RTCPInterval time.Duration
	// RxTimeout ends the wait for a silent peer: OnRxTimeout runs once after this
	// long without any valid packet while the peer is expected to send. Zero
	// uses DefaultRxTimeout; negative turns it off (service review V1, 2026-11-19).
	RxTimeout   time.Duration
	OnRxTimeout func()
}

// DefaultRxTimeout is how long a call may be silent before the bot is told.
const DefaultRxTimeout = 30 * time.Second

// Open allocates the ports of a call. Put Port() into your SDP caps, then call
// Apply with the negotiated pair (REL-001, REL-003).
func Open(pool *media.PortPool, h Handlers, o Options) (*Audio, error) {
	rx := o.RxTimeout
	if rx == 0 {
		rx = DefaultRxTimeout
	}
	if rx < 0 {
		rx = 0
	}
	s, err := media.New(media.Config{
		Pool: pool, OnFrame: h.OnFrame, OnDigit: h.OnDigit,
		SuppressSilence: o.SuppressSilence, PT: 0,
		Jitter: o.Jitter, RTCPInterval: o.RTCPInterval,
		RxTimeout: rx, OnRxTimeout: o.OnRxTimeout,
	})
	if err != nil {
		return nil, err
	}
	return &Audio{S: s}, nil
}

// Port is our RTP port for the SDP.
func (a *Audio) Port() int { return a.S.Port() }

// Apply installs the negotiated settings and starts the 20 ms send clock on the
// first call. Later calls (a re-INVITE) change address, codec and hold.
func (a *Audio) Apply(p Params) {
	a.S.SetCodec(p.PT, p.DTMFPT)
	a.S.AcceptCodecs(p.Accept...)
	a.S.SetRemote(p.Remote)
	a.S.SetRemoteRTCP(p.RTCP)
	a.S.SetHold(p.Hold)
	a.S.SetWatch(p.Listen)
}

// Start begins sending; call it once after the first Apply.
func (a *Audio) Start() { a.S.Run() }

// Play queues one 20 ms frame (160 samples).
func (a *Audio) Play(pcm []int16) error { return a.S.Send(pcm) }

// Digit sends a DTMF digit.
func (a *Audio) Digit(d byte) error { return a.S.SendDigit(d) }

// Close frees the sockets and the port.
func (a *Audio) Close() error { return a.S.Close() }
