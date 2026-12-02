package media

import (
	"encoding/binary"
	"errors"
	"time"
)

// RTCP packet types (RFC 3550 §12.1).
const (
	RTCPSR   = 200
	RTCPRR   = 201
	RTCPSDES = 202
	RTCPBYE  = 203
)

// Errors of the RTCP reader (RTC-001, RTC-009).
var (
	ErrRTCPShort   = errors.New("media: RTCP packet too short")
	ErrRTCPVersion = errors.New("media: RTCP version is not 2")
	ErrRTCPLength  = errors.New("media: RTCP length does not fit the datagram")
	ErrRTCPFirst   = errors.New("media: RTCP compound does not start with SR or RR")
	ErrRTCPPadding = errors.New("media: RTCP padding on a packet that is not the last")
	ErrRTCPBody    = errors.New("media: RTCP packet body too short")
)

// ReportBlock is one reception report (RFC 3550 §6.4.1).
type ReportBlock struct {
	SSRC     uint32
	Fraction uint8  // lost fraction since the last report, in 1/256
	Lost     int32  // cumulative, 24-bit signed
	ExtHigh  uint32 // extended highest sequence number
	Jitter   uint32
	LSR      uint32 // middle 32 bits of the last SR's NTP time
	DLSR     uint32 // delay since that SR, in 1/65536 s
}

// SenderInfo is the sender part of an SR.
type SenderInfo struct {
	NTPSec, NTPFrac uint32
	RTPTime         uint32
	Packets, Octets uint32
}

// RTCPPacket is one packet of a compound.
type RTCPPacket struct {
	Type    uint8
	SSRC    uint32
	Sender  SenderInfo // SR
	Reports []ReportBlock
	CNAME   string   // SDES: the CNAME of the first chunk
	Bye     []uint32 // BYE: the leaving sources
	Reason  string   // BYE
}

// NTPNow converts a time to the 64-bit NTP format.
func NTPNow(t time.Time) (sec, frac uint32) {
	const unixToNTP = 2208988800
	s := uint64(t.Unix()) + unixToNTP
	f := uint64(t.Nanosecond()) << 32 / 1e9
	return uint32(s), uint32(f)
}

// NTPMid is the middle 32 bits of an NTP time (the LSR format).
func NTPMid(sec, frac uint32) uint32 { return sec<<16 | frac>>16 }

// ParseRTCP reads a compound packet (RTC-001). Unknown types are skipped; the
// checks are those of RFC 3550 appendix A.2.
func ParseRTCP(b []byte) ([]RTCPPacket, error) {
	if len(b) < 8 {
		return nil, ErrRTCPShort
	}
	var out []RTCPPacket
	for len(b) > 0 {
		typ, count, body, n, err := rtcpHeader(b, len(out) == 0)
		if err != nil {
			return nil, err
		}
		p := RTCPPacket{Type: typ}
		switch typ {
		case RTCPSR, RTCPRR:
			err = p.reports(body, count)
		case RTCPSDES:
			err = p.sdes(body, count)
		case RTCPBYE:
			err = p.bye(body, count)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, p)
		b = b[n:]
	}
	return out, nil
}

// rtcpHeader checks the common header of the packet at the start of b and
// returns its type, count, body (padding removed) and length.
func rtcpHeader(b []byte, first bool) (typ uint8, count int, body []byte, n int, err error) {
	if len(b) < 4 {
		return 0, 0, nil, 0, ErrRTCPShort
	}
	if b[0]>>6 != 2 {
		return 0, 0, nil, 0, ErrRTCPVersion
	}
	n = (int(binary.BigEndian.Uint16(b[2:])) + 1) * 4
	if n > len(b) {
		return 0, 0, nil, 0, ErrRTCPLength
	}
	typ, count = b[1], int(b[0]&0x1f)
	if first && typ != RTCPSR && typ != RTCPRR {
		return 0, 0, nil, 0, ErrRTCPFirst
	}
	body = b[4:n]
	if b[0]&0x20 != 0 { // padding: only on the last packet of the compound
		if n != len(b) || len(body) == 0 || int(body[len(body)-1]) > len(body) || body[len(body)-1] == 0 {
			return 0, 0, nil, 0, ErrRTCPPadding
		}
		body = body[:len(body)-int(body[len(body)-1])]
	}
	return typ, count, body, n, nil
}

// reports reads an SR or RR body: SSRC, sender info (SR), report blocks.
func (p *RTCPPacket) reports(body []byte, count int) error {
	off := 4
	if p.Type == RTCPSR {
		off = 24
	}
	if len(body) < off+24*count {
		return ErrRTCPBody
	}
	p.SSRC = binary.BigEndian.Uint32(body)
	if p.Type == RTCPSR {
		p.Sender = SenderInfo{binary.BigEndian.Uint32(body[4:]), binary.BigEndian.Uint32(body[8:]),
			binary.BigEndian.Uint32(body[12:]), binary.BigEndian.Uint32(body[16:]), binary.BigEndian.Uint32(body[20:])}
	}
	for i := 0; i < count; i++ {
		r := body[off+24*i:]
		lost := int32(binary.BigEndian.Uint32(r[4:]) & 0xFFFFFF)
		if lost&0x800000 != 0 {
			lost -= 0x1000000
		}
		p.Reports = append(p.Reports, ReportBlock{
			SSRC: binary.BigEndian.Uint32(r), Fraction: r[4], Lost: lost,
			ExtHigh: binary.BigEndian.Uint32(r[8:]), Jitter: binary.BigEndian.Uint32(r[12:]),
			LSR: binary.BigEndian.Uint32(r[16:]), DLSR: binary.BigEndian.Uint32(r[20:]),
		})
	}
	return nil
}

// sdes reads the first chunk of an SDES packet and keeps its CNAME.
func (p *RTCPPacket) sdes(body []byte, count int) error {
	if count == 0 || len(body) < 6 {
		return nil
	}
	p.SSRC = binary.BigEndian.Uint32(body)
	for o := 4; o+2 <= len(body) && body[o] != 0; {
		l := int(body[o+1])
		if o+2+l > len(body) {
			return ErrRTCPBody
		}
		if body[o] == 1 && p.CNAME == "" {
			p.CNAME = string(body[o+2 : o+2+l])
		}
		o += 2 + l
	}
	return nil
}

// bye reads the leaving sources and the optional reason.
func (p *RTCPPacket) bye(body []byte, count int) error {
	if len(body) < 4*count {
		return ErrRTCPBody
	}
	for i := 0; i < count; i++ {
		p.Bye = append(p.Bye, binary.BigEndian.Uint32(body[4*i:]))
	}
	if rest := body[4*count:]; len(rest) > 0 && int(rest[0]) <= len(rest)-1 {
		p.Reason = string(rest[1 : 1+int(rest[0])])
	}
	if count > 0 {
		p.SSRC = p.Bye[0]
	}
	return nil
}

func put24(b []byte, v int32) { b[0], b[1], b[2] = byte(v>>16), byte(v>>8), byte(v) }

func appendHeader(dst []byte, count int, typ uint8, words int) []byte {
	return append(dst, 0x80|byte(count), typ, byte(words>>8), byte(words))
}

// AppendSR appends a sender report (RTC-002).
func AppendSR(dst []byte, ssrc uint32, si SenderInfo, reports []ReportBlock) []byte {
	dst = appendHeader(dst, len(reports), RTCPSR, 6+6*len(reports))
	dst = binary.BigEndian.AppendUint32(dst, ssrc)
	for _, v := range []uint32{si.NTPSec, si.NTPFrac, si.RTPTime, si.Packets, si.Octets} {
		dst = binary.BigEndian.AppendUint32(dst, v)
	}
	return appendBlocks(dst, reports)
}

// AppendRR appends a receiver report (RTC-003).
func AppendRR(dst []byte, ssrc uint32, reports []ReportBlock) []byte {
	dst = appendHeader(dst, len(reports), RTCPRR, 1+6*len(reports))
	dst = binary.BigEndian.AppendUint32(dst, ssrc)
	return appendBlocks(dst, reports)
}

func appendBlocks(dst []byte, rs []ReportBlock) []byte {
	for _, r := range rs {
		dst = binary.BigEndian.AppendUint32(dst, r.SSRC)
		var lost [3]byte
		put24(lost[:], r.Lost)
		dst = append(dst, r.Fraction, lost[0], lost[1], lost[2])
		for _, v := range []uint32{r.ExtHigh, r.Jitter, r.LSR, r.DLSR} {
			dst = binary.BigEndian.AppendUint32(dst, v)
		}
	}
	return dst
}

// AppendSDES appends an SDES packet with one chunk holding the CNAME (RTC-005).
func AppendSDES(dst []byte, ssrc uint32, cname string) []byte {
	if len(cname) > 255 {
		cname = cname[:255]
	}
	n := 4 + 2 + len(cname) + 1 // ssrc, item header, text, terminator
	pad := (4 - n%4) % 4
	dst = appendHeader(dst, 1, RTCPSDES, (n+pad)/4)
	dst = binary.BigEndian.AppendUint32(dst, ssrc)
	dst = append(dst, 1, byte(len(cname)))
	dst = append(dst, cname...)
	dst = append(dst, 0)
	for i := 0; i < pad; i++ {
		dst = append(dst, 0)
	}
	return dst
}

// AppendBye appends a BYE (RTC-005).
func AppendBye(dst []byte, ssrc uint32) []byte {
	dst = appendHeader(dst, 1, RTCPBYE, 1)
	return binary.BigEndian.AppendUint32(dst, ssrc)
}

// Block computes the reception report for the stream s describes (RTC-004).
// lsr and dlsr come from the last SR received from that source. It keeps the
// counters of the previous report to give the fraction lost in the interval.
func (s *Stats) Block(lsr, dlsr uint32) ReportBlock {
	exp := uint64(s.maxExt-s.baseExt) + 1
	lost := int64(exp) - int64(s.Received)
	expInt := exp - s.prevExp
	recInt := s.Received - s.prevRecv
	s.prevExp, s.prevRecv = exp, s.Received
	var frac uint8
	if expInt > 0 && expInt > recInt {
		frac = uint8((expInt - recInt) << 8 / expInt)
	}
	if lost > 0x7FFFFF {
		lost = 0x7FFFFF
	}
	if lost < -0x800000 {
		lost = -0x800000
	}
	return ReportBlock{SSRC: s.SSRC, Fraction: frac, Lost: int32(lost), ExtHigh: s.maxExt, Jitter: uint32(s.Jitter.J), LSR: lsr, DLSR: dlsr}
}

// RTT is the round trip time a report block implies, given the NTP middle
// bits of the arrival time (RTC-007). ok is false when the block has no LSR.
func RTT(arrivalMid uint32, b ReportBlock) (time.Duration, bool) {
	if b.LSR == 0 {
		return 0, false
	}
	d := arrivalMid - b.LSR - b.DLSR // 1/65536 s units
	if int32(d) < 0 {
		return 0, true
	}
	return time.Duration(uint64(d) * 1e9 >> 16), true
}
