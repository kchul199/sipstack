package media

import (
	"testing"
	"time"
)

func compound(t *testing.T) []byte {
	t.Helper()
	b := AppendSR(nil, 0x11223344, SenderInfo{NTPSec: 3900000000, NTPFrac: 0x80000000, RTPTime: 160000, Packets: 500, Octets: 80000},
		[]ReportBlock{{SSRC: 0xAABBCCDD, Fraction: 25, Lost: -3, ExtHigh: 70000, Jitter: 12, LSR: 0x12345678, DLSR: 65536}})
	b = AppendSDES(b, 0x11223344, "bot@host")
	return b
}

// req: RTC-001, RTC-002
func TestRTCPRoundTripSR(t *testing.T) {
	ps, err := ParseRTCP(compound(t))
	if err != nil || len(ps) != 2 {
		t.Fatalf("%v %d", err, len(ps))
	}
	sr := ps[0]
	if sr.Type != RTCPSR || sr.SSRC != 0x11223344 || sr.Sender.Packets != 500 || sr.Sender.Octets != 80000 || sr.Sender.NTPSec != 3900000000 || sr.Sender.RTPTime != 160000 {
		t.Fatalf("%+v", sr)
	}
	r := sr.Reports[0]
	if r.SSRC != 0xAABBCCDD || r.Fraction != 25 || r.Lost != -3 || r.ExtHigh != 70000 || r.Jitter != 12 || r.LSR != 0x12345678 || r.DLSR != 65536 {
		t.Fatalf("%+v", r)
	}
	if ps[1].Type != RTCPSDES || ps[1].CNAME != "bot@host" {
		t.Fatalf("%+v", ps[1])
	}
}

// req: RTC-003, RTC-005
func TestRTCPRRAndBye(t *testing.T) {
	b := AppendRR(nil, 7, nil)
	b = AppendSDES(b, 7, "x")
	b = AppendBye(b, 7)
	if len(b)%4 != 0 {
		t.Fatal("not aligned")
	}
	ps, err := ParseRTCP(b)
	if err != nil || len(ps) != 3 || ps[0].Type != RTCPRR || ps[2].Type != RTCPBYE || ps[2].Bye[0] != 7 {
		t.Fatalf("%v %+v", err, ps)
	}
}

// req: RTC-001, RTC-009
func TestRTCPRejects(t *testing.T) {
	good := compound(t)
	cases := map[string][]byte{
		"short":      {0x80, 200, 0},
		"version":    append([]byte{0x40}, good[1:]...),
		"first":      AppendSDES(nil, 1, "a"),
		"length":     good[:len(good)-3],
		"body":       append([]byte{0x81, 201, 0, 1}, 0, 0, 0, 1),
		"badpadding": {0xA0, 201, 0, 1, 0, 0, 0, 1},
	}
	for name, b := range cases {
		if _, err := ParseRTCP(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// an unknown type is skipped
	b := append(AppendRR(nil, 1, nil), 0x80, 250, 0, 1, 0, 0, 0, 0)
	if ps, err := ParseRTCP(b); err != nil || len(ps) != 2 {
		t.Fatalf("unknown type: %v %d", err, len(ps))
	}
}

func FuzzParseRTCP(f *testing.F) {
	f.Add(AppendRR(nil, 1, nil))
	f.Add(AppendBye(AppendRR(nil, 1, nil), 1))
	f.Fuzz(func(t *testing.T, b []byte) { ParseRTCP(b) })
}

// req: RTC-004
func TestReportBlockFromStats(t *testing.T) {
	var s Stats
	at := uint32(0)
	for _, seq := range []uint16{10, 11, 12, 14, 15, 16, 17, 18, 19, 20} { // 13 missing
		s.UpdateAt(Header{SSRC: 5, Seq: seq, Timestamp: uint32(seq) * 160}, at)
		at += 160
	}
	b := s.Block(111, 222)
	if b.SSRC != 5 || b.ExtHigh != 20 || b.Lost != 1 || b.LSR != 111 || b.DLSR != 222 {
		t.Fatalf("%+v", b)
	}
	if b.Fraction != uint8(1<<8/11) { // 1 lost of 11 expected
		t.Fatalf("fraction %d", b.Fraction)
	}
	// the next interval starts from here: no new loss, fraction 0
	for _, seq := range []uint16{21, 22} {
		s.UpdateAt(Header{SSRC: 5, Seq: seq, Timestamp: uint32(seq) * 160}, at)
		at += 160
	}
	if b2 := s.Block(0, 0); b2.Fraction != 0 || b2.Lost != 1 {
		t.Fatalf("%+v", b2)
	}
	// the cumulative loss is clamped to 24 bits
	s.maxExt += 0x2000000
	if b3 := s.Block(0, 0); b3.Lost != 0x7FFFFF {
		t.Fatalf("clamp %d", b3.Lost)
	}
}

// req: RTC-007
func TestRTT(t *testing.T) {
	sec, frac := NTPNow(time.Unix(1_700_000_000, 500_000_000))
	if sec != 1_700_000_000+2208988800 || frac != 1<<31 {
		t.Fatalf("ntp %d %d", sec, frac)
	}
	lsr := NTPMid(sec, frac)
	// we sent the SR at lsr, the peer held it 0.1 s, the report arrives 0.25 s after the SR was sent
	dlsr := uint32(6554)
	arrival := lsr + 16384
	rtt, ok := RTT(arrival, ReportBlock{LSR: lsr, DLSR: dlsr})
	if !ok || rtt < 149*time.Millisecond || rtt > 151*time.Millisecond {
		t.Fatalf("rtt %v %v", rtt, ok)
	}
	if _, ok := RTT(arrival, ReportBlock{}); ok {
		t.Fatal("no LSR must not give an RTT")
	}
}
