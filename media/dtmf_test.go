package media

import (
	"testing"
	"time"
)

// req: DTM-001
func TestEventCodec(t *testing.T) {
	b := []byte{5, 0x80 | 10, 0x03, 0x20}
	e, err := ParseEvent(b)
	if err != nil || e != (Event{Code: 5, End: true, Volume: 10, Duration: 0x0320}) {
		t.Fatalf("%+v %v", e, err)
	}
	if got := e.AppendTo(nil); string(got) != string(b) {
		t.Fatalf("written %v", got)
	}
	for _, e := range []Event{{0, false, 0, 0}, {15, true, 63, 65535}, {11, false, 10, 160}} {
		back, err := ParseEvent(e.AppendTo(nil))
		if err != nil || back != e {
			t.Fatalf("%+v -> %+v %v", e, back, err)
		}
	}
	// the reserved bit is ignored, volume keeps its six bits
	if e, _ := ParseEvent([]byte{1, 0x40 | 7, 0, 1}); e.Volume != 7 || e.End {
		t.Fatalf("reserved bit leaked: %+v", e)
	}
}

// req: DTM-002
func TestDigitMapping(t *testing.T) {
	for i, d := range []byte("0123456789*#ABCD") {
		c, err := DigitToCode(d)
		if err != nil || int(c) != i {
			t.Errorf("%c -> %d %v", d, c, err)
		}
		if back, err := CodeToDigit(c); err != nil || back != d {
			t.Errorf("%d -> %c %v", c, back, err)
		}
	}
	if c, _ := DigitToCode('c'); c != 14 {
		t.Error("lower case letter")
	}
	for _, d := range []byte{'E', 'e', ' ', 'x', '/', ':', 0} {
		if _, err := DigitToCode(d); err == nil {
			t.Errorf("%q accepted", d)
		}
	}
	if _, err := CodeToDigit(16); err == nil {
		t.Error("code 16 accepted")
	}
}

// req: DTM-003, DTM-004
func TestSendDigit(t *testing.T) {
	s := NewSender(0, 160)
	a := s.Next() // an audio packet before the digit
	startTS := a.Timestamp + 160
	pk, err := s.DTMF(101, '5', DTMFConfig{})
	if err != nil {
		t.Fatal(err)
	}
	// 100 ms: durations 160, 320, 480, 640, then the end packet three times at 800
	if len(pk) != 7 {
		t.Fatalf("%d packets", len(pk))
	}
	for i, p := range pk {
		e, err := ParseEvent(p.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if p.PT != 101 || p.Timestamp != startTS || p.Seq != a.Seq+1+uint16(i) || p.SSRC != a.SSRC {
			t.Errorf("packet %d header %+v (want ts %d seq %d)", i, p.Header, startTS, a.Seq+1+uint16(i))
		}
		if p.Marker != (i == 0) {
			t.Errorf("packet %d marker %v", i, p.Marker)
		}
		if p.At != time.Duration(i)*20*time.Millisecond {
			t.Errorf("packet %d at %v", i, p.At)
		}
		if i < 4 {
			if e.End || e.Duration != uint16(160*(i+1)) {
				t.Errorf("packet %d: %+v", i, e)
			}
		} else if !e.End || e.Duration != 800 || e.Code != 5 || e.Volume != 10 {
			t.Errorf("end packet %d: %+v", i, e)
		}
	}
	// the stream goes on after the digit: timestamp moved past it, sequence continues, PT restored
	n := s.Next()
	if n.Timestamp != startTS+800 || n.Seq != a.Seq+8 || n.PT != 0 || n.Marker {
		t.Fatalf("next audio %+v", n)
	}
	if _, err := s.DTMF(101, 'x', DTMFConfig{}); err == nil {
		t.Fatal("bad digit accepted")
	}
}

// req: DTM-009
func TestSendDigitConfig(t *testing.T) {
	s := NewSender(0, 160)
	pk, _ := s.DTMF(96, '#', DTMFConfig{Duration: 200 * time.Millisecond, Volume: 20})
	last, _ := ParseEvent(pk[len(pk)-1].Payload)
	if last.Duration != 1600 || last.Volume != 20 || len(pk) != 9+3 {
		t.Fatalf("200 ms: %d packets, end %+v", len(pk), last)
	}
	pk, _ = s.DTMF(96, '1', DTMFConfig{Duration: 10 * time.Millisecond}) // raised to the 40 ms minimum
	last, _ = ParseEvent(pk[len(pk)-1].Payload)
	if last.Duration != 320 {
		t.Fatalf("minimum: %+v", last)
	}
	first, _ := ParseEvent(pk[0].Payload)
	if first.Volume != 10 {
		t.Fatalf("default volume %d", first.Volume)
	}
}

func recvFrom(t *testing.T, pk []TimedPacket, r *DTMFReceiver, skip func(i int) bool, base time.Time) {
	t.Helper()
	for i, p := range pk {
		if skip != nil && skip(i) {
			continue
		}
		pp := p.Packet
		r.Feed(base.Add(p.At), &pp)
	}
}

// req: DTM-005
func TestReceiveOnce(t *testing.T) {
	var got []byte
	r := &DTMFReceiver{PT: 101, OnDigit: func(d byte) { got = append(got, d) }}
	s := NewSender(0, 160)
	pk, _ := s.DTMF(101, '7', DTMFConfig{})
	recvFrom(t, pk, r, nil, time.Unix(0, 0))
	if string(got) != "7" {
		t.Fatalf("digits %q after all 7 packets", got)
	}
	// a second digit works, and the first one's late retransmission changes nothing
	pk2, _ := s.DTMF(101, '#', DTMFConfig{})
	recvFrom(t, pk2, r, nil, time.Unix(1, 0))
	recvFrom(t, pk[4:], r, nil, time.Unix(2, 0))
	if string(got) != "7#" {
		t.Fatalf("digits %q", got)
	}
	// delivery happens at the first end packet, not the last
	var n int
	r2 := &DTMFReceiver{PT: 101, OnDigit: func(byte) { n++ }}
	recvFrom(t, pk2[:5], r2, nil, time.Unix(0, 0))
	if n != 1 {
		t.Fatalf("not delivered at the first end packet: %d", n)
	}
}

// req: DTM-005
func TestReceiveEventStartLost(t *testing.T) {
	var got []byte
	r := &DTMFReceiver{PT: 101, OnDigit: func(d byte) { got = append(got, d) }}
	pk, _ := NewSender(0, 160).DTMF(101, '9', DTMFConfig{})
	recvFrom(t, pk, r, func(i int) bool { return i < 4 }, time.Unix(0, 0)) // only the end packets arrive
	if string(got) != "9" {
		t.Fatalf("digits %q", got)
	}
}

// req: DTM-006
func TestReceiveEndLost(t *testing.T) {
	var got []byte
	r := &DTMFReceiver{PT: 101, OnDigit: func(d byte) { got = append(got, d) }}
	s := NewSender(0, 160)
	pk, _ := s.DTMF(101, '3', DTMFConfig{})
	base := time.Unix(0, 0)
	recvFrom(t, pk, r, func(i int) bool { return i >= 4 }, base) // no end packet at all
	r.Tick(base.Add(100 * time.Millisecond))
	if len(got) != 0 {
		t.Fatalf("delivered before the timeout: %q", got)
	}
	r.Tick(base.Add(60*time.Millisecond + 200*time.Millisecond))
	if string(got) != "3" {
		t.Fatalf("not delivered after the timeout: %q", got)
	}
	r.Tick(base.Add(time.Hour))
	recvFrom(t, pk[4:], r, nil, base.Add(time.Second)) // the end packets turn up late
	if string(got) != "3" {
		t.Fatalf("late end packet delivered again: %q", got)
	}
	// a new event arriving while the old one never ended delivers the old one first
	got = nil
	r2 := &DTMFReceiver{PT: 101, OnDigit: func(d byte) { got = append(got, d) }}
	p1, _ := s.DTMF(101, '1', DTMFConfig{})
	p2, _ := s.DTMF(101, '2', DTMFConfig{})
	recvFrom(t, p1[:3], r2, nil, base)
	recvFrom(t, p2, r2, nil, base)
	if string(got) != "12" {
		t.Fatalf("digits %q", got)
	}
}

// req: DTM-007
func TestNegotiatedPayloadType(t *testing.T) {
	for _, pt := range []uint8{96, 101, 110, 127} {
		var got []byte
		r := &DTMFReceiver{PT: pt, OnDigit: func(d byte) { got = append(got, d) }}
		pk, _ := NewSender(0, 160).DTMF(pt, '4', DTMFConfig{})
		recvFrom(t, pk, r, nil, time.Unix(0, 0))
		if string(got) != "4" {
			t.Errorf("pt %d: %q", pt, got)
		}
		// audio and other payload types are not taken
		audio := Packet{Header: Header{PT: 0}, Payload: make([]byte, 160)}
		if r.Feed(time.Unix(0, 0), &audio) {
			t.Errorf("pt %d: audio taken as event", pt)
		}
		other := Packet{Header: Header{PT: pt ^ 1}, Payload: []byte{1, 0x80, 0, 160}}
		if r.Feed(time.Unix(0, 0), &other) {
			t.Errorf("pt %d: other payload type taken", pt)
		}
	}
}

// req: DTM-008
func TestReceiveDropsInvalid(t *testing.T) {
	var n int
	r := &DTMFReceiver{PT: 101, OnDigit: func(byte) { n++ }}
	bad := [][]byte{{16, 0x80, 0, 160}, {255, 0x80, 0, 160}, {1, 0x80, 0}, {}, {1}}
	for _, b := range bad {
		if !r.Feed(time.Unix(0, 0), &Packet{Header: Header{PT: 101, Timestamp: 5}, Payload: b}) {
			t.Errorf("%v: reported as not ours", b)
		}
	}
	if n != 0 || r.Dropped != uint64(len(bad)) {
		t.Fatalf("delivered %d, dropped %d", n, r.Dropped)
	}
	// code 15 (D) is the last valid one
	r.Feed(time.Unix(0, 0), &Packet{Header: Header{PT: 101, Timestamp: 6}, Payload: []byte{15, 0x80, 0, 160}})
	if n != 1 {
		t.Fatal("code 15 refused")
	}
}
