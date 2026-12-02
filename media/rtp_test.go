package media

import (
	"bytes"
	"reflect"
	"testing"
)

func pkt(pt uint8, seq uint16, ts, ssrc uint32, payload ...byte) []byte {
	h := Header{PT: pt, Seq: seq, Timestamp: ts, SSRC: ssrc}
	return append(h.AppendTo(nil), payload...)
}

// req: RTP-001
func TestParseFixedHeader(t *testing.T) {
	b := []byte{0x80, 0x80 | 8, 0x12, 0x34, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0xaa, 0xbb}
	var p Packet
	if err := Parse(b, &p); err != nil {
		t.Fatal(err)
	}
	if !p.Marker || p.PT != 8 || p.Seq != 0x1234 || p.Timestamp != 0xdeadbeef || p.SSRC != 0x01020304 || !bytes.Equal(p.Payload, []byte{0xaa, 0xbb}) || len(p.CSRC) != 0 {
		t.Fatalf("%+v", p)
	}
}

// req: RTP-002
func TestRoundTrip(t *testing.T) {
	in := Packet{Header: Header{Marker: true, PT: 101, Seq: 65535, Timestamp: 1<<32 - 1, SSRC: 7}, Payload: []byte("payload")}
	var out Packet
	if err := Parse(in.Marshal(nil), &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in.Header, Header{Marker: out.Marker, PT: out.PT, Seq: out.Seq, Timestamp: out.Timestamp, SSRC: out.SSRC, CSRC: nil}) && out.Marker != in.Marker {
		t.Fatalf("%+v", out)
	}
	if out.Seq != in.Seq || out.Timestamp != in.Timestamp || out.SSRC != in.SSRC || out.PT != in.PT || !bytes.Equal(out.Payload, in.Payload) {
		t.Fatalf("%+v", out)
	}
}

// req: RTP-003
func TestCSRC(t *testing.T) {
	for _, n := range []int{0, 1, 15} {
		h := Header{PT: 0, SSRC: 1}
		for i := 0; i < n; i++ {
			h.CSRC = append(h.CSRC, uint32(100+i))
		}
		var p Packet
		if err := Parse(append(h.AppendTo(nil), 9, 9), &p); err != nil {
			t.Fatalf("%d: %v", n, err)
		}
		if len(p.CSRC) != n || !bytes.Equal(p.Payload, []byte{9, 9}) {
			t.Fatalf("%d: %+v", n, p)
		}
		for i := range p.CSRC {
			if p.CSRC[i] != uint32(100+i) {
				t.Fatalf("csrc %d: %v", i, p.CSRC)
			}
		}
	}
}

// req: RTP-004
func TestExtensionSkipped(t *testing.T) {
	b := pkt(0, 1, 2, 3)
	b[0] |= 0x10
	b = append(b, 0xbe, 0xde, 0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 8) // profile, 2 words, then payload
	b = append(b, 0xaa)
	var p Packet
	if err := Parse(b, &p); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.Payload, []byte{0xaa}) {
		t.Fatalf("payload %v", p.Payload)
	}
	// extension longer than the packet
	bad := pkt(0, 1, 2, 3)
	bad[0] |= 0x10
	bad = append(bad, 0xbe, 0xde, 0x00, 0x05, 1, 2)
	if err := Parse(bad, &p); err != ErrExt {
		t.Fatalf("got %v", err)
	}
}

// req: RTP-005
func TestPadding(t *testing.T) {
	b := append(pkt(0, 1, 2, 3, 1, 2, 3), 0, 0, 3)
	b[0] |= 0x20
	var p Packet
	if err := Parse(b, &p); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.Payload, []byte{1, 2, 3}) || p.Padding != 3 {
		t.Fatalf("%+v", p)
	}
	for name, tail := range map[string][]byte{"zero": {0}, "too long": {1, 2, 9}} {
		bad := append(pkt(0, 1, 2, 3), tail...)
		bad[0] |= 0x20
		if err := Parse(bad, &p); err != ErrPadding {
			t.Errorf("%s: %v", name, err)
		}
	}
	// padding exactly the whole payload is fine
	whole := append(pkt(0, 1, 2, 3), 0, 0, 3)
	whole[0] |= 0x20
	if err := Parse(whole, &p); err != nil || len(p.Payload) != 0 {
		t.Errorf("whole payload as padding: %v %v", err, p.Payload)
	}
}

// req: RTP-006
func TestRejects(t *testing.T) {
	var p Packet
	good := pkt(0, 1, 2, 3, 1)
	for v := 0; v < 4; v++ {
		b := append([]byte(nil), good...)
		b[0] = byte(v)<<6 | b[0]&0x3f
		err := Parse(b, &p)
		if (v == 2) != (err == nil) {
			t.Errorf("version %d: %v", v, err)
		}
		if v != 2 && err != ErrVersion {
			t.Errorf("version %d: %v", v, err)
		}
	}
	if err := Parse(good[:11], &p); err != ErrShort {
		t.Errorf("11 bytes: %v", err)
	}
	if err := Parse(good[:12], &p); err != nil {
		t.Errorf("12 bytes (empty payload): %v", err)
	}
	cc := pkt(0, 1, 2, 3)
	cc[0] |= 3 // three CSRC announced, none present
	if err := Parse(cc, &p); err != ErrShort {
		t.Errorf("missing CSRC: %v", err)
	}
	if err := Parse(nil, &p); err != ErrShort {
		t.Errorf("nil: %v", err)
	}
}

// req: RTP-007
func TestSequenceSpace(t *testing.T) {
	if !SeqLess(65535, 0) || SeqLess(0, 65535) || SeqLess(5, 5) || !SeqLess(65500, 30) {
		t.Fatal("wrap compare")
	}
	if !SeqLess(0, 32767) || SeqLess(0, 32768) { // half the space is "ahead"
		t.Fatal("half-space edge")
	}
	if !TSLess(1<<32-1, 0) || TSLess(0, 1<<32-1) {
		t.Fatal("timestamp wrap")
	}
	var e SeqExt
	seqs := []uint16{65530, 65534, 65535, 0, 1, 65533, 5, 70, 65535 - 10}
	want := []uint32{65530, 65534, 65535, 65536, 65537, 65533, 65541, 65606, 65525}
	for i, s := range seqs {
		if got := e.Extend(s); got != want[i] {
			t.Errorf("Extend(%d) #%d = %d, want %d", s, i, got, want[i])
		}
	}
	// many wraps count
	var f SeqExt
	var last uint32
	for i := 0; i < 3*65536; i++ {
		last = f.Extend(uint16(i))
	}
	if last != 3*65536-1 {
		t.Fatalf("after 3 wraps: %d", last)
	}
}

// req: RTP-008
func TestSenderAdvances(t *testing.T) {
	s := NewSender(8, 160)
	first := s.Next()
	prev := first
	for i := 1; i < 2000; i++ {
		h := s.Next()
		if h.Seq != prev.Seq+1 || h.Timestamp != prev.Timestamp+160 || h.SSRC != first.SSRC || h.PT != 8 {
			t.Fatalf("packet %d: %+v after %+v", i, h, prev)
		}
		prev = h
	}
	if uint16(first.Seq+1999) != prev.Seq {
		t.Fatalf("seq %d -> %d", first.Seq, prev.Seq)
	}
	// two senders do not start alike (random SSRC, seq, ts)
	a, b := NewSender(0, 160).Next(), NewSender(0, 160).Next()
	if a.SSRC == b.SSRC && a.Seq == b.Seq && a.Timestamp == b.Timestamp {
		t.Fatal("two senders started with the same identifiers")
	}
}

// req: RTP-009
func TestMarkerOnlyOnFirst(t *testing.T) {
	s := NewSender(0, 160)
	for i := 0; i < 5; i++ {
		if h := s.Next(); h.Marker != (i == 0) {
			t.Fatalf("packet %d marker %v", i, h.Marker)
		}
	}
	s.Skip(10)
	s.Resume()
	if !s.Next().Marker || s.Next().Marker {
		t.Fatal("marker after resume")
	}
}

// req: RTP-010
func TestSSRCChangeResets(t *testing.T) {
	var st Stats
	for i := 0; i < 10; i++ {
		st.Update(Header{SSRC: 1, Seq: uint16(i)})
	}
	st.Update(Header{SSRC: 1, Seq: 12})    // one lost
	if st.Received != 11 || st.Lost != 2 { // 10 and 11 never came
		t.Fatalf("before: %+v", st)
	}
	st.Update(Header{SSRC: 2, Seq: 40000})
	if st.SSRC != 2 || st.Received != 1 || st.Lost != 0 || st.Resets != 1 || st.Reordered != 0 {
		t.Fatalf("after change: %+v", st)
	}
	st.Update(Header{SSRC: 2, Seq: 40001})
	if st.Received != 2 || st.Lost != 0 {
		t.Fatalf("new source counted wrongly: %+v", st)
	}
}

// req: RTP-011
func TestLossDuplicateReorder(t *testing.T) {
	var st Stats
	// 0..99 sent, with losses at 10 and 50..52, duplicates of 20 and 21, and 30,31 swapped
	skip := map[int]bool{10: true, 50: true, 51: true, 52: true}
	var order []int
	for i := 0; i < 100; i++ {
		if skip[i] {
			continue
		}
		order = append(order, i)
		if i == 20 || i == 21 {
			order = append(order, i)
		}
	}
	for k := range order {
		if order[k] == 30 {
			order[k], order[k+1] = order[k+1], order[k]
			break
		}
	}
	dups := 0
	for _, s := range order {
		if !st.Update(Header{SSRC: 9, Seq: uint16(s)}) {
			dups++
		}
	}
	if st.Lost != 4 || st.Duplicates != 2 || dups != 2 || st.Reordered != 1 || st.Received != 96 {
		t.Fatalf("%+v dups=%d", st, dups)
	}
	// across a sequence wrap
	var w Stats
	for _, s := range []uint16{65534, 65535, 1, 2} { // 0 lost
		w.Update(Header{SSRC: 1, Seq: s})
	}
	if w.Lost != 1 || w.Received != 4 {
		t.Fatalf("wrap: %+v", w)
	}
}

// req: RTP-012
func TestParseDoesNotAllocate(t *testing.T) {
	b := pkt(0, 1, 2, 3, make([]byte, 160)...)
	var p Packet
	if n := testing.AllocsPerRun(100, func() { _ = Parse(b, &p) }); n != 0 {
		t.Fatalf("Parse allocates %v", n)
	}
	buf := make([]byte, 0, 256)
	h := Header{PT: 0, Seq: 1}
	if n := testing.AllocsPerRun(100, func() { _ = h.AppendTo(buf[:0]) }); n != 0 {
		t.Fatalf("AppendTo allocates %v", n)
	}
}

// req: RTP-012
func BenchmarkParse(b *testing.B) {
	data := pkt(0, 1, 2, 3, make([]byte, 160)...)
	var p Packet
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Parse(data, &p)
	}
}
