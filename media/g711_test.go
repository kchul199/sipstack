package media

import "testing"

// req: COD-001
func TestULawVectors(t *testing.T) {
	cases := []struct {
		pcm  int16
		code uint8
	}{
		// negatives use the one's complement of the 14-bit value, as ITU-T G.191
		// ulaw_compress does: -1 -> 0 -> 0x7f, -100 -> 24 -> 0x73 (2026-12-01)
		{0, 0xff}, {-1, 0x7f}, {1, 0xff}, {3, 0xff}, {4, 0xfe},
		{100, 0xf2}, {-100, 0x73}, // (100>>2)+0x21 = 58, segment 0, mantissa 29&15 = 13
		{1000, 0xce}, {-1000, 0x4e},
		{8000, 0xa0}, {-8000, 0x20},
		{32124, 0x80}, {32635, 0x80}, {32767, 0x80}, // clipped
		{-32124, 0x00}, {-32768, 0x00},
	}
	for _, c := range cases {
		if got := EncodeULaw(c.pcm); got != c.code {
			t.Errorf("ulaw(%d) = %#02x, want %#02x", c.pcm, got, c.code)
		}
	}
	// the decoder's anchor points (ITU-T G.711 table 2)
	for code, pcm := range map[uint8]int16{0xff: 0, 0x7f: 0, 0x80: 32124, 0x00: -32124, 0xfe: 8, 0x7e: -8} {
		if got := DecodeULaw(code); got != pcm {
			t.Errorf("decode ulaw %#02x = %d, want %d", code, got, pcm)
		}
	}
}

// req: COD-002
func TestALawVectors(t *testing.T) {
	cases := []struct {
		pcm  int16
		code uint8
	}{
		{0, 0xd5}, {-1, 0x55}, {7, 0xd5}, {8, 0xd5}, {16, 0xd4}, {-8, 0x55}, {-16, 0x55}, {-24, 0x54},
		{100, 0xd3}, {-100, 0x53}, // 100>>3 = 12, segment 0, mantissa 12>>1 = 6
		{1000, 0xfa}, {-1000, 0x7a}, // 125: segment 2, mantissa 31&15 = 15
		{8000, 0x8a}, {-8000, 0x0a}, // 1000: segment 5, mantissa 31&15 = 15
		{32256, 0xaa}, {32767, 0xaa}, {-32256, 0x2a}, {-32768, 0x2a},
	}
	for _, c := range cases {
		if got := EncodeALaw(c.pcm); got != c.code {
			t.Errorf("alaw(%d) = %#02x, want %#02x", c.pcm, got, c.code)
		}
	}
	for code, pcm := range map[uint8]int16{0xd5: 8, 0x55: -8, 0xaa: 32256, 0x2a: -32256, 0xd4: 24, 0x54: -24} {
		if got := DecodeALaw(code); got != pcm {
			t.Errorf("decode alaw %#02x = %d, want %d", code, got, pcm)
		}
	}
}

// req: COD-003
func TestDecodeTablesMatchFormula(t *testing.T) {
	for i := 0; i < 256; i++ {
		// independent formula for µ-law (ITU-T G.711 §A.2 / Sun g711.c ulaw2linear)
		u := ^uint8(i)
		tt := (int(u&0x0f) << 3) + 0x84
		tt <<= (u & 0x70) >> 4
		want := tt - 0x84
		if u&0x80 != 0 {
			want = 0x84 - tt
		}
		if got := int(DecodeULaw(uint8(i))); got != want {
			t.Errorf("ulaw %#02x = %d, want %d", i, got, want)
		}
		// A-law (Sun alaw2linear)
		a := uint8(i) ^ 0x55
		v := int(a&0x0f) << 4
		seg := (a & 0x70) >> 4
		switch seg {
		case 0:
			v += 8
		case 1:
			v += 0x108
		default:
			v += 0x108
			v <<= seg - 1
		}
		if a&0x80 == 0 {
			v = -v
		}
		if got := int(DecodeALaw(uint8(i))); got != v {
			t.Errorf("alaw %#02x = %d, want %d", i, got, v)
		}
	}
	// symmetry: the code with the sign bit flipped decodes to the negated value
	for i := 0; i < 256; i++ {
		if DecodeALaw(uint8(i)) != -DecodeALaw(uint8(i)^0x80) {
			t.Errorf("alaw sign symmetry at %#02x", i)
		}
		if i != 0x7f && i != 0xff && DecodeULaw(uint8(i)) != -DecodeULaw(uint8(i)^0x80) {
			t.Errorf("ulaw sign symmetry at %#02x", i)
		}
	}
}

// req: COD-004
func TestDecodeEncodeIdentity(t *testing.T) {
	for i := 0; i < 256; i++ {
		c := uint8(i)
		got := EncodeULaw(DecodeULaw(c))
		if got != c && !(c == 0x7f && got == 0xff) { // negative zero comes back as positive zero
			t.Errorf("ulaw %#02x -> %d -> %#02x", c, DecodeULaw(c), got)
		}
		if got := EncodeALaw(DecodeALaw(c)); got != c {
			t.Errorf("alaw %#02x -> %d -> %#02x", c, DecodeALaw(c), got)
		}
	}
}

// req: COD-005
func TestFullRangeError(t *testing.T) {
	var maxU, maxA int
	for s := -32768; s <= 32767; s++ {
		d := int(DecodeULaw(EncodeULaw(int16(s)))) - s
		if d < 0 {
			d = -d
		}
		// outside the clip range the error is the clipping itself
		if s > 32124 || s < -32124 {
			continue
		}
		if d > maxU {
			maxU = d
		}
		a := int(DecodeALaw(EncodeALaw(int16(s)))) - s
		if a < 0 {
			a = -a
		}
		if s > 32256 || s < -32256 {
			continue
		}
		if a > maxA {
			maxA = a
		}
	}
	// the widest step is 1024 in µ-law (top segment, half-step error) and 1024 in A-law
	if maxU > 516 || maxA > 516 { // half the widest step (1024), plus the 2 bits the reference routine drops first
		t.Fatalf("max error µ-law %d, A-law %d", maxU, maxA)
	}
	// every sample encodes without panic and the extremes clip, not wrap
	if DecodeULaw(EncodeULaw(32767)) < 30000 || DecodeULaw(EncodeULaw(-32768)) > -30000 {
		t.Fatal("µ-law extremes wrapped")
	}
	if DecodeALaw(EncodeALaw(32767)) < 30000 || DecodeALaw(EncodeALaw(-32768)) > -30000 {
		t.Fatal("A-law extremes wrapped")
	}
}

// req: COD-006
func TestFrame(t *testing.T) {
	if FrameSamples != 160 {
		t.Fatal("20 ms at 8 kHz is 160 samples")
	}
	pcm := make([]int16, FrameSamples)
	for i := range pcm {
		pcm[i] = int16(i*200 - 16000)
	}
	code := make([]byte, FrameSamples)
	back := make([]int16, FrameSamples)
	EncodeULawFrame(code, pcm)
	DecodeULawFrame(back, code)
	for i := range pcm {
		if code[i] != EncodeULaw(pcm[i]) || back[i] != DecodeULaw(code[i]) {
			t.Fatalf("sample %d", i)
		}
	}
	EncodeALawFrame(code, pcm)
	DecodeALawFrame(back, code)
	for i := range pcm {
		if code[i] != EncodeALaw(pcm[i]) || back[i] != DecodeALaw(code[i]) {
			t.Fatalf("alaw sample %d", i)
		}
	}
	if n := testing.AllocsPerRun(100, func() {
		EncodeULawFrame(code, pcm)
		DecodeULawFrame(back, code)
		EncodeALawFrame(code, pcm)
		DecodeALawFrame(back, code)
	}); n != 0 {
		t.Fatalf("frame conversion allocates %v", n)
	}
}

// req: COD-006
func BenchmarkULawFrame(b *testing.B) {
	pcm := make([]int16, FrameSamples)
	code := make([]byte, FrameSamples)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		EncodeULawFrame(code, pcm)
	}
}

// g191Ulaw and g191Alaw transcribe ulaw_compress and alaw_compress of the ITU-T
// G.191 Software Tool Library (g711.c) for 16-bit input: the external reference
// of COD-001 and COD-002. Negative samples take the one's complement.
func g191Ulaw(x int16) uint8 {
	in := int(x) >> 2 // 14-bit
	absno := in + 33
	if in < 0 {
		absno = (^in & 0x1fff) + 33
	}
	if absno > 0x1fff {
		absno = 0x1fff
	}
	segno := 1
	for i := absno >> 6; i != 0; i >>= 1 {
		segno++
	}
	out := (0x8-segno)<<4 | (0xf - (absno>>segno)&0xf)
	if in >= 0 {
		out |= 0x80
	}
	return uint8(out)
}

func g191Alaw(x int16) uint8 {
	ix := int(x) >> 4
	if x < 0 {
		ix = int(^x) >> 4
	}
	if ix > 15 {
		iexp := 1
		for ix > 16+15 {
			ix >>= 1
			iexp++
		}
		ix -= 16
		ix += iexp << 4
	}
	if x >= 0 {
		ix |= 0x80
	}
	return uint8(ix ^ 0x55)
}

// req: COD-001, COD-002
// Every 16-bit sample encodes to the same code as the ITU-T G.191 reference.
// (Decoding of all 256 codes is checked against ffmpeg by test/g711ref/run.sh.)
func TestG711MatchesG191Exhaustive(t *testing.T) {
	bad := 0
	for i := -32768; i <= 32767; i++ {
		s := int16(i)
		if u, r := EncodeULaw(s), g191Ulaw(s); u != r {
			if bad++; bad < 5 {
				t.Errorf("ulaw(%d) = %#02x, G.191 %#02x", s, u, r)
			}
		}
		if a, r := EncodeALaw(s), g191Alaw(s); a != r {
			if bad++; bad < 5 {
				t.Errorf("alaw(%d) = %#02x, G.191 %#02x", s, a, r)
			}
		}
	}
	if bad > 0 {
		t.Fatalf("%d samples differ from G.191", bad)
	}
}
