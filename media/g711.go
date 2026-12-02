package media

// G.711 µ-law and A-law, 16-bit linear PCM <-> 8-bit codes (ITU-T G.711).

const (
	ulawBias = 0x84
)

// ulawDec and alawDec are the decoding tables, built once from the ITU formulas.
var ulawDec, alawDec [256]int16

func init() {
	for i := 0; i < 256; i++ {
		// µ-law: complement, then sign / 3-bit exponent / 4-bit mantissa
		u := ^uint8(i)
		t := (int(u&0x0f) << 3) + ulawBias
		t <<= (u & 0x70) >> 4
		if u&0x80 != 0 {
			ulawDec[i] = int16(ulawBias - t)
		} else {
			ulawDec[i] = int16(t - ulawBias)
		}
		// A-law: toggle even bits, then sign / exponent / mantissa
		a := uint8(i) ^ 0x55
		t = int(a&0x0f) << 4
		seg := (a & 0x70) >> 4
		switch seg {
		case 0:
			t += 8
		case 1:
			t += 0x108
		default:
			t += 0x108
			t <<= seg - 1
		}
		if a&0x80 != 0 {
			alawDec[i] = int16(t)
		} else {
			alawDec[i] = int16(-t)
		}
	}
}

var (
	ulawSegEnd = [8]int{0x3f, 0x7f, 0xff, 0x1ff, 0x3ff, 0x7ff, 0xfff, 0x1fff}
	alawSegEnd = [8]int{0x1f, 0x3f, 0x7f, 0xff, 0x1ff, 0x3ff, 0x7ff, 0xfff}
)

func segment(v int, ends *[8]int) int {
	for i, e := range ends {
		if v <= e {
			return i
		}
	}
	return 8
}

// EncodeULaw converts one sample to µ-law (COD-001). It is bit-identical to
// ulaw_compress of the ITU-T G.191 Software Tool Library for all 65536 inputs
// (TestG711MatchesG191Exhaustive): the sample is cut to 14 bits, a negative one
// takes the one's complement, magnitudes are biased by 0x21 and clipped at 8159.
// (The Sun g711.c negates instead and differs on 508 negative inputs by one step.)
func EncodeULaw(s int16) uint8 {
	pcm := int(s) >> 2
	mask := 0xff
	if pcm < 0 {
		// one's complement, as the ITU-T G.191 reference (ulaw_compress) does:
		// -pcm would put negative samples on a decision level one step off on
		// 508 of the 65536 inputs (found by test/g711ref, 2026-12-01)
		pcm, mask = -pcm-1, 0x7f
	}
	if pcm > 8159 {
		pcm = 8159
	}
	pcm += ulawBias >> 2
	seg := segment(pcm, &ulawSegEnd)
	if seg >= 8 {
		return uint8(0x7f ^ mask)
	}
	return uint8((seg<<4 | (pcm>>(seg+1))&0x0f) ^ mask)
}

// DecodeULaw converts one µ-law code to a sample (COD-003).
func DecodeULaw(c uint8) int16 { return ulawDec[c] }

// EncodeALaw converts one sample to A-law (COD-002), by the same reference routine.
func EncodeALaw(s int16) uint8 {
	pcm := int(s) >> 3
	mask := 0xd5
	if pcm < 0 {
		mask = 0x55
		pcm = -pcm - 1
	}
	seg := segment(pcm, &alawSegEnd)
	if seg >= 8 {
		return uint8(0x7f ^ mask)
	}
	a := seg << 4
	if seg < 2 {
		a |= (pcm >> 1) & 0x0f
	} else {
		a |= (pcm >> seg) & 0x0f
	}
	return uint8(a ^ mask)
}

// DecodeALaw converts one A-law code to a sample.
func DecodeALaw(c uint8) int16 { return alawDec[c] }

// FrameSamples is one 20 ms frame at 8 kHz (COD-006).
const FrameSamples = 160

// EncodeULawFrame writes len(pcm) codes into dst, which must be at least as long.
func EncodeULawFrame(dst []byte, pcm []int16) {
	for i, s := range pcm {
		dst[i] = EncodeULaw(s)
	}
}

// EncodeALawFrame is EncodeULawFrame for A-law.
func EncodeALawFrame(dst []byte, pcm []int16) {
	for i, s := range pcm {
		dst[i] = EncodeALaw(s)
	}
}

// DecodeULawFrame writes len(code) samples into dst.
func DecodeULawFrame(dst []int16, code []byte) {
	for i, c := range code {
		dst[i] = ulawDec[c]
	}
}

// DecodeALawFrame is DecodeULawFrame for A-law.
func DecodeALawFrame(dst []int16, code []byte) {
	for i, c := range code {
		dst[i] = alawDec[c]
	}
}
