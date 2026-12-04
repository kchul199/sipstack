package media

// G.722 at 64 kbit/s (mode 1): a QMF splits 16 kHz audio into two bands,
// coded with 6-bit and 2-bit ADPCM (COD-007). One byte carries one pair of
// 16 kHz samples, so 20 ms is 160 bytes, like G.711; the RTP clock is 8000
// (RFC 3551 §4.5.2). This follows the ITU-T G.722 block structure, with
// 16-bit linear samples in and out.

// PTG722 is the static payload type of G.722.
const PTG722 = 9

// WideSamples is one 20 ms frame at 16 kHz.
const WideSamples = 2 * FrameSamples

var (
	g722QMF = [12]int32{3, -11, 12, 32, -210, 951, 3876, -805, 362, -156, 53, -11}
	g722Q6  = [32]int32{0, 35, 72, 110, 150, 190, 233, 276, 323, 370, 422, 473, 530, 587, 650, 714,
		786, 858, 940, 1023, 1121, 1219, 1339, 1458, 1612, 1765, 1980, 2195, 2557, 2919, 0, 0}
	g722ILN = [32]int32{0, 63, 62, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19,
		18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 0}
	g722ILP = [32]int32{0, 61, 60, 59, 58, 57, 56, 55, 54, 53, 52, 51, 50, 49, 48, 47,
		46, 45, 44, 43, 42, 41, 40, 39, 38, 37, 36, 35, 34, 33, 32, 0}
	g722WL   = [8]int32{-60, -30, 58, 172, 334, 538, 1198, 3042}
	g722RL42 = [16]int32{0, 7, 6, 5, 4, 3, 2, 1, 7, 6, 5, 4, 3, 2, 1, 0}
	g722ILB  = [32]int32{2048, 2093, 2139, 2186, 2233, 2282, 2332, 2383, 2435, 2489, 2543, 2599, 2656, 2714, 2774, 2834,
		2896, 2960, 3025, 3091, 3158, 3228, 3298, 3371, 3444, 3520, 3597, 3676, 3756, 3838, 3922, 4008}
	g722QM4 = [16]int32{0, -20456, -12896, -8968, -6288, -4240, -2584, -1200, 20456, 12896, 8968, 6288, 4240, 2584, 1200, 0}
	g722QM6 = [64]int32{-136, -136, -136, -136, -24808, -21904, -19008, -16704, -14984, -13512, -12280, -11192, -10232, -9360, -8576, -7856,
		-7192, -6576, -6000, -5456, -4944, -4464, -4008, -3576, -3168, -2776, -2400, -2032, -1688, -1360, -1040, -728,
		24808, 21904, 19008, 16704, 14984, 13512, 12280, 11192, 10232, 9360, 8576, 7856, 7192, 6576, 6000, 5456,
		4944, 4464, 4008, 3576, 3168, 2776, 2400, 2032, 1688, 1360, 1040, 728, 432, 136, -432, -136}
	g722QM2 = [4]int32{-7408, -1616, 7408, 1616}
	g722IHN = [3]int32{0, 1, 0}
	g722IHP = [3]int32{0, 3, 2}
	g722WH  = [3]int32{0, -214, 798}
	g722RH2 = [4]int32{2, 1, 2, 1}
)

func sat16(v int32) int32 {
	if v > 32767 {
		return 32767
	}
	if v < -32768 {
		return -32768
	}
	return v
}

// g722Band is the ADPCM state of one band.
type g722Band struct {
	s, sp, sz int32
	r, a, ap  [3]int32
	p         [3]int32
	d, b, bp  [7]int32
	nb, det   int32
}

// update is block 4 of G.722: the pole and zero predictors after one sample.
func (b *g722Band) update(d int32) {
	b.d[0] = d
	b.r[0] = sat16(b.s + d)
	b.p[0] = sat16(b.sz + d)
	var sg [7]int32
	for i := 0; i < 3; i++ {
		sg[i] = b.p[i] >> 15
	}
	// UPPOL2
	wd1 := sat16(b.a[1] << 2)
	wd2 := wd1
	if sg[0] == sg[1] {
		wd2 = -wd1
	}
	if wd2 > 32767 {
		wd2 = 32767
	}
	wd3 := int32(-128)
	if sg[0] == sg[2] {
		wd3 = 128
	}
	wd3 += wd2 >> 7
	wd3 += (b.a[2] * 32512) >> 15
	b.ap[2] = min(max(wd3, -12288), 12288)
	// UPPOL1
	wd1 = -192
	if sg[0] == sg[1] {
		wd1 = 192
	}
	b.ap[1] = sat16(wd1 + (b.a[1]*32640)>>15)
	lim := sat16(15360 - b.ap[2])
	b.ap[1] = min(max(b.ap[1], -lim), lim)
	// UPZERO
	wd1 = 0
	if d != 0 {
		wd1 = 128
	}
	sg[0] = d >> 15
	for i := 1; i < 7; i++ {
		sg[i] = b.d[i] >> 15
		w := -wd1
		if sg[i] == sg[0] {
			w = wd1
		}
		b.bp[i] = sat16(w + (b.b[i]*32640)>>15)
	}
	// DELAYA
	for i := 6; i > 0; i-- {
		b.d[i], b.b[i] = b.d[i-1], b.bp[i]
	}
	for i := 2; i > 0; i-- {
		b.r[i], b.p[i], b.a[i] = b.r[i-1], b.p[i-1], b.ap[i]
	}
	// FILTEP, FILTEZ, PREDIC
	w1 := (b.a[1] * sat16(b.r[1]+b.r[1])) >> 15
	w2 := (b.a[2] * sat16(b.r[2]+b.r[2])) >> 15
	b.sp = sat16(w1 + w2)
	var sz int32
	for i := 6; i > 0; i-- {
		sz += (b.b[i] * sat16(b.d[i]+b.d[i])) >> 15
	}
	b.sz = sat16(sz)
	b.s = sat16(b.sp + b.sz)
}

// scale is the step size of a band from its log scale factor (SCALEL, SCALEH).
func scale(nb, shift int32) int32 {
	wd1 := (nb >> 6) & 31
	wd2 := shift - (nb >> 11)
	if wd2 < 0 {
		return (g722ILB[wd1] << -wd2) << 2
	}
	return (g722ILB[wd1] >> wd2) << 2
}

// lowStep adapts the low band to the 4-bit code ril and updates its predictor.
func (b *g722Band) lowStep(ril int32) int32 {
	dl := (b.det * g722QM4[ril]) >> 15
	b.nb = min(max((b.nb*127)>>7+g722WL[g722RL42[ril]], 0), 18432)
	b.det = scale(b.nb, 8)
	b.update(dl)
	return dl
}

// highStep adapts the high band to its 2-bit code and updates its predictor.
func (b *g722Band) highStep(ih int32) int32 {
	dh := (b.det * g722QM2[ih]) >> 15
	b.nb = min(max((b.nb*127)>>7+g722WH[g722RH2[ih]], 0), 22528)
	b.det = scale(b.nb, 10)
	b.update(dh)
	return dh
}

// G722Encoder codes 16 kHz audio; it keeps state from frame to frame.
type G722Encoder struct {
	x    [24]int32
	band [2]g722Band
}

// G722Decoder decodes G.722 to 16 kHz audio; it keeps state too.
type G722Decoder struct {
	x    [24]int32
	band [2]g722Band
}

// NewG722Encoder starts an encoder.
func NewG722Encoder() *G722Encoder {
	e := &G722Encoder{}
	e.band[0].det, e.band[1].det = 32, 8
	return e
}

// NewG722Decoder starts a decoder.
func NewG722Decoder() *G722Decoder {
	d := &G722Decoder{}
	d.band[0].det, d.band[1].det = 32, 8
	return d
}

// Encode codes pcm (an even number of 16 kHz samples) into dst, one byte per
// sample pair; it returns the bytes written.
func (e *G722Encoder) Encode(dst []byte, pcm []int16) int {
	n := 0
	for j := 0; j+1 < len(pcm) && n < len(dst); j += 2 {
		copy(e.x[:22], e.x[2:])
		e.x[22], e.x[23] = int32(pcm[j]), int32(pcm[j+1])
		var odd, even int32
		for i := 0; i < 12; i++ {
			odd += e.x[2*i] * g722QMF[i]
			even += e.x[2*i+1] * g722QMF[11-i]
		}
		xl, xh := (even+odd)>>14, (even-odd)>>14
		// low band: QUANTL
		lo := &e.band[0]
		el := sat16(xl - lo.s)
		wd := el
		if el < 0 {
			wd = -(el + 1)
		}
		i := 1
		for ; i < 30; i++ {
			if wd < (g722Q6[i]*lo.det)>>12 {
				break
			}
		}
		il := g722ILP[i]
		if el < 0 {
			il = g722ILN[i]
		}
		lo.lowStep(il >> 2)
		// high band: QUANTH
		hi := &e.band[1]
		eh := sat16(xh - hi.s)
		wd = eh
		if eh < 0 {
			wd = -(eh + 1)
		}
		mih := 1
		if wd >= (564*hi.det)>>12 {
			mih = 2
		}
		ih := g722IHP[mih]
		if eh < 0 {
			ih = g722IHN[mih]
		}
		hi.highStep(ih)
		dst[n] = byte(ih<<6 | il)
		n++
	}
	return n
}

// Decode turns G.722 bytes into dst, two 16 kHz samples per byte; it returns
// the samples written.
func (d *G722Decoder) Decode(dst []int16, src []byte) int {
	n := 0
	for _, c := range src {
		if n+2 > len(dst) {
			break
		}
		il, ih := int32(c&0x3f), int32(c>>6)
		lo, hi := &d.band[0], &d.band[1]
		rl := min(max(lo.s+(lo.det*g722QM6[il])>>15, -16384), 16383)
		lo.lowStep(il >> 2)
		rh := min(max(hi.s+(hi.det*g722QM2[ih])>>15, -16384), 16383)
		hi.highStep(ih)
		copy(d.x[:22], d.x[2:])
		d.x[22], d.x[23] = rl+rh, rl-rh
		var o1, o2 int32
		for i := 0; i < 12; i++ {
			o2 += d.x[2*i] * g722QMF[i]
			o1 += d.x[2*i+1] * g722QMF[11-i]
		}
		dst[n], dst[n+1] = int16(sat16(o1>>11)), int16(sat16(o2>>11))
		n += 2
	}
	return n
}
