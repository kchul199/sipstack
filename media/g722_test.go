package media

import (
	"math"
	"testing"
)

func sine(n int, hz, rate, amp float64) []int16 {
	f := make([]int16, n)
	for i := range f {
		f[i] = int16(amp * math.Sin(2*math.Pi*hz*float64(i)/rate))
	}
	return f
}

// snrAligned is the best SNR of out against in over delays up to maxLag,
// skipping the first skip samples while the coder settles.
func snrAligned(in, out []int16, maxLag, skip int) (float64, int) {
	best, lag := -1e9, 0
	for d := 0; d <= maxLag; d++ {
		var sig, noise float64
		for i := skip; i+d < len(out) && i < len(in); i++ {
			s, o := float64(in[i]), float64(out[i+d])
			sig += s * s
			noise += (s - o) * (s - o)
		}
		if v := 10 * math.Log10(sig/max(noise, 1e-9)); v > best {
			best, lag = v, d
		}
	}
	return best, lag
}

// A 1 kHz tone survives the round trip; silence stays silence (COD-007).
// req: COD-007
func TestG722RoundTrip(t *testing.T) {
	for _, c := range []struct{ hz, min float64 }{{400, 30}, {1000, 30}, {3000, 30}, {6000, 20}} { // the high band has 2 bits
		hz := c.hz
		in := sine(16000, hz, 16000, 8000)
		enc, dec := NewG722Encoder(), NewG722Decoder()
		out := make([]int16, 0, len(in))
		b := make([]byte, FrameSamples)
		w := make([]int16, WideSamples)
		for off := 0; off < len(in); off += WideSamples {
			if n := enc.Encode(b, in[off:off+WideSamples]); n != FrameSamples {
				t.Fatalf("%d bytes per 20 ms", n)
			}
			out = append(out, w[:dec.Decode(w, b)]...)
		}
		if snr, lag := snrAligned(in, out, 40, 1600); snr < c.min {
			t.Errorf("%v Hz: SNR %.1f dB at lag %d", hz, snr, lag)
		}
	}
	enc, dec := NewG722Encoder(), NewG722Decoder()
	b := make([]byte, FrameSamples)
	w := make([]int16, WideSamples)
	for k := 0; k < 50; k++ {
		enc.Encode(b, make([]int16, WideSamples))
		dec.Decode(w, b)
	}
	for _, v := range w {
		if v > 8 || v < -8 {
			t.Fatalf("silence came back as %d", v)
		}
	}
}

func rms(f []int16) float64 {
	var s float64
	for _, v := range f {
		s += float64(v) * float64(v)
	}
	return math.Sqrt(s / float64(len(f)))
}

// Down and up keep 1 kHz and drop what does not fit 8 kHz (COD-010).
// req: COD-010
func TestResample(t *testing.T) {
	var d Down2
	out := make([]int16, 4000)
	d.Process(out, sine(8000, 1000, 16000, 8000))
	if r := rms(out[200:]) / (8000 / math.Sqrt2); r < 0.95 || r > 1.05 {
		t.Errorf("1 kHz down: gain %.3f", r)
	}
	var d2 Down2
	d2.Process(out, sine(8000, 6000, 16000, 8000))
	if db := 20 * math.Log10(rms(out[200:])/(8000/math.Sqrt2)); db > -40 {
		t.Errorf("6 kHz down: %.1f dB, want below -40", db)
	}
	var u Up2
	up := make([]int16, 8000)
	u.Process(up, sine(4000, 1000, 8000, 8000))
	if r := rms(up[400:]) / (8000 / math.Sqrt2); r < 0.95 || r > 1.05 {
		t.Errorf("1 kHz up: gain %.3f", r)
	}
	ref := sine(8000, 1000, 16000, 8000)
	if snr, _ := snrAligned(ref, up, 80, 400); snr < 30 {
		t.Errorf("1 kHz up: SNR %.1f", snr)
	}
}

// Any bytes decode to bounded audio of the right length, and any audio codes
// to one byte per sample pair.
func FuzzG722(f *testing.F) {
	f.Add([]byte{0, 0xff, 0x3f, 0xc0, 0x80})
	f.Fuzz(func(t *testing.T, b []byte) {
		w := make([]int16, 2*len(b))
		if n := NewG722Decoder().Decode(w, b); n != len(w) {
			t.Fatalf("%d samples from %d bytes", n, len(b))
		}
		pcm := make([]int16, len(b)&^1)
		for i := range pcm {
			pcm[i] = int16(uint16(b[i]) << 8)
		}
		if n := NewG722Encoder().Encode(make([]byte, len(pcm)/2), pcm); n != len(pcm)/2 {
			t.Fatalf("%d bytes from %d samples", n, len(pcm))
		}
	})
}
