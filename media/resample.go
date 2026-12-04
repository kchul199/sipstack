package media

import (
	"math"
	"sync"
)

// 2:1 rate conversion between 16 kHz and 8 kHz (COD-010): a 63-tap low-pass
// (Blackman-windowed sinc, cut at 3.7 kHz) against aliasing on the way down
// and images on the way up. Each Down2 or Up2 keeps its own history, so one
// instance serves one stream.

const rsTaps = 63

var rsCoef = sync.OnceValue(func() [rsTaps]int32 {
	var c [rsTaps]int32
	fc := 3700.0 / 16000
	m := float64(rsTaps - 1)
	var h [rsTaps]float64
	sum := 0.0
	for i := range h {
		x := float64(i) - m/2
		s := 2 * fc
		if x != 0 {
			s = math.Sin(2*math.Pi*fc*x) / (math.Pi * x)
		}
		w := 0.42 - 0.5*math.Cos(2*math.Pi*float64(i)/m) + 0.08*math.Cos(4*math.Pi*float64(i)/m)
		h[i] = s * w
		sum += h[i]
	}
	for i := range h {
		c[i] = int32(math.Round(h[i] / sum * 32768)) // unity gain at DC, Q15
	}
	return c
})

// Down2 halves the rate of a 16 kHz stream.
type Down2 struct {
	h [rsTaps]int32
}

// Process writes len(src)/2 samples to dst.
func (d *Down2) Process(dst, src []int16) {
	c := rsCoef()
	for i := 0; i+1 < len(src) && i/2 < len(dst); i += 2 {
		copy(d.h[:], d.h[2:])
		d.h[rsTaps-2], d.h[rsTaps-1] = int32(src[i]), int32(src[i+1])
		var acc int64
		for k := 0; k < rsTaps; k++ {
			acc += int64(c[k]) * int64(d.h[k])
		}
		dst[i/2] = int16(sat16(int32(acc >> 15)))
	}
}

// Up2 doubles the rate of an 8 kHz stream.
type Up2 struct {
	h [rsTaps/2 + 1]int32
}

// Process writes 2*len(src) samples to dst.
func (u *Up2) Process(dst, src []int16) {
	c := rsCoef()
	n := len(u.h)
	for i, v := range src {
		if 2*i+1 >= len(dst) {
			break
		}
		copy(u.h[:], u.h[1:])
		u.h[n-1] = int32(v)
		// zero stuffing: even taps meet the samples for one output, odd taps for the next
		var a, b int64
		for k := 0; k < n; k++ {
			x := int64(u.h[n-1-k])
			a += int64(c[2*k]) * x
			if 2*k+1 < rsTaps {
				b += int64(c[2*k+1]) * x
			}
		}
		dst[2*i], dst[2*i+1] = int16(sat16(int32(a>>14))), int16(sat16(int32(b>>14))) // x2: the zeros halved the power
	}
}
