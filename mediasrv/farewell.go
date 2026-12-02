package mediasrv

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"sync/atomic"
)

// MaxFarewell bounds the farewell prompt: it delays the end of every call
// still up when the drain time is over.
const MaxFarewell = 15 * 8000

// DefaultFarewell is the built-in farewell: a soft two-tone chime (1 s). A
// spoken prompt replaces it with vbgw-media -farewell (LoadWAV).
func DefaultFarewell() []int16 {
	var out []int16
	tone := func(hz float64, ms int) {
		n := ms * 8
		for i := 0; i < n; i++ {
			env := 1.0
			if a := 160; i < a { // fade in and out: no clicks
				env = float64(i) / float64(a)
			} else if i > n-800 {
				env = float64(n-i) / 800
			}
			out = append(out, int16(6000*env*math.Sin(2*math.Pi*hz*float64(i)/8000)))
		}
	}
	tone(880, 350)
	tone(660, 550)
	return append(out, make([]int16, 1600)...) // 200 ms of silence before the BYE
}

// LoadWAV reads a farewell prompt: RIFF WAVE, PCM 16-bit, mono, 8000 Hz,
// at most 15 s. Make one on a Mac with
//
//	say -v Yuna -o f.aiff "…" && afconvert -f WAVE -d LEI16@8000 -c 1 f.aiff farewell.wav
func LoadWAV(path string) ([]int16, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the operator names the prompt file (-farewell)
	if err != nil {
		return nil, err
	}
	if len(b) < 12 || string(b[0:4]) != "RIFF" || string(b[8:12]) != "WAVE" {
		return nil, errors.New("farewell: not a RIFF WAVE file")
	}
	var fmtOK bool
	for off := 12; off+8 <= len(b); {
		id, size := string(b[off:off+4]), int(binary.LittleEndian.Uint32(b[off+4:off+8]))
		body := b[off+8:]
		if size > len(body) {
			size = len(body)
		}
		switch id {
		case "fmt ":
			if size < 16 {
				return nil, errors.New("farewell: short fmt chunk")
			}
			format, ch := binary.LittleEndian.Uint16(body[0:2]), binary.LittleEndian.Uint16(body[2:4])
			rate, bits := binary.LittleEndian.Uint32(body[4:8]), binary.LittleEndian.Uint16(body[14:16])
			if (format != 1 && format != 0xFFFE) || ch != 1 || rate != 8000 || bits != 16 {
				return nil, fmt.Errorf("farewell: want PCM 16-bit mono 8000 Hz, got format %d, %d channels, %d Hz, %d bits", format, ch, rate, bits)
			}
			fmtOK = true
		case "data":
			if !fmtOK {
				return nil, errors.New("farewell: data before fmt")
			}
			n := size / 2
			if n > MaxFarewell {
				return nil, fmt.Errorf("farewell: %.1f s, at most %d s", float64(n)/8000, MaxFarewell/8000)
			}
			out := make([]int16, n)
			for i := range out {
				out[i] = int16(binary.LittleEndian.Uint16(body[2*i:]))
			}
			return append(out, make([]int16, 1600)...), nil
		}
		off += 8 + size + size%2
	}
	return nil, errors.New("farewell: no data chunk")
}

// player plays the farewell; only the session's tick goroutine moves pos.
// pos is atomic because release reads it for the stats while the tick may
// still run (function review F7).
type player struct {
	pcm []int16
	pos atomic.Int64
}

func (p *player) pull(dst []int16) bool {
	pos := int(p.pos.Load())
	if pos >= len(p.pcm) {
		for i := range dst {
			dst[i] = 0
		}
		return true // silence until the BYE
	}
	n := copy(dst, p.pcm[pos:])
	for i := n; i < len(dst); i++ {
		dst[i] = 0
	}
	p.pos.Store(int64(pos + len(dst)))
	return true
}

// played is how many samples went out.
func (p *player) played() int { return min(int(p.pos.Load()), len(p.pcm)) }
