package media

import (
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"time"
)

// WAVRecorder writes a bridge to a two-channel WAV file (PCM 16-bit,
// 8 kHz, ANC-013): channel 1 is direction 0 (a to b), channel 2 direction 1.
// Each direction is placed by its RTP timestamps from where its first packet
// arrived, so a gap (loss, silence suppression, hold) stays a gap of silence
// and the two channels stay in time. It is the tap callback of Relay.SetTap.
type WAVRecorder struct {
	mu      sync.Mutex
	f       *os.File
	start   time.Time
	max     int64 // samples per channel at most
	written int64 // samples per channel in the file
	pend    [2][]int16
	have    [2]bool
	ts0     [2]uint32
	off     [2]int64 // sample position of each direction's first packet
	err     error
}

// ErrRecordFull is returned by Close when the recording hit its length limit.
var ErrRecordFull = errors.New("media: recording reached its length limit")

// lagMax is how far one channel may run ahead before the other is padded with
// silence and written (1 s): a direction that stops sending does not hold the file.
const lagMax = 8000

// gapMax bounds a jump in RTP timestamps that is filled with silence (10 s).
const gapMax = 10 * 8000

// NewWAVRecorder creates path (mode 0600) for at most maxDur of audio (0: 4 h).
func NewWAVRecorder(path string, maxDur time.Duration) (*WAVRecorder, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- the media process builds the name
	if err != nil {
		return nil, err
	}
	if maxDur <= 0 {
		maxDur = 4 * time.Hour
	}
	r := &WAVRecorder{f: f, start: time.Now(), max: int64(maxDur / time.Second * 8000)}
	if _, err := f.Write(wavHeader(0)); err != nil {
		_ = f.Close()
		return nil, err
	}
	return r, nil
}

func wavHeader(samples int64) []byte {
	data := uint32(samples * 4) // 2 channels x 2 bytes
	var b []byte
	le32 := func(v uint32) { b = binary.LittleEndian.AppendUint32(b, v) }
	le16 := func(v uint16) { b = binary.LittleEndian.AppendUint16(b, v) }
	b = append(b, "RIFF"...)
	le32(36 + data)
	b = append(b, "WAVEfmt "...)
	le32(16)
	le16(1)        // PCM
	le16(2)        // channels
	le32(8000)     // rate
	le32(8000 * 4) // bytes per second
	le16(4)        // block align
	le16(16)       // bits
	b = append(b, "data"...)
	le32(data)
	return b
}

// Add places one tap frame.
func (r *WAVRecorder) Add(fr TapFrame) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil || fr.Dir < 0 || fr.Dir > 1 {
		return
	}
	d := fr.Dir
	if !r.have[d] {
		r.have[d], r.ts0[d] = true, fr.TS
		r.off[d] = int64(fr.At.Sub(r.start) / (time.Second / 8000))
		if r.off[d] < r.written {
			r.off[d] = r.written
		}
	}
	pos := r.off[d] + int64(int32(fr.TS-r.ts0[d]))
	rel := pos - r.written
	if rel < 0 || rel > int64(len(r.pend[d]))+gapMax {
		return // too late, or a jump we do not fill
	}
	if need := rel + int64(len(fr.PCM)); need > int64(len(r.pend[d])) {
		r.pend[d] = append(r.pend[d], make([]int16, need-int64(len(r.pend[d])))...)
	}
	copy(r.pend[d][rel:], fr.PCM)
	r.flush(false)
}

// flush writes what both channels have; with all, everything (padding).
func (r *WAVRecorder) flush(all bool) {
	n := min(len(r.pend[0]), len(r.pend[1]))
	if long := max(len(r.pend[0]), len(r.pend[1])); all || long-n > lagMax {
		if !all {
			long -= lagMax / 2
		}
		for d := range r.pend {
			if len(r.pend[d]) < long {
				r.pend[d] = append(r.pend[d], make([]int16, long-len(r.pend[d]))...)
			}
		}
		n = long
	}
	if n <= 0 {
		return
	}
	if r.written+int64(n) > r.max {
		n = int(r.max - r.written)
		r.err = ErrRecordFull
	}
	buf := make([]byte, 4*n)
	for i := 0; i < n; i++ {
		binary.LittleEndian.PutUint16(buf[4*i:], uint16(r.pend[0][i]))
		binary.LittleEndian.PutUint16(buf[4*i+2:], uint16(r.pend[1][i]))
	}
	if _, err := r.f.Write(buf); err != nil && r.err == nil {
		r.err = err
	}
	r.written += int64(n)
	for d := range r.pend {
		r.pend[d] = append(r.pend[d][:0], r.pend[d][n:]...)
	}
}

// Seconds is the length written so far.
func (r *WAVRecorder) Seconds() float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return float64(r.written) / 8000
}

// Close writes the rest, fixes the header and closes the file.
func (r *WAVRecorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return r.err
	}
	if r.err == nil {
		r.flush(true)
	}
	if _, err := r.f.WriteAt(wavHeader(r.written), 0); err != nil && r.err == nil {
		r.err = err
	}
	if err := r.f.Close(); err != nil && r.err == nil {
		r.err = err
	}
	r.f = nil
	return r.err
}
