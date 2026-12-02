package media

import (
	"encoding/binary"
	"testing"
)

// FuzzJitter feeds arbitrary header sequences and pops in between. It must not
// panic, and the buffer must stay inside its configured size.
func FuzzJitter(f *testing.F) {
	f.Add([]byte{0, 1, 0, 0, 0, 0, 1, 5, 0, 2, 0, 0, 0, 160, 1, 5})
	f.Fuzz(func(t *testing.T, b []byte) {
		j := NewJitter(JitterConfig{})
		pcm := make([]int16, 160)
		for len(b) >= 8 {
			h := Header{
				Seq:       binary.BigEndian.Uint16(b[0:2]),
				Timestamp: binary.BigEndian.Uint32(b[2:6]),
				SSRC:      uint32(b[6] & 3),
			}
			if b[7]&1 == 0 {
				j.Push(h, pcm[:int(b[7]>>1)%161])
			} else {
				j.Pop()
			}
			if st := j.Stats(); st.Depth > 1000 {
				t.Fatalf("depth %d", st.Depth)
			}
			b = b[8:]
		}
	})
}

// FuzzParseRTP: any bytes either parse or return an error, and the payload is
// inside the input.
func FuzzParseRTP(f *testing.F) {
	f.Add([]byte{0x80, 0, 0, 1, 0, 0, 0, 160, 0, 0, 0, 7, 1, 2, 3})
	f.Fuzz(func(t *testing.T, b []byte) {
		var p Packet
		if Parse(b, &p) == nil && len(p.Payload) > len(b) {
			t.Fatal("payload longer than input")
		}
	})
}
