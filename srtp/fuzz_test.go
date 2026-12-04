package srtp

import "testing"

// Arbitrary bytes into Unprotect never panic, and nothing forged passes the
// tag check.
// req: SRT-024
func FuzzSRTPUnprotect(f *testing.F) {
	tx, _ := New(AESCM128HMACSHA180, master())
	good, _ := tx.ProtectRTP(nil, rtp(7, 3, "seed payload"))
	goodC, _ := tx.ProtectRTCP(nil, []byte{0x80, 201, 0, 1, 0, 0, 0, 3})
	f.Add(good)
	f.Add(goodC)
	f.Add([]byte{0x90, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0xbe, 0xde, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, p []byte) {
		for _, s := range []Suite{AESCM128HMACSHA180, AESCM128HMACSHA132} {
			rx, _ := New(s, master())
			out, err := rx.UnprotectRTP(nil, p)
			genuine := string(p) == string(good) || (s == AESCM128HMACSHA132 && string(p) == string(good[:len(good)-6]))
			if err == nil && !genuine {
				// a forged tag would have to collide: only the genuine packet (or
				// it with the tag cut to the _32 length, the same HMAC) passes
				t.Fatalf("accepted %X -> %X", p, out)
			}
			_, _ = rx.UnprotectRTCP(nil, p)
		}
	})
}
