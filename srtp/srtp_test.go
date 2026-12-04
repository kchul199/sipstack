package srtp

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 3711 appendix B.3: key derivation with key_derivation_rate 0.
// req: SRT-001
func TestKeyDerivationVector(t *testing.T) {
	mk := unhex(t, "E1F97A0D3E018BE0D64FA32C06DE4139")
	ms := unhex(t, "0EC675AD498AFEEBB6960B3AABE6")
	b, err := aes.NewCipher(mk)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		label byte
		n     int
		want  string
	}{
		{0, 16, "C61E7A93744F39EE10734AFE3FF7A087"},
		{2, 14, "30CBBC08863D8C85D49DB34A9AE1"},
		{1, 20, "CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4"},
	}
	for _, c := range cases {
		if got := prf(b, ms, c.label, c.n); !bytes.Equal(got, unhex(t, c.want)) {
			t.Errorf("label %d: %X, want %s", c.label, got, c.want)
		}
	}
}

// RFC 3711 appendix B.2: AES-CM key stream for SSRC 0, index 0.
// req: SRT-002
func TestAESCMVector(t *testing.T) {
	b, err := aes.NewCipher(unhex(t, "2B7E151628AED2A6ABF7158809CF4F3C"))
	if err != nil {
		t.Fatal(err)
	}
	c := &Context{}
	k := keys{block: b}
	copy(k.salt[:], unhex(t, "F0F1F2F3F4F5F6F7F8F9FAFBFCFD"))
	buf := make([]byte, 3*16)
	c.xorStream(&k, 0, 0, buf)
	want := unhex(t, "E03EAD0935C95E80E166B16DD92B4EB4"+"D23513162B02D0F72A43A2FE4A5F97AB"+"41E95B3BB0A2E8DD477901E4FCA894C0")
	if !bytes.Equal(buf, want) {
		t.Fatalf("key stream\n%X\nwant\n%X", buf, want)
	}
}

func master() []byte {
	m := make([]byte, MasterLen)
	for i := range m {
		m[i] = byte(i*7 + 3)
	}
	return m
}

func rtp(seq uint16, ssrc uint32, payload string) []byte {
	p := make([]byte, 12, 12+len(payload))
	p[0], p[1] = 0x80, 0
	binary.BigEndian.PutUint16(p[2:], seq)
	binary.BigEndian.PutUint32(p[4:], uint32(seq)*160)
	binary.BigEndian.PutUint32(p[8:], ssrc)
	return append(p, payload...)
}

func pair(t *testing.T, s Suite) (*Context, *Context) {
	t.Helper()
	tx, err := New(s, master())
	if err != nil {
		t.Fatal(err)
	}
	rx, err := New(s, master())
	if err != nil {
		t.Fatal(err)
	}
	return tx, rx
}

// Both suites round-trip; the payload is encrypted, the header is not, and
// the tag has the suite's length.
// req: SRT-003
func TestRoundTrip(t *testing.T) {
	for _, s := range []Suite{AESCM128HMACSHA180, AESCM128HMACSHA132} {
		tx, rx := pair(t, s)
		p := rtp(1, 0xdecafbad, "hello, secure world")
		sp, err := tx.ProtectRTP(nil, p)
		if err != nil {
			t.Fatal(err)
		}
		if len(sp) != len(p)+s.TagLen() || !bytes.Equal(sp[:12], p[:12]) || bytes.Contains(sp, []byte("hello")) {
			t.Fatalf("%v: protected %X", s, sp)
		}
		got, err := rx.UnprotectRTP(nil, sp)
		if err != nil || !bytes.Equal(got, p) {
			t.Fatalf("%v: %X %v", s, got, err)
		}
	}
}

// A header with CSRCs and an extension stays in clear and still round-trips.
// req: SRT-003
func TestHeaderExtension(t *testing.T) {
	tx, rx := pair(t, AESCM128HMACSHA180)
	p := []byte{0x91, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0, 9, // V=2 X=1 CC=1
		0, 0, 0, 7, // CSRC
		0xbe, 0xde, 0, 1, 1, 2, 3, 4, // extension, one word
		'a', 'b', 'c'}
	sp, err := tx.ProtectRTP(nil, p)
	if err != nil || !bytes.Equal(sp[:24], p[:24]) {
		t.Fatalf("%X %v", sp, err)
	}
	got, err := rx.UnprotectRTP(nil, sp)
	if err != nil || !bytes.Equal(got, p) {
		t.Fatalf("%X %v", got, err)
	}
}

// Sequence numbers wrap: the sender and receiver both move the rollover
// counter, and a late packet from before the wrap is still accepted.
// req: SRT-004
func TestRolloverCounter(t *testing.T) {
	tx, rx := pair(t, AESCM128HMACSHA180)
	var late []byte
	for i, seq := range []uint16{65533, 65534, 65535, 0, 1, 2} {
		sp, err := tx.ProtectRTP(nil, rtp(seq, 1, "x"))
		if err != nil {
			t.Fatal(err)
		}
		if i == 2 { // 65535 arrives after 0 and 1
			late = sp
			continue
		}
		if _, err := rx.UnprotectRTP(nil, sp); err != nil {
			t.Fatalf("seq %d: %v", seq, err)
		}
	}
	if _, err := rx.UnprotectRTP(nil, late); err != nil {
		t.Fatalf("late 65535 after the wrap: %v", err)
	}
	if s := rx.streams[1]; s.roc != 1 || s.sl != 2 {
		t.Fatalf("roc %d sl %d", s.roc, s.sl)
	}
}

// A packet seen before, or older than the window, is refused.
// req: SRT-005
func TestReplay(t *testing.T) {
	tx, rx := pair(t, AESCM128HMACSHA180)
	var first, old []byte
	for seq := uint16(1); seq <= 200; seq++ {
		sp, _ := tx.ProtectRTP(nil, rtp(seq, 1, "x"))
		if seq == 1 {
			old = sp
		}
		if seq == 199 {
			first = sp
			continue
		}
		if _, err := rx.UnprotectRTP(nil, sp); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rx.UnprotectRTP(nil, first); err != nil {
		t.Fatalf("out of order inside the window: %v", err)
	}
	if _, err := rx.UnprotectRTP(nil, first); !errors.Is(err, ErrReplay) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := rx.UnprotectRTP(nil, old); !errors.Is(err, ErrReplay) {
		t.Fatalf("older than the window: %v", err)
	}
}

// A tampered packet is refused and changes nothing: the next good packet
// still passes, and the tampered sequence number is not marked as seen.
// req: SRT-006
func TestTamperedLeavesStateAlone(t *testing.T) {
	tx, rx := pair(t, AESCM128HMACSHA132)
	sp1, _ := tx.ProtectRTP(nil, rtp(10, 1, "abc"))
	if _, err := rx.UnprotectRTP(nil, sp1); err != nil {
		t.Fatal(err)
	}
	sp2, _ := tx.ProtectRTP(nil, rtp(40000, 1, "abc")) // would move the ROC guess if accepted
	bad := append([]byte(nil), sp2...)
	bad[13] ^= 1
	if _, err := rx.UnprotectRTP(nil, bad); !errors.Is(err, ErrAuth) {
		t.Fatalf("tampered: %v", err)
	}
	if s := rx.streams[1]; s.sl != 10 || s.top != 10 {
		t.Fatalf("state moved: %+v", s)
	}
	if _, err := rx.UnprotectRTP(nil, sp2); err != nil {
		t.Fatalf("the genuine packet after the tampered one: %v", err)
	}
}

// SRTCP: the first 8 bytes stay clear, E flag and index follow, the tag is
// 80 bits for both suites; tampering and replay are refused.
// req: SRT-007
func TestRTCP(t *testing.T) {
	for _, s := range []Suite{AESCM128HMACSHA180, AESCM128HMACSHA132} {
		tx, rx := pair(t, s)
		p := []byte{0x80, 200, 0, 6, 0, 0, 0, 5, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24}
		sp, err := tx.ProtectRTCP(nil, p)
		if err != nil {
			t.Fatal(err)
		}
		if len(sp) != len(p)+4+10 || !bytes.Equal(sp[:8], p[:8]) || bytes.Equal(sp[8:len(p)], p[8:]) || sp[len(p)]&0x80 == 0 {
			t.Fatalf("%v: %X", s, sp)
		}
		got, err := rx.UnprotectRTCP(nil, sp)
		if err != nil || !bytes.Equal(got, p) {
			t.Fatalf("%v: %X %v", s, got, err)
		}
		if _, err := rx.UnprotectRTCP(nil, sp); !errors.Is(err, ErrReplay) {
			t.Fatalf("replay: %v", err)
		}
		sp2, _ := tx.ProtectRTCP(nil, p)
		sp2[9] ^= 1
		if _, err := rx.UnprotectRTCP(nil, sp2); !errors.Is(err, ErrAuth) {
			t.Fatalf("tampered: %v", err)
		}
	}
}

// The key's limit warns once at 90 % and then stops protecting.
// req: SRT-008
func TestKeyLimit(t *testing.T) {
	tx, _ := pair(t, AESCM128HMACSHA180)
	tx.LimitRTP = 10
	warned := 0
	tx.OnWarn = func() { warned++ }
	var err error
	for seq := uint16(0); seq < 11; seq++ {
		_, err = tx.ProtectRTP(nil, rtp(seq, 1, "x"))
		if seq == 8 && warned != 1 {
			t.Fatalf("warned %d at the 9th packet", warned)
		}
	}
	if !errors.Is(err, ErrKeyLimit) || warned != 1 {
		t.Fatalf("%v warned %d", err, warned)
	}
}

// Protect and unprotect cost no allocation (SRT-009).
// req: SRT-009
func TestNoAllocation(t *testing.T) {
	tx, rx := pair(t, AESCM128HMACSHA180)
	p := rtp(1, 1, string(make([]byte, 160)))
	out := make([]byte, 0, 256)
	in := make([]byte, 0, 256)
	seq := uint16(1)
	n := testing.AllocsPerRun(200, func() {
		seq++
		binary.BigEndian.PutUint16(p[2:], seq)
		sp, err := tx.ProtectRTP(out[:0], p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rx.UnprotectRTP(in[:0], sp); err != nil {
			t.Fatal(err)
		}
	})
	if n != 0 {
		t.Fatalf("%v allocations per packet", n)
	}
}

func TestBadInput(t *testing.T) {
	if _, err := New(AESCM128HMACSHA180, make([]byte, 29)); err == nil {
		t.Fatal("short master accepted")
	}
	if _, err := New(0, master()); err == nil {
		t.Fatal("unknown suite accepted")
	}
	tx, rx := pair(t, AESCM128HMACSHA180)
	if _, err := tx.ProtectRTP(nil, []byte{0x80, 0, 0}); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	if _, err := rx.UnprotectRTP(nil, rtp(1, 1, "")); !errors.Is(err, ErrShort) {
		t.Fatal("packet shorter than header and tag accepted")
	}
	for i := uint32(0); i < MaxStreams; i++ {
		if _, err := tx.ProtectRTP(nil, rtp(1, i, "x")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.ProtectRTP(nil, rtp(1, 99, "x")); !errors.Is(err, ErrTooManySSRC) {
		t.Fatal(err)
	}
	if s, ok := ParseSuite("aes_cm_128_hmac_sha1_32"); !ok || s.String() != "AES_CM_128_HMAC_SHA1_32" {
		t.Fatal(s)
	}
}

// Cost of one 20 ms G.711 packet protected and unprotected (sizing.md M5).
// req: SRT-023
func BenchmarkProtectUnprotect(b *testing.B) {
	tx, _ := New(AESCM128HMACSHA180, master())
	rx, _ := New(AESCM128HMACSHA180, master())
	p := rtp(1, 1, string(make([]byte, 160)))
	out := make([]byte, 0, 256)
	in := make([]byte, 0, 256)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		binary.BigEndian.PutUint16(p[2:], uint16(i))
		sp, _ := tx.ProtectRTP(out[:0], p)
		if _, err := rx.UnprotectRTP(in[:0], sp); err != nil {
			b.Fatal(err)
		}
	}
}

// Forged packets of many SSRCs do not take the receive table: only an
// authenticated packet makes an SSRC known (SRT-006).
// req: SRT-006
func TestForgedSSRCsDoNotFillTable(t *testing.T) {
	tx, rx := pair(t, AESCM128HMACSHA180)
	for i := uint32(0); i < 2*MaxStreams; i++ {
		tx, _ := New(AESCM128HMACSHA180, master()) // a sender per SSRC: its own table has a limit too
		forged, _ := tx.ProtectRTP(nil, rtp(1, 1000+i, "x"))
		forged[len(forged)-1] ^= 1
		if _, err := rx.UnprotectRTP(nil, forged); !errors.Is(err, ErrAuth) {
			t.Fatalf("forged %d: %v", i, err)
		}
		rtcp := []byte{0x80, 200, 0, 1, 0, 0, 0x10, byte(i)}
		f2, _ := tx.ProtectRTCP(nil, rtcp)
		f2[len(f2)-1] ^= 1
		_, _ = rx.UnprotectRTCP(nil, f2)
	}
	good, _ := tx.ProtectRTP(nil, rtp(1, 7, "voice"))
	if _, err := rx.UnprotectRTP(nil, good); err != nil {
		t.Fatalf("real SSRC refused after forgeries: %v", err)
	}
}
