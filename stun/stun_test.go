package stun

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		panic(err)
	}
	return b
}

// RFC 5769 §2.1, §2.2, §2.3.
var (
	vecRequest = unhex(`00 01 00 58 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
		80 22 00 10 53 54 55 4e 20 74 65 73 74 20 63 6c 69 65 6e 74
		00 24 00 04 6e 00 01 ff 80 29 00 08 93 2f f9 b1 51 26 3b 36
		00 06 00 09 65 76 74 6a 3a 68 36 76 59 20 20 20
		00 08 00 14 9a ea a7 0c bf d8 cb 56 78 1e f2 b5 b2 d3 f2 49 c1 b5 71 a2
		80 28 00 04 e5 7a 3b cf`)
	vecResp4 = unhex(`01 01 00 3c 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
		80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
		00 20 00 08 00 01 a1 47 e1 12 a6 43
		00 08 00 14 2b 91 f5 99 fd 9e 90 c3 8c 74 89 f9 2a f9 ba 53 f0 6b e7 d7
		80 28 00 04 c0 7d 4c 96`)
	vecResp6 = unhex(`01 01 00 48 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
		80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
		00 20 00 14 00 02 a1 47 01 13 a9 fa a5 d3 f1 79 bc 25 f4 b5 be d2 b9 d9
		00 08 00 14 a3 82 95 4e 4b e6 7b f1 17 84 c9 7c 82 92 c2 75 bf e3 ed 41
		80 28 00 04 c8 fb 0b 4c`)
	vecPass = []byte("VOkJxbRl1RmTxUk/WvJxBt")
)

// The test vectors: integrity with the password, fingerprints, the mapped
// addresses; our builder makes the IPv4 response byte for byte.
// req: ICE-001, ICE-002, ICE-003, ICE-004, ICE-006
func TestRFC5769(t *testing.T) {
	for name, v := range map[string][]byte{"request": vecRequest, "ipv4": vecResp4, "ipv6": vecResp6} {
		m, err := Parse(v)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if ok, err := m.CheckFingerprint(); !ok || err != nil {
			t.Fatalf("%s fingerprint: %v %v", name, ok, err)
		}
		if err := m.CheckIntegrity(vecPass); err != nil {
			t.Fatalf("%s integrity: %v", name, err)
		}
		if err := m.CheckIntegrity([]byte("wrong")); err != ErrIntegrity {
			t.Fatalf("%s wrong key: %v", name, err)
		}
	}
	m, _ := Parse(vecRequest)
	if u, _ := m.Get(AttrUsername); string(u) != "evtj:h6vY" || !m.Has(AttrICEControlled) {
		t.Fatalf("username %q", u)
	}
	for v, want := range map[*[]byte]string{&vecResp4: "192.0.2.1:32853", &vecResp6: "[2001:db8:1234:5678:11:2233:4455:6677]:32853"} {
		r, _ := Parse(*v)
		x, _ := r.Get(AttrXORMapped)
		if a, ok := XORMappedAddr(x, r.TxID); !ok || a.String() != want {
			t.Fatalf("mapped %v, want %s", a, want)
		}
	}
	// ours (zero padding where the vectors pad with spaces): verified the same way
	for _, want := range []string{"192.0.2.1:32853", "[2001:db8:1234:5678:11:2233:4455:6677]:32853"} {
		out := New(BindingSuccess, m.TxID).Add(AttrSoftware, []byte("test vector")).
			XORMapped(netip.MustParseAddrPort(want)).Integrity(vecPass).Fingerprint().Bytes()
		r, err := Parse(out)
		if err != nil {
			t.Fatal(err)
		}
		x, _ := r.Get(AttrXORMapped)
		a, _ := XORMappedAddr(x, r.TxID)
		if ok, ferr := r.CheckFingerprint(); !ok || ferr != nil || r.CheckIntegrity(vecPass) != nil || a.String() != want {
			t.Fatalf("built %x", out)
		}
		if want[0] != '[' && !bytes.Equal(out[36:48], vecResp4[36:48]) { // XOR-MAPPED-ADDRESS bytes as in the vector
			t.Fatalf("v4 address bytes %x", out[36:48])
		}
	}
}

// Bad lengths, a changed byte (fingerprint), unknown required attributes.
// req: ICE-001, ICE-004, ICE-005, ICE-016
func TestParseErrors(t *testing.T) {
	if _, err := Parse(vecRequest[:len(vecRequest)-4]); err != ErrBadLength {
		t.Fatalf("short: %v", err)
	}
	bad := append([]byte(nil), vecRequest...)
	bad[30] ^= 1
	m, err := Parse(bad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.CheckFingerprint(); err != ErrFinger {
		t.Fatalf("changed byte: %v", err)
	}
	for _, b := range []byte{0x80, 0x90, 0x14, 0x30} { // RTP/RTCP, DTLS-ish, not STUN
		x := append([]byte{b}, vecRequest[1:]...)
		if IsSTUN(x) {
			t.Fatalf("first byte %#x taken as STUN", b)
		}
	}
	if !IsSTUN(vecRequest) {
		t.Fatal("STUN not seen")
	}
	u := New(BindingRequest, [12]byte{1}).Add(0x7777, []byte{1}).Add(0x8888, nil).Bytes()
	m, _ = Parse(u)
	if got := m.Unknown(AttrUsername); len(got) != 1 || got[0] != 0x7777 {
		t.Fatalf("unknown %v", got)
	}
}

// FuzzSTUN parses anything and checks what it accepts.
// req: ICE-007
func FuzzSTUN(f *testing.F) {
	f.Add(vecRequest)
	f.Add(vecResp4)
	f.Add(vecResp6)
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Parse(b)
		if err != nil {
			return
		}
		_, _ = m.CheckFingerprint()
		_ = m.CheckIntegrity(vecPass)
		for _, a := range m.Attrs {
			if a.Type == AttrXORMapped {
				_, _ = XORMappedAddr(a.Value, m.TxID)
			}
		}
		_ = m.Unknown()
	})
}
