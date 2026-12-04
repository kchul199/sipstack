package sdp

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

var testKey = bytes.Repeat([]byte{7}, SRTPKeyLen)

// a=crypto values parse and print back; bad ones are refused.
// req: SRT-010
func TestParseCrypto(t *testing.T) {
	v := "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^20|1:4"
	c, err := ParseCrypto(v)
	if err != nil || c.Tag != 1 || c.Suite != "AES_CM_128_HMAC_SHA1_80" || len(c.Key) != 30 || c.Lifetime != "2^20" || c.MKI != "1:4" {
		t.Fatalf("%+v %v", c, err)
	}
	if c.String() != v {
		t.Fatalf("print %q", c.String())
	}
	for _, bad := range []string{
		"1 AES_CM_128_HMAC_SHA1_80",
		"x AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR",
		"1 AES_CM_128_HMAC_SHA1_80 uri:http://x",
		"1 AES_CM_128_HMAC_SHA1_80 inline:%%%",
		"1 AES_CM_128_HMAC_SHA1_80 inline:a|b|c|d",
	} {
		if _, err := ParseCrypto(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// A line with two keys (MKI) is refused; an MKI, a short lifetime or
// session parameters make a line unusable.
// req: SRT-017
func TestCryptoUsable(t *testing.T) {
	if _, err := ParseCrypto("1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^20|1:4;inline:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIz|2^20|2:4"); err == nil {
		t.Fatal("two keys accepted")
	}
	k := "inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR"
	cases := map[string]bool{
		"1 AES_CM_128_HMAC_SHA1_80 " + k:                       true,
		"1 aes_cm_128_hmac_sha1_32 " + k:                       true,
		"1 AES_CM_128_HMAC_SHA1_80 " + k + "|2^31":             true,
		"1 AES_CM_128_HMAC_SHA1_80 " + k + "|2^20":             false,
		"1 AES_CM_128_HMAC_SHA1_80 " + k + "|2^31|1:1":         false, // an MKI in every packet: not our transform
		"1 AES_CM_128_HMAC_SHA1_80 " + k + " UNENCRYPTED_SRTP": false,
		"1 F8_128_HMAC_SHA1_80 " + k:                           false,
		"1 AES_CM_128_HMAC_SHA1_80 inline:QUJD":                false,
	}
	for v, want := range cases {
		c, err := ParseCrypto(v)
		if err != nil {
			t.Fatal(v, err)
		}
		if c.usable() != want {
			t.Errorf("%q usable %v", v, !want)
		}
	}
}

func offerSAVP(cryptos ...string) *Session {
	s := &Session{Conn: &Conn{NetType: "IN", AddrType: "IP4", Addr: "10.0.0.1"}}
	m := Media{Type: "audio", Port: 4000, Proto: "RTP/SAVP", Formats: []string{"0"}}
	for _, c := range cryptos {
		m.Attrs = append(m.Attrs, Attr{Name: "crypto", Value: c, HasValue: true})
	}
	s.Media = []Media{m}
	return s
}

// With SRTP required we offer RTP/SAVP with one line per suite, our key in
// each.
// req: SRT-011
func TestOfferSAVP(t *testing.T) {
	o := NewOffer(Caps{Addr: "10.0.0.2", Port: 5000, SRTP: SRTPRequired, SRTPKey: testKey}, 1, 1)
	m := o.Media[0]
	cs := m.Cryptos()
	if m.Proto != "RTP/SAVP" || len(cs) != 2 || cs[0].Suite != "AES_CM_128_HMAC_SHA1_80" || cs[1].Tag != 2 || !bytes.Equal(cs[1].Key, testKey) {
		t.Fatalf("%+v %+v", m, cs)
	}
	if p := NewOffer(Caps{Addr: "10.0.0.2", Port: 5000, SRTP: SRTPOptional, SRTPKey: testKey}, 1, 1).Media[0].Proto; p != "RTP/AVP" {
		t.Fatalf("optional offers %s", p)
	}
}

// The answer takes the first usable line of the offer with the offer's tag
// and suite and our own key; the pair then gives both keys.
// req: SRT-012
func TestAnswerSAVP(t *testing.T) {
	theirs := "PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR"
	off := offerSAVP("1 F8_128_HMAC_SHA1_80 inline:"+theirs, "2 AES_CM_128_HMAC_SHA1_32 inline:"+theirs, "3 AES_CM_128_HMAC_SHA1_80 inline:"+theirs)
	ans, err := Answer(off, Caps{Addr: "10.0.0.2", Port: 5000, SRTP: SRTPOptional, SRTPKey: testKey}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	cs := ans.Media[0].Cryptos()
	if ans.Media[0].Proto != "RTP/SAVP" || len(cs) != 1 || cs[0].Tag != 2 || cs[0].Suite != "AES_CM_128_HMAC_SHA1_32" || !bytes.Equal(cs[0].Key, testKey) {
		t.Fatalf("%+v", ans.Media[0])
	}
	k, ok, err := SRTPOf(ans, off)
	if !ok || err != nil || k.Suite != "AES_CM_128_HMAC_SHA1_32" || !bytes.Equal(k.Tx, testKey) || bytes.Equal(k.Rx, testKey) || len(k.Rx) != 30 {
		t.Fatalf("%+v %v %v", k, ok, err)
	}
	// the offerer's side of the same pair
	o2 := NewOffer(Caps{Addr: "10.0.0.2", Port: 5000, SRTP: SRTPRequired, SRTPKey: testKey}, 1, 1)
	a2, err := Answer(o2, Caps{Addr: "10.0.0.3", Port: 6000, SRTP: SRTPRequired, SRTPKey: bytes.Repeat([]byte{9}, 30)}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	k2, ok, err := SRTPOf(o2, a2)
	if !ok || err != nil || k2.Suite != "AES_CM_128_HMAC_SHA1_80" || !bytes.Equal(k2.Tx, testKey) || k2.Rx[0] != 9 {
		t.Fatalf("%+v %v %v", k2, ok, err)
	}
}

// Required refuses plain RTP and an offer without a usable line; off refuses
// RTP/SAVP; both with ErrNoCrypto (488). Optional takes plain RTP.
// req: SRT-013, SRT-014
func TestSRTPPolicy(t *testing.T) {
	plain := &Session{Conn: &Conn{NetType: "IN", AddrType: "IP4", Addr: "10.0.0.1"},
		Media: []Media{{Type: "audio", Port: 4000, Proto: "RTP/AVP", Formats: []string{"0"}}}}
	c := Caps{Addr: "10.0.0.2", Port: 5000, SRTPKey: testKey}
	cases := []struct {
		p    SRTPPolicy
		off  *Session
		want error
	}{
		{SRTPRequired, plain, ErrNoCrypto},
		{SRTPRequired, offerSAVP("1 F8_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR"), ErrNoCrypto},
		{SRTPOff, offerSAVP("1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR"), ErrNoCrypto},
		{SRTPOptional, plain, nil},
		{SRTPOff, plain, nil},
	}
	for i, x := range cases {
		c.SRTP = x.p
		ans, err := Answer(x.off, c, 1, 1)
		if !errors.Is(err, x.want) {
			t.Errorf("%d %v: %v", i, x.p, err)
		}
		if err == nil && ans.Media[0].Proto != "RTP/AVP" {
			t.Errorf("%d: %s", i, ans.Media[0].Proto)
		}
	}
	// an answer that drops SRTP while ours was RTP/SAVP: no agreed key
	o := NewOffer(Caps{Addr: "10.0.0.2", Port: 5000, SRTP: SRTPRequired, SRTPKey: testKey}, 1, 1)
	if _, _, err := SRTPOf(o, plain); !errors.Is(err, ErrNoCrypto) {
		t.Fatal(err)
	}
	if _, ok, err := SRTPOf(plain, plain); ok || err != nil {
		t.Fatal(ok, err)
	}
	for _, s := range []string{"off", "optional", "required"} {
		if p, ok := ParseSRTPPolicy(s); !ok || p.String() != s {
			t.Fatal(s)
		}
	}
	if _, ok := ParseSRTPPolicy("maybe"); ok || !strings.Contains(ErrNoCrypto.Error(), "SRTP") {
		t.Fatal("bad policy accepted")
	}
}
