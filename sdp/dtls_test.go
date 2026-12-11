package sdp

import (
	"errors"
	"os"
	"strings"
	"testing"
)

const ourFP = "sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"

func chromeOffer(t *testing.T) *Session {
	t.Helper()
	b, err := os.ReadFile("testdata/chrome-offer.sdp") // Chrome 159 headless, an audio track, 2026-12-10
	if err != nil {
		t.Fatal(err)
	}
	s, err := Parse(b, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func dtlsCaps() Caps {
	c := caps()
	c.ICE = &ICECreds{Ufrag: "abcdefgh", Pwd: "0123456789abcdefghijklmn"}
	c.DTLS = &DTLSCaps{Fingerprint: ourFP}
	return c
}

func count(m *Media, name string) int {
	n := 0
	for _, a := range m.Attrs {
		if a.Name == name {
			n++
		}
	}
	return n
}

// req: DTL-001
// req: DTL-017
func TestAnswerChromeOffer(t *testing.T) {
	offer := chromeOffer(t)
	ans, err := Answer(offer, dtlsCaps(), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	m := &ans.Media[0]
	if m.Proto != "UDP/TLS/RTP/SAVPF" || m.Port == 0 {
		t.Fatalf("m= %s %d", m.Proto, m.Port)
	}
	if v, _ := m.attr("fingerprint"); v != ourFP {
		t.Fatalf("fingerprint %q", v)
	}
	if v, _ := m.attr("setup"); v != "active" { // the offer is actpass (DTL-003)
		t.Fatalf("setup %q", v)
	}
	if count(m, "rtcp-mux") != 1 || count(m, "crypto") != 0 {
		t.Fatal("rtcp-mux once, no a=crypto")
	}
	if v, _ := m.attr("mid"); v != "0" {
		t.Fatalf("mid %q", v)
	}
	group := ""
	for _, a := range ans.Attrs {
		if a.Name == "group" {
			group = a.Value
		}
	}
	if group != "BUNDLE 0" {
		t.Fatalf("group %q", group)
	}
	for _, name := range []string{"rtcp-fb", "extmap", "ssrc", "msid", "rtcp-rsize", "extmap-allow-mixed"} {
		if count(m, name) != 0 {
			t.Errorf("a=%s echoed", name)
		}
	}
	// codecs by our policy: PCMU and PCMA with telephone-event at 8000 Hz, no opus
	if strings.Join(m.Formats, " ") != "0 8 126" {
		t.Fatalf("formats %v", m.Formats)
	}
	if count(m, "ice-ufrag") != 1 {
		t.Fatal("no ICE in the answer")
	}
	d, ok := DTLSOf(ans, offer)
	if !ok || d.Setup != "active" || len(d.Fingerprints) != 1 || d.Fingerprints[0] != offer.Fingerprints(&offer.Media[0])[0] || !strings.HasPrefix(d.Fingerprints[0], "sha-256 ") {
		t.Fatalf("DTLSOf %+v %v", d, ok)
	}
	// the answer reads back
	if _, err := Parse(ans.Bytes(), Limits{StrictOrder: false}); err != nil {
		t.Fatal(err)
	}
}

// req: DTL-003
func TestAnswerSetupRoles(t *testing.T) {
	cases := []struct{ offer, want string }{
		{"a=setup:actpass", "active"}, {"a=setup:passive", "active"}, {"a=setup:active", "passive"}, {"", "passive"},
		{"a=setup:holdconn", ""}, {"a=setup:sideways", ""},
	}
	for _, c := range cases {
		body := "v=0\no=- 1 1 IN IP4 198.51.100.5\ns=-\nc=IN IP4 198.51.100.5\nt=0 0\na=fingerprint:sha-256 01:02\n" +
			"m=audio 9 UDP/TLS/RTP/SAVPF 0\na=rtpmap:0 PCMU/8000\na=rtcp-mux\n"
		if c.offer != "" {
			body += c.offer + "\n"
		}
		ans, err := Answer(parseNL(t, body), dtlsCaps(), 1, 1)
		if c.want == "" {
			var pe *ProtoError
			if !errors.As(err, &pe) || !strings.Contains(pe.Why, "a=setup") {
				t.Errorf("%q: %v", c.offer, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", c.offer, err)
			continue
		}
		if v, _ := ans.Media[0].attr("setup"); v != c.want {
			t.Errorf("%q: setup %q, want %q", c.offer, v, c.want)
		}
		// a session-level fingerprint counts (RFC 8122 §5)
		if d, ok := DTLSOf(ans, parseNL(t, body)); !ok || d.Fingerprints[0] != "sha-256 01:02" {
			t.Errorf("%q: DTLSOf %+v", c.offer, d)
		}
	}
}

// req: DTL-001
// req: DTL-017
func TestAnswerDTLSRefused(t *testing.T) {
	offer := chromeOffer(t)
	cases := []struct {
		name string
		caps func() Caps
		edit func(*Session)
		why  string
	}{
		{"policy off", func() Caps { c := dtlsCaps(); c.DTLS = nil; return c }, nil, "dtls off"},
		{"no rtcp-mux", dtlsCaps, func(s *Session) { drop(&s.Media[0], "rtcp-mux") }, "no a=rtcp-mux"},
		{"no fingerprint", dtlsCaps, func(s *Session) { drop(&s.Media[0], "fingerprint") }, "no a=fingerprint"},
	}
	for _, c := range cases {
		o := offer.Clone()
		if c.edit != nil {
			c.edit(o)
		}
		_, err := Answer(o, c.caps(), 1, 1)
		var pe *ProtoError
		if !errors.Is(err, ErrNoCommonCodec) || !errors.As(err, &pe) || pe.Why != c.why || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// plain RTP/AVP and SDES are not DTLS
	if _, ok := DTLSOf(parseNL(t, remoteOffer), parseNL(t, remoteOffer)); ok {
		t.Fatal("RTP/AVP taken as DTLS")
	}
}

func drop(m *Media, name string) {
	out := m.Attrs[:0]
	for _, a := range m.Attrs {
		if a.Name != name {
			out = append(out, a)
		}
	}
	m.Attrs = out
}

// Our re-offer of an agreed DTLS-SRTP stream: same protocol, fingerprint,
// mid and BUNDLE group, setup actpass, no a=crypto (RFC 8842 §5.5); a plain
// stream is left alone.
// req: DTL-016, DTL-018
func TestKeepDTLS(t *testing.T) {
	ans, err := Answer(chromeOffer(t), dtlsCaps(), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	c := caps()
	c.SRTP, c.SRTPKey = SRTPRequired, make([]byte, SRTPKeyLen)
	c.Dir = SendOnly
	re := NewOffer(c, 1, 2)
	if !KeepDTLS(re, ans) {
		t.Fatal("not kept")
	}
	m := &re.Media[0]
	if m.Proto != "UDP/TLS/RTP/SAVPF" || !m.RTCPMux() {
		t.Fatalf("proto %q", m.Proto)
	}
	for name, want := range map[string]string{"fingerprint": ourFP, "setup": "actpass", "mid": "0"} {
		if v, _ := m.attr(name); v != want {
			t.Errorf("a=%s %q, want %q", name, v, want)
		}
	}
	if _, ok := m.attr("crypto"); ok {
		t.Error("a=crypto left")
	}
	if !strings.Contains(string(re.Bytes()), "a=group:BUNDLE 0") {
		t.Errorf("no BUNDLE:\n%s", re.Bytes())
	}
	plain := NewOffer(caps(), 1, 1)
	if KeepDTLS(NewOffer(caps(), 1, 2), plain) {
		t.Error("plain stream changed")
	}
}

// After our actpass re-offer the answer's role decides ours; an actpass
// re-offer from the peer is then answered with that role, not flipped
// (RFC 8842 §5.3, RFC 4145 §4).
// req: DTL-003, DTL-016
func TestKeepRole(t *testing.T) {
	first, err := Answer(chromeOffer(t), dtlsCaps(), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	re := NewOffer(caps(), 1, 2)
	KeepDTLS(re, first)
	peer := strings.Replace(string(chromeOffer(t).Bytes()), "a=setup:actpass", "a=setup:active", 1) // the browser takes the client role
	pa, err := Parse([]byte(peer), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	d, ok := DTLSOf(re, pa)
	if !ok || d.Setup != "passive" {
		t.Fatalf("role after our re-offer %+v %v", d, ok)
	}
	// the browser re-offers actpass: we stay passive
	ans, err := Answer(chromeOffer(t), dtlsCaps().KeepRole(re, pa), 1, 3)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := ans.Media[0].attr("setup"); v != "passive" {
		t.Fatalf("setup %q, want passive", v)
	}
	if c := dtlsCaps().KeepRole(nil, nil); c.DTLS.Role != "" {
		t.Error("role without a pair")
	}
}

// a=tls-id: answered with our value when the offer has one, the same value
// in a later answer and in our re-offer, none when the offer has none (RFC
// 8842 §5.3, §5.5).
// req: DTL-016, DTL-017
func TestTLSID(t *testing.T) {
	c := dtlsCaps()
	c.DTLS = NewDTLSCaps(ourFP)
	if n := len(c.DTLS.TLSID); n < 20 || n > 255 {
		t.Fatalf("tls-id length %d", n)
	}
	plain, err := Answer(chromeOffer(t), c, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := plain.Media[0].attr("tls-id"); ok {
		t.Fatal("tls-id without one in the offer")
	}
	withID, err := Parse([]byte(strings.Replace(string(chromeOffer(t).Bytes()), "a=setup:actpass\r\n", "a=setup:actpass\r\na=tls-id:abcdefghijklmnopqrstuv\r\n", 1)), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	a1, _ := Answer(withID, c, 1, 1)
	a2, _ := Answer(withID, c.KeepRole(a1, withID), 1, 2)
	v1, _ := a1.Media[0].attr("tls-id")
	v2, _ := a2.Media[0].attr("tls-id")
	if v1 != c.DTLS.TLSID || v2 != v1 {
		t.Fatalf("tls-id %q then %q, want %q", v1, v2, c.DTLS.TLSID)
	}
	re := NewOffer(caps(), 1, 3)
	KeepDTLS(re, a1)
	if v, _ := re.Media[0].attr("tls-id"); v != v1 {
		t.Fatalf("re-offer tls-id %q", v)
	}
}
