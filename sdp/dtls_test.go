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
