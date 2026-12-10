package sdp

import "strings"

// DTLS-SRTP in SDP (DTL-001, DTL-003, DTL-017; RFC 5763, RFC 5764 §8,
// RFC 8842, RFC 8843). We answer a UDP/TLS/RTP/SAVPF offer when the leg's
// Caps carry our fingerprint (D-57 ①: we do not offer DTLS ourselves).

// DTLSCaps let us answer DTLS-SRTP offers: our certificate's fingerprint,
// "sha-256 AB:CD:...", from the media process.
type DTLSCaps struct {
	Fingerprint string
}

// IsDTLSProto reports a DTLS-SRTP media protocol (RFC 5764 §8, RFC 5124).
func IsDTLSProto(p string) bool { return p == "UDP/TLS/RTP/SAVPF" || p == "UDP/TLS/RTP/SAVP" }

// attrIn is m's attribute name, else the session's.
func (s *Session) attrIn(m *Media, name string) (string, bool) {
	for _, a := range m.Attrs {
		if a.Name == name {
			return a.Value, true
		}
	}
	for _, a := range s.Attrs {
		if a.Name == name {
			return a.Value, true
		}
	}
	return "", false
}

// Fingerprints are m's a=fingerprint values, or the session's when m has
// none (RFC 8122 §5: media level wins).
func (s *Session) Fingerprints(m *Media) []string {
	var out []string
	for _, a := range m.Attrs {
		if a.Name == "fingerprint" {
			out = append(out, a.Value)
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, a := range s.Attrs {
		if a.Name == "fingerprint" {
			out = append(out, a.Value)
		}
	}
	return out
}

// answerSetup is our a=setup for the offer's (DTL-003, RFC 4145 §4: an
// absent value means active). ok is false for holdconn or an unknown value.
func answerSetup(offer string, present bool) (string, bool) {
	if !present {
		return "passive", true
	}
	switch strings.ToLower(offer) {
	case "actpass", "passive":
		return "active", true
	case "active":
		return "passive", true
	}
	return "", false
}

// answerDTLS decides whether we can take a DTLS-SRTP stream: why says what
// was missing when we cannot.
func (c *Caps) answerDTLS(offer *Session, om *Media) (setup, why string) {
	if c.DTLS == nil || c.DTLS.Fingerprint == "" {
		return "", "dtls off"
	}
	if len(offer.Fingerprints(om)) == 0 {
		return "", "no a=fingerprint"
	}
	if !om.RTCPMux() { // D-57 ②
		return "", "no a=rtcp-mux"
	}
	v, ok := offer.attrIn(om, "setup")
	setup, good := answerSetup(v, ok)
	if !good {
		return "", "a=setup " + v
	}
	return setup, ""
}

// dtlsAttrs completes our DTLS-SRTP answer section: protocol, fingerprint,
// setup, rtcp-mux, and the offer's a=mid and single-stream BUNDLE group
// (DTL-017). RTCP feedback, header extensions and SSRC lines are not
// echoed.
func (c *Caps) dtlsAttrs(ans *Session, offer *Session, om, m *Media, setup string) {
	m.Proto = om.Proto
	m.Attrs = append(m.Attrs,
		Attr{Name: "fingerprint", Value: c.DTLS.Fingerprint, HasValue: true},
		Attr{Name: "setup", Value: setup, HasValue: true})
	if !m.RTCPMux() {
		m.Attrs = append(m.Attrs, Attr{Name: "rtcp-mux"})
	}
	mid, ok := om.attr("mid")
	if !ok {
		return
	}
	m.Attrs = append(m.Attrs, Attr{Name: "mid", Value: mid, HasValue: true})
	for _, a := range offer.Attrs {
		if a.Name != "group" {
			continue
		}
		f := strings.Fields(a.Value)
		if len(f) > 1 && f[0] == "BUNDLE" && contains(f[1:], mid) {
			ans.Attrs = append(ans.Attrs, Attr{Name: "group", Value: "BUNDLE " + mid, HasValue: true})
			return
		}
	}
}

func (m *Media) attr(name string) (string, bool) {
	for _, a := range m.Attrs {
		if a.Name == name {
			return a.Value, true
		}
	}
	return "", false
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// DTLS is the DTLS side of a negotiated stream: our role (a=setup active:
// we are the DTLS client) and the peer's fingerprints (DTL-011).
type DTLS struct {
	Setup        string
	Fingerprints []string
}

// DTLSOf finds the DTLS side of a negotiation; ok is false when the stream
// is not DTLS-SRTP.
func DTLSOf(local, remote *Session) (DTLS, bool) {
	lm, rm := firstLive(local), firstLive(remote)
	if lm == nil || rm == nil || !IsDTLSProto(lm.Proto) || !IsDTLSProto(rm.Proto) {
		return DTLS{}, false
	}
	setup, _ := local.attrIn(lm, "setup")
	fps := remote.Fingerprints(rm)
	if (setup != "active" && setup != "passive") || len(fps) == 0 {
		return DTLS{}, false
	}
	return DTLS{Setup: setup, Fingerprints: fps}, true
}
