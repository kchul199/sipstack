package sdp

// ICE-lite in SDP (RFC 8839, RFC 8445 §5.1.1, M5 F9): we are a lite agent
// with one host candidate; RTP and RTCP share one port when the peer
// agrees (RFC 5761).

import (
	"crypto/rand"
	"encoding/base64"
	"strconv"
	"strings"
)

// ICECreds are our ICE username fragment and password for one leg.
type ICECreds struct {
	Ufrag, Pwd string
}

// NewICECreds makes fresh credentials from crypto/rand: an 8-character
// ufrag and a 24-character password (ICE-008: at least 4 and 22).
func NewICECreds() (ICECreds, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return ICECreds{}, err
	}
	enc := base64.RawURLEncoding.EncodeToString(b) // ice-char is ALPHA / DIGIT / "+" / "/"
	enc = strings.NewReplacer("-", "+", "_", "/").Replace(enc)
	return ICECreds{Ufrag: enc[:8], Pwd: enc[8:32]}, nil
}

// iceAttrs are our session- and media-level ICE lines.
func (c *Caps) iceAttrs(m *Media, mux bool) {
	if c.ICE == nil {
		return
	}
	m.Attrs = append(m.Attrs,
		Attr{Name: "ice-ufrag", Value: c.ICE.Ufrag, HasValue: true},
		Attr{Name: "ice-pwd", Value: c.ICE.Pwd, HasValue: true},
		// one host candidate: foundation 1, component 1, the highest host priority
		Attr{Name: "candidate", Value: "1 1 UDP 2130706431 " + c.Addr + " " + strconv.Itoa(c.Port) + " typ host", HasValue: true})
	if mux {
		m.Attrs = append(m.Attrs, Attr{Name: "rtcp-mux"})
	}
}

func liteAttr(s *Session) { s.Attrs = append(s.Attrs, Attr{Name: "ice-lite"}) }

// RemoteICE is the peer's ICE credentials for m (media level first, then
// session level); ok is false when the peer does not do ICE.
func (s *Session) RemoteICE(m *Media) (ICECreds, bool) {
	get := func(name string) string {
		for _, a := range m.Attrs {
			if a.Name == name {
				return a.Value
			}
		}
		for _, a := range s.Attrs {
			if a.Name == name {
				return a.Value
			}
		}
		return ""
	}
	c := ICECreds{Ufrag: get("ice-ufrag"), Pwd: get("ice-pwd")}
	return c, c.Ufrag != "" && c.Pwd != ""
}

// RTCPMux reports whether m asks for RTP and RTCP on one port (RFC 5761).
func (m *Media) RTCPMux() bool {
	for _, a := range m.Attrs {
		if a.Name == "rtcp-mux" {
			return true
		}
	}
	return false
}
