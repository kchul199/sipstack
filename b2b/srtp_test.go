package b2b

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"sipstack/sdp"
)

func savpBody(port int, key []byte) string {
	return fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/SAVP 0 101\r\n"+
		"a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n"+
		"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:%s\r\n", port, base64.StdEncoding.EncodeToString(key))
}

// With SRTP required both legs are RTP/SAVP: each gets its own key, the
// media process gets our key and the peer's for each leg, and the answers
// carry a=crypto.
// req: SRT-015, SRT-020
func TestSRTPRequiredBridge(t *testing.T) {
	g := newB2BWith(t, true, 0, func(c *Config) { c.SRTP = sdp.SRTPRequired })
	callerKey, agentKey := bytes.Repeat([]byte{0xA1}, 30), bytes.Repeat([]byte{0xB2}, 30)
	inv := g.callerReq("INVITE", 1, "", "", savpBody(30000, callerKey))
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), inv)
	bInv, from := recv(t, g.agent, "INVITE")
	if !strings.Contains(bInv, "RTP/SAVP") || strings.Count(bInv, "a=crypto:") != 2 {
		t.Fatalf("B offer:\n%s", bInv)
	}
	g.send(g.agent, from.String(), reply(bInv, 200, "Contact: <sip:1002@"+g.agent.LocalAddr().String()+">\r\nContent-Type: application/sdp\r\n", savpBody(31000, agentKey)))
	recv(t, g.agent, "ACK")
	ok, _ := recv(t, g.caller, "SIP/2.0 200")
	if !strings.Contains(ok, "RTP/SAVP") || !strings.Contains(ok, "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:") {
		t.Fatalf("A answer:\n%s", ok)
	}
	waitFor(t, "both legs started", func() bool { return g.media.has("start c-5-") == 2 })
	g.media.mu.Lock()
	a, b := g.media.srtp["c-5-1"], g.media.srtp["c-5-2"]
	g.media.mu.Unlock()
	if a == nil || b == nil || !bytes.Equal(a.Rx, callerKey) || !bytes.Equal(b.Rx, agentKey) || bytes.Equal(a.Tx, b.Tx) || len(a.Tx) != 30 {
		t.Fatalf("keys A %v B %v", a, b)
	}
	if strings.Contains(fmt.Sprint(a), base64.StdEncoding.EncodeToString(a.Tx)) {
		t.Fatal("SRTPArgs prints its key")
	}
}

// With SRTP required a plain RTP/AVP offer is refused with 488, and an
// agent answer without SRTP ends the call instead of bridging it in clear.
// req: SRT-013
func TestSRTPRequiredRefusesPlain(t *testing.T) {
	g := newB2BWith(t, true, 0, func(c *Config) { c.SRTP = sdp.SRTPRequired })
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	if r, _ := recv(t, g.caller, "SIP/2.0 488"); r == "" {
		t.Fatal("no 488")
	}

	g2 := newB2BWith(t, true, 0, func(c *Config) { c.SRTP = sdp.SRTPRequired })
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), g2.callerReq("INVITE", 1, "", "", savpBody(30000, bytes.Repeat([]byte{1}, 30))))
	bInv, from := recv(t, g2.agent, "INVITE")
	g2.send(g2.agent, from.String(), reply(bInv, 200, "Contact: <sip:1002@"+g2.agent.LocalAddr().String()+">\r\nContent-Type: application/sdp\r\n", sdpBody(31000, "sendrecv")))
	recv(t, g2.agent, "BYE")
	if g2.media.has("bridge") != 0 {
		t.Fatal("bridged a leg in clear")
	}
}

// Optional takes SRTP when offered and plain RTP otherwise; off refuses
// an RTP/SAVP offer.
// req: SRT-014
func TestSRTPOptionalAndOff(t *testing.T) {
	g := newB2BWith(t, false, 0, func(c *Config) { c.SRTP = sdp.SRTPOptional })
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", savpBody(30000, bytes.Repeat([]byte{1}, 30))))
	ok, _ := recv(t, g.caller, "SIP/2.0 200")
	if !strings.Contains(ok, "RTP/SAVP") {
		t.Fatalf("optional answer:\n%s", ok)
	}
	g2 := newB2BWith(t, false, 0, func(c *Config) { c.SRTP = sdp.SRTPOff })
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), g2.callerReq("INVITE", 1, "", "", savpBody(30000, bytes.Repeat([]byte{1}, 30))))
	recv(t, g2.caller, "SIP/2.0 488")
}

// A key near its limit (srtp_key_warn) re-keys the leg: a re-INVITE with a
// new a=crypto key, and the answer's keys go to the media process; the
// other leg keeps its keys (RFC 3711 §9.2, RFC 4568 §7.1.4).
// req: SRT-026
func TestSRTPRekey(t *testing.T) {
	g := newB2BWith(t, true, 0, func(c *Config) { c.SRTP = sdp.SRTPRequired })
	callerKey, agentKey, newKey := bytes.Repeat([]byte{0xA1}, 30), bytes.Repeat([]byte{0xB2}, 30), bytes.Repeat([]byte{0xC3}, 30)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", savpBody(30000, callerKey)))
	bInv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(bInv, 200, "Contact: <sip:1002@"+g.agent.LocalAddr().String()+">\r\nContent-Type: application/sdp\r\n", savpBody(31000, agentKey)))
	recv(t, g.agent, "ACK")
	ok, _ := recv(t, g.caller, "SIP/2.0 200")
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("ACK", 1, toTag(ok), "", ""))
	waitFor(t, "send after ACK", func() bool { return g.media.has("send c-5-1 true") == 1 })
	g.media.mu.Lock()
	oldA, oldB := g.media.srtp["c-5-1"], g.media.srtp["c-5-2"]
	g.media.mu.Unlock()

	g.event("call-1@x", "c-5-1", "srtp_key_warn", `{}`)
	re, rfrom := recv(t, g.caller, "INVITE")
	if !strings.Contains(re, "RTP/SAVP") || strings.Contains(re, base64.StdEncoding.EncodeToString(oldA.Tx)) {
		t.Fatalf("re-INVITE without a new key:\n%s", re)
	}
	g.event("call-1@x", "c-5-1", "srtp_key_warn", `{}`) // a second warning while it is out: no second re-INVITE
	g.send(g.caller, rfrom.String(), reply(re, 200, "Contact: <sip:1001@"+g.caller.LocalAddr().String()+">\r\nContent-Type: application/sdp\r\n", savpBody(30000, newKey)))
	recv(t, g.caller, "ACK")
	waitFor(t, "new keys applied", func() bool {
		g.media.mu.Lock()
		defer g.media.mu.Unlock()
		a := g.media.srtp["c-5-1"]
		return a != nil && bytes.Equal(a.Rx, newKey)
	})
	g.media.mu.Lock()
	a, b := g.media.srtp["c-5-1"], g.media.srtp["c-5-2"]
	g.media.mu.Unlock()
	if bytes.Equal(a.Tx, oldA.Tx) || len(a.Tx) != 30 || !bytes.Equal(b.Tx, oldB.Tx) {
		t.Fatal("our key on A unchanged, or B's keys changed")
	}
	if n := g.b2bOf("call-1@x").Stats.Rekeys.Load(); n != 1 {
		t.Fatalf("rekeys %d", n)
	}
}
