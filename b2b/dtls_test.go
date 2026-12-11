package b2b

import (
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"sipstack/mctl"
)

const mediaFP = "sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"

// chromeBody is a real Chrome offer (sdp/testdata) with a reachable address.
func chromeBody(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../sdp/testdata/chrome-offer.sdp")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(b), "c=IN IP4 0.0.0.0", "c=IN IP4 127.0.0.1")
	s = strings.Replace(s, "m=audio 9 ", "m=audio 30000 ", 1)
	return strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\r\n") + "\r\n"
}

func dtlsRig(t *testing.T, on bool) *rig {
	g := newB2BWith(t, false, 0, func(c *Config) { c.ICE, c.DTLS = true, on })
	g.media.mu.Lock()
	g.media.fp = mediaFP
	g.media.mu.Unlock()
	return g
}

// A browser's DTLS-SRTP offer is answered with our fingerprint and setup
// active, and the media process gets the role and the browser's
// fingerprint, no SDES keys (DTL-001, DTL-011).
// req: DTL-001, DTL-011
func TestDTLSBrowserCall(t *testing.T) {
	g := dtlsRig(t, true)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", chromeBody(t)))
	ok, _ := recv(t, g.caller, "SIP/2.0 200")
	for _, want := range []string{"m=audio ", "UDP/TLS/RTP/SAVPF", "a=fingerprint:" + mediaFP, "a=setup:active", "a=rtcp-mux", "a=ice-lite", "a=mid:0", "a=group:BUNDLE 0"} {
		if !strings.Contains(ok, want) {
			t.Fatalf("answer lacks %q:\n%s", want, ok)
		}
	}
	if strings.Contains(ok, "a=crypto") || strings.Contains(ok, "opus") {
		t.Fatalf("answer:\n%s", ok)
	}
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("ACK", 1, toTag(ok), "", ""))
	waitFor(t, "leg started", func() bool { return g.media.has("start c-5-1") == 1 })
	g.media.mu.Lock()
	d, k := g.media.dtls["c-5-1"], g.media.srtp["c-5-1"]
	g.media.mu.Unlock()
	if d == nil || d.Setup != "active" || len(d.Fingerprints) != 1 || !strings.HasPrefix(d.Fingerprints[0], "sha-256 ") || k != nil {
		t.Fatalf("start dtls %+v srtp %v", d, k)
	}
	// the association fails: BYE with Reason 488 and the cause (DTL-009)
	g.event("call-1@x", "c-5-1", mctl.EvDTLSFailed, `{"reason":"timeout"}`)
	bye, _ := recv(t, g.caller, "BYE")
	if !strings.Contains(bye, `Reason: SIP;cause=488;text="dtls timeout"`) {
		t.Fatalf("BYE:\n%s", bye)
	}
	if g.b2bOf("call-1@x").Stats.DTLSFailed.Load() != 1 {
		t.Fatal("not counted")
	}
}

// With -dtls off, or a media process without a certificate, the offer is
// refused with 488 as before (DTL-001).
// req: DTL-001
func TestDTLSOffRefused(t *testing.T) {
	g := dtlsRig(t, false)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", chromeBody(t)))
	if r, _ := recv(t, g.caller, "SIP/2.0 488"); r == "" {
		t.Fatal("no 488")
	}
	g2 := dtlsRig(t, true)
	g2.media.mu.Lock()
	g2.media.fp = ""
	g2.media.mu.Unlock()
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), g2.callerReq("INVITE", 1, "", "", chromeBody(t)))
	recv(t, g2.caller, "SIP/2.0 488")
}

// connectBrowser bridges a browser's DTLS-SRTP call to the agent (plain
// RTP) and returns the A leg's 200 and the B leg's INVITE.
func (g *rig) connectBrowser(t *testing.T) (ok, bInv string, from *net.UDPAddr) {
	t.Helper()
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", chromeBody(t)))
	bInv, from = recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(bInv, 200, "Contact: <sip:1002@"+g.agent.LocalAddr().String()+">\r\nContent-Type: application/sdp\r\n", sdpBody(31000, "sendrecv")))
	recv(t, g.agent, "ACK")
	ok, _ = recv(t, g.caller, "SIP/2.0 200")
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("ACK", 1, toTag(ok), "", ""))
	waitFor(t, "send on A after the ACK", func() bool { return g.media.has("send c-5-1 true") == 1 })
	return ok, bInv, from
}

// agentReinvite is a re-INVITE from the agent inside the B dialog.
func (g *rig) agentReinvite(bInv string, cseq int, body string) string {
	sp := g.agent.LocalAddr().String()
	return fmt.Sprintf("INVITE sip:vbgw@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bKar%d\r\nMax-Forwards: 70\r\n"+
		"From: %s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: %d INVITE\r\nContact: <sip:1002@%s>\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
		g.port, sp, cseq, hdr(reply(bInv, 200, "", ""), "To"), hdr(bInv, "From"), hdr(bInv, "Call-ID"), cseq, sp, len(body), body)
}

func (g *rig) mediaDTLS(mid string) (*mctl.DTLSArgs, *mctl.ICEArgs) {
	g.media.mu.Lock()
	defer g.media.mu.Unlock()
	return g.media.dtls[mid], g.media.ice[mid]
}

// The agent puts a browser on hold: the browser leg is re-offered DTLS-SRTP
// with the same fingerprint, actpass, mid and BUNDLE group and no a=crypto
// (RFC 8842 §5.5); its answer keeps our DTLS role, and the media update
// keeps DTLS (review P0-1).
// req: DTL-018, DTL-016
func TestDTLSBrowserHeldByAgent(t *testing.T) {
	g := dtlsRigAgent(t)
	_, bInv, from := g.connectBrowser(t)
	g.send(g.agent, from.String(), g.agentReinvite(bInv, 2, strings.Replace(sdpBody(31000, "sendonly"), "o=- 1 1", "o=- 1 2", 1)))
	re, _ := recv(t, g.caller, "INVITE")
	for _, want := range []string{"UDP/TLS/RTP/SAVPF", "a=fingerprint:" + mediaFP, "a=setup:actpass", "a=rtcp-mux", "a=mid:0", "a=group:BUNDLE 0", "a=sendonly"} {
		if !strings.Contains(re, want) {
			t.Fatalf("re-offer lacks %q:\n%s", want, re)
		}
	}
	if strings.Contains(re, "a=crypto") || strings.Contains(re, " RTP/AVP ") {
		t.Fatalf("re-offer:\n%s", re)
	}
	ans := strings.Replace(strings.Replace(chromeBody(t), "a=setup:actpass", "a=setup:passive", 1), "a=sendrecv", "a=recvonly", 1)
	ans = strings.Replace(ans, "o=- 4205427076986234170 2", "o=- 4205427076986234170 3", 1)
	g.send(g.caller, from2(re), reply(re, 200, "Contact: <sip:caller@"+g.caller.LocalAddr().String()+">\r\nContent-Type: application/sdp\r\n", ans))
	if r, _ := recv(t, g.agent, "SIP/2.0 200"); !strings.Contains(r, "a=recvonly") && !strings.Contains(r, "a=inactive") {
		t.Fatalf("agent's answer:\n%s", r)
	}
	waitFor(t, "update A", func() bool { return g.media.has("update c-5-1") >= 1 })
	d, ice := g.mediaDTLS("c-5-1")
	if d == nil || d.Setup != "active" || len(d.Fingerprints) != 1 || ice == nil {
		t.Fatalf("update dtls %+v ice %v", d, ice)
	}
}

// A browser's own re-INVITE through the bridge: the media update of its
// leg keeps DTLS and ICE, and an actpass re-offer is answered with our role
// (review P1-4, RFC 8842 §5.3).
// req: DTL-018, DTL-016, DTL-003
func TestDTLSBrowserReinvite(t *testing.T) {
	g := dtlsRigAgent(t)
	ok, _, from := g.connectBrowser(t)
	body := strings.Replace(chromeBody(t), "o=- 4205427076986234170 2", "o=- 4205427076986234170 3", 1)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 2, toTag(ok), "", body))
	re, _ := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(re, 200, "Contact: <sip:1002@"+g.agent.LocalAddr().String()+">\r\nContent-Type: application/sdp\r\n", strings.Replace(sdpBody(31000, "sendrecv"), "o=- 1 1", "o=- 1 2", 1)))
	r, _ := recv(t, g.caller, "SIP/2.0 200")
	if !strings.Contains(r, "a=setup:active") || !strings.Contains(r, "UDP/TLS/RTP/SAVPF") {
		t.Fatalf("answer to the re-INVITE:\n%s", r)
	}
	waitFor(t, "update A", func() bool { return g.media.has("update c-5-1") >= 1 })
	d, ice := g.mediaDTLS("c-5-1")
	if d == nil || d.Setup != "active" || ice == nil {
		t.Fatalf("update dtls %+v ice %v", d, ice)
	}
}

func dtlsRigAgent(t *testing.T) *rig {
	g := newB2BWith(t, true, 0, func(c *Config) { c.ICE, c.DTLS = true, true })
	g.media.mu.Lock()
	g.media.fp = mediaFP
	g.media.mu.Unlock()
	return g
}

// from2 is where to answer a request we sent: the Via sent-by.
func from2(req string) string {
	v := hdr(req, "Via")
	f := strings.Fields(v)
	if len(f) < 2 {
		return ""
	}
	return strings.SplitN(f[1], ";", 2)[0]
}
