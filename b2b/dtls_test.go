package b2b

import (
	"fmt"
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
