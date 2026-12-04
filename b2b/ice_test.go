package b2b

import (
	"fmt"
	"strings"
	"testing"
)

// A caller that offers ICE (a browser over WebSocket) gets an ICE-lite
// answer with our credentials and host candidate, and its media leg is
// started with both sides' credentials and rtcp-mux; a caller without ICE
// gets a plain answer.
// req: ICE-008, ICE-009, ICE-013, ICE-014
func TestB2BICELite(t *testing.T) {
	g := newB2BWith(t, false, 0, func(c *Config) { c.ICE = true })
	body := strings.Replace(sdpBody(30000, "sendrecv"), "m=audio", "a=ice-ufrag:brws\r\na=ice-pwd:browserpasswordbrowser1\r\nm=audio", 1) + "a=rtcp-mux\r\n"
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", body))
	ok, _ := recv(t, g.caller, "SIP/2.0 200")
	for _, want := range []string{"a=ice-lite", "a=ice-ufrag:", "a=ice-pwd:", "typ host", "a=rtcp-mux"} {
		if !strings.Contains(ok, want) {
			t.Fatalf("answer without %q:\n%s", want, ok)
		}
	}
	waitFor(t, "start", func() bool { return g.media.has("start c-5-1") == 1 })
	g.media.mu.Lock()
	ice := g.media.ice["c-5-1"]
	g.media.mu.Unlock()
	if ice == nil || ice.RemoteUfrag != "brws" || ice.RemotePwd != "browserpasswordbrowser1" || len(ice.LocalPwd) < 22 || !ice.RTCPMux || !strings.Contains(ok, "a=ice-ufrag:"+ice.LocalUfrag) {
		t.Fatalf("media ICE %+v", ice)
	}
	// a re-INVITE with the same credentials keeps ours; new ones (an ICE
	// restart) get new ones of ours too (ICE-014)
	ufrag := func(m string) string {
		i := strings.Index(m, "a=ice-ufrag:")
		return strings.SplitN(m[i+12:], "\r\n", 2)[0]
	}
	addr := fmt.Sprintf("127.0.0.1:%d", g.port)
	g.send(g.caller, addr, g.callerReq("ACK", 1, toTag(ok), "", ""))
	g.send(g.caller, addr, g.callerReq("INVITE", 2, toTag(ok), "", body))
	same, _ := recv(t, g.caller, "SIP/2.0 200")
	g.send(g.caller, addr, g.callerReq("ACK", 2, toTag(ok), "", ""))
	if ufrag(same) != ice.LocalUfrag {
		t.Fatalf("credentials changed without a restart: %s -> %s", ice.LocalUfrag, ufrag(same))
	}
	restart := strings.Replace(strings.Replace(body, "brws", "brw2", 1), "browserpasswordbrowser1", "browserpasswordbrowser2", 1)
	g.send(g.caller, addr, g.callerReq("INVITE", 3, toTag(ok), "", restart))
	re, _ := recv(t, g.caller, "SIP/2.0 200")
	if ufrag(re) == ice.LocalUfrag {
		t.Fatal("ICE restart answered with the old credentials")
	}

	g2 := newB2BWith(t, false, 0, func(c *Config) { c.ICE = true })
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), g2.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	ok2, _ := recv(t, g2.caller, "SIP/2.0 200")
	if strings.Contains(ok2, "ice") {
		t.Fatalf("ICE in a plain answer:\n%s", ok2)
	}
}
