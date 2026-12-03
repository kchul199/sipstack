package b2b

import (
	"fmt"
	"strings"
	"testing"

	"sipstack/sbc"
)

func sbcEngine(t *testing.T, js string) *sbc.Engine {
	t.Helper()
	r, err := sbc.Parse([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	return sbc.New(r)
}

// A source of no trunk gets 403, a trunk over its call limit 503 with
// Retry-After; the limit's slot comes back when the call ends.
// req: SBC-001, SBC-002
func TestSBCAdmission(t *testing.T) {
	g := newB2BWith(t, false, 0, func(c *Config) {
		c.SBC = sbcEngine(t, `{"trunks": [{"name": "other", "sources": ["10.0.0.0/8"]}]}`)
	})
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	recv(t, g.caller, "SIP/2.0 403")

	e := sbcEngine(t, `{"trunks": [{"name": "lo", "sources": ["127.0.0.0/8"], "max_calls": 1}]}`)
	g2 := newB2BWith(t, false, 0, func(c *Config) { c.SBC = e })
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), g2.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	ok, _ := recv(t, g2.caller, "SIP/2.0 200")
	second := strings.Replace(g2.callerReq("INVITE", 1, "", "", sdpBody(30002, "sendrecv")), "call-1@x", "call-2@x", -1)
	second = strings.Replace(second, "z9hG4bKcINVITE1", "z9hG4bKcINVITE9", 1)
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), second)
	busy, _ := recv(t, g2.caller, "SIP/2.0 503")
	if !strings.Contains(busy, "Retry-After: 5") || e.Calls("lo") != 1 {
		t.Fatalf("%s calls %d", busy, e.Calls("lo"))
	}
	to := toTag(ok)
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), g2.callerReq("ACK", 1, to, "", ""))
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), g2.callerReq("BYE", 2, to, "", ""))
	recv(t, g2.caller, "SIP/2.0 200")
	waitFor(t, "slot back", func() bool { return e.Calls("lo") == 0 })
}

// Inbound headers are normalized and numbers translated before the B leg is
// built; the B leg gets the outbound trunk's number rules, strip list and
// User-Agent.
// req: SBC-006, SBC-007, SBC-008, SBC-013
func TestSBCBLeg(t *testing.T) {
	e := sbcEngine(t, `{"trunks": [{"name": "lo", "sources": ["127.0.0.0/8"],
	  "headers_in": {"strip": ["X-Secret"]}, "headers_out": {"strip": ["X-Debug"]}, "user_agent": "edge",
	  "numbers_out": [{"field": "to", "match": "^1002$", "replace": "+821002"}]}]}`)
	g := newB2BWith(t, true, 0, func(c *Config) {
		c.SBC = e
		c.Pass = []string{"X-Secret", "X-Debug", "X-Keep"}
	})
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "X-Secret: s\r\nX-Debug: d\r\nX-Keep: k\r\n", sdpBody(30000, "sendrecv")))
	bInv, _ := recv(t, g.agent, "INVITE")
	for _, gone := range []string{"X-Secret", "X-Debug"} {
		if strings.Contains(bInv, gone) {
			t.Fatalf("%s crossed:\n%s", gone, bInv)
		}
	}
	if !strings.Contains(bInv, "X-Keep: k") || !strings.Contains(bInv, "User-Agent: edge") || !strings.Contains(bInv, "To: <sip:+821002@") {
		t.Fatalf("B INVITE:\n%s", bInv)
	}
	if e.Count("stripped|lo") < 2 || e.Count("rule|lo|out|1") != 1 {
		t.Fatal(e.Count("stripped|lo"), e.Count("rule|lo|out|1"))
	}
}

// A trunk whose codec list leaves none of ours gets 488; one that allows
// only PCMA answers with PCMA only.
// req: SBC-021
func TestSBCCodecs(t *testing.T) {
	g := newB2BWith(t, false, 0, func(c *Config) {
		c.SBC = sbcEngine(t, `{"trunks": [{"name": "lo", "sources": ["127.0.0.0/8"], "codecs": ["G729"]}]}`)
	})
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	recv(t, g.caller, "SIP/2.0 488")

	g2 := newB2BWith(t, false, 0, func(c *Config) {
		c.SBC = sbcEngine(t, `{"trunks": [{"name": "lo", "sources": ["127.0.0.0/8"], "codecs": ["PCMA"]}]}`)
	})
	body := strings.Replace(strings.Replace(sdpBody(30000, "sendrecv"), "RTP/AVP 0 101", "RTP/AVP 0 8 101", 1), "a=rtpmap:0 PCMU/8000\r\n", "a=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\n", 1)
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), g2.callerReq("INVITE", 1, "", "", body))
	ok, _ := recv(t, g2.caller, "SIP/2.0 200")
	if !strings.Contains(ok, "RTP/AVP 8") || strings.Contains(ok, "PCMU") {
		t.Fatalf("answer:\n%s", ok)
	}
}

// A trunk's SRTP policy replaces the process default, and a trunk that does
// not allow plain-to-SRTP bridges ends a call whose agent answered in clear.
// req: SBC-022
func TestSBCSRTPPolicy(t *testing.T) {
	g := newB2BWith(t, false, 0, func(c *Config) {
		c.SBC = sbcEngine(t, `{"trunks": [{"name": "lo", "sources": ["127.0.0.0/8"], "srtp": "required"}]}`)
	})
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	recv(t, g.caller, "SIP/2.0 488") // the process default is off; the trunk requires SRTP

	e := sbcEngine(t, `{"trunks": [{"name": "lo", "sources": ["127.0.0.0/8"], "srtp": "optional", "plain_bridge": false}]}`)
	g2 := newB2BWith(t, true, 0, func(c *Config) { c.SBC = e })
	g2.send(g2.caller, fmt.Sprintf("127.0.0.1:%d", g2.port), g2.callerReq("INVITE", 1, "", "", savpBody(30000, []byte(strings.Repeat("k", 30)))))
	bInv, from := recv(t, g2.agent, "INVITE")
	g2.send(g2.agent, from.String(), reply(bInv, 200, "Contact: <sip:1002@"+g2.agent.LocalAddr().String()+">\r\nContent-Type: application/sdp\r\n", sdpBody(31000, "sendrecv")))
	recv(t, g2.agent, "BYE")
	if g2.media.has("bridge") != 0 || e.Count("refused|lo|srtp") != 1 {
		t.Fatalf("bridged %d refused %d", g2.media.has("bridge"), e.Count("refused|lo|srtp"))
	}
}

// The B2BUA's outer leg carries none of the inner leg's identifiers: not
// its Call-ID, Via, Contact or media address (the agent sees only us).
// req: SBC-015, SBC-020
func TestB2BHidesInnerLeg(t *testing.T) {
	g := newB2BWith(t, true, 0, nil)
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	bInv, _ := recv(t, g.agent, "INVITE")
	for _, inner := range []string{"call-1@x", g.caller.LocalAddr().String(), "m=audio 30000", "tag=f1", "caller@"} {
		if strings.Contains(bInv, inner) {
			t.Fatalf("inner %q on the outer leg:\n%s", inner, bInv)
		}
	}
	if !strings.Contains(bInv, "m=audio ") || !strings.Contains(bInv, "c=IN IP4 ") {
		t.Fatalf("B offer:\n%s", bInv)
	}
}
