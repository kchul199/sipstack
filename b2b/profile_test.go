package b2b

import (
	"fmt"
	"strings"
	"testing"

	"sipstack/mctl"
	"sipstack/sbc"
	"sipstack/sdp"
	"sipstack/syntax"
	"sipstack/ua"
)

func infoReq(g *rig, cseq int, tag, ct, body string) string {
	sp := g.caller.LocalAddr().String()
	return fmt.Sprintf("INFO sip:bot@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bKi%d\r\nMax-Forwards: 70\r\n"+
		"From: <sip:caller@x>;tag=f1\r\nTo: <sip:bot@x>%s\r\nCall-ID: call-1@x\r\nCSeq: %d INFO\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s",
		g.port, sp, cseq, tag, cseq, ct, len(body), body)
}

// The asterisk profile on the B leg's trunk: 100rel offered, a session
// timer with our refresher, Remote-Party-ID beside PAI, ulaw first. A
// profile of the rules file changes its base: 100rel required, the From
// alone, no timer, alaw first.
// req: CMP-002, CMP-003, CMP-005, CMP-006, CMP-007
func TestProfileOnBLeg(t *testing.T) {
	g := newB2BWith(t, true, 0, func(c *Config) {
		c.SBC = sbcEngine(t, `{"trunks": [{"name": "lo", "sources": ["127.0.0.0/8"], "profile": "asterisk"}]}`)
	})
	_, bInv, _, _ := g.connect(t)
	for _, want := range []string{"Supported: 100rel", "Session-Expires: 1800;refresher=uac", "Min-SE: 90",
		"Remote-Party-ID: <tel:+15550100>;party=calling;screen=yes;privacy=off", "P-Asserted-Identity: <tel:+15550100>"} {
		if !strings.Contains(bInv, want) {
			t.Fatalf("asterisk B leg without %q:\n%s", want, bInv)
		}
	}
	if strings.Index(bInv, "a=rtpmap:0 PCMU") > strings.Index(bInv, "a=rtpmap:8 PCMA") {
		t.Fatalf("codec order:\n%s", bInv)
	}
	g2 := newB2BWith(t, true, 0, func(c *Config) {
		c.SBC = sbcEngine(t, `{"profiles": {"old-pbx": {"base": "asterisk", "rel100": "require", "caller_id": "from",
		  "session_expires": 0, "codec_order": ["PCMA"]}},
		  "trunks": [{"name": "lo", "sources": ["127.0.0.0/8"], "profile": "old-pbx"}]}`)
	})
	_, bInv2, _, _ := g2.connect(t)
	if !strings.Contains(bInv2, "Require: 100rel") || strings.Contains(bInv2, "P-Asserted-Identity") || strings.Contains(bInv2, "Remote-Party-ID") ||
		strings.Contains(bInv2, "Session-Expires") || strings.Index(bInv2, "a=rtpmap:8 PCMA") > strings.Index(bInv2, "a=rtpmap:0 PCMU") {
		t.Fatalf("custom profile:\n%s", bInv2)
	}
	// no rules: the B leg as before profiles
	g3 := newB2B(t, true)
	_, bInv3, _, _ := g3.connect(t)
	if strings.Contains(bInv3, "100rel") || strings.Contains(bInv3, "Session-Expires") || strings.Contains(bInv3, "Remote-Party-ID") {
		t.Fatalf("no profile:\n%s", bInv3)
	}
}

// DTMF in INFO: to the bot from the caller; across a bridge as INFO to a
// trunk whose profile says info, else as RFC 4733 from the media process;
// an RFC 4733 digit heard on the caller's leg goes on as INFO to such a
// trunk; a body that is not dtmf-relay gets 415.
// req: CMP-004
func TestInfoDTMF(t *testing.T) {
	g := newB2BWith(t, false, 0, func(c *Config) { c.Bot = true })
	ok := g.connectBot(t)
	addr := fmt.Sprintf("127.0.0.1:%d", g.port)
	g.send(g.caller, addr, infoReq(g, 5, toTag(ok), "application/dtmf-relay", "Signal=5\r\nDuration=160\r\n"))
	recv(t, g.caller, "SIP/2.0 200")
	waitFor(t, "digit to the bot", func() bool { return g.media.has("digitin c-5-1 5") == 1 })
	g.send(g.caller, addr, infoReq(g, 6, toTag(ok), "text/plain", "hi"))
	if r, _ := recv(t, g.caller, "SIP/2.0 415"); !strings.Contains(r, "Accept: application/dtmf-relay") {
		t.Fatal(r)
	}

	for _, c := range []struct {
		dtmf string
		info bool
	}{{"info", true}, {"rfc4733", false}} {
		g := newB2BWith(t, true, 0, func(cf *Config) {
			cf.SBC = sbcEngine(t, `{"profiles": {"p": {"dtmf": "`+c.dtmf+`"}}, "trunks": [{"name": "lo", "sources": ["127.0.0.0/8"], "profile": "p"}]}`)
		})
		_, bInv, ok, _ := g.connect(t)
		if strings.Contains(bInv, "telephone-event") == c.info { // an info trunk is not offered RFC 4733 too (review F13)
			t.Fatalf("dtmf %s: B offer:\n%s", c.dtmf, bInv)
		}
		g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), infoReq(g, 5, toTag(ok), "application/dtmf-relay", "Signal=11\r\n"))
		recv(t, g.caller, "SIP/2.0 200")
		if c.info {
			in, _ := recv(t, g.agent, "INFO")
			if !strings.Contains(in, "Signal=#") || hdr(in, "Content-Type") != "application/dtmf-relay" {
				t.Fatalf("INFO to the agent:\n%s", in)
			}
			// a digit the media process heard as RFC 4733 on the caller's leg
			_ = g.st.Post("call-1@x", func() { g.b2bOf("call-1@x").OnMediaEvent("call-1@x", "c-5-1", mctl.EvDTMF, []byte(`{"digit":"7"}`)) })
			in2, _ := recv(t, g.agent, "INFO")
			if !strings.Contains(in2, "Signal=7") {
				t.Fatalf("RFC 4733 to INFO:\n%s", in2)
			}
		} else {
			waitFor(t, "RFC 4733 out of B", func() bool { return g.media.has("dtmf c-5-2 #") == 1 })
		}
	}
}

// pai+rpid asserts only an identity that was asserted to us: a caller
// without PAI gets no Remote-Party-ID (its From is its own choice), nor
// does one that asked for privacy (rfc review R4, design review D5).
// req: CMP-005
func TestRPIDOnlyAsserted(t *testing.T) {
	inv := func(extra string) *syntax.Message {
		m, err := syntax.ParseMessage([]byte("INVITE sip:bot@x SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.9;branch=z9hG4bKr\r\nMax-Forwards: 70\r\n"+
			"From: <sip:+82212345678@evil.example>;tag=f\r\nTo: <sip:bot@x>\r\nCall-ID: r@x\r\nCSeq: 1 INVITE\r\n"+extra+"Content-Length: 0\r\n\r\n"), syntax.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	rpid := func(a *syntax.Message) string {
		var o ua.InviteOpts
		applyProfile(&o, sbc.Asterisk, a)
		for _, h := range o.Headers {
			if h[0] == "Remote-Party-ID" {
				return h[1]
			}
		}
		return ""
	}
	if v := rpid(inv("")); v != "" {
		t.Fatalf("RPID from an unasserted From: %s", v)
	}
	if v := rpid(inv("P-Asserted-Identity: <tel:+15550100>\r\nPrivacy: id\r\n")); v != "" {
		t.Fatalf("RPID for a private caller: %s", v)
	}
	if v := rpid(inv("P-Asserted-Identity: <tel:+15550100>\r\n")); v != "<tel:+15550100>;party=calling;screen=yes;privacy=off" {
		t.Fatalf("RPID from PAI: %q", v)
	}
}

// The freeswitch profile on the B leg: 100rel and the session timer like
// asterisk, the caller in PAI only (no Remote-Party-ID) (CMP-009).
// req: CMP-009
func TestFreeSWITCHProfileOnBLeg(t *testing.T) {
	g := newB2BWith(t, true, 0, func(c *Config) {
		c.SBC = sbcEngine(t, `{"trunks": [{"name": "lo", "sources": ["127.0.0.0/8"], "profile": "freeswitch"}]}`)
	})
	_, bInv, _, _ := g.connect(t)
	for _, want := range []string{"Supported: 100rel", "Session-Expires: 1800;refresher=uac", "Min-SE: 90", "P-Asserted-Identity: <tel:+15550100>"} {
		if !strings.Contains(bInv, want) {
			t.Fatalf("freeswitch B leg without %q:\n%s", want, bInv)
		}
	}
	if strings.Contains(bInv, "Remote-Party-ID") {
		t.Fatalf("freeswitch B leg with RPID:\n%s", bInv)
	}
}

// Where a diverted call was headed and why: Diversion's last entry, else
// History-Info's first with the cause of the next (VBG-028).
// req: VBG-028
func TestDiversionOf(t *testing.T) {
	m := func(h string) *syntax.Message {
		msg, err := syntax.ParseMessage([]byte("INVITE sip:bot@x SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.9;branch=z9hG4bKd\r\nMax-Forwards: 70\r\n"+
			"From: <sip:a@x>;tag=f\r\nTo: <sip:bot@x>\r\nCall-ID: d@x\r\nCSeq: 1 INVITE\r\n"+h+"Content-Length: 0\r\n\r\n"), syntax.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		return msg
	}
	for _, c := range []struct{ h, from, why string }{
		{"Diversion: <sip:0215551000@pbx>;reason=no-answer, <sip:0215552000@pbx>;reason=unconditional\r\n", "0215552000", "unconditional"},
		{"History-Info: <sip:0215553000@pbx>;index=1, <sip:bot@x;cause=302>;index=1.1\r\n", "0215553000", "302"},
		{"History-Info: <sip:bot@x>;index=1\r\n", "", ""},
		// a registrar's AOR to contact mapping (rc) is no diversion; an mp tag is (rfc review R14)
		{"History-Info: <sip:bot@x>;index=1, <sip:bot@192.0.2.5:5060>;index=1.1;rc=1\r\n", "", ""},
		{"History-Info: <sip:0215554000@pbx>;index=1, <sip:bot@x>;index=1.1;mp=1\r\n", "0215554000", ""},
		{"", "", ""},
	} {
		if f, w := diversionOf(m(c.h)); f != c.from || w != c.why {
			t.Errorf("%q: %q %q, want %q %q", c.h, f, w, c.from, c.why)
		}
	}
}

// G.722 is offered only where the trunk lists it, in the profile's order
// (COD-009, D-54).
// req: COD-009
func TestTrunkCodecsG722(t *testing.T) {
	names := func(cs []sdp.Codec) string {
		var s []string
		for _, c := range cs {
			s = append(s, c.Name)
		}
		return strings.Join(s, ",")
	}
	for _, c := range []struct {
		t    *sbc.Trunk
		want string
	}{
		{&sbc.Trunk{}, ""},
		{&sbc.Trunk{Prof: sbc.FreeSWITCH}, "PCMU,PCMA"},
		{&sbc.Trunk{Codecs: []string{"G722", "PCMA"}}, "PCMA,G722"},
		{&sbc.Trunk{Codecs: []string{"G722", "PCMA"}, Prof: sbc.FreeSWITCH}, "PCMA,G722"},
		{&sbc.Trunk{Codecs: []string{"G722"}}, "G722"},
	} {
		if got := names(trunkCodecs(c.t)); got != c.want {
			t.Errorf("%+v: %q, want %q", c.t.Codecs, got, c.want)
		}
	}
}
