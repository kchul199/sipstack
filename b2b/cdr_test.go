package b2b

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sipstack/cdr"
)

// qMedia is a fakeMedia that reports the leg's quality on release.
type qMedia struct{ *fakeMedia }

func (q qMedia) ReleaseQ(mid, reason string, fn func(*cdr.Media, string)) {
	q.Release(mid, reason)
	go fn(&cdr.Media{Received: 98, Lost: 2, LossPct: 2, JitterMs: 1.5}, mid+".wav")
}

// cdrRig is a rig whose records go to a directory.
func cdrRig(t *testing.T, agent bool, mod func(*Config)) (*rig, func() []map[string]any) {
	dir := t.TempDir()
	w, err := cdr.Open(cdr.Config{Dir: dir, RawNumbers: true})
	if err != nil {
		t.Fatal(err)
	}
	g := newB2BWith(t, agent, 0, func(c *Config) {
		c.CDR = w
		if mod != nil {
			mod(c)
		}
	})
	read := func() []map[string]any {
		t.Helper()
		var out []map[string]any
		waitFor(t, "a record", func() bool { return w.Queued.Load() > 0 })
		w.Close(context.Background())
		f, err := os.Open(filepath.Join(dir, "cdr.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var m map[string]any
			_ = json.Unmarshal(sc.Bytes(), &m)
			out = append(out, m)
		}
		return out
	}
	return g, read
}

func one(t *testing.T, rs []map[string]any) map[string]any {
	t.Helper()
	if len(rs) != 1 {
		t.Fatalf("%d records: %v", len(rs), rs)
	}
	return rs[0]
}

// Each way a call ends gives its cause and code; an answered call has its
// answer time, B attempts with their codes, the caller's numbers and the
// media quality the media process reported.
// req: CDR-001, CDR-002, CDR-010, CDR-011
func TestCDRCauses(t *testing.T) {
	addr := func(g *rig) string { return fmt.Sprintf("127.0.0.1:%d", g.port) }

	// the caller hangs up a bridged call
	var qm qMedia
	g, read := cdrRig(t, true, func(c *Config) { qm = qMedia{c.Media.(*fakeMedia)}; c.Media = qm })
	_, bInv, ok, from := g.connect(t)
	g.send(g.caller, addr(g), g.callerReq("BYE", 2, toTag(ok), "", ""))
	bye, _ := recv(t, g.agent, "BYE")
	g.send(g.agent, from.String(), reply(bye, 200, "", ""))
	r := one(t, read())
	att, _ := r["b_attempts"].([]any)
	if r["cause"] != cdr.CallerBye || r["sip_code"] != 200.0 || r["answer"] == nil || r["from"] != "caller" || r["pai"] == nil ||
		len(att) != 1 || att[0].(map[string]any)["sip_code"] != 200.0 || att[0].(map[string]any)["call_id"] != hdr(bInv, "Call-ID") {
		t.Fatalf("caller bye: %v", r)
	}
	if m, _ := r["media"].(map[string]any); m == nil || m["lost_packets"] != 2.0 || r["record"] != "c-5-1.wav" {
		t.Fatalf("media quality: %v", r)
	}

	// the agent hangs up
	g, read = cdrRig(t, true, nil)
	_, bInv, _, from = g.connect(t)
	g.send(g.agent, from.String(), fmt.Sprintf("BYE sip:vbgw@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bKab1\r\nMax-Forwards: 70\r\n"+
		"From: %s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: 9 BYE\r\nContent-Length: 0\r\n\r\n",
		g.port, g.agent.LocalAddr(), hdr(reply(bInv, 200, "", ""), "To"), hdr(bInv, "From"), hdr(bInv, "Call-ID")))
	recv(t, g.caller, "BYE")
	if r := one(t, read()); r["cause"] != cdr.CalleeBye {
		t.Fatalf("callee bye: %v", r)
	}

	// the agent is busy
	g, read = cdrRig(t, true, nil)
	g.send(g.caller, addr(g), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	bInv, from = recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(bInv, 486, "", ""))
	recv(t, g.caller, "SIP/2.0 486")
	r = one(t, read())
	if att, _ := r["b_attempts"].([]any); r["cause"] != cdr.BFailed || r["sip_code"] != 486.0 || r["answer"] != nil || len(att) != 1 || att[0].(map[string]any)["sip_code"] != 486.0 {
		t.Fatalf("b failed: %v", r)
	}

	// the caller cancels
	g, read = cdrRig(t, true, nil)
	inv := g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv"))
	g.send(g.caller, addr(g), inv)
	recv(t, g.agent, "INVITE")
	cancel := strings.Replace(strings.Replace(inv, "INVITE sip:", "CANCEL sip:", 1), "CSeq: 1 INVITE", "CSeq: 1 CANCEL", 1)
	g.send(g.caller, addr(g), cancel[:strings.Index(cancel, "Content-Type:")]+"Content-Length: 0\r\n\r\n")
	recv(t, g.caller, "SIP/2.0 487")
	if r := one(t, read()); r["cause"] != cdr.Cancelled || r["sip_code"] != 487.0 {
		t.Fatalf("cancelled: %v", r)
	}

	// our own leg limit
	g, read = cdrRig(t, true, func(c *Config) { c.MaxLegs = 1 })
	g.send(g.caller, addr(g), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	recv(t, g.caller, "SIP/2.0 503")
	if r := one(t, read()); r["cause"] != cdr.Overload || r["sip_code"] != 503.0 {
		t.Fatalf("overload: %v", r)
	}

	// refused by the SBC
	g, read = cdrRig(t, true, func(c *Config) {
		c.SBC = sbcEngine(t, `{"trunks": [{"name": "other", "sources": ["10.0.0.0/8"]}]}`)
	})
	g.send(g.caller, addr(g), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	recv(t, g.caller, "SIP/2.0 403")
	if r := one(t, read()); r["cause"] != cdr.Refused || r["sip_code"] != 403.0 {
		t.Fatalf("refused: %v", r)
	}

	// the bot hangs up, and the bot engine is lost
	for _, c := range []struct{ ev, cause string }{{"bot_hangup", cdr.BotHangup}, {"bot_lost", cdr.BotLost}} {
		g, read = cdrRig(t, false, func(c *Config) { c.Bot = true; c.BotEngine = "ws" })
		g.connectBot(t)
		g.event("call-1@x", "c-5-1", c.ev, `{}`)
		bye, from := recv(t, g.caller, "BYE")
		g.send(g.caller, from.String(), reply(bye, 200, "", ""))
		r := one(t, read())
		if b, _ := r["bot"].(map[string]any); r["cause"] != c.cause || b == nil || b["engine"] != "ws" {
			t.Fatalf("%s: %v", c.ev, r)
		}
	}
}

// Every end reason the B2BUA sets maps to a cause of the fixed set.
// req: CDR-002
func TestCDREndReasonsMapped(t *testing.T) {
	known := map[string]bool{}
	for _, c := range cdr.Causes {
		known[c] = true
	}
	for _, er := range []string{"", "gateway_shutdown", "handed_off", "session_timer", "transferred", "bot_hangup", "rx_timeout", "media_error", "bridged"} {
		for _, reason := range []string{"", "a: bye", "b: bye", "other leg: 500 to a re-INVITE", "orphan"} {
			for _, code := range []int{0, 486, 503} {
				st := &state{endReason: er}
				st.reason, st.code = reason, code
				if c := st.endCause(); !known[c] {
					t.Fatalf("%q/%q/%d -> %q", er, reason, code, c)
				}
			}
		}
	}
}

// The numbers the SBC translated go into the record, before and after.
// req: SBC-014
func TestCDRTranslatedNumbers(t *testing.T) {
	g, read := cdrRig(t, true, func(c *Config) {
		c.SBC = sbcEngine(t, `{"trunks": [{"name": "lo", "sources": ["127.0.0.0/8"],
		  "numbers_in": [{"field": "from", "match": "^caller$", "replace": "+8210"}]}]}`)
	})
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	bInv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(bInv, 486, "", ""))
	recv(t, g.caller, "SIP/2.0 486")
	r := one(t, read())
	ns, _ := r["numbers"].([]any)
	if r["trunk"] != "lo" || len(ns) != 1 || ns[0].(map[string]any)["before"] != "caller" || ns[0].(map[string]any)["after"] != "+8210" {
		t.Fatalf("numbers: %v", r)
	}
}

// An operator lists the calls (numbers masked) and ends one: both legs get
// BYE with Reason admin, the record says admin; an unknown call is not found.
// req: ADM-003, ADM-004, CDR-012
func TestAdminCalls(t *testing.T) {
	g, read := cdrRig(t, true, nil)
	_, _, _, from := g.connect(t)
	b := g.b2bOf("call-1@x")
	got := make(chan []CallInfo, 1)
	_ = g.st.Post("call-1@x", func() { b.Calls(func(c []CallInfo) { got <- c }) })
	cs := <-got
	if len(cs) != 1 || cs[0].ID != "call-1@x" || cs[0].State != "answered" || cs[0].Legs != 2 || cs[0].From == "caller" || cs[0].Start.IsZero() {
		t.Fatalf("calls %+v", cs)
	}
	none, found := make(chan bool, 1), make(chan bool, 1) // shards answer in any order
	_ = g.st.Post("nope@x", func() { none <- g.b2bOf("nope@x").EndCall("nope@x") })
	_ = g.st.Post("call-1@x", func() { found <- b.EndCall("call-1@x") })
	if <-none || !<-found {
		t.Fatal("EndCall results")
	}
	byeA, _ := recv(t, g.caller, "BYE")
	byeB, _ := recv(t, g.agent, "BYE")
	for _, m := range []string{byeA, byeB} {
		if hdr(m, "Reason") != ReasonAdmin {
			t.Fatalf("BYE without the admin Reason:\n%s", m)
		}
	}
	g.send(g.agent, from.String(), reply(byeB, 200, "", ""))
	if r := one(t, read()); r["cause"] != cdr.Admin {
		t.Fatalf("record %v", r)
	}
}

// Inbound number rules change what the B leg sees, not the caller's dialog:
// A's answer keeps the From the caller sent (RFC 3261 §8.2.6.2; review F2).
// req: SBC-010
func TestNumbersInKeepCallerDialog(t *testing.T) {
	g, _ := cdrRig(t, true, func(c *Config) {
		c.SBC = sbcEngine(t, `{"trunks": [{"name": "lo", "sources": ["127.0.0.0/8"],
		  "numbers_in": [{"field": "from", "match": "^caller$", "replace": "+8210"}]}]}`)
	})
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	bInv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(bInv, 486, "", ""))
	resp, _ := recv(t, g.caller, "SIP/2.0 486")
	if f := hdr(resp, "From"); strings.Contains(f, "+8210") || !strings.Contains(f, "caller") {
		t.Fatalf("A's answer From: %s", f)
	}
}

// The B leg's INVITE is built again after a 422: its number change is in
// the record once (design review D7, function review F10).
// req: CDR-002
func TestCDRNumbersOnceAfterRetry(t *testing.T) {
	g, read := cdrRig(t, true, func(c *Config) {
		c.SBC = sbcEngine(t, `{"trunks": [{"name": "lo", "sources": ["127.0.0.0/8"], "profile": "asterisk",
		  "numbers_out": [{"field": "ruri", "match": "^1002$", "replace": "+8230"}]}]}`)
	})
	g.send(g.caller, fmt.Sprintf("127.0.0.1:%d", g.port), g.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	bInv, from := recv(t, g.agent, "INVITE")
	g.send(g.agent, from.String(), reply(bInv, 422, "Min-SE: 3600\r\n", ""))
	bInv2, from := recv(t, g.agent, "INVITE")
	if !strings.Contains(bInv2, "Session-Expires: 3600") {
		t.Fatalf("no retry after 422:\n%s", bInv2)
	}
	g.send(g.agent, from.String(), reply(bInv2, 486, "", ""))
	recv(t, g.caller, "SIP/2.0 486")
	r := one(t, read())
	if ns, _ := r["numbers"].([]any); len(ns) != 1 {
		t.Fatalf("numbers %v", r["numbers"])
	}
}

// The Q.850 cause a peer gives goes into the record and, with the release,
// to the media process for the bot's end; the B leg's failure cause too
// (RSN-002, RSN-003).
// req: RSN-001, RSN-002, RSN-003
func TestCDRQ850(t *testing.T) {
	addr := func(g *rig) string { return fmt.Sprintf("127.0.0.1:%d", g.port) }
	var qm qMedia
	g, read := cdrRig(t, true, func(c *Config) { qm = qMedia{c.Media.(*fakeMedia)}; c.Media = qm })
	_, _, ok, from := g.connect(t)
	g.send(g.caller, addr(g), g.callerReq("BYE", 2, toTag(ok), "Reason: Q.850;cause=16;text=\"Normal call clearing\"\r\n", ""))
	bye, _ := recv(t, g.agent, "BYE")
	g.send(g.agent, from.String(), reply(bye, 200, "", ""))
	if r := one(t, read()); r["q850"] != 16.0 {
		t.Fatalf("caller's cause: %v", r)
	}
	if qm.has("release") == 0 || !strings.Contains(strings.Join(qm.log, "\n"), ";q850=16") {
		t.Fatalf("release without the cause: %v", qm.log)
	}
	g2, read2 := cdrRig(t, true, nil)
	g2.send(g2.caller, addr(g2), g2.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv")))
	bInv, bf := recv(t, g2.agent, "INVITE")
	g2.send(g2.agent, bf.String(), reply(bInv, 486, "Reason: Q.850;cause=17\r\n", ""))
	recv(t, g2.caller, "SIP/2.0 486")
	if r := one(t, read2()); r["q850"] != 17.0 {
		t.Fatalf("B leg's cause: %v", r)
	}
	// the caller's CANCEL carries the cause (RSN-001, function review)
	g3, read3 := cdrRig(t, true, nil)
	inv := g3.callerReq("INVITE", 1, "", "", sdpBody(30000, "sendrecv"))
	g3.send(g3.caller, addr(g3), inv)
	bInv3, bf3 := recv(t, g3.agent, "INVITE")
	g3.send(g3.agent, bf3.String(), reply(bInv3, 180, "", ""))
	recv(t, g3.caller, "SIP/2.0 180")
	cancel := strings.Replace(strings.Replace(inv, "INVITE sip:", "CANCEL sip:", 1), "CSeq: 1 INVITE", "CSeq: 1 CANCEL", 1)
	cancel = cancel[:strings.Index(cancel, "Content-Type:")] + "Reason: Q.850;cause=19\r\nContent-Length: 0\r\n\r\n"
	g3.send(g3.caller, addr(g3), cancel)
	recv(t, g3.caller, "SIP/2.0 487")
	c, _ := recv(t, g3.agent, "CANCEL")
	g3.send(g3.agent, bf3.String(), reply(c, 200, "", ""))
	g3.send(g3.agent, bf3.String(), reply(bInv3, 487, "", ""))
	if r := one(t, read3()); r["q850"] != 19.0 || r["cause"] != "cancelled" {
		t.Fatalf("CANCEL's cause: %v", r)
	}
}

// The release reason carries the cause past the Media interface.
func TestEndArgs(t *testing.T) {
	if a := endArgs("caller_hangup;q850=16"); a.Reason != "caller_hangup" || a.Q850 != 16 {
		t.Fatal(a)
	}
	if a := endArgs("bot_hangup"); a.Reason != "bot_hangup" || a.Q850 != 0 {
		t.Fatal(a)
	}
}
