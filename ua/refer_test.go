package ua

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"sipstack/syntax"
)

type referRig struct {
	e    *env
	s    *Server
	d    *Dialog
	tag  string
	evs  []ReferEvent
	cseq int
}

func newReferRig(t *testing.T) *referRig {
	t.Helper()
	e, s, _ := newUpdServer(t, ServerConfig{})
	a := s.app.(*updApp)
	d, tag := confirm(t, s, a.app, "")
	return &referRig{e: e, s: s, d: d, tag: tag, cseq: 20}
}

func (r *referRig) refer(t *testing.T, o ReferOpts) *syntax.Message {
	t.Helper()
	if o.Target == "" {
		o.Target = "sip:1002@pbx.example"
	}
	if err := r.s.Refer(r.d, o, func(ev ReferEvent) { r.evs = append(r.evs, ev) }); err != nil {
		t.Fatal(err)
	}
	return r.e.byes[len(r.e.byes)-1]
}

// notify sends a NOTIFY of the peer with a sipfrag body (or none).
func (r *referRig) notify(t *testing.T, event, state, frag string) *fakeTx {
	t.Helper()
	r.cseq++
	m := mk(t, "NOTIFY", r.d.ID.CallID, r.d.ID.RemoteTag, r.tag, strconv.Itoa(r.cseq),
		"Event: "+event+"\r\nSubscription-State: "+state+"\r\nContent-Type: message/sipfrag;version=2.0\r\n")
	m.Body = []byte(frag)
	tx := &fakeTx{req: m}
	r.s.OnRequest(tx, m)
	return tx
}

func (r *referRig) answer(t *testing.T, req *syntax.Message, code int, extra ...string) {
	t.Helper()
	resp := syntax.NewResponse(req, code, "")
	for i := 0; i+1 < len(extra); i += 2 {
		resp.Headers.Add(extra[i], extra[i+1])
	}
	r.e.tus[len(r.e.tus)-1].OnResponse(nil, resp)
}

func (r *referRig) byes() int {
	n := 0
	for _, m := range r.e.byes {
		if m.Method == "BYE" {
			n++
		}
	}
	return n
}

// req: RFR-001, RFR-002, RFR-003
func TestReferRequest(t *testing.T) {
	r := newReferRig(t)
	req := r.refer(t, ReferOpts{ReferredBy: "sip:bot@example.com", NoSub: true})
	cs, _ := req.CSeq()
	if req.Method != "REFER" || cs.Method != "REFER" || req.Headers.Count("Refer-To") != 1 {
		t.Fatalf("%s %v", req.Method, cs)
	}
	if v := hdr1(req, "Refer-To"); v != "<sip:1002@pbx.example>" {
		t.Errorf("Refer-To %q", v)
	}
	if v := hdr1(req, "Referred-By"); v != "<sip:bot@example.com>" {
		t.Errorf("Referred-By %q", v)
	}
	if !hasTag(req, "norefersub", "Supported") || hdr1(req, "Refer-Sub") != "false" || hdr1(req, "Contact") == "" {
		t.Errorf("Supported/Refer-Sub/Contact: %q %q", hdr1(req, "Supported"), hdr1(req, "Refer-Sub"))
	}
	if al := hdr1(req, "Allow"); !strings.Contains(al, "REFER") || !strings.Contains(al, "NOTIFY") {
		t.Errorf("Allow %q", al)
	}
}

// req: RFR-004, RFR-009, RFR-011
func TestReferOutcomes(t *testing.T) {
	// refused: the call stays
	r := newReferRig(t)
	req := r.refer(t, ReferOpts{})
	if err := r.s.Refer(r.d, ReferOpts{Target: "sip:x@y"}, nil); err != ErrReferBusy {
		t.Fatalf("second transfer: %v", err)
	}
	r.answer(t, req, 403)
	if len(r.evs) != 1 || r.evs[0] != (ReferEvent{ReferDone, 403}) || r.byes() != 0 || r.d.State != Confirmed {
		t.Fatalf("refused: %v byes %d", r.evs, r.byes())
	}
	// accepted, the new call fails: the call stays
	req = r.refer(t, ReferOpts{})
	r.answer(t, req, 202)
	r.notify(t, "refer", "active;expires=60", "SIP/2.0 100 Trying\r\n")
	r.notify(t, "refer", "terminated;reason=noresource", "SIP/2.0 486 Busy Here\r\n")
	want := []ReferEvent{{ReferDone, 403}, {ReferAccepted, 202}, {ReferProgress, 100}, {ReferDone, 486}}
	if len(r.evs) != 4 || r.evs[1] != want[1] || r.evs[2] != want[2] || r.evs[3] != want[3] || r.byes() != 0 {
		t.Fatalf("486: %v byes %d", r.evs, r.byes())
	}
	// accepted, the new call answers: BYE (RFR-009)
	req = r.refer(t, ReferOpts{})
	r.answer(t, req, 202)
	r.notify(t, "refer;id="+strconv.Itoa(int(mustCSeq(req))), "terminated;reason=noresource", "SIP/2.0 200 OK\r\n")
	if last := r.evs[len(r.evs)-1]; last != (ReferEvent{ReferDone, 200}) || r.byes() != 1 || r.d.State != Terminated {
		t.Fatalf("200: %v byes %d state %v", r.evs, r.byes(), r.d.State)
	}
	// KeepCall: no BYE
	r2 := newReferRig(t)
	req = r2.refer(t, ReferOpts{KeepCall: true})
	r2.answer(t, req, 202)
	r2.notify(t, "refer", "terminated", "SIP/2.0 200 OK\r\n")
	if r2.byes() != 0 || r2.d.State != Confirmed {
		t.Fatalf("KeepCall: byes %d", r2.byes())
	}
}

func mustCSeq(m *syntax.Message) uint32 { cs, _ := m.CSeq(); return cs.Num }

// req: RFR-005
func TestReferNoSub(t *testing.T) {
	r := newReferRig(t)
	req := r.refer(t, ReferOpts{NoSub: true})
	r.answer(t, req, 202, "Refer-Sub", "false")
	if len(r.evs) != 2 || r.evs[1] != (ReferEvent{ReferDone, 202}) || r.byes() != 1 {
		t.Fatalf("%v byes %d", r.evs, r.byes())
	}
}

// req: RFR-006, RFR-007, RFR-008
func TestReferNotify(t *testing.T) {
	r := newReferRig(t)
	if tx := r.notify(t, "refer", "active", "SIP/2.0 100 Trying\r\n"); last(tx).StatusCode != 481 {
		t.Fatalf("NOTIFY without a transfer: %v", codes(tx))
	}
	req := r.refer(t, ReferOpts{})
	r.answer(t, req, 202)
	if tx := r.notify(t, "refer;id=9999", "active", "SIP/2.0 100 Trying\r\n"); last(tx).StatusCode != 481 {
		t.Fatalf("wrong id: %v", codes(tx))
	}
	if tx := r.notify(t, "presence", "active", ""); last(tx).StatusCode != 481 {
		t.Fatalf("other package: %v", codes(tx))
	}
	bad := ReferStats.NotifyBad.Load()
	if tx := r.notify(t, "refer", "active", "garbage"); last(tx).StatusCode != 200 || ReferStats.NotifyBad.Load() != bad+1 {
		t.Fatalf("bad sipfrag: %v", codes(tx))
	}
	if len(r.evs) != 1 {
		t.Fatalf("bad sipfrag used as a result: %v", r.evs)
	}
	r.notify(t, "refer", "terminated;reason=timeout", "SIP/2.0 180 Ringing\r\n")
	if ev := r.evs[len(r.evs)-1]; ev != (ReferEvent{ReferDone, 0}) || r.byes() != 0 {
		t.Fatalf("terminated without final: %v", r.evs)
	}
	for _, c := range []struct {
		in   string
		code int
		ok   bool
	}{{"SIP/2.0 200 OK\r\n", 200, true}, {"SIP/2.0 603 Decline", 603, true}, {"HTTP/1.1 200 OK", 0, false}, {"SIP/2.0 99 x", 0, false}} {
		if code, ok := SipfragStatus([]byte(c.in)); code != c.code || ok != c.ok {
			t.Errorf("%q: %d %v", c.in, code, ok)
		}
	}
}

// A NOTIFY that overtakes the 202 of the REFER is taken (RFC 6665
// §4.1.2.4): its final status is the result, and the late 202 changes
// nothing (rfc review R4: it used to get 481 and the result was lost).
// req: RFR-006, RFR-007
func TestReferNotifyBefore202(t *testing.T) {
	r := newReferRig(t)
	req := r.refer(t, ReferOpts{})
	if tx := r.notify(t, "refer", "terminated;reason=noresource", "SIP/2.0 200 OK\r\n"); last(tx).StatusCode != 200 {
		t.Fatalf("early NOTIFY: %v", codes(tx))
	}
	r.answer(t, req, 202)
	if len(r.evs) == 0 {
		t.Fatal("no result")
	}
	if ev := r.evs[len(r.evs)-1]; ev != (ReferEvent{ReferDone, 200}) {
		t.Fatalf("result %v", r.evs)
	}
}

// req: RFR-010
func TestReferTimeout(t *testing.T) {
	r := newReferRig(t)
	req := r.refer(t, ReferOpts{})
	r.answer(t, req, 202)
	r.e.run(59 * time.Second)
	if len(r.evs) != 1 {
		t.Fatalf("early end: %v", r.evs)
	}
	r.e.run(2 * time.Second)
	if ev := r.evs[len(r.evs)-1]; ev != (ReferEvent{ReferDone, 0}) || r.d.refer != nil {
		t.Fatalf("no timeout: %v", r.evs)
	}
	// the dialog ending also ends it
	r2 := newReferRig(t)
	req = r2.refer(t, ReferOpts{})
	r2.answer(t, req, 202)
	r2.s.UAS.End(r2.d)
	if ev := r2.evs[len(r2.evs)-1]; ev != (ReferEvent{ReferDone, 0}) {
		t.Fatalf("dialog end: %v", r2.evs)
	}
}

type referApp struct {
	*updApp
	got    []*InRefer
	accept bool
}

func (a *referApp) OnRefer(r *InRefer) {
	a.got = append(a.got, r)
	if a.accept {
		_ = r.Accept()
	} else {
		_ = r.Reject(603)
	}
}

func inRefer(t *testing.T, d *Dialog, tag, extra string) *fakeTx {
	m := mk(t, "REFER", d.ID.CallID, d.ID.RemoteTag, tag, "30", "Contact: <sip:alice@192.0.2.10>\r\n"+extra)
	return &fakeTx{req: m}
}

// req: RFR-012, RFR-013, RFR-015
func TestIncomingReferPolicy(t *testing.T) {
	r := newReferRig(t) // no ReferHandler
	tx := inRefer(t, r.d, r.tag, "Refer-To: <sip:1003@pbx.example>\r\n")
	r.s.OnRequest(tx, tx.req)
	if last(tx).StatusCode != 403 {
		t.Fatalf("no handler: %v", codes(tx))
	}
	if strings.Contains(r.s.allow, "REFER") {
		t.Fatal("REFER in Allow without a handler")
	}
	e := newEnv()
	ra := &referApp{updApp: &updApp{app: &app{}}}
	s := NewServer(ServerConfig{Contact: "sip:bot@198.51.100.5:5060"}, newUAS(e, Config{}), ra)
	d, tag := confirm(t, s, ra.app, "")
	if !strings.Contains(s.allow, "REFER") {
		t.Fatalf("Allow %q", s.allow)
	}
	for _, c := range []struct {
		extra string
		code  int
	}{
		{"", 400},
		{"Refer-To: <sip:a@x>\r\nRefer-To: <sip:b@x>\r\n", 400},
		{"Refer-To: <mailto:a@x>\r\n", 403},
	} {
		tx := inRefer(t, d, tag, c.extra)
		s.OnRequest(tx, tx.req)
		if last(tx).StatusCode != c.code {
			t.Errorf("%q: %v", c.extra, codes(tx))
		}
	}
	// outside a dialog
	out := &fakeTx{req: mk(t, "REFER", "other", "ft", "", "1", "Refer-To: <sip:a@x>\r\n")}
	s.OnRequest(out, out.req)
	if last(out).StatusCode != 403 {
		t.Fatalf("out of dialog: %v", codes(out))
	}
	// the policy decides
	tx = inRefer(t, d, tag, "Refer-To: <sip:1003@pbx.example>\r\n")
	s.OnRequest(tx, tx.req)
	if last(tx).StatusCode != 603 || len(ra.got) != 1 || ra.got[0].Target.User != "1003" {
		t.Fatalf("policy reject: %v", codes(tx))
	}
}

// req: RFR-014
func TestIncomingReferNotifies(t *testing.T) {
	e := newEnv()
	ra := &referApp{updApp: &updApp{app: &app{}}, accept: true}
	s := NewServer(ServerConfig{Contact: "sip:bot@198.51.100.5:5060"}, newUAS(e, Config{}), ra)
	d, tag := confirm(t, s, ra.app, "")
	tx := inRefer(t, d, tag, "Refer-To: <sip:1003@pbx.example>\r\n")
	s.OnRequest(tx, tx.req)
	if last(tx).StatusCode != 202 || len(e.byes) != 1 {
		t.Fatalf("accept: %v sent %d", codes(tx), len(e.byes))
	}
	n := e.byes[0]
	if n.Method != "NOTIFY" || hdr1(n, "Event") != "refer;id=30" || !strings.HasPrefix(hdr1(n, "Subscription-State"), "active") ||
		string(n.Body) != "SIP/2.0 100 Trying\r\n" || !strings.HasPrefix(hdr1(n, "Content-Type"), "message/sipfrag") {
		t.Fatalf("first NOTIFY: %s %q %q %q", n.Method, hdr1(n, "Event"), hdr1(n, "Subscription-State"), n.Body)
	}
	if err := ra.got[0].Notify(200); err != nil {
		t.Fatal(err)
	}
	f := e.byes[1]
	if hdr1(f, "Subscription-State") != "terminated;reason=noresource" || string(f.Body) != "SIP/2.0 200 OK\r\n" {
		t.Fatalf("final NOTIFY: %q %q", hdr1(f, "Subscription-State"), f.Body)
	}
	_ = ra.got[0].Notify(486) // after the final one nothing more is sent
	if len(e.byes) != 2 {
		t.Fatalf("NOTIFY after the final: %d", len(e.byes))
	}
}
