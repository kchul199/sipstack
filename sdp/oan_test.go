package sdp

import (
	"errors"
	"strings"
	"testing"
)

func caps() Caps {
	return Caps{Addr: "192.0.2.10", Port: 20000, TelephoneEvent: 101}
}

func parseNL(t *testing.T, s string) *Session {
	t.Helper()
	x, err := Parse([]byte(strings.ReplaceAll(s, "\n", "\r\n")), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return x
}

const remoteOffer = `v=0
o=- 1 1 IN IP4 198.51.100.5
s=-
c=IN IP4 198.51.100.5
t=0 0
m=audio 30000 RTP/AVP 8 0 96
a=rtpmap:8 PCMA/8000
a=rtpmap:0 PCMU/8000
a=rtpmap:96 telephone-event/8000
a=sendrecv
`

// req: OAN-001
func TestOfferContents(t *testing.T) {
	o := NewOffer(caps(), 7, 1)
	b := string(o.Bytes())
	for _, w := range []string{"m=audio 20000 RTP/AVP 0 8 101", "a=rtpmap:0 PCMU/8000", "a=rtpmap:101 telephone-event/8000", "a=sendrecv", "o=- 7 1 IN IP4 192.0.2.10"} {
		if !strings.Contains(b, w) {
			t.Errorf("missing %q in\n%s", w, b)
		}
	}
	if _, err := Parse(o.Bytes(), Limits{}); err != nil {
		t.Fatal(err)
	}
}

// req: OAN-002
func TestAnswerKeepsMediaOrder(t *testing.T) {
	off := parseNL(t, remoteOffer+"m=video 40000 RTP/AVP 31\n")
	ans, err := Answer(off, caps(), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.Media) != 2 || ans.Media[0].Type != "audio" || ans.Media[1].Type != "video" || ans.Media[1].Port != 0 {
		t.Fatalf("%s", ans.Bytes())
	}
}

// req: OAN-003
func TestAnswerCodecs(t *testing.T) {
	off := parseNL(t, remoteOffer)
	ans, err := Answer(off, caps(), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	// our preference (PCMU first), their payload numbers, dtmf number kept
	if got := strings.Join(ans.Media[0].Formats, " "); got != "0 8 96" {
		t.Fatalf("formats %q", got)
	}
	only := parseNL(t, strings.Replace(strings.Replace(remoteOffer, "RTP/AVP 8 0 96", "RTP/AVP 96", 1), "a=rtpmap:8 PCMA/8000\na=rtpmap:0 PCMU/8000\n", "", 1))
	if _, err := Answer(only, caps(), 1, 1); !errors.Is(err, ErrNoCommonCodec) {
		t.Fatalf("err %v", err)
	}
	g := parseNL(t, "v=0\no=- 1 1 IN IP4 198.51.100.5\ns=-\nc=IN IP4 198.51.100.5\nt=0 0\nm=audio 30000 RTP/AVP 18\na=rtpmap:18 G729/8000\n")
	if _, err := Answer(g, caps(), 1, 1); !errors.Is(err, ErrNoCommonCodec) {
		t.Fatalf("g729 err %v", err)
	}
	var pe *ProtoError
	if _, err := Answer(g, caps(), 1, 1); errors.As(err, &pe) {
		t.Fatalf("g729 reported as a protocol error: %v", err)
	}
	// a browser offers PCMU and PCMA, but only in UDP/TLS/RTP/SAVPF (DTLS-SRTP):
	// still 488 (ErrNoCommonCodec), and the reason names the protocol, not the codecs
	web := parseNL(t, "v=0\no=- 1 1 IN IP4 198.51.100.5\ns=-\nc=IN IP4 198.51.100.5\nt=0 0\nm=audio 9 UDP/TLS/RTP/SAVPF 111 0 8\na=rtpmap:111 opus/48000/2\na=rtpmap:0 PCMU/8000\na=rtpmap:8 PCMA/8000\n")
	_, err = Answer(web, caps(), 1, 1)
	if !errors.Is(err, ErrNoCommonCodec) || !errors.As(err, &pe) || pe.Proto != "UDP/TLS/RTP/SAVPF" || !strings.Contains(err.Error(), "UDP/TLS/RTP/SAVPF") {
		t.Fatalf("browser offer err %v", err)
	}
}

// req: OAN-004
func TestAnswerDirection(t *testing.T) {
	cases := []struct{ off, ours, want Direction }{
		{SendRecv, SendRecv, SendRecv}, {SendOnly, SendRecv, RecvOnly},
		{RecvOnly, SendRecv, SendOnly}, {Inactive, SendRecv, Inactive},
		{SendRecv, RecvOnly, RecvOnly}, {SendOnly, SendOnly, Inactive},
	}
	for _, c := range cases {
		if got := AnswerDirection(c.off, c.ours); got != c.want {
			t.Errorf("%v/%v = %v want %v", c.off, c.ours, got, c.want)
		}
	}
}

// req: OAN-005
func TestAnswerDTMF(t *testing.T) {
	off := parseNL(t, remoteOffer)
	ans, _ := Answer(off, caps(), 1, 1)
	if !strings.Contains(string(ans.Bytes()), "a=rtpmap:96 telephone-event/8000") {
		t.Fatalf("%s", ans.Bytes())
	}
	c := caps()
	c.TelephoneEvent = 0
	ans, _ = Answer(off, c, 1, 1)
	if strings.Contains(string(ans.Bytes()), "telephone-event") {
		t.Fatal("dtmf offered while disabled")
	}
}

// req: OAN-002
func TestAnswerReparses(t *testing.T) {
	ans, _ := Answer(parseNL(t, remoteOffer), caps(), 1, 1)
	re, err := Parse(ans.Bytes(), Limits{})
	if err != nil || string(re.Bytes()) != string(ans.Bytes()) {
		t.Fatal(err)
	}
}

// req: OAN-009
func TestSending(t *testing.T) {
	l := NewOffer(caps(), 1, 1)
	r := parseNL(t, remoteOffer)
	if !Sending(l, r) {
		t.Fatal("should send")
	}
	if Sending(Hold(l), parseNL(t, strings.Replace(remoteOffer, "a=sendrecv", "a=recvonly", 1))) != true {
		t.Fatal("sendonly to recvonly should send")
	}
	if Sending(l, parseNL(t, strings.Replace(remoteOffer, "a=sendrecv", "a=sendonly", 1))) {
		t.Fatal("peer cannot receive")
	}
	if Sending(l, parseNL(t, strings.Replace(remoteOffer, "c=IN IP4 198.51.100.5", "c=IN IP4 0.0.0.0", 1))) {
		t.Fatal("0.0.0.0 is hold")
	}
}

// req: OAN-008
func TestVersionRules(t *testing.T) {
	n := NewNegotiator(42)
	o1 := NewOffer(caps(), 0, 0)
	if err := n.SendOffer(o1); err != nil || o1.Origin.Version != 1 || o1.Origin.ID != 42 {
		t.Fatal(err, o1.Origin)
	}
	if err := n.ReceiveAnswer(parseNL(t, remoteOffer)); err != nil {
		t.Fatal(err)
	}
	same := NewOffer(caps(), 0, 0)
	n.SendOffer(same)
	if same.Origin.Version != 1 {
		t.Fatalf("unchanged content bumped to %d", same.Origin.Version)
	}
	n.ReceiveAnswer(parseNL(t, remoteOffer))
	h := Hold(n.Local())
	n.SendOffer(h)
	if h.Origin.Version != 2 {
		t.Fatalf("hold version %d", h.Origin.Version)
	}
}

// req: OAN-009
func TestHoldResume(t *testing.T) {
	o := NewOffer(caps(), 1, 1)
	h := Hold(o)
	if h.Direction(&h.Media[0]) != SendOnly || o.Direction(&o.Media[0]) != SendRecv {
		t.Fatal("hold must not touch the original")
	}
	r := Resume(h)
	if r.Direction(&r.Media[0]) != SendRecv {
		t.Fatal("resume")
	}
	if !h.OnHold() {
		t.Fatal("OnHold")
	}
}

// req: OAN-010
func TestOneOfferAtATime(t *testing.T) {
	n := NewNegotiator(1)
	if err := n.SendOffer(NewOffer(caps(), 0, 0)); err != nil {
		t.Fatal(err)
	}
	if err := n.SendOffer(NewOffer(caps(), 0, 0)); !errors.Is(err, ErrOfferPending) {
		t.Fatal("second offer allowed")
	}
	if err := n.ReceiveOffer(parseNL(t, remoteOffer)); !errors.Is(err, ErrOfferPending) || n.ConflictStatus() != 491 {
		t.Fatal("glare")
	}
	n.Rollback()
	if n.Pending() {
		t.Fatal("rollback")
	}
	n.ReceiveOffer(parseNL(t, remoteOffer))
	if n.ConflictStatus() != 500 {
		t.Fatal("500 expected")
	}
	if err := n.SendAnswer(NewOffer(caps(), 0, 0)); err != nil {
		t.Fatal(err)
	}
	if err := n.ReceiveAnswer(nil); !errors.Is(err, ErrNoOffer) {
		t.Fatal("answer without offer")
	}
}

func TestCloneIndependent(t *testing.T) {
	o := NewOffer(caps(), 1, 1)
	c := o.Clone()
	c.SetDirection(Inactive)
	c.Media[0].Formats[0] = "99"
	if o.Media[0].Formats[0] != "0" || o.Direction(&o.Media[0]) != SendRecv {
		t.Fatal("clone shares state")
	}
}

// G.722 is PT 9 with an 8000 clock in our offer, and an offer of it is
// answered with it when we allow it (COD-009).
// req: COD-009
func TestG722Codec(t *testing.T) {
	c := caps()
	c.Codec = []Codec{G722, PCMU}
	b := string(NewOffer(c, 1, 1).Bytes())
	if !strings.Contains(b, "m=audio 20000 RTP/AVP 9 0 101") || !strings.Contains(b, "a=rtpmap:9 G722/8000") {
		t.Fatalf("offer:\n%s", b)
	}
	off := parseNL(t, strings.Replace(strings.Replace(remoteOffer, "RTP/AVP 8 0 96", "RTP/AVP 9 0 96", 1), "a=rtpmap:8 PCMA/8000", "a=rtpmap:9 G722/8000", 1))
	ans, err := Answer(off, c, 2, 1)
	if err != nil || ans.Media[0].Formats[0] != "9" {
		t.Fatalf("answer %v: %s", err, ans.Bytes())
	}
	ans, err = Answer(off, caps(), 2, 1) // not allowed: G.711
	if err != nil || ans.Media[0].Formats[0] != "0" {
		t.Fatalf("answer without G.722 %v: %s", err, ans.Bytes())
	}
}
