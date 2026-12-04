package sdp

import (
	"strings"
	"testing"
)

// Our offer is lite with credentials, a host candidate and rtcp-mux; an
// answer to an ICE offer carries ours (rtcp-mux only if asked), an answer
// to a plain offer none; the peer's credentials are read back.
// req: ICE-008, ICE-013
func TestICESDP(t *testing.T) {
	cr, err := NewICECreds()
	if err != nil || len(cr.Ufrag) < 4 || len(cr.Pwd) < 22 || strings.ContainsAny(cr.Ufrag+cr.Pwd, "-_=") {
		t.Fatalf("%+v %v", cr, err)
	}
	c := Caps{Addr: "192.0.2.10", Port: 40000, ICE: &cr}
	off := string(NewOffer(c, 1, 1).Bytes())
	for _, want := range []string{"a=ice-lite", "a=ice-ufrag:" + cr.Ufrag, "a=ice-pwd:" + cr.Pwd, "a=candidate:1 1 UDP 2130706431 192.0.2.10 40000 typ host", "a=rtcp-mux"} {
		if !strings.Contains(off, want) {
			t.Fatalf("offer without %q:\n%s", want, off)
		}
	}
	peer := "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\na=ice-ufrag:peer\r\na=ice-pwd:peerpasswordpeerpassword\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\n" +
		"m=audio 50000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
	o, err := Parse([]byte(peer), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if rc, ok := o.RemoteICE(&o.Media[0]); !ok || rc.Ufrag != "peer" {
		t.Fatalf("remote %+v", rc)
	}
	a, err := Answer(o, c, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(a.Bytes()); !strings.Contains(s, "a=ice-lite") || !strings.Contains(s, "a=ice-ufrag:"+cr.Ufrag) || strings.Contains(s, "rtcp-mux") {
		t.Fatalf("answer to ICE without mux:\n%s", s)
	}
	o2, _ := Parse([]byte(strings.Replace(peer, "a=rtpmap:0 PCMU/8000\r\n", "a=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\n", 1)), Limits{})
	if a2, _ := Answer(o2, c, 2, 1); !strings.Contains(string(a2.Bytes()), "a=rtcp-mux") || !o2.Media[0].RTCPMux() {
		t.Fatal("rtcp-mux not answered")
	}
	plain, _ := Parse([]byte(strings.Replace(strings.Replace(peer, "a=ice-ufrag:peer\r\n", "", 1), "a=ice-pwd:peerpasswordpeerpassword\r\n", "", 1)), Limits{})
	if a3, _ := Answer(plain, c, 2, 1); strings.Contains(string(a3.Bytes()), "ice") {
		t.Fatalf("ICE in the answer to a plain offer:\n%s", string(a3.Bytes()))
	}
}
