package mediasrv

import (
	"net"
	"testing"
	"time"

	"sipstack/mctl"
	"sipstack/stun"
)

// A leg started with ICE credentials answers connectivity checks on its
// RTP port and takes the nominated path (the client is not at the SDP's
// address); a release ends it.
// req: ICE-009, ICE-011, ICE-012
func TestLegICE(t *testing.T) {
	g := newRig(t, Config{})
	_, sdpAddr := udp(t) // the default candidate in the SDP
	client, _ := udp(t)  // where the browser really is
	a := g.do(t, "alloc", "c-3-41", nil)
	g.do(t, "start", "c-3-41", mctl.StartArgs{Remote: sdpAddr, PT: 0, Mode: "echo",
		ICE: &mctl.ICEArgs{LocalUfrag: "ours", LocalPwd: "ourpasswordourpassword12", RemoteUfrag: "brws", RemotePwd: "browserpasswordbrowser1", RTCPMux: true}})
	g.do(t, "send", "c-3-41", map[string]any{"on": true})
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(a["rtp"].(float64))}
	req := stun.New(stun.BindingRequest, [12]byte{7}).Add(stun.AttrUsername, []byte("ours:brws")).
		Add(stun.AttrICEControlling, make([]byte, 8)).Add(stun.AttrUseCandidate, nil).
		Integrity([]byte("ourpasswordourpassword12")).Fingerprint().Bytes()
	_, _ = client.WriteToUDP(req, dst)
	buf := make([]byte, 1500)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotSTUN, gotRTP := false, false
	for !gotSTUN || !gotRTP {
		n, _, err := client.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("stun %v rtp %v: %v", gotSTUN, gotRTP, err)
		}
		if stun.IsSTUN(buf[:n]) {
			m, _ := stun.Parse(buf[:n])
			gotSTUN = m.Type == stun.BindingSuccess
		} else if n > 12 && buf[0]>>6 == 2 && buf[1] < 128 {
			gotRTP = true // our media follows the nominated path
		}
	}
	g.do(t, "release", "c-3-41", nil)
}
