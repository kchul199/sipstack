package b2b

import (
	"sipstack/mctl"
	"sipstack/sdp"
)

// iceOf is the ICE-lite setting of a leg: both SDPs carry credentials on
// their audio (ours in local, the peer's in remote; ICE-008, ICE-009),
// RTCP on the RTP port when both said rtcp-mux (ICE-013). Nil: no ICE.
func iceOf(local, remote *sdp.Session) *mctl.ICEArgs {
	lm, rm := audioOf(local), audioOf(remote)
	if lm == nil || rm == nil {
		return nil
	}
	lc, ok1 := local.RemoteICE(lm)
	rc, ok2 := remote.RemoteICE(rm)
	if !ok1 || !ok2 {
		return nil
	}
	return &mctl.ICEArgs{LocalUfrag: lc.Ufrag, LocalPwd: lc.Pwd, RemoteUfrag: rc.Ufrag, RemotePwd: rc.Pwd, RTCPMux: lm.RTCPMux() && rm.RTCPMux()}
}

func audioOf(s *sdp.Session) *sdp.Media {
	if s == nil {
		return nil
	}
	for i := range s.Media {
		if m := &s.Media[i]; m.Type == "audio" && m.Port != 0 {
			return m
		}
	}
	return nil
}

// renewICE gives the caller's leg new ICE credentials when its new offer
// restarts ICE (new ufrag or password, RFC 8445 §9, ICE-014): both sides
// change, so our answer carries new ones too. Call it before the answer is
// built from capsA.
func (st *state) renewICE(off *sdp.Session) {
	if st.capsA.ICE == nil || off == nil || st.negA == nil {
		return
	}
	om, pm := audioOf(off), audioOf(st.negA.Remote())
	if om == nil || pm == nil {
		return
	}
	nc, ok := off.RemoteICE(om)
	pc, had := st.negA.Remote().RemoteICE(pm)
	if !ok || !had || nc == pc {
		return
	}
	if cr, err := sdp.NewICECreds(); err == nil {
		st.capsA.ICE = &cr
	}
}
