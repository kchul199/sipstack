package mediasrv

import (
	"context"
	"net"
	"testing"
	"time"

	"sipstack/dtls"
	"sipstack/mctl"
	"sipstack/srtp"
)

// peerHandshake plays a browser: the DTLS client on a UDP socket.
func peerHandshake(t *testing.T, pc *net.UDPConn, to *net.UDPAddr, cert *dtls.Certificate, theirs string) (*dtls.Conn, error) {
	t.Helper()
	fp, err := dtls.ParseFingerprint(theirs)
	if err != nil {
		t.Fatal(err)
	}
	c := dtls.New(dtls.Config{Role: dtls.Client, Cert: cert, PeerFingerprints: []dtls.Fingerprint{fp}})
	send := func(ds [][]byte) {
		for _, d := range ds {
			_, _ = pc.WriteToUDP(d, to)
		}
	}
	send(c.Start(time.Now()))
	buf := make([]byte, 2048)
	end := time.Now().Add(5 * time.Second)
	for !c.Done() && time.Now().Before(end) {
		_ = pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, _, rerr := pc.ReadFromUDP(buf)
		if rerr != nil {
			send(c.Timeout(time.Now()))
			continue
		}
		if dtls.Classify(buf[:n]) != dtls.KindDTLS {
			continue
		}
		out, herr := c.Handle(buf[:n], to.String(), time.Now())
		send(out)
		if herr != nil {
			return c, herr
		}
	}
	return c, nil
}

// req: DTL-011, DTL-016, DTL-018
func TestDTLSLegOverMctl(t *testing.T) {
	cert, err := dtls.NewCertificate(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	g := newRig(t, Config{DTLSCert: cert})
	pa, aaddr := udp(t)
	pb, baddr := udp(t)
	a := g.do(t, "alloc", "c-3-41", nil)
	b := g.do(t, "alloc", "c-3-42", nil)
	fp, _ := a["fingerprint"].(string)
	if fp != cert.Fingerprint().String() {
		t.Fatalf("alloc fingerprint %q", fp)
	}
	browser, _ := dtls.NewCertificate(time.Hour)
	g.do(t, "start", "c-3-41", mctl.StartArgs{Remote: aaddr, PT: 0, DTMFPT: 101, Mode: "bridge_only",
		DTLS: &mctl.DTLSArgs{Setup: "passive", Fingerprints: []string{browser.Fingerprint().String()}}})
	g.do(t, "start", "c-3-42", map[string]any{"remote": baddr, "pt": 0, "dtmf_pt": 101, "mode": "bridge_only"})
	for _, id := range []string{"c-3-41", "c-3-42"} {
		g.do(t, "send", id, map[string]any{"on": true})
	}
	g.do(t, "bridge", "c-3-41", map[string]any{"peer": "c-3-42"})
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(a["rtp"].(float64))}
	// before the handshake, plain RTP from the browser's address is dropped
	_, _ = pa.WriteToUDP(rtp(1, 0, make([]byte, 160)), dst)
	if n, _ := count(pb, 100*time.Millisecond); n != 0 {
		t.Fatalf("%d plain packets passed before the handshake", n)
	}
	c, err := peerHandshake(t, pa, dst, browser, fp)
	if err != nil || !c.Done() {
		t.Fatalf("handshake: %v", err)
	}
	k, _ := c.Keys()
	tx, _ := srtp.New(srtp.AESCM128HMACSHA180, k.Local)
	for i := 0; i < 5; i++ {
		sp, _ := tx.ProtectRTP(nil, rtp(uint16(10+i), 0, make([]byte, 160)))
		_, _ = pa.WriteToUDP(sp, dst)
	}
	if n, pts := count(pb, 300*time.Millisecond); n != 5 || pts[0] != 5 {
		t.Fatalf("plain side got %d %v", n, pts)
	}
	// the plain side's audio goes to the browser encrypted with the exported key
	rx, _ := srtp.New(srtp.AESCM128HMACSHA180, k.Remote)
	bdst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(b["rtp"].(float64))}
	for i := 0; i < 5; i++ {
		_, _ = pb.WriteToUDP(rtp(uint16(i), 0, make([]byte, 160)), bdst)
	}
	ok := 0
	buf := make([]byte, 1500)
	_ = pa.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	for {
		n, _, err := pa.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if _, err := rx.UnprotectRTP(nil, buf[:n]); err == nil {
			ok++
		}
	}
	if ok < 5 {
		t.Fatalf("browser decrypted %d packets", ok)
	}
	if g.srv.Stats.DTLSOK.Load() != 1 {
		t.Fatal("handshake not counted")
	}
	// the same DTLS arguments on update keep the association (DTL-016)
	g.do(t, "update", "c-3-41", mctl.StartArgs{Remote: aaddr, PT: 0, DTMFPT: 101,
		DTLS: &mctl.DTLSArgs{Setup: "passive", Fingerprints: []string{browser.Fingerprint().String()}}})
	sp, _ := tx.ProtectRTP(nil, rtp(20, 0, make([]byte, 160)))
	_, _ = pa.WriteToUDP(sp, dst)
	if n, _ := count(pb, 200*time.Millisecond); n != 1 {
		t.Fatal("update restarted the association")
	}
}

// req: DTL-009, DTL-020
func TestDTLSFailureEvent(t *testing.T) {
	cert, _ := dtls.NewCertificate(time.Hour)
	g := newRig(t, Config{DTLSCert: cert})
	pa, aaddr := udp(t)
	a := g.do(t, "alloc", "c-3-51", nil)
	other, _ := dtls.NewCertificate(time.Hour)
	browser, _ := dtls.NewCertificate(time.Hour)
	g.do(t, "start", "c-3-51", mctl.StartArgs{Remote: aaddr, PT: 0, DTMFPT: 101, Mode: "echo",
		DTLS: &mctl.DTLSArgs{Setup: "passive", Fingerprints: []string{other.Fingerprint().String()}}})
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(a["rtp"].(float64))}
	_, _ = peerHandshake(t, pa, dst, browser, a["fingerprint"].(string))
	waitUntil(t, "dtls_failed event", func() bool { return g.events(mctl.EvDTLSFailed) == 1 })
	if g.srv.Stats.DTLSFingerprint.Load() != 1 {
		t.Fatal("not counted as fingerprint")
	}
	// without a certificate the media process refuses DTLS legs
	g2 := newRig(t, Config{})
	g2.do(t, "alloc", "c-3-52", nil)
	err := g2.c.Do(context.Background(), "start", "c-3-52", mctl.StartArgs{Remote: aaddr, PT: 0,
		DTLS: &mctl.DTLSArgs{Setup: "active", Fingerprints: []string{browser.Fingerprint().String()}}}, nil)
	if err == nil {
		t.Fatal("DTLS leg accepted without a certificate")
	}
	for _, bad := range []mctl.DTLSArgs{{Setup: "holdconn", Fingerprints: []string{browser.Fingerprint().String()}}, {Setup: "active"}, {Setup: "active", Fingerprints: []string{"x"}}} {
		g.do(t, "alloc", "c-3-53", nil)
		if err := g.c.Do(context.Background(), "start", "c-3-53", mctl.StartArgs{Remote: aaddr, PT: 0, DTLS: &bad}, nil); err == nil {
			t.Fatalf("%+v accepted", bad)
		}
		g.do(t, "release", "c-3-53", nil)
	}
}
