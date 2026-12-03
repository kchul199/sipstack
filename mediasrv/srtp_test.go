package mediasrv

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sipstack/mctl"
	"sipstack/media"
	"sipstack/srtp"
)

// A bridge between an SRTP leg and a plain one: the SRTP peer's packets come
// out plain on the other leg, and the plain peer's come back encrypted with
// the leg's key. The keys reach the media process over mctl only. Bad SRTP
// arguments are refused.
// req: SRT-018, SRT-020, SRT-022
func TestBridgeSRTPToPlain(t *testing.T) {
	g := newRig(t, Config{})
	pa, aaddr := udp(t)
	pb, baddr := udp(t)
	ours, theirs := bytes.Repeat([]byte{1}, 30), bytes.Repeat([]byte{2}, 30)
	a := g.do(t, "alloc", "c-3-1", nil)
	b := g.do(t, "alloc", "c-3-2", nil)
	g.do(t, "start", "c-3-1", mctl.StartArgs{Remote: aaddr, PT: 0, DTMFPT: 101, Mode: "bridge_only",
		SRTP: &mctl.SRTPArgs{Suite: "AES_CM_128_HMAC_SHA1_80", Tx: ours, Rx: theirs}})
	g.do(t, "start", "c-3-2", map[string]any{"remote": baddr, "pt": 0, "dtmf_pt": 101, "mode": "bridge_only"})
	for _, id := range []string{"c-3-1", "c-3-2"} {
		g.do(t, "send", id, map[string]any{"on": true})
	}
	g.do(t, "bridge", "c-3-1", map[string]any{"peer": "c-3-2"})
	peerTx, _ := srtp.New(srtp.AESCM128HMACSHA180, theirs) // the SRTP peer sends with its own key
	peerRx, _ := srtp.New(srtp.AESCM128HMACSHA180, ours)   // and receives with ours
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(a["rtp"].(float64))}
	for i := 0; i < 5; i++ {
		sp, _ := peerTx.ProtectRTP(nil, rtp(uint16(i), 0, make([]byte, 160)))
		_, _ = pa.WriteToUDP(sp, dst)
	}
	_, _ = pa.WriteToUDP(rtp(99, 0, make([]byte, 160)), dst) // plain on the SRTP leg: dropped
	if n, pts := count(pb, 200*time.Millisecond); n != 5 || pts[0] != 5 {
		t.Fatalf("plain side got %d %v", n, pts)
	}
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
		if _, err := peerRx.UnprotectRTP(nil, buf[:n]); err == nil {
			ok++
		}
	}
	if ok < 5 {
		t.Fatalf("SRTP side decrypted %d", ok)
	}
	g.do(t, "release", "c-3-1", nil)
	if g.srv.Stats.SRTPCalls.Load() != 1 || g.srv.Stats.SRTPAuthFail.Load() == 0 { // SRT-022: the plain packet counted
		t.Fatalf("srtp counters: calls %d auth %d", g.srv.Stats.SRTPCalls.Load(), g.srv.Stats.SRTPAuthFail.Load())
	}
	for _, bad := range []*mctl.SRTPArgs{{Suite: "F8", Tx: ours, Rx: theirs}, {Suite: "AES_CM_128_HMAC_SHA1_80", Tx: ours[:5], Rx: theirs}} {
		g.do(t, "alloc", "c-3-9", nil)
		err := g.c.Do(context.Background(), "start", "c-3-9", mctl.StartArgs{Remote: aaddr, PT: 0, Mode: "bridge_only", SRTP: bad}, nil)
		if code(err) != mctl.ErrBadArgs {
			t.Fatalf("bad srtp %v: %v", bad.Suite, err)
		}
		g.do(t, "release", "c-3-9", nil)
	}
}

// The recording of a bridge with an SRTP leg holds the decrypted audio of
// that leg (the tap sees packets after the tag check and decryption).
// req: SRT-021
func TestRecordSRTPLeg(t *testing.T) {
	dir := t.TempDir()
	g := newRig(t, Config{RecordDir: dir})
	pa, aaddr := udp(t)
	_, baddr := udp(t)
	ours, theirs := bytes.Repeat([]byte{3}, 30), bytes.Repeat([]byte{4}, 30)
	a := g.do(t, "alloc", "c-3-1", nil)
	g.do(t, "alloc", "c-3-2", nil)
	g.do(t, "start", "c-3-1", mctl.StartArgs{Remote: aaddr, PT: 0, DTMFPT: 101, Mode: "bridge_only",
		SRTP: &mctl.SRTPArgs{Suite: "AES_CM_128_HMAC_SHA1_32", Tx: ours, Rx: theirs}})
	g.do(t, "start", "c-3-2", map[string]any{"remote": baddr, "pt": 0, "dtmf_pt": 101, "mode": "bridge_only"})
	for _, id := range []string{"c-3-1", "c-3-2"} {
		g.do(t, "send", id, map[string]any{"on": true})
	}
	g.do(t, "record", "c-3-1", map[string]any{"on": true})
	g.do(t, "bridge", "c-3-1", map[string]any{"peer": "c-3-2"})
	peerTx, _ := srtp.New(srtp.AESCM128HMACSHA132, theirs)
	da := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(a["rtp"].(float64))}
	loud := bytes.Repeat([]byte{0x10}, 160)
	for i := 0; i < 25; i++ {
		sp, _ := peerTx.ProtectRTP(nil, rtp(uint16(i), 0, loud))
		_, _ = pa.WriteToUDP(sp, da)
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	g.do(t, "record", "c-3-1", map[string]any{"on": false})
	data, err := os.ReadFile(filepath.Join(dir, "c-3-1.wav"))
	if err != nil {
		t.Fatal(err)
	}
	want := media.DecodeULaw(0x10) // exactly the sent sample: encrypted bytes would decode to noise
	exact := 0
	for i := 44; i+4 <= len(data); i += 4 {
		if int16(binary.LittleEndian.Uint16(data[i:])) == want {
			exact++
		}
	}
	if exact < 2000 {
		t.Fatalf("decrypted caller audio in the recording: %d samples of %d", exact, want)
	}
}
