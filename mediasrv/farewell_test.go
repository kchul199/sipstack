package mediasrv

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sipstack/mctl"
	"sipstack/test/botengine"
	"sipstack/vbg"
)

func wav(t *testing.T, rate uint32, ch uint16, samples int) string {
	t.Helper()
	var b []byte
	le32 := func(v uint32) { b = binary.LittleEndian.AppendUint32(b, v) }
	le16 := func(v uint16) { b = binary.LittleEndian.AppendUint16(b, v) }
	b = append(b, "RIFF"...)
	le32(uint32(36 + 2*samples))
	b = append(b, "WAVEfmt "...)
	le32(16)
	le16(1)
	le16(ch)
	le32(rate)
	le32(rate * 2)
	le16(2)
	le16(16)
	b = append(b, "LIST"...) // a chunk to skip
	le32(4)
	b = append(b, "INFO"...)
	b = append(b, "data"...)
	le32(uint32(2 * samples))
	for i := 0; i < samples; i++ {
		le16(uint16(i))
	}
	p := filepath.Join(t.TempDir(), "f.wav")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// req: HAA-004
func TestLoadWAV(t *testing.T) {
	pcm, err := LoadWAV(wav(t, 8000, 1, 8000))
	if err != nil || len(pcm) != 8000+1600 || pcm[5] != 5 {
		t.Fatalf("%d %v", len(pcm), err)
	}
	for _, p := range []string{wav(t, 16000, 1, 100), wav(t, 8000, 2, 100), wav(t, 8000, 1, MaxFarewell+1)} {
		if _, err := LoadWAV(p); err == nil {
			t.Fatalf("%s accepted", p)
		}
	}
	if _, err := LoadWAV(filepath.Join(t.TempDir(), "none.wav")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if d := len(DefaultFarewell()); d < 8000 || d > 16000 {
		t.Fatalf("default %d samples", d)
	}
}

// Drain at the media process: shutdown reaches the bot (0.3); farewell ends
// the bot session and plays the prompt to the caller.
// req: HAA-003, HAA-004, VBG-007
func TestShutdownAndFarewell(t *testing.T) {
	e := &botengine.Engine{BeepMs: 20, OnShutdown: "ignore"}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = e.ServeWS(l) }()
	t.Cleanup(func() { _ = l.Close() })
	g := newRig(t, Config{Bot: vbg.Config{URL: "ws://" + l.Addr().String() + "/v0/session"}, Farewell: make([]int16, 8000)})
	for i := range g.srv.cfg.Farewell {
		g.srv.cfg.Farewell[i] = 4000 // loud enough to tell from silence
	}
	peer, paddr := udp(t)
	g.do(t, "alloc", "c-3-1", nil)
	g.do(t, "start", "c-3-1", map[string]any{"remote": paddr, "pt": 0, "dtmf_pt": 101, "mode": "bot"})
	g.do(t, "send", "c-3-1", map[string]any{"on": true})
	if out := g.do(t, "shutdown", "c-3-1", map[string]any{"deadline_ms": 60000}); out["bot"] != true {
		t.Fatalf("shutdown %v", out)
	}
	waitUntil(t, "shutdown at the bot", func() bool {
		s := e.Sessions()
		return len(s) > 0 && s[0].Shutdown != nil && s[0].Shutdown.DeadlineMs == 60000
	})
	time.Sleep(100 * time.Millisecond)
	_, _ = count(peer, 50*time.Millisecond) // drain what the bot sent
	out := g.do(t, "farewell", "c-3-1", nil)
	if out["duration_ms"].(float64) != 1000 {
		t.Fatalf("farewell %v", out)
	}
	waitUntil(t, "end at the bot", func() bool {
		s := e.Sessions()
		return len(s) > 0 && s[0].End != nil && s[0].End.Reason == "gateway_shutdown"
	})
	loud := 0
	buf := make([]byte, 2000)
	_ = peer.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	for {
		n, _, err := peer.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if n > 12 && buf[12] != 0xff && buf[12] != 0x7f { // PCMU silence is 0xff/0x7f
			loud++
		}
	}
	if loud < 20 {
		t.Fatalf("farewell frames %d", loud)
	}
	g.do(t, "release", "c-3-1", nil)
}

// record: asked before the bridge it starts with it; off returns the file;
// the file has both legs (channel 1 the caller of the call recorded).
// req: ANC-012, ANC-013
func TestRecordBridge(t *testing.T) {
	dir := t.TempDir()
	g := newRig(t, Config{RecordDir: dir})
	pa, aaddr := udp(t)
	pb, baddr := udp(t)
	a := g.do(t, "alloc", "c-3-1", nil)
	b := g.do(t, "alloc", "c-3-2", nil)
	for id, rem := range map[string]string{"c-3-1": aaddr, "c-3-2": baddr} {
		g.do(t, "start", id, map[string]any{"remote": rem, "pt": 0, "dtmf_pt": 101, "mode": "bridge_only"})
		g.do(t, "send", id, map[string]any{"on": true})
	}
	g.do(t, "record", "c-3-1", map[string]any{"on": true}) // before the bridge
	g.do(t, "bridge", "c-3-1", map[string]any{"peer": "c-3-2"})
	da := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(a["rtp"].(float64))}
	db := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(b["rtp"].(float64))}
	loud := make([]byte, 160)
	for i := range loud {
		loud[i] = 0x10 // a loud u-law value
	}
	for i := 0; i < 25; i++ {
		_, _ = pa.WriteToUDP(rtp(uint16(i), 0, loud), da)
		_, _ = pb.WriteToUDP(rtp(uint16(i), 0, make([]byte, 160)), db) // 0x00 u-law: loud the other way
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	out := g.do(t, "record", "c-3-1", map[string]any{"on": false})
	if out["file"] != "c-3-1.wav" || out["seconds"].(float64) < 0.3 {
		t.Fatalf("record off %v", out)
	}
	data, err := os.ReadFile(filepath.Join(dir, "c-3-1.wav"))
	if err != nil || len(data) < 44+4*2400 {
		t.Fatalf("file %d %v", len(data), err)
	}
	var ch [2]int
	for i := 44; i+4 <= len(data); i += 4 {
		for c := 0; c < 2; c++ {
			if v := int16(binary.LittleEndian.Uint16(data[i+2*c:])); v > 1000 || v < -1000 {
				ch[c]++
			}
		}
	}
	if ch[0] < 2000 || ch[1] < 2000 {
		t.Fatalf("loud samples per channel %v", ch)
	}
	g2 := newRig(t, Config{})
	g2.do(t, "alloc", "c-3-1", nil)
	if err := g2.c.Do(context.Background(), "record", "c-3-1", map[string]any{"on": true}, nil); code(err) != mctl.ErrBadArgs {
		t.Fatalf("recording without a directory: %v", err)
	}
	g.do(t, "release", "c-3-1", nil)
}

// No recording starts when the disk is almost full (RecordMinFree; D-38,
// security review S10): the record command fails and the refusal is counted.
// req: ANC-012
func TestRecordNeedsFreeSpace(t *testing.T) {
	g := newRig(t, Config{RecordDir: t.TempDir(), RecordMinFree: 1 << 62})
	_, aaddr := udp(t)
	_, baddr := udp(t)
	g.do(t, "alloc", "c-3-1", nil)
	g.do(t, "alloc", "c-3-2", nil)
	for id, rem := range map[string]string{"c-3-1": aaddr, "c-3-2": baddr} {
		g.do(t, "start", id, map[string]any{"remote": rem, "pt": 0, "dtmf_pt": 101, "mode": "bridge_only"})
	}
	g.do(t, "bridge", "c-3-1", map[string]any{"peer": "c-3-2"})
	if err := g.c.Do(context.Background(), "record", "c-3-1", map[string]any{"on": true}, nil); code(err) != mctl.ErrBadArgs {
		t.Fatalf("record on a full disk: %v", err)
	}
	if g.srv.Stats.RecordNoSpace.Load() != 1 {
		t.Fatalf("no-space %d", g.srv.Stats.RecordNoSpace.Load())
	}
}
