package media

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

type relayRig struct {
	pa, pb   *net.UDPConn // the two peers (caller and agent)
	a, b     *Session
	r        *Relay
	seq      uint16
	ts, ssrc uint32
}

func newRelayRig(t *testing.T, ptA, ptB, dtA, dtB uint8) *relayRig {
	t.Helper()
	pl := pool(t, 2)
	pa, aa := peer(t)
	pb, ab := peer(t)
	a := newSess(t, pl, aa, func(c *Config) { c.PT, c.DTMFPT = ptA, dtA })
	b := newSess(t, pl, ab, func(c *Config) { c.PT, c.DTMFPT = ptB, dtB })
	r, err := Bridge(a, b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return &relayRig{pa: pa, pb: pb, a: a, b: b, r: r, ts: 1000, ssrc: 0x1111}
}

// send plays the caller: one packet to leg a.
func (g *relayRig) send(t *testing.T, pt uint8, payload []byte) {
	t.Helper()
	p := Packet{Header: Header{PT: pt, Seq: g.seq, Timestamp: g.ts, SSRC: g.ssrc}, Payload: payload}
	g.seq++
	g.ts += 160
	if _, err := g.pa.WriteToUDPAddrPort(p.Marshal(nil), g.a.LocalAddr()); err != nil {
		t.Fatal(err)
	}
}

func frame(b byte) []byte {
	f := make([]byte, FrameSamples)
	for i := range f {
		f[i] = b + byte(i%7)
	}
	return f
}

// req: ANC-001, ANC-003, ANC-004, ANC-010
func TestRelaySameCodec(t *testing.T) {
	g := newRelayRig(t, 0, 0, 101, 101)
	g.send(t, 0, frame(10))
	g.send(t, 0, frame(20))
	g.ts += 3 * 160 // three frames lost at the source
	g.send(t, 0, frame(30))
	g.ssrc = 0x2222 // the source restarts its stream
	g.ts = 77
	g.send(t, 0, frame(40))
	got := readAll(g.pb, 200*time.Millisecond)
	if len(got) != 4 {
		t.Fatalf("got %d packets", len(got))
	}
	for i, want := range []byte{10, 20, 30, 40} {
		if got[i].PT != 0 || string(got[i].Payload) != string(frame(want)) {
			t.Fatalf("packet %d changed: PT %d", i, got[i].PT)
		}
		if got[i].SSRC != got[0].SSRC || got[i].SSRC == 0x1111 || got[i].SSRC == 0x2222 {
			t.Fatalf("SSRC %x", got[i].SSRC)
		}
		if i > 0 && got[i].Seq != got[i-1].Seq+1 {
			t.Fatalf("sequence %d after %d", got[i].Seq, got[i-1].Seq)
		}
	}
	if d := got[1].Timestamp - got[0].Timestamp; d != 160 {
		t.Fatalf("step %d", d)
	}
	if d := got[2].Timestamp - got[1].Timestamp; d != 4*160 { // the loss stays a gap
		t.Fatalf("gap %d", d)
	}
	if !got[0].Marker || got[1].Marker || !got[3].Marker {
		t.Fatalf("markers %v %v %v", got[0].Marker, got[1].Marker, got[3].Marker)
	}
	if d := got[3].Timestamp - got[2].Timestamp; d > 10*160 { // the new source continues our stream
		t.Fatalf("jump after the source restart: %d", d)
	}
	if g.r.Stats.Forwarded[0].Load() != 4 {
		t.Fatalf("forwarded %d", g.r.Stats.Forwarded[0].Load())
	}
}

// req: ANC-002
func TestRelayTranscodes(t *testing.T) {
	g := newRelayRig(t, 0, 8, 101, 101)
	in := frame(50)
	g.send(t, 0, in)
	got := readAll(g.pb, 200*time.Millisecond)
	if len(got) != 1 || got[0].PT != 8 {
		t.Fatalf("got %v", got)
	}
	for i, c := range in {
		if got[0].Payload[i] != EncodeALaw(DecodeULaw(c)) {
			t.Fatalf("sample %d", i)
		}
	}
	if g.r.Stats.Transcoded[0].Load() != 1 {
		t.Fatal("not counted")
	}
	if _, err := Bridge(g.a, newSess(t, pool(t, 1), netip.MustParseAddrPort("127.0.0.1:9"), func(c *Config) { c.PT = 18 })); err != ErrCodec {
		t.Fatalf("G.722 bridged: %v", err)
	}
}

// req: ANC-005
func TestRelayDTMF(t *testing.T) {
	g := newRelayRig(t, 0, 0, 101, 96)
	g.send(t, 101, []byte{5, 0x0a, 0, 160})
	got := readAll(g.pb, 200*time.Millisecond)
	if len(got) != 1 || got[0].PT != 96 || got[0].Payload[0] != 5 {
		t.Fatalf("event %v", got)
	}
	g2 := newRelayRig(t, 0, 0, 101, 0) // the agent leg agreed no telephone-event
	g2.send(t, 101, []byte{5, 0x0a, 0, 160})
	if got := readAll(g2.pb, 150*time.Millisecond); len(got) != 0 || g2.r.Stats.Dropped[0].Load() != 1 {
		t.Fatalf("forwarded without telephone-event: %d", len(got))
	}
}

// req: ANC-006, ANC-007
func TestRelayFiltersAndHold(t *testing.T) {
	g := newRelayRig(t, 0, 0, 101, 101)
	stranger, _ := peer(t)
	p := Packet{Header: Header{PT: 0, SSRC: 9}, Payload: frame(1)}
	_, _ = stranger.WriteToUDPAddrPort(p.Marshal(nil), g.a.LocalAddr())
	if got := readAll(g.pb, 150*time.Millisecond); len(got) != 0 {
		t.Fatal("packet from a stranger forwarded")
	}
	g.b.SetHold(true)
	g.send(t, 0, frame(2))
	if got := readAll(g.pb, 150*time.Millisecond); len(got) != 0 || g.r.Stats.Dropped[0].Load() != 1 {
		t.Fatal("sent to a leg on hold")
	}
	g.b.SetHold(false)
	g.send(t, 0, frame(3))
	if got := readAll(g.pb, 150*time.Millisecond); len(got) != 1 {
		t.Fatal("not resumed")
	}
	// a bridged leg sends no audio of its own; after Close it does again
	g.b.Tick(time.Now())
	if got := readAll(g.pb, 100*time.Millisecond); len(got) != 0 {
		t.Fatal("bridged leg sent its own frame")
	}
	g.r.Close()
	g.b.Tick(time.Now())
	if got := readAll(g.pb, 100*time.Millisecond); len(got) != 1 {
		t.Fatal("no own audio after Close")
	}
}

// req: ANC-009
func TestRelayNoAllocs(t *testing.T) {
	g := newRelayRig(t, 0, 8, 101, 101)
	p := &Packet{Header: Header{PT: 0, SSRC: 5}, Payload: frame(7)}
	g.r.forward(g.a, g.b, 0, p)
	if n := testing.AllocsPerRun(200, func() { g.r.forward(g.a, g.b, 0, p) }); n != 0 {
		t.Fatalf("%.1f allocations per packet", n)
	}
}

// While bridged, each leg's silence timer runs on its own: the leg that
// hears nothing reports, the one that hears the caller does not (D-14).
// req: ANC-008
func TestRelayRxTimeoutPerLeg(t *testing.T) {
	pl := pool(t, 2)
	pa, aa := peer(t)
	_, ab := peer(t)
	var firedA, firedB atomic.Int32
	a := newSess(t, pl, aa, func(c *Config) { c.RxTimeout = 150 * time.Millisecond; c.OnRxTimeout = func() { firedA.Add(1) } })
	b := newSess(t, pl, ab, func(c *Config) { c.RxTimeout = 150 * time.Millisecond; c.OnRxTimeout = func() { firedB.Add(1) } })
	r, err := Bridge(a, b)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	a.SetWatch(true) // as the media process does at start
	b.SetWatch(true)
	t0 := time.Now()
	for i := 0; i < 20; i++ { // 400 ms: the caller talks to leg a, the agent (leg b) is silent
		p := Packet{Header: Header{PT: 0, Seq: uint16(i), Timestamp: uint32(i * 160), SSRC: 7}, Payload: frame(1)}
		_, _ = pa.WriteToUDPAddrPort(p.Marshal(nil), a.LocalAddr())
		time.Sleep(20 * time.Millisecond)
		now := time.Now()
		a.Tick(now)
		b.Tick(now)
	}
	if firedB.Load() != 1 || firedA.Load() != 0 || time.Since(t0) < 150*time.Millisecond {
		t.Fatalf("silence: a %d b %d", firedA.Load(), firedB.Load())
	}
}

// The relayed sequence number follows the source's at a fixed offset, so a
// reordered pair stays reordered (seq and timestamp agree) and a duplicate
// keeps its number (RFC 3550 §7; rfc review R9).
// req: ANC-004
func TestRelayKeepsSourceOrder(t *testing.T) {
	g := newRelayRig(t, 0, 0, 101, 101)
	send := func(seq uint16, ts uint32, b byte) {
		p := Packet{Header: Header{PT: 0, Seq: seq, Timestamp: ts, SSRC: g.ssrc}, Payload: frame(b)}
		if _, err := g.pa.WriteToUDPAddrPort(p.Marshal(nil), g.a.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	send(0, 1000, 10)
	send(2, 1320, 30) // arrives before seq 1
	send(1, 1160, 20)
	send(1, 1160, 20) // duplicate
	got := readAll(g.pb, 200*time.Millisecond)
	if len(got) != 4 {
		t.Fatalf("got %d packets", len(got))
	}
	base, ts0 := got[0].Seq, got[0].Timestamp
	for i, want := range []struct {
		dseq uint16
		dts  uint32
	}{{0, 0}, {2, 320}, {1, 160}, {1, 160}} {
		if got[i].Seq-base != want.dseq || got[i].Timestamp-ts0 != want.dts {
			t.Fatalf("packet %d: seq +%d ts +%d", i, got[i].Seq-base, got[i].Timestamp-ts0)
		}
	}
}
