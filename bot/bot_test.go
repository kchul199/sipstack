package bot

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"sipstack/media"
	"sipstack/sdp"
)

func parse(t *testing.T, s string) *sdp.Session {
	t.Helper()
	x, err := sdp.Parse([]byte(strings.ReplaceAll(s, "\n", "\r\n")), sdp.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return x
}

const remoteDesc = `v=0
o=- 1 1 IN IP4 127.0.0.1
s=-
c=IN IP4 127.0.0.1
t=0 0
m=audio 31000 RTP/AVP 8 0 96
a=rtpmap:8 PCMA/8000
a=rtpmap:0 PCMU/8000
a=rtpmap:96 telephone-event/8000
a=sendrecv
`

func localCaps(port int) sdp.Caps {
	return sdp.Caps{Addr: "127.0.0.1", Port: port, TelephoneEvent: 101}
}

// req: REL-003
// The remote address, codec and DTMF number come out of the negotiation.
func TestParamsFromAnswer(t *testing.T) {
	off := parse(t, remoteDesc)
	ans, err := sdp.Answer(off, localCaps(20000), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParamsOf(ans, off, ans) // we answered: the answer is ours
	if err != nil {
		t.Fatal(err)
	}
	if p.Remote != netip.MustParseAddrPort("127.0.0.1:31000") || p.PT != 0 || p.DTMFPT != 96 || p.Hold {
		t.Fatalf("%+v", p)
	}
	// we offered; the peer answered with PCMA only
	mine := sdp.NewOffer(localCaps(20000), 1, 1)
	peerAns := parse(t, strings.Replace(strings.Replace(remoteDesc, "RTP/AVP 8 0 96", "RTP/AVP 8 101", 1), "a=rtpmap:0 PCMU/8000\na=rtpmap:96 telephone-event/8000\n", "a=rtpmap:101 telephone-event/8000\n", 1))
	p, err = ParamsOf(mine, peerAns, peerAns)
	if err != nil || p.PT != 8 || p.DTMFPT != 101 {
		t.Fatalf("%+v %v", p, err)
	}
	// hold: the peer sends sendonly, we answer recvonly: no sending
	hold := parse(t, strings.Replace(remoteDesc, "a=sendrecv", "a=recvonly", 1))
	a2, _ := sdp.Answer(hold, localCaps(20000), 1, 1)
	p, _ = ParamsOf(a2, hold, a2)
	if p.Hold {
		t.Fatal("peer recvonly: we may send")
	}
	hold = parse(t, strings.Replace(remoteDesc, "a=sendrecv", "a=sendonly", 1))
	a2, _ = sdp.Answer(hold, localCaps(20000), 1, 1)
	p, _ = ParamsOf(a2, hold, a2)
	if !p.Hold {
		t.Fatal("peer sendonly: we must not send")
	}
	zero := parse(t, strings.Replace(remoteDesc, "c=IN IP4 127.0.0.1", "c=IN IP4 0.0.0.0", 1))
	a3, _ := sdp.Answer(zero, localCaps(20000), 1, 1)
	p, _ = ParamsOf(a3, zero, a3)
	if p.Remote.IsValid() || !p.Hold {
		t.Fatalf("0.0.0.0: %+v", p)
	}
}

// req: REL-004
// A bot plays frames and gets frames and digits back through the callbacks.
func TestAudioRoundTrip(t *testing.T) {
	pool := &media.PortPool{Min: 52000, Max: 52007, IP: netip.MustParseAddr("127.0.0.1")}
	var mu sync.Mutex
	frames, digits := 0, ""
	a, err := Open(pool, Handlers{
		OnFrame: func(p []int16) { mu.Lock(); frames++; mu.Unlock() },
		OnDigit: func(d byte) { mu.Lock(); digits += string(d); mu.Unlock() },
	}, Options{SuppressSilence: true})
	if err != nil {
		t.Skip("ports busy:", err)
	}
	defer a.Close()
	b, err := Open(pool, Handlers{}, Options{SuppressSilence: true})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	pa := Params{Remote: b.S.LocalAddr(), PT: 0, DTMFPT: 101}
	pb := Params{Remote: a.S.LocalAddr(), PT: 0, DTMFPT: 101}
	a.Apply(pa)
	b.Apply(pb)
	now := time.Now()
	for i := 0; i < 10; i++ {
		if err := b.Play(make([]int16, 160)); err != nil {
			t.Fatal(err)
		}
		b.S.Tick(now.Add(time.Duration(i) * 20 * time.Millisecond))
	}
	if err := b.Digit('#'); err != nil {
		t.Fatal(err)
	}
	for i := 10; i < 20; i++ {
		b.S.Tick(now.Add(time.Duration(i) * 20 * time.Millisecond))
	}
	time.Sleep(400 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if frames != 10 || digits != "#" {
		t.Fatalf("frames %d digits %q", frames, digits)
	}
}

func TestCheckRemote(t *testing.T) {
	bad := []string{"224.0.0.1:20000", "255.255.255.255:20000", "169.254.1.1:20000", "10.0.0.1:53", "0.0.0.0:20000", "[ff02::1]:20000"}
	for _, s := range bad {
		if CheckRemote(netip.MustParseAddrPort(s)) != ErrBadRemote {
			t.Errorf("%s accepted", s)
		}
	}
	if CheckRemote(netip.AddrPort{}) != ErrBadRemote {
		t.Error("invalid accepted")
	}
	for _, s := range []string{"10.0.0.1:20000", "127.0.0.1:4000", "192.0.2.1:30000"} {
		if err := CheckRemote(netip.MustParseAddrPort(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// req: RTC-011, REL-003
// RFC 3605: a=rtcp names the peer's RTCP port, and maybe its address; a bad
// one is ignored and RTCP falls back to the RTP port + 1.
func TestParamsRTCPAttribute(t *testing.T) {
	for _, c := range []struct{ attr, want string }{
		{"a=rtcp:31555\n", "127.0.0.1:31555"},
		{"a=rtcp:40001 IN IP4 192.0.2.7\n", "192.0.2.7:40001"},
		{"a=rtcp:53\n", "invalid AddrPort"}, // below 1024: refused (CheckRemote)
		{"a=rtcp:x\n", "invalid AddrPort"},  // unreadable
		{"", "invalid AddrPort"},
	} {
		off := parse(t, strings.Replace(remoteDesc, "a=sendrecv\n", "a=sendrecv\n"+c.attr, 1))
		ans, err := sdp.Answer(off, localCaps(20000), 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParamsOf(ans, off, ans)
		if err != nil || p.RTCP.String() != c.want {
			t.Fatalf("%q: rtcp %v err %v", c.attr, p.RTCP, err)
		}
	}
}
