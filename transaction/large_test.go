package transaction

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"sipstack/internal/clock"
	"sipstack/syntax"
	"sipstack/transport"
)

func muxStack(t *testing.T, tu *e2eTU, listen netip.AddrPort) (*Stack, netip.AddrPort) {
	t.Helper()
	u := transport.NewUDP(transport.UDPConfig{Listen: listen, Clock: clock.Real{}})
	c := transport.NewTCP(transport.TCPConfig{Listen: listen})
	m := transport.NewMux()
	_ = m.Add(u, transport.ProtoUDP)
	_ = m.Add(c, transport.ProtoTCP)
	s := NewStack(StackConfig{Shards: 2, Tick: 5 * time.Millisecond, Timers: Config{T1: 20 * time.Millisecond}, QueueLen: 1024}, m, clock.Real{}, func(int) TU { return tu })
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.SetSentBy(u.LocalAddr().String())
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	return s, u.LocalAddr()
}

func bigMsg(t *testing.T, callID string) *syntax.Message {
	m := msg(t, "OPTIONS", callID)
	m.Headers.Add("X-Pad", strings.Repeat("p", 1400))
	return m
}

// A request near the MTU goes on TCP when the stack has TCP; if the peer
// has no TCP it goes again on UDP; a small one stays on UDP.
// req: RSV-019
func TestLargeRequestOnTCP(t *testing.T) {
	var mu sync.Mutex
	var proto []string
	tuB := &e2eTU{events: make(chan string, 64), answer: func(tx ServerTx, req *syntax.Message) {
		v, _ := req.Via()
		mu.Lock()
		proto = append(proto, v[0].Transport)
		mu.Unlock()
		_ = tx.Respond(respond(req, 200))
	}}
	tuA := &e2eTU{events: make(chan string, 64)}
	l, err := net.Listen("tcp", "127.0.0.1:0") // a port free for TCP (and, almost surely, UDP)
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	_, bAddr := muxStack(t, tuB, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)))
	a, _ := muxStack(t, tuA, netip.MustParseAddrPort("127.0.0.1:0"))
	if err := a.Send(bigMsg(t, "big1"), bAddr, tuA); err != nil {
		t.Fatal(err)
	}
	expect(t, tuB, "req:OPTIONS")
	expect(t, tuA, "resp:200")
	if err := a.Send(msg(t, "OPTIONS", "small1"), bAddr, tuA); err != nil {
		t.Fatal(err)
	}
	waitEvent(t, tuB, "req:OPTIONS")
	// the event comes before answer has recorded the Via: wait for it (was flaky under -race)
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		mu.Lock()
		n := len(proto)
		mu.Unlock()
		if n >= 2 {
			break
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(proto) != 2 || proto[0] != "TCP" || proto[1] != "UDP" {
		t.Fatalf("transports %v", proto)
	}
	// a peer with UDP only: the TCP connection is refused, the request goes on UDP
	var pc *net.UDPConn
	pc, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if err := a.Send(bigMsg(t, "big2"), pc.LocalAddr().(*net.UDPAddr).AddrPort(), tuA); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4000)
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := pc.ReadFromUDP(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "Via: SIP/2.0/UDP") {
		t.Fatalf("no UDP fallback: %v", err)
	}
	if a.mgrs[0].Fallbacks.Load()+a.mgrs[1].Fallbacks.Load() != 1 {
		t.Fatal("fallback not counted")
	}
}

func waitEvent(t *testing.T, tu *e2eTU, want string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case got := <-tu.events:
			if got == want {
				return
			}
		case <-deadline:
			t.Fatalf("no %q", want)
		}
	}
}
