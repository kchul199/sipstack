package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"sipstack/syntax"
)

type fakeDNS struct {
	mu    sync.Mutex
	srv   map[string][]*net.SRV
	ips   map[string][]netip.Addr
	calls []string
	block chan struct{}
}

func (f *fakeDNS) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "SRV "+service+"._"+proto+"."+name)
	f.mu.Unlock()
	if r, ok := f.srv[service+"._"+proto+"."+name]; ok {
		return name, r, nil
	}
	return "", nil, errors.New("no such SRV")
}

func (f *fakeDNS) LookupNetIP(ctx context.Context, _ string, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "IP "+host)
	f.mu.Unlock()
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if r, ok := f.ips[host]; ok {
		return append([]netip.Addr(nil), r...), nil
	}
	return nil, errors.New("no such host")
}

func (f *fakeDNS) n() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }

func mkVia(host string, port int) syntax.Via {
	return syntax.Via{Protocol: "SIP", Version: "2.0", Transport: "TCP", Host: host, Port: port}
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func newRes(f *fakeDNS, mod func(*ResolverConfig)) *DestResolver {
	c := ResolverConfig{Net: f, Rand: func() float64 { return 0 }}
	if mod != nil {
		mod(&c)
	}
	return NewDestResolver(c)
}

// req: TCP-016
func TestResolveNameWithPort(t *testing.T) {
	f := &fakeDNS{ips: map[string][]netip.Addr{"pbx.example.com": {
		netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.7")}}}
	got, err := newRes(f, nil).Resolve(context.Background(), mkVia("pbx.example.com", 5070))
	if err != nil {
		t.Fatal(err)
	}
	// a port means no SRV; IPv4 before IPv6
	if len(got) != 2 || got[0] != ap("192.0.2.7:5070") || got[1] != ap("[2001:db8::1]:5070") {
		t.Fatalf("%v", got)
	}
	for _, c := range f.calls {
		if c[:3] == "SRV" {
			t.Fatalf("SRV looked up for a Via with a port: %v", f.calls)
		}
	}
	// an explicit 5060 is a port too (RFC 3263 §4.2)
	f.calls = nil
	if _, err := newRes(f, nil).Resolve(context.Background(), mkVia("pbx.example.com", 5060)); err != nil || f.calls[0][:2] != "IP" {
		t.Fatalf("5060: %v %v", err, f.calls)
	}
}

// req: TCP-016
func TestResolveSRVOrderAndFallback(t *testing.T) {
	f := &fakeDNS{
		srv: map[string][]*net.SRV{"sip._tcp.example.com": {
			{Target: "b.example.com.", Port: 5062, Priority: 20, Weight: 10},
			{Target: "a.example.com.", Port: 5061, Priority: 10, Weight: 10},
		}},
		ips: map[string][]netip.Addr{
			"a.example.com": {netip.MustParseAddr("192.0.2.1")},
			"b.example.com": {netip.MustParseAddr("192.0.2.2")},
			"plain.example": {netip.MustParseAddr("192.0.2.3")},
		},
	}
	r := newRes(f, nil)
	got, err := r.Resolve(context.Background(), mkVia("example.com", 0))
	if err != nil || len(got) != 2 || got[0] != ap("192.0.2.1:5061") || got[1] != ap("192.0.2.2:5062") {
		t.Fatalf("%v %v", got, err)
	}
	// no SRV: A/AAAA with the default port
	got, err = r.Resolve(context.Background(), mkVia("plain.example", 0))
	if err != nil || len(got) != 1 || got[0] != ap("192.0.2.3:5060") {
		t.Fatalf("%v %v", got, err)
	}
	// TLS asks for _sips._tcp and defaults to 5061
	f.ips["secure.example"] = []netip.Addr{netip.MustParseAddr("192.0.2.4")}
	v := mkVia("secure.example", 0)
	v.Transport = "TLS"
	got, err = r.Resolve(context.Background(), v)
	if err != nil || got[0] != ap("192.0.2.4:5061") || f.calls[len(f.calls)-2] != "SRV sips._tcp.secure.example" {
		t.Fatalf("%v %v %v", got, err, f.calls)
	}
	// "." target: the domain has no such service
	f.srv["sip._tcp.off.example"] = []*net.SRV{{Target: ".", Port: 0}}
	if _, err := r.Resolve(context.Background(), mkVia("off.example", 0)); !errors.Is(err, ErrNoAddr) {
		t.Fatalf("root target: %v", err)
	}
}

// req: TCP-016
func TestResolveSRVWeight(t *testing.T) {
	f := &fakeDNS{
		srv: map[string][]*net.SRV{"sip._tcp.w.example": {
			{Target: "a.w.example.", Port: 5060, Priority: 1, Weight: 1},
			{Target: "b.w.example.", Port: 5060, Priority: 1, Weight: 99},
		}},
		ips: map[string][]netip.Addr{
			"a.w.example": {netip.MustParseAddr("192.0.2.1")},
			"b.w.example": {netip.MustParseAddr("192.0.2.2")},
		},
	}
	hi := newRes(f, func(c *ResolverConfig) { c.Rand = func() float64 { return 0.9 } })
	got, _ := hi.Resolve(context.Background(), mkVia("w.example", 0))
	if got[0].Addr() != netip.MustParseAddr("192.0.2.2") {
		t.Fatalf("heavy server not first at a high draw: %v", got)
	}
	lo := newRes(f, func(c *ResolverConfig) { c.Rand = func() float64 { return 0 } })
	got, _ = lo.Resolve(context.Background(), mkVia("w.example", 0))
	if got[0].Addr() != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("light server not first at a low draw: %v", got)
	}
}

// req: TCP-020
func TestResolveLimits(t *testing.T) {
	var many []netip.Addr
	for i := 1; i <= 10; i++ {
		many = append(many, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
	}
	srv := []*net.SRV{}
	ips := map[string][]netip.Addr{"big.example": many}
	for i := 0; i < 10; i++ {
		n := string(rune('a'+i)) + ".big.example"
		srv = append(srv, &net.SRV{Target: n + ".", Port: 5060, Priority: uint16(i)})
		ips[n] = many[:1]
	}
	f := &fakeDNS{srv: map[string][]*net.SRV{"sip._tcp.big.example": srv}, ips: ips}
	r := newRes(f, func(c *ResolverConfig) { c.MaxAddrs, c.MaxTargets, c.MaxLookups = 2, 5, 3 })
	got, err := r.Resolve(context.Background(), mkVia("big.example", 0))
	if err != nil || len(got) != 2 {
		t.Fatalf("addresses %v %v", got, err)
	}
	if f.n() > 3 {
		t.Fatalf("%d queries for MaxLookups 3", f.n())
	}
	// addresses without a port: capped too
	r2 := newRes(f, func(c *ResolverConfig) { c.MaxAddrs = 4 })
	got, _ = r2.Resolve(context.Background(), mkVia("big.example", 5060))
	if len(got) != 4 {
		t.Fatalf("%d addresses for MaxAddrs 4", len(got))
	}
	// the number of lookups running at once
	g := &fakeDNS{ips: map[string][]netip.Addr{"slow.example": {netip.MustParseAddr("192.0.2.1")}}, block: make(chan struct{})}
	r3 := newRes(g, func(c *ResolverConfig) { c.Workers = 2 })
	done := make(chan struct{}, 4)
	started := 0
	for i := 0; i < 4; i++ {
		if r3.Go(mkVia("slow.example", 5060), func([]netip.AddrPort, error) { done <- struct{}{} }) {
			started++
		}
	}
	if started != 2 || r3.Stats.Busy.Load() != 2 {
		t.Fatalf("started %d busy %d", started, r3.Stats.Busy.Load())
	}
	close(g.block)
	<-done
	<-done
}

// req: TCP-021
func TestResolveRefusesBadNamesAndAddresses(t *testing.T) {
	f := &fakeDNS{ips: map[string][]netip.Addr{
		"evil.example": {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("169.254.1.1"), netip.MustParseAddr("224.0.0.1"),
			netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("10.1.2.3")},
		"onlybad.example": {netip.MustParseAddr("127.0.0.1")},
	}}
	r := newRes(f, nil)
	got, err := r.Resolve(context.Background(), mkVia("evil.example", 5060))
	if err != nil || len(got) != 1 || got[0] != ap("10.1.2.3:5060") { // private ranges stay: PBXs live there
		t.Fatalf("%v %v", got, err)
	}
	if r.Stats.Filtered.Load() != 4 {
		t.Fatalf("filtered %d", r.Stats.Filtered.Load())
	}
	if _, err := r.Resolve(context.Background(), mkVia("onlybad.example", 5060)); !errors.Is(err, ErrNoAddr) {
		t.Fatalf("%v", err)
	}
	n := f.n()
	for _, h := range []string{"a b.example", "x..example", ".example", "ex\x00ample", string(make([]byte, 300))} {
		if _, err := r.Resolve(context.Background(), mkVia(h, 5060)); !errors.Is(err, ErrBadDest) {
			t.Fatalf("%q: %v", h, err)
		}
	}
	if f.n() != n {
		t.Fatal("a bad name reached DNS")
	}
}

// req: TCP-022
func TestResolveCache(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f := &fakeDNS{ips: map[string][]netip.Addr{"c.example": {netip.MustParseAddr("192.0.2.1")}}}
	r := newRes(f, func(c *ResolverConfig) { c.Now = func() time.Time { return now } })
	for i := 0; i < 3; i++ {
		if _, err := r.Resolve(context.Background(), mkVia("c.example", 5060)); err != nil {
			t.Fatal(err)
		}
	}
	if f.n() != 1 || r.Stats.CacheHits.Load() != 2 {
		t.Fatalf("queries %d hits %d", f.n(), r.Stats.CacheHits.Load())
	}
	now = now.Add(31 * time.Second)
	r.Resolve(context.Background(), mkVia("c.example", 5060))
	if f.n() != 2 {
		t.Fatalf("not looked up again after the TTL: %d", f.n())
	}
	// a failed name is remembered for NegTTL, and a timeout is not remembered
	for i := 0; i < 3; i++ {
		r.Resolve(context.Background(), mkVia("nope.example", 5060))
	}
	if f.n() != 3 {
		t.Fatalf("negative cache: %d queries", f.n())
	}
	f.block = make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	r.Resolve(ctx, mkVia("slow.example", 5060))
	f.block = nil
	f.ips["slow.example"] = []netip.Addr{netip.MustParseAddr("192.0.2.9")}
	if got, err := r.Resolve(context.Background(), mkVia("slow.example", 5060)); err != nil || len(got) != 1 {
		t.Fatalf("after a timeout: %v %v", got, err)
	}
}

// req: TCP-016
func TestResolveNumericNeedsNoLookup(t *testing.T) {
	f := &fakeDNS{}
	got, err := newRes(f, nil).Resolve(context.Background(), mkVia("192.0.2.5", 0))
	if err != nil || got[0] != ap("192.0.2.5:5060") || f.n() != 0 {
		t.Fatalf("%v %v %d", got, err, f.n())
	}
}
