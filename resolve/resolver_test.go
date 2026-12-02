package resolve

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"sipstack/syntax"
)

// zone is a fake DNS: name|type -> answer. Missing names are NXDOMAIN.
type zone struct {
	mu    sync.Mutex
	rrs   map[string][]RR
	names map[string]bool
	asked []string
	delay time.Duration
	soa   uint32
	down  bool // no server answers
}

func newZone() *zone { return &zone{rrs: map[string][]RR{}, names: map[string]bool{}} }

func (z *zone) add(rr RR) {
	rr.Name = canonical(rr.Name)
	if rr.TTL == 0 {
		rr.TTL = 60
	}
	k := rr.Name + "|" + itoa(int(rr.Type))
	if rr.Type == TypeCNAME {
		k = rr.Name + "|cname"
	}
	z.rrs[k] = append(z.rrs[k], rr)
	z.names[rr.Name] = true
}

func itoa(i int) string { return strconv.Itoa(i) }

func (z *zone) Query(ctx context.Context, name string, t Type) (*Message, error) {
	if z.delay > 0 {
		select {
		case <-time.After(z.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.down {
		return nil, errors.New("no DNS server answered")
	}
	z.asked = append(z.asked, name+"|"+itoa(int(t)))
	m := &Message{Response: true, Question: Question{Name: name, Type: t}}
	if c := z.rrs[name+"|cname"]; len(c) > 0 {
		m.Answers = append(m.Answers, c...)
		return m, nil
	}
	m.Answers = z.rrs[name+"|"+itoa(int(t))]
	if !z.names[name] {
		m.RCode = RCodeNXDomain
	}
	if len(m.Answers) == 0 && z.soa > 0 {
		m.Authority = []RR{{Name: name, Type: TypeSOA, TTL: 3600, Minimum: z.soa}}
	}
	return m, nil
}

func (z *zone) count() int { z.mu.Lock(); defer z.mu.Unlock(); return len(z.asked) }

func uri(t *testing.T, s string) syntax.URI {
	t.Helper()
	u, err := syntax.ParseURI(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func a(name, ip string) RR { return RR{Name: name, Type: TypeA, Addr: netip.MustParseAddr(ip)} }

func srv(name string, prio, weight, port uint16, target string) RR {
	return RR{Name: name, Type: TypeSRV, Priority: prio, Weight: weight, Port: port, Target: target}
}

func naptr(name string, order, pref uint16, service, target string) RR {
	return RR{Name: name, Type: TypeNAPTR, Order: order, Preference: pref, Flags: "s", Service: service, Target: target}
}

func resolveT(t *testing.T, r *Resolver, s string) []Target {
	t.Helper()
	ts, err := r.Resolve(context.Background(), uri(t, s))
	if err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return ts
}

func show(ts []Target) string {
	var b []string
	for _, x := range ts {
		b = append(b, x.Transport+":"+x.Addr.String())
	}
	return strings.Join(b, " ")
}

// req: RSV-001, RSV-002, RSV-003
func TestNumericAndTransportChoice(t *testing.T) {
	z := newZone()
	r := New(Config{DNS: z})
	if got := show(resolveT(t, r, "sip:bob@192.0.2.5")); got != "udp:192.0.2.5:5060" {
		t.Errorf("numeric %s", got)
	}
	if got := show(resolveT(t, r, "sip:bob@[2001:db8::5]:5070;transport=tcp")); got != "tcp:[2001:db8::5]:5070" {
		t.Errorf("numeric v6 tcp %s", got)
	}
	if _, err := r.Resolve(context.Background(), uri(t, "sips:bob@192.0.2.5")); !errors.Is(err, ErrTransport) {
		t.Errorf("sips without TLS: %v", err)
	}
	if z.count() != 0 {
		t.Fatalf("DNS asked for numeric URIs: %v", z.asked)
	}
	// numeric Lookup answers on the calling goroutine
	called := false
	r.Lookup(uri(t, "sip:192.0.2.6"), func(ts []Target, err error) { called = err == nil && len(ts) == 1 })
	if !called {
		t.Fatal("numeric Lookup not answered at once")
	}
	z.add(a("pbx.example", "192.0.2.10"))
	z.add(srv("_sip._tcp.pbx.example", 1, 0, 5080, "pbx.example"))
	if got := show(resolveT(t, New(Config{DNS: z}), "sip:pbx.example;transport=tcp")); got != "tcp:192.0.2.10:5080" {
		t.Errorf("transport param uses its SRV: %s", got)
	}
	if got := show(resolveT(t, New(Config{DNS: z, Transports: []string{TCP}}), "sip:pbx.example:5090")); got != "tcp:192.0.2.10:5090" {
		t.Errorf("UDP off: %s", got)
	}
}

// req: RSV-004, RSV-007
func TestNameWithPortAndPlainA(t *testing.T) {
	z := newZone()
	z.add(a("pbx.example", "192.0.2.10"))
	z.add(srv("_sip._udp.pbx.example", 1, 0, 5099, "other.example"))
	r := New(Config{DNS: z})
	if got := show(resolveT(t, r, "sip:pbx.example:5060")); got != "udp:192.0.2.10:5060" {
		t.Errorf("explicit port %s", got)
	}
	for _, q := range z.asked {
		if strings.Contains(q, "_sip") || strings.HasSuffix(q, "|35") {
			t.Fatalf("SRV/NAPTR asked with an explicit port: %v", z.asked)
		}
	}
	z2 := newZone()
	z2.add(a("pbx.example", "192.0.2.11"))
	if got := show(resolveT(t, New(Config{DNS: z2}), "sip:pbx.example")); got != "udp:192.0.2.11:5060" {
		t.Errorf("no NAPTR, no SRV: %s", got)
	}
}

// req: RSV-005, RSV-006
func TestNAPTRAndSRVOrder(t *testing.T) {
	z := newZone()
	z.add(naptr("example.com", 20, 10, "sip+d2u", "_sip._udp.example.com"))
	z.add(naptr("example.com", 10, 10, "sip+d2t", "_sip._tcp.example.com"))
	z.add(naptr("example.com", 5, 10, "sips+d2t", "_sips._tcp.example.com")) // TLS is not on: skipped
	z.add(RR{Name: "example.com", Type: TypeNAPTR, Order: 1, Flags: "u", Service: "e2u+sip", Regexp: "!x!y!"})
	z.add(srv("_sip._tcp.example.com", 1, 0, 5060, "t.example.com"))
	z.add(srv("_sip._udp.example.com", 1, 0, 5060, "u.example.com"))
	z.add(a("t.example.com", "192.0.2.20"))
	z.add(a("u.example.com", "192.0.2.21"))
	if got := show(resolveT(t, New(Config{DNS: z}), "sip:example.com")); got != "tcp:192.0.2.20:5060" {
		t.Errorf("NAPTR order: %s", got)
	}
	// no NAPTR: SRV for each transport in our order
	z2 := newZone()
	z2.add(a("ex2.example", "192.0.2.1"))
	z2.add(srv("_sip._tcp.ex2.example", 1, 0, 5070, "t.ex2.example"))
	z2.add(a("t.ex2.example", "192.0.2.30"))
	r := New(Config{DNS: z2})
	if got := show(resolveT(t, r, "sip:ex2.example")); got != "tcp:192.0.2.30:5070" {
		t.Errorf("SRV fallback: %s", got)
	}
	want := []string{"ex2.example|35", "_sip._udp.ex2.example|33", "_sip._tcp.ex2.example|33"}
	for i, w := range want {
		if z2.asked[i] != w {
			t.Fatalf("query order %v", z2.asked)
		}
	}
}

// req: RSV-008, RSV-009
func TestSRVWeightsDotAndIPv4First(t *testing.T) {
	z := newZone()
	z.add(srv("_sip._udp.w.example", 10, 1, 5060, "light.example"))
	z.add(srv("_sip._udp.w.example", 10, 3, 5060, "heavy.example"))
	z.add(srv("_sip._udp.w.example", 20, 100, 5060, "backup.example"))
	z.add(a("light.example", "192.0.2.1"))
	z.add(a("heavy.example", "192.0.2.3"))
	z.add(a("backup.example", "192.0.2.9"))
	z.add(RR{Name: "heavy.example", Type: TypeAAAA, Addr: netip.MustParseAddr("2001:db8::3")})
	n, heavyFirst := 4000, 0
	r := New(Config{DNS: z})
	for i := 0; i < n; i++ {
		ts := resolveT(t, r, "sip:w.example;transport=udp")
		if ts[0].Addr.Addr().String() == "192.0.2.3" {
			heavyFirst++
		}
		if ts[len(ts)-1].Addr.Addr().String() != "192.0.2.9" {
			t.Fatalf("priority 20 not last: %s", show(ts))
		}
	}
	if f := float64(heavyFirst) / float64(n); f < 0.70 || f > 0.80 { // weight 3 of 4
		t.Errorf("weighted choice %.3f, want about 0.75", f)
	}
	ts := resolveT(t, r, "sip:w.example;transport=udp")
	for i, x := range ts {
		if x.Host == "heavy.example" && x.Addr.Addr().Is6() && (i == 0 || !ts[i-1].Addr.Addr().Is4() || ts[i-1].Host != "heavy.example") {
			t.Fatalf("IPv6 before IPv4: %s", show(ts))
		}
	}
	// "." means no such service: fall back to A
	z.add(RR{Name: "_sip._udp.dot.example", Type: TypeSRV, Target: ""})
	z.add(a("dot.example", "192.0.2.44"))
	if got := show(resolveT(t, New(Config{DNS: z, Transports: []string{UDP}}), "sip:dot.example")); got != "udp:192.0.2.44:5060" {
		t.Errorf("dot target: %s", got)
	}
}

// req: RSV-017
func TestDeterministicOrder(t *testing.T) {
	z := newZone()
	for _, h := range []string{"c.example", "a.example", "b.example"} {
		z.add(srv("_sip._udp.d.example", 1, 50, 5060, h))
		z.add(a(h, "192.0.2."+map[string]string{"a.example": "1", "b.example": "2", "c.example": "3"}[h]))
	}
	r := New(Config{DNS: z, Deterministic: true})
	first := show(resolveT(t, r, "sip:d.example;transport=udp"))
	if first != "udp:192.0.2.1:5060 udp:192.0.2.2:5060 udp:192.0.2.3:5060" {
		t.Fatalf("order %s", first)
	}
	for i := 0; i < 50; i++ {
		if got := show(resolveT(t, r, "sip:d.example;transport=udp")); got != first {
			t.Fatalf("not deterministic: %s", got)
		}
	}
}

// req: RSV-010, RSV-012
func TestCacheTTLNegativeAndFailedTargets(t *testing.T) {
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	z := newZone()
	z.soa = 20
	z.add(RR{Name: "c.example", Type: TypeA, TTL: 10, Addr: netip.MustParseAddr("192.0.2.1")})
	z.add(RR{Name: "c.example", Type: TypeA, TTL: 10, Addr: netip.MustParseAddr("192.0.2.2")})
	r := New(Config{DNS: z, Now: clock})
	resolveT(t, r, "sip:c.example:5060")
	asked := z.count()
	resolveT(t, r, "sip:c.example:5060")
	if z.count() != asked || r.Stats.CacheHits.Load() == 0 {
		t.Fatalf("cache not used: %d -> %d", asked, z.count())
	}
	now = now.Add(11 * time.Second)
	resolveT(t, r, "sip:c.example:5060")
	if z.count() == asked {
		t.Fatal("TTL not honoured")
	}
	// negative caching with the SOA minimum
	if _, err := r.Resolve(context.Background(), uri(t, "sip:none.example:5060")); err == nil {
		t.Fatal("NXDOMAIN resolved")
	}
	asked = z.count()
	_, _ = r.Resolve(context.Background(), uri(t, "sip:none.example:5060"))
	if z.count() != asked {
		t.Fatal("negative answer not cached")
	}
	now = now.Add(21 * time.Second)
	_, _ = r.Resolve(context.Background(), uri(t, "sip:none.example:5060"))
	if z.count() == asked {
		t.Fatal("negative entry outlived the SOA minimum")
	}
	// a failed target goes last for FailHold, then back in order
	ts := resolveT(t, r, "sip:c.example:5060")
	r.MarkFailed(ts[0])
	ts2 := resolveT(t, r, "sip:c.example:5060")
	if ts2[0] != ts[1] || ts2[1] != ts[0] {
		t.Fatalf("failed target not last: %s", show(ts2))
	}
	now = now.Add(31 * time.Second)
	if ts3 := resolveT(t, r, "sip:c.example:5060"); ts3[0] != ts[0] {
		t.Fatalf("failed target not back after FailHold: %s", show(ts3))
	}
}

// A huge TTL is capped (MaxTTL, default a day) and one with the top bit set
// counts as 0 (RFC 2181 §8), so a forged answer cannot stay until restart
// (security review S4).
// req: RSV-012
func TestCacheTTLCapped(t *testing.T) {
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	z := newZone()
	z.add(RR{Name: "big.example", Type: TypeA, TTL: 0x7fffffff, Addr: netip.MustParseAddr("192.0.2.1")})
	z.add(RR{Name: "neg.example", Type: TypeA, TTL: 0x80000001, Addr: netip.MustParseAddr("192.0.2.2")})
	r := New(Config{DNS: z, Now: clock})
	resolveT(t, r, "sip:big.example:5060")
	resolveT(t, r, "sip:neg.example:5060")
	asked := z.count()
	resolveT(t, r, "sip:neg.example:5060")
	if z.count() == asked {
		t.Fatal("a TTL with the top bit set was cached")
	}
	asked = z.count()
	now = now.Add(24*time.Hour + time.Second)
	resolveT(t, r, "sip:big.example:5060")
	if z.count() == asked {
		t.Fatal("TTL not capped at a day")
	}
}

// req: RSV-014, RSV-015
func TestLookupNeverBlocksAndLimits(t *testing.T) {
	z := newZone()
	z.add(a("slow.example", "192.0.2.1"))
	z.delay = 300 * time.Millisecond
	r := New(Config{DNS: z, Workers: 2, Rate: -1})
	var wg sync.WaitGroup
	start := time.Now()
	results := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		r.Lookup(uri(t, "sip:slow.example:5060"), func(_ []Target, err error) { results <- err; wg.Done() })
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Fatal("Lookup blocked its caller")
	}
	if err := <-results; !errors.Is(err, ErrBusy) { // the third finds both workers busy, at once
		t.Fatalf("third lookup: %v", err)
	}
	wg.Wait()
	// query budget
	z2 := newZone()
	for i := 0; i < 20; i++ {
		z2.add(srv("_sip._udp.many.example", 1, 0, 5060, "h"+itoa(i)+".example")) // no A records: each costs two queries
	}
	r2 := New(Config{DNS: z2, MaxQueries: 6})
	_, _ = r2.Resolve(context.Background(), uri(t, "sip:many.example;transport=udp"))
	if z2.count() > 6 || r2.Stats.Limited.Load() == 0 {
		t.Fatalf("queries %d limited %d", z2.count(), r2.Stats.Limited.Load())
	}
	// overall time limit
	r3 := New(Config{DNS: z, Timeout: 100 * time.Millisecond, Rate: -1})
	done := make(chan error, 1)
	r3.Lookup(uri(t, "sip:slow.example:5060"), func(_ []Target, err error) { done <- err })
	if err := <-done; err == nil {
		t.Fatal("lookup outlived its time limit")
	}
	// rate limit
	r4 := New(Config{DNS: newZone(), Rate: 1, Now: func() time.Time { return start }})
	r4.Lookup(uri(t, "sip:x.example"), func([]Target, error) {})
	got := make(chan error, 1)
	r4.Lookup(uri(t, "sip:y.example"), func(_ []Target, err error) { got <- err })
	if err := <-got; !errors.Is(err, ErrRate) {
		t.Fatalf("rate: %v", err)
	}
}

// req: RSV-016
func TestSIPSDowngrade(t *testing.T) {
	z := newZone()
	z.add(naptr("sec.example", 10, 10, "sips+d2t", "_sips._tcp.sec.example"))
	z.add(srv("_sips._tcp.sec.example", 1, 0, 5061, "s.sec.example"))
	z.add(a("s.sec.example", "192.0.2.50"))
	r := New(Config{DNS: z, Transports: []string{TLS, TCP}, RejectDowngrade: true})
	if got := show(resolveT(t, r, "sips:sec.example")); got != "tls:192.0.2.50:5061" {
		t.Fatalf("sips %s", got)
	}
	// the zone changes: SIPS is gone
	z.rrs["sec.example|35"] = []RR{naptr("sec.example", 10, 10, "sip+d2t", "_sip._tcp.sec.example")}
	r.mu.Lock()
	r.cache = map[string]entry{}
	r.mu.Unlock()
	if _, err := r.Resolve(context.Background(), uri(t, "sip:sec.example")); !errors.Is(err, ErrDowngrade) || r.Stats.Downgrades.Load() != 1 {
		t.Fatalf("downgrade: %v", err)
	}
}

// req: RSV-020
func TestResponsePathSharesCache(t *testing.T) {
	z := newZone()
	z.add(srv("_sip._udp.via.example", 1, 0, 5070, "v.example"))
	z.add(a("v.example", "192.0.2.60"))
	r := New(Config{DNS: z})
	_, srvs, err := r.LookupSRV(context.Background(), "sip", "udp", "via.example")
	if err != nil || len(srvs) != 1 || srvs[0].Port != 5070 || srvs[0].Target != "v.example." {
		t.Fatalf("SRV %v %v", srvs, err)
	}
	ips, err := r.LookupNetIP(context.Background(), "ip", "v.example")
	if err != nil || len(ips) != 1 {
		t.Fatalf("addrs %v %v", ips, err)
	}
	asked := z.count()
	resolveT(t, r, "sip:via.example;transport=udp") // the request path finds both in the cache
	if z.count() != asked {
		t.Fatalf("request path asked again: %v", z.asked[asked:])
	}
}

// req: RSV-024
func TestCNAMEChain(t *testing.T) {
	z := newZone()
	for i := 0; i < 8; i++ {
		z.add(RR{Name: "c" + itoa(i) + ".example", Type: TypeCNAME, Target: "c" + itoa(i+1) + ".example"})
	}
	z.add(a("c8.example", "192.0.2.80"))
	r := New(Config{DNS: z, MaxQueries: 32})
	if got := show(resolveT(t, r, "sip:c0.example:5060")); got != "udp:192.0.2.80:5060" {
		t.Fatalf("8 hops: %s", got)
	}
	z.add(RR{Name: "d0.example", Type: TypeCNAME, Target: "c0.example"}) // 9 hops
	if _, err := New(Config{DNS: z, MaxQueries: 32}).Resolve(context.Background(), uri(t, "sip:d0.example:5060")); err == nil {
		t.Fatal("9 hops resolved")
	}
	z.add(RR{Name: "l1.example", Type: TypeCNAME, Target: "l2.example"})
	z.add(RR{Name: "l2.example", Type: TypeCNAME, Target: "l1.example"})
	if _, err := New(Config{DNS: z, MaxQueries: 32}).Resolve(context.Background(), uri(t, "sip:l1.example:5060")); err == nil {
		t.Fatal("CNAME loop resolved")
	}
}

// A numeric URI naming 0.0.0.0, :: or a multicast address has no usable
// target (security review S9); loopback stays for labs and tests.
// req: RSV-005
func TestNumericUnusable(t *testing.T) {
	r := New(Config{DNS: newZone()})
	for _, s := range []string{"sip:x@0.0.0.0", "sip:x@[::]", "sip:x@224.0.0.1:5060"} {
		if _, err := r.Resolve(context.Background(), uri(t, s)); err == nil {
			t.Errorf("%s resolved", s)
		}
	}
	if _, err := r.Resolve(context.Background(), uri(t, "sip:x@127.0.0.1:5070")); err != nil {
		t.Fatal(err)
	}
}

// The memory of SIPS domains is bounded (CacheMax) so lookups of ever new
// names cannot grow it without end (security review S12).
// req: RSV-016, RSV-012
func TestSIPSMemoryBounded(t *testing.T) {
	z := newZone()
	r := New(Config{DNS: z, Transports: []string{TLS, TCP}, CacheMax: 4})
	for i := 0; i < 20; i++ {
		d := fmt.Sprintf("d%d.example", i)
		z.add(naptr(d, 10, 10, "sips+d2t", "_sips._tcp."+d))
		z.add(srv("_sips._tcp."+d, 1, 0, 5061, "s."+d))
		z.add(a("s."+d, "192.0.2.50"))
		resolveT(t, r, "sips:"+d)
	}
	r.mu.Lock()
	n := len(r.sips)
	r.mu.Unlock()
	if n > 4 {
		t.Fatalf("SIPS memory %d entries", n)
	}
}

// When no DNS server answers, an answer that expired less than StaleFor ago
// is used again (RFC 8767; service review V4); older ones are not.
// req: RSV-012, RSV-014
func TestServeStale(t *testing.T) {
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	z := newZone()
	z.add(RR{Name: "agents.example", Type: TypeA, TTL: 60, Addr: netip.MustParseAddr("192.0.2.7")})
	r := New(Config{DNS: z, Now: func() time.Time { return now }})
	resolveT(t, r, "sip:agents.example:5060")
	z.mu.Lock()
	z.down = true
	z.mu.Unlock()
	now = now.Add(10 * time.Minute)
	if got := show(resolveT(t, r, "sip:agents.example:5060")); got != "udp:192.0.2.7:5060" || r.Stats.Stale.Load() == 0 {
		t.Fatalf("stale %s (%d)", got, r.Stats.Stale.Load())
	}
	now = now.Add(2 * time.Hour)
	if _, err := r.Resolve(context.Background(), uri(t, "sip:agents.example:5060")); err == nil {
		t.Fatal("an answer stale for hours was used")
	}
	got := map[string]bool{}
	r.Collect(func(name, _, _ string, _ float64, _ ...string) { got[name] = true })
	if !got["sip_resolve_stale_total"] || !got["sip_resolve_queries_total"] {
		t.Fatalf("metrics %v", got)
	}
}

// A negative answer is cached for the SOA minimum, but never longer than
// NegMax (300 s, RFC 2308 §5; function review F10).
// req: RSV-012
func TestNegativeCacheCapped(t *testing.T) {
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	z := newZone()
	z.soa = 1000
	r := New(Config{DNS: z, Now: func() time.Time { return now }})
	_, _ = r.Resolve(context.Background(), uri(t, "sip:none.example:5060"))
	asked := z.count()
	now = now.Add(299 * time.Second)
	_, _ = r.Resolve(context.Background(), uri(t, "sip:none.example:5060"))
	if z.count() != asked {
		t.Fatal("negative entry gone before 300 s")
	}
	now = now.Add(2 * time.Second)
	_, _ = r.Resolve(context.Background(), uri(t, "sip:none.example:5060"))
	if z.count() == asked {
		t.Fatal("negative entry kept past 300 s (SOA minimum 1000 s)")
	}
}
