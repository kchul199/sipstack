package resolve

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sipstack/syntax"
)

// Transports.
const (
	UDP = "udp"
	TCP = "tcp"
	TLS = "tls"
)

// Target is one place to send a request (RFC 3263 §4).
type Target struct {
	Transport string
	Addr      netip.AddrPort
	Host      string // the name the address came from (SRV target or URI host)
}

// Errors of Resolve.
var (
	ErrNoTarget    = errors.New("resolve: no usable target")
	ErrTransport   = errors.New("resolve: no supported transport for the URI")
	ErrLimit       = errors.New("resolve: lookup limit reached")
	ErrBusy        = errors.New("resolve: all lookup workers busy")
	ErrRate        = errors.New("resolve: lookup rate limit")
	ErrDowngrade   = errors.New("resolve: SIPS disappeared from the NAPTR records")
	errCNAMELoop   = errors.New("resolve: CNAME loop or chain too long")
	errNoSuchName  = errors.New("resolve: name does not exist")
	errNoSuchRRset = errors.New("resolve: no records of that type")
)

// Config configures a Resolver. Zero values take the defaults.
type Config struct {
	DNS Querier
	// Transports we can send on, in order of preference (default udp, tcp).
	Transports []string
	// Deterministic orders same-priority SRV records by name and port instead
	// of by weight: a stateless proxy needs the same answer every time (RSV-017).
	Deterministic bool
	// RejectDowngrade refuses a domain whose NAPTR records lost SIPS (RSV-016).
	RejectDowngrade bool
	// Limits (RSV-015): queries per Resolve (16), targets returned (8), time
	// per Resolve (4 s, inside Timer B), workers (8), lookups started per
	// second (200, 0 = no limit).
	MaxQueries, MaxTargets int
	Timeout                time.Duration
	Workers                int
	Rate                   int
	// Cache (RSV-012): entries (4096), longest negative lifetime (300 s, RFC 2308),
	// negative lifetime without SOA (30 s), how long a failed target is put last (30 s).
	CacheMax           int
	NegMax, NegDefault time.Duration
	// MaxTTL caps a positive answer's lifetime (default 1 day), so one forged
	// or mistaken answer cannot stay until restart (security review S4).
	MaxTTL time.Duration
	// StaleFor lets an expired positive answer be used again for this long
	// when no DNS server answers (RFC 8767 serve-stale; default 1 h, <0 off;
	// service review V4): a DNS outage does not turn every call into 503
	// once the TTLs run out.
	StaleFor      time.Duration
	FailHold      time.Duration
	AllowLoopback bool
	Now           func() time.Time
	Rand          func() float64
}

// Stats are the counters of a Resolver.
type Stats struct {
	Resolves, Numeric, CacheHits, Queries, Failed, Busy, RateLimited, Downgrades, Limited atomic.Uint64
	Stale                                                                                 atomic.Uint64 // expired answers used while DNS failed (RFC 8767)
}

type entry struct {
	rrs     []RR
	err     error
	expires time.Time
}

// Resolver turns SIP URIs into targets. It is safe for concurrent use; one
// Resolver serves every shard and the response path (RSV-020).
type Resolver struct {
	cfg   Config
	sem   chan struct{}
	Stats Stats

	mu       sync.Mutex
	cache    map[string]entry
	failed   map[string]time.Time // target key -> until
	sips     map[string]time.Time // domains seen with SIPS NAPTR, when (bounded: security review S12)
	tokens   float64
	lastFill time.Time
}

// New builds a Resolver.
func New(cfg Config) *Resolver {
	if len(cfg.Transports) == 0 {
		cfg.Transports = []string{UDP, TCP}
	}
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&cfg.MaxQueries, 16)
	def(&cfg.MaxTargets, 8)
	def(&cfg.Workers, 8)
	def(&cfg.CacheMax, 4096)
	if cfg.Rate == 0 {
		cfg.Rate = 200
	}
	defd := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	defd(&cfg.Timeout, 4*time.Second)
	defd(&cfg.NegMax, 300*time.Second)
	defd(&cfg.NegDefault, 30*time.Second)
	defd(&cfg.MaxTTL, 24*time.Hour)
	if cfg.StaleFor == 0 {
		cfg.StaleFor = time.Hour
	}
	defd(&cfg.FailHold, 30*time.Second)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Float64 //nolint:gosec // SRV weighting, not a secret
	}
	return &Resolver{cfg: cfg, sem: make(chan struct{}, cfg.Workers), cache: map[string]entry{},
		failed: map[string]time.Time{}, sips: map[string]time.Time{}, tokens: float64(cfg.Rate), lastFill: cfg.Now()}
}

func (r *Resolver) supports(t string) bool {
	for _, x := range r.cfg.Transports {
		if x == t {
			return true
		}
	}
	return false
}

func defaultPort(t string) uint16 {
	if t == TLS {
		return 5061
	}
	return 5060
}

// Lookup resolves u on a worker goroutine and calls done there with the
// result. The caller hands the result back to its shard (Stack.Post): no
// shard goroutine waits for DNS (RSV-014). A numeric URI is answered at once
// on the calling goroutine (RSV-001).
func (r *Resolver) Lookup(u syntax.URI, done func([]Target, error)) {
	if ts, ok, err := r.numeric(u); ok {
		done(ts, err)
		return
	}
	if !r.allow() {
		r.Stats.RateLimited.Add(1)
		done(nil, ErrRate)
		return
	}
	select {
	case r.sem <- struct{}{}:
	default:
		r.Stats.Busy.Add(1)
		done(nil, ErrBusy)
		return
	}
	go func() {
		defer func() { <-r.sem }()
		ctx, cancel := context.WithTimeout(context.Background(), r.cfg.Timeout)
		defer cancel()
		ts, err := r.Resolve(ctx, u)
		done(ts, err)
	}()
}

// allow is a token bucket of cfg.Rate lookups per second.
func (r *Resolver) allow() bool {
	if r.cfg.Rate < 0 {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.cfg.Now()
	r.tokens += now.Sub(r.lastFill).Seconds() * float64(r.cfg.Rate)
	if r.tokens > float64(r.cfg.Rate) {
		r.tokens = float64(r.cfg.Rate)
	}
	r.lastFill = now
	if r.tokens < 1 {
		return false
	}
	r.tokens--
	return true
}

// target is the host the URI points at: maddr if present (RFC 3263 §4).
func target(u syntax.URI) string {
	for _, p := range u.Params {
		if strings.EqualFold(p.Name, "maddr") && p.Value != "" {
			return p.Value
		}
	}
	return u.Host
}

func transportParam(u syntax.URI) string {
	for _, p := range u.Params {
		if strings.EqualFold(p.Name, "transport") {
			t := strings.ToLower(p.Value)
			if t == TCP && u.Scheme == "sips" {
				return TLS
			}
			return t
		}
	}
	return ""
}

func (r *Resolver) numeric(u syntax.URI) ([]Target, bool, error) {
	a, err := netip.ParseAddr(strings.Trim(target(u), "[]"))
	if err != nil {
		return nil, false, nil
	}
	r.Stats.Numeric.Add(1)
	// no SIP server is at 0.0.0.0 or a multicast address; the DNS path
	// drops them too (security review S9). Loopback stays: labs and tests
	// name 127.0.0.1 on purpose, and a proxy treats its own address as self.
	if a.Unmap().IsUnspecified() || a.IsMulticast() {
		return nil, true, ErrNoTarget
	}
	t, err := r.pickTransport(u)
	if err != nil {
		return nil, true, err
	}
	port := uint16(u.Port)
	if port == 0 {
		port = defaultPort(t)
	}
	return []Target{{Transport: t, Addr: netip.AddrPortFrom(a.Unmap(), port), Host: a.String()}}, true, nil
}

// pickTransport is the RFC 3263 §4.1 choice when NAPTR is not used: the
// transport parameter, else UDP for sip (TCP if UDP is off) and TLS for sips (RSV-002, RSV-003).
func (r *Resolver) pickTransport(u syntax.URI) (string, error) {
	t := transportParam(u)
	switch {
	case t != "":
	case u.Scheme == "sips":
		t = TLS
	case r.supports(UDP):
		t = UDP
	default:
		t = TCP
	}
	if !r.supports(t) {
		return "", ErrTransport
	}
	return t, nil
}

// Resolve runs the lookups of RFC 3263 §4 on the calling goroutine.
func (r *Resolver) Resolve(ctx context.Context, u syntax.URI) ([]Target, error) {
	r.Stats.Resolves.Add(1)
	if ts, ok, err := r.numeric(u); ok {
		return ts, err
	}
	l := &lookup{r: r, ctx: ctx}
	ts, err := l.resolve(u)
	if err == nil && len(ts) == 0 {
		err = ErrNoTarget
	}
	if err != nil {
		r.Stats.Failed.Add(1)
		return nil, err
	}
	return r.order(ts), nil
}

// lookup is one Resolve: it counts its queries (RSV-015).
type lookup struct {
	r       *Resolver
	ctx     context.Context
	queries int
}

type srvName struct {
	name, transport string
}

func (l *lookup) resolve(u syntax.URI) ([]Target, error) {
	host := canonical(target(u))
	if host == "" {
		return nil, ErrNoTarget
	}
	tp := transportParam(u)
	if tp != "" && !l.r.supports(tp) {
		return nil, ErrTransport
	}
	if u.Port != 0 { // name and port: A/AAAA only (RSV-004)
		t, err := l.r.pickTransport(u)
		if err != nil {
			return nil, err
		}
		return l.addrs(host, uint16(u.Port), t)
	}
	var srvs []srvName
	if tp != "" { // transport known: SRV for it (§4.2)
		srvs = []srvName{{srvPrefix(tp) + host, tp}}
	} else {
		var err error
		if srvs, err = l.naptr(host, u.Scheme == "sips"); err != nil {
			return nil, err
		}
		if len(srvs) == 0 { // no NAPTR: SRV for each transport we support (RSV-006)
			for _, t := range l.r.cfg.Transports {
				if (u.Scheme == "sips") != (t == TLS) {
					continue
				}
				srvs = append(srvs, srvName{srvPrefix(t) + host, t})
			}
		}
	}
	for _, s := range srvs {
		ts, err := l.srv(s)
		if err != nil && !isNoData(err) {
			return nil, err
		}
		if len(ts) > 0 {
			return ts, nil
		}
	}
	t, err := l.r.pickTransport(u) // nothing in SRV: A/AAAA with the default port (RSV-007)
	if err != nil {
		return nil, err
	}
	return l.addrs(host, defaultPort(t), t)
}

func srvPrefix(t string) string {
	switch t {
	case TLS:
		return "_sips._tcp."
	case TCP:
		return "_sip._tcp."
	}
	return "_sip._udp."
}

func isNoData(err error) bool { return errors.Is(err, errNoSuchName) || errors.Is(err, errNoSuchRRset) }

// naptr returns the SRV names of the usable NAPTR records in order (RSV-005, RSV-016).
func (l *lookup) naptr(host string, sips bool) ([]srvName, error) {
	rrs, err := l.query(host, TypeNAPTR)
	if err != nil {
		if isNoData(err) {
			return nil, nil
		}
		return nil, err
	}
	sort.SliceStable(rrs, func(i, j int) bool {
		if rrs[i].Order != rrs[j].Order {
			return rrs[i].Order < rrs[j].Order
		}
		return rrs[i].Preference < rrs[j].Preference
	})
	var out []srvName
	hasSIPS := false
	for _, rr := range rrs {
		var t string
		switch rr.Service {
		case "sip+d2u":
			t = UDP
		case "sip+d2t":
			t = TCP
		case "sips+d2t":
			t, hasSIPS = TLS, true
		default:
			continue
		}
		if rr.Flags != "s" || rr.Target == "" || !l.r.supports(t) || (sips && t != TLS) {
			continue
		}
		out = append(out, srvName{rr.Target, t})
	}
	l.r.mu.Lock()
	now := l.r.cfg.Now()
	seen, ok := l.r.sips[host]
	had := ok && now.Sub(seen) < sipsMemory
	if hasSIPS {
		if !ok && len(l.r.sips) >= l.r.cfg.CacheMax {
			l.r.trimSIPS(now)
		}
		l.r.sips[host] = now
	} else if ok && !had {
		delete(l.r.sips, host)
	}
	l.r.mu.Unlock()
	if had && !hasSIPS {
		l.r.Stats.Downgrades.Add(1)
		if l.r.cfg.RejectDowngrade {
			return nil, ErrDowngrade
		}
	}
	return out, nil
}

// sipsMemory is how long a domain is remembered as offering SIPS (RSV-016).
const sipsMemory = 24 * time.Hour

// trimSIPS makes room in the SIPS memory: expired entries go, and if it is
// still full, an arbitrary one (the map stays within CacheMax). r.mu held.
func (r *Resolver) trimSIPS(now time.Time) {
	for h, t := range r.sips {
		if now.Sub(t) >= sipsMemory {
			delete(r.sips, h)
		}
	}
	for h := range r.sips {
		if len(r.sips) < r.cfg.CacheMax {
			break
		}
		delete(r.sips, h)
	}
}

// srv orders the SRV records of s and looks up their addresses (RSV-008).
func (l *lookup) srv(s srvName) ([]Target, error) {
	rrs, err := l.query(s.name, TypeSRV)
	if err != nil {
		return nil, err
	}
	if len(rrs) == 1 && rrs[0].Target == "" { // "." : the service is not offered
		return nil, nil
	}
	rrs = l.r.orderSRV(rrs)
	var out []Target
	for _, rr := range rrs {
		if rr.Target == "" {
			continue
		}
		ts, err := l.addrs(rr.Target, rr.Port, s.transport)
		if errors.Is(err, ErrLimit) || l.ctx.Err() != nil {
			if len(out) > 0 {
				return out, nil
			}
			return nil, err
		}
		out = append(out, ts...)
		if len(out) >= l.r.cfg.MaxTargets {
			break
		}
	}
	return out, nil
}

// orderSRV sorts by priority, and inside one priority by weighted random
// choice (RFC 2782) or, deterministic, by target and port (RSV-017).
func (r *Resolver) orderSRV(rrs []RR) []RR {
	rrs = append([]RR(nil), rrs...)
	sort.SliceStable(rrs, func(i, j int) bool {
		if rrs[i].Priority != rrs[j].Priority {
			return rrs[i].Priority < rrs[j].Priority
		}
		if r.cfg.Deterministic {
			if rrs[i].Target != rrs[j].Target {
				return rrs[i].Target < rrs[j].Target
			}
			return rrs[i].Port < rrs[j].Port
		}
		return false
	})
	if r.cfg.Deterministic {
		return rrs
	}
	out := make([]RR, 0, len(rrs))
	for i := 0; i < len(rrs); {
		j := i
		for j < len(rrs) && rrs[j].Priority == rrs[i].Priority {
			j++
		}
		group := append([]RR(nil), rrs[i:j]...)
		for len(group) > 0 {
			total := 0
			for _, g := range group {
				total += int(g.Weight)
			}
			pick := 0
			if total > 0 { // proportional to weight; zero weights wait until the others are taken
				x := r.cfg.Rand() * float64(total)
				run := 0.0
				for k, g := range group {
					run += float64(g.Weight)
					if g.Weight > 0 && run > x {
						pick = k
						break
					}
				}
			}
			out = append(out, group[pick])
			group = append(group[:pick], group[pick+1:]...)
		}
		i = j
	}
	return out
}

// addrs looks up A, then AAAA, of host (IPv4 first, D-12, RSV-009).
func (l *lookup) addrs(host string, port uint16, t string) ([]Target, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []Target{{t, netip.AddrPortFrom(a.Unmap(), port), host}}, nil
	}
	var out []Target
	var firstErr error
	for _, qt := range []Type{TypeA, TypeAAAA} {
		rrs, err := l.query(host, qt)
		if err != nil {
			if errors.Is(err, ErrLimit) {
				return out, err
			}
			if firstErr == nil && !isNoData(err) {
				firstErr = err
			}
			if errors.Is(err, errNoSuchName) {
				break // AAAA cannot exist either
			}
			continue
		}
		for _, rr := range rrs {
			a := rr.Addr.Unmap()
			if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || (a.IsLoopback() && !l.r.cfg.AllowLoopback) {
				continue
			}
			out = append(out, Target{t, netip.AddrPortFrom(a, port), host})
		}
	}
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// query returns the records of name/t, following CNAMEs (RSV-024), from the
// cache when it can (RSV-012).
func (l *lookup) query(name string, t Type) ([]RR, error) {
	seen := map[string]bool{}
	for hop := 0; hop <= maxCNAMEHops; hop++ {
		if seen[name] {
			return nil, errCNAMELoop
		}
		seen[name] = true
		rrs, cname, err := l.one(name, t)
		if err != nil || cname == "" {
			return rrs, err
		}
		name = cname
	}
	return nil, errCNAMELoop
}

// one answers name/t from the cache or the DNS. A CNAME answer without the
// wanted type comes back as cname.
func (l *lookup) one(name string, t Type) ([]RR, string, error) {
	r := l.r
	key := name + "|" + strconv.Itoa(int(t))
	now := r.cfg.Now()
	r.mu.Lock()
	e, ok := r.cache[key]
	r.mu.Unlock()
	if ok && now.Before(e.expires) {
		r.Stats.CacheHits.Add(1)
		return cnameOf(e.rrs, name, t, e.err)
	}
	if l.queries >= r.cfg.MaxQueries {
		r.Stats.Limited.Add(1)
		return nil, "", ErrLimit
	}
	if err := l.ctx.Err(); err != nil {
		return nil, "", err
	}
	l.queries++
	r.Stats.Queries.Add(1)
	m, err := r.cfg.DNS.Query(l.ctx, name, t)
	if err != nil {
		// server trouble is not cached: the next request asks again. Meanwhile
		// a recently expired positive answer is better than none (RFC 8767)
		if ok && e.err == nil && len(e.rrs) > 0 && r.cfg.StaleFor > 0 && now.Sub(e.expires) < r.cfg.StaleFor {
			r.Stats.Stale.Add(1)
			return cnameOf(e.rrs, name, t, nil)
		}
		return nil, "", err
	}
	e = r.entryFor(m, name, t, now)
	r.store(key, e)
	return cnameOf(e.rrs, name, t, e.err)
}

// entryFor turns an answer into a cache entry: positive with the smallest
// TTL, negative with the SOA minimum (RFC 2308 §5).
func (r *Resolver) entryFor(m *Message, name string, t Type, now time.Time) entry {
	var keep []RR
	ttl := uint32(1<<32 - 1)
	cur := name
	for hop := 0; hop <= maxCNAMEHops; hop++ { // the chain inside this message
		next := ""
		for _, rr := range m.Answers {
			if rr.Name != cur {
				continue
			}
			if rr.Type == t || rr.Type == TypeCNAME {
				keep = append(keep, rr)
				if rr.TTL < ttl {
					ttl = rr.TTL
				}
				if rr.Type == TypeCNAME && t != TypeCNAME {
					next = rr.Target
				}
			}
		}
		if next == "" {
			break
		}
		cur = next
	}
	if len(keep) > 0 {
		if ttl >= 1<<31 { // RFC 2181 §8: a TTL with the top bit set is 0
			ttl = 0
		}
		life := min(time.Duration(ttl)*time.Second, r.cfg.MaxTTL)
		return entry{rrs: keep, expires: now.Add(life)}
	}
	neg := r.cfg.NegDefault
	for _, rr := range m.Authority {
		if rr.Type == TypeSOA {
			n := min(rr.TTL, rr.Minimum)
			if n >= 1<<31 { // RFC 2181 §8
				n = 0
			}
			neg = time.Duration(n) * time.Second
		}
	}
	if neg > r.cfg.NegMax {
		neg = r.cfg.NegMax
	}
	err := errNoSuchRRset
	if m.RCode == RCodeNXDomain {
		err = errNoSuchName
	}
	return entry{err: err, expires: now.Add(neg)}
}

func (r *Resolver) store(key string, e entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cache) >= r.cfg.CacheMax {
		now := r.cfg.Now()
		for k, v := range r.cache { // drop expired entries, then anything, to stay bounded
			if !now.Before(v.expires) {
				delete(r.cache, k)
			}
		}
		for k := range r.cache {
			if len(r.cache) < r.cfg.CacheMax {
				break
			}
			delete(r.cache, k)
		}
	}
	r.cache[key] = e
}

// cnameOf picks the records of t for name, following the chain stored with it.
func cnameOf(rrs []RR, name string, t Type, err error) ([]RR, string, error) {
	if err != nil {
		return nil, "", err
	}
	cur := name
	for hop := 0; hop <= maxCNAMEHops; hop++ {
		var out []RR
		next := ""
		for _, rr := range rrs {
			if rr.Name != cur {
				continue
			}
			if rr.Type == t {
				out = append(out, rr)
			} else if rr.Type == TypeCNAME {
				next = rr.Target
			}
		}
		if len(out) > 0 {
			return out, "", nil
		}
		if next == "" {
			return nil, "", errNoSuchRRset
		}
		if !hasName(rrs, next) { // the chain leaves this answer: ask for next
			return nil, next, nil
		}
		cur = next
	}
	return nil, "", errCNAMELoop
}

func hasName(rrs []RR, n string) bool {
	for _, rr := range rrs {
		if rr.Name == n {
			return true
		}
	}
	return false
}

func targetKey(t Target) string { return t.Transport + "|" + t.Addr.String() }

// MarkFailed puts t last for FailHold after a 503, a transport error or a
// timeout; after that it is used in order again (RSV-010, RSV-012).
func (r *Resolver) MarkFailed(t Target) {
	r.mu.Lock()
	r.failed[targetKey(t)] = r.cfg.Now().Add(r.cfg.FailHold)
	r.mu.Unlock()
}

// order moves targets marked failed to the end and drops duplicates.
func (r *Resolver) order(ts []Target) []Target {
	now := r.cfg.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[string]bool{}
	var good, bad []Target
	for _, t := range ts {
		k := targetKey(t)
		if seen[k] {
			continue
		}
		seen[k] = true
		if until, ok := r.failed[k]; ok {
			if now.Before(until) {
				bad = append(bad, t)
				continue
			}
			delete(r.failed, k)
		}
		good = append(good, t)
	}
	out := append(good, bad...)
	if len(out) > r.cfg.MaxTargets {
		out = out[:r.cfg.MaxTargets]
	}
	return out
}

// LookupSRV and LookupNetIP let the response path (transport.DestResolver)
// use this resolver's DNS client and cache (RSV-020).
func (r *Resolver) LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
	l := &lookup{r: r, ctx: ctx}
	qn := "_" + service + "._" + proto + "." + canonical(name)
	rrs, err := l.query(qn, TypeSRV)
	if err != nil {
		return "", nil, &net.DNSError{Err: err.Error(), Name: qn, IsNotFound: isNoData(err)}
	}
	var out []*net.SRV
	for _, rr := range r.orderSRV(rrs) {
		out = append(out, &net.SRV{Target: rr.Target + ".", Port: rr.Port, Priority: rr.Priority, Weight: rr.Weight})
	}
	return qn, out, nil
}

// LookupNetIP returns the A then AAAA addresses of host.
func (r *Resolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	l := &lookup{r: r, ctx: ctx}
	var out []netip.Addr
	for _, qt := range []Type{TypeA, TypeAAAA} {
		if (network == "ip4" && qt == TypeAAAA) || (network == "ip6" && qt == TypeA) {
			continue
		}
		rrs, err := l.query(canonical(host), qt)
		if err != nil {
			continue
		}
		for _, rr := range rrs {
			out = append(out, rr.Addr)
		}
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no address", Name: host, IsNotFound: true}
	}
	return out, nil
}

// Collect reports the resolver's counters in the obs.Collector shape (/metrics,
// service review V4).
func (r *Resolver) Collect(emit func(name, kind, help string, value float64, labels ...string)) {
	st := &r.Stats
	for _, c := range []struct {
		name, help string
		v          uint64
	}{
		{"sip_resolve_total", "Resolve calls (RFC 3263).", st.Resolves.Load()},
		{"sip_resolve_numeric_total", "Resolves of numeric URIs (no DNS).", st.Numeric.Load()},
		{"sip_resolve_cache_hits_total", "DNS answers taken from the cache.", st.CacheHits.Load()},
		{"sip_resolve_queries_total", "DNS queries sent.", st.Queries.Load()},
		{"sip_resolve_failed_total", "Resolves that ended without a target.", st.Failed.Load()},
		{"sip_resolve_stale_total", "Expired answers used while DNS failed (RFC 8767).", st.Stale.Load()},
		{"sip_resolve_busy_total", "Lookups refused: all workers busy.", st.Busy.Load()},
		{"sip_resolve_rate_limited_total", "Lookups refused by the rate limit.", st.RateLimited.Load()},
		{"sip_resolve_limited_total", "Lookups stopped at the query limit.", st.Limited.Load()},
		{"sip_resolve_downgrades_total", "Domains whose NAPTR records lost SIPS.", st.Downgrades.Load()},
	} {
		emit(c.name, "counter", c.help, float64(c.v))
	}
}
