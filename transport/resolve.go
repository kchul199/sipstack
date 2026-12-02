package transport

import (
	"context"
	"errors"
	"math/rand"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sipstack/syntax"
)

// Finding where a response goes when the Via names a host (RFC 3263 §5,
// TCP-016). Requests are not resolved here: that is the M4 resolver (RSV).

var (
	// ErrResolveBusy means all lookup workers are busy; the answer is not looked up.
	ErrResolveBusy = errors.New("transport: resolver busy")
	// ErrNoAddr means the name gave no usable address.
	ErrNoAddr = errors.New("transport: name gave no usable address")
)

// NameResolver is the DNS side. *net.Resolver satisfies it; tests give a fake.
type NameResolver interface {
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// ResolverConfig configures a DestResolver; zero values take the defaults.
type ResolverConfig struct {
	Net NameResolver // default net.DefaultResolver
	// Timeout bounds all lookups of one name (default 2 s).
	Timeout time.Duration
	// MaxAddrs bounds the addresses returned (default 4). MaxTargets bounds the
	// SRV targets whose addresses are looked up (default 3). MaxLookups bounds
	// the DNS queries of one name (default 6).
	MaxAddrs, MaxTargets, MaxLookups int
	// Workers bounds the lookups running at once (default 8); more are refused
	// with ErrResolveBusy.
	Workers int
	// CacheTTL and NegTTL are fixed lifetimes of found and failed names
	// (defaults 30 s and 10 s). MaxCache bounds the entries (default 1024).
	CacheTTL, NegTTL time.Duration
	MaxCache         int
	// AllowLoopback lets loopback addresses through (lab and tests only).
	AllowLoopback bool
	// Now and Rand are replaced by tests.
	Now  func() time.Time
	Rand func() float64
}

// ResolverStats are the counters of a DestResolver.
type ResolverStats struct {
	Lookups, CacheHits, Failed, Busy, Filtered, Queries atomic.Uint64
}

type cached struct {
	addrs   []netip.AddrPort
	err     error
	expires time.Time
}

// DestResolver finds the destinations of a response from the top Via of the
// request (RFC 3263 §5). It is safe for concurrent use and shared by shards.
type DestResolver struct {
	cfg   ResolverConfig
	sem   chan struct{}
	Stats ResolverStats

	mu    sync.Mutex
	cache map[string]cached
}

// NewDestResolver builds a resolver.
func NewDestResolver(cfg ResolverConfig) *DestResolver {
	if cfg.Net == nil {
		cfg.Net = net.DefaultResolver
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.MaxAddrs <= 0 {
		cfg.MaxAddrs = 4
	}
	if cfg.MaxTargets <= 0 {
		cfg.MaxTargets = 3
	}
	if cfg.MaxLookups <= 0 {
		cfg.MaxLookups = 6
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 8
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 30 * time.Second
	}
	if cfg.NegTTL <= 0 {
		cfg.NegTTL = 10 * time.Second
	}
	if cfg.MaxCache <= 0 {
		cfg.MaxCache = 1024
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Float64
	}
	return &DestResolver{cfg: cfg, sem: make(chan struct{}, cfg.Workers), cache: map[string]cached{}}
}

// Go looks the Via up on a worker and calls done with the result there. It
// returns false at once, without calling done, when no worker is free. The
// caller must not block in done.
func (r *DestResolver) Go(v syntax.Via, done func([]netip.AddrPort, error)) bool {
	select {
	case r.sem <- struct{}{}:
	default:
		r.Stats.Busy.Add(1)
		return false
	}
	go func() {
		defer func() { <-r.sem }()
		ctx, cancel := context.WithTimeout(context.Background(), r.cfg.Timeout)
		defer cancel()
		a, err := r.Resolve(ctx, v)
		done(a, err)
	}()
	return true
}

func validName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.', c == '_':
		default:
			return false
		}
	}
	return !strings.HasPrefix(h, ".") && !strings.Contains(h, "..")
}

// usable reports whether a response may go to a: not unspecified, multicast,
// loopback or link-local (a Via is the sender's word, not ours to trust).
func (r *DestResolver) usable(a netip.Addr) bool {
	return a.IsValid() && !a.IsUnspecified() && !a.IsMulticast() && (r.cfg.AllowLoopback || !a.IsLoopback()) &&
		!a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast() && a.Zone() == ""
}

// Resolve follows RFC 3263 §5 for the top Via of a request: a numeric host is
// used as it is; a host name with a port gives its A/AAAA addresses; a host
// name without a port gives its SRV targets (_sip._tcp, _sips._tcp for TLS) in
// RFC 2782 order, or A/AAAA with the default port when there is no SRV.
func (r *DestResolver) Resolve(ctx context.Context, v syntax.Via) ([]netip.AddrPort, error) {
	host := strings.TrimSuffix(strings.TrimPrefix(v.Host, "["), "]")
	if a, err := netip.ParseAddr(host); err == nil { // numeric: no lookup (StreamDest does this too)
		ap, err := StreamDest(syntax.Via{Transport: v.Transport, Host: a.String(), Port: v.Port})
		if err != nil {
			return nil, err
		}
		return []netip.AddrPort{ap}, nil
	}
	if !validName(host) {
		return nil, ErrBadDest
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	key := v.Transport + "|" + host + "|" + itoa(v.Port)
	r.Stats.Lookups.Add(1)
	if c, ok := r.cacheGet(key); ok {
		r.Stats.CacheHits.Add(1)
		return c.addrs, c.err
	}
	addrs, err := r.lookup(ctx, v, host)
	if err != nil {
		r.Stats.Failed.Add(1)
	}
	r.cachePut(key, addrs, err)
	return addrs, err
}

func (r *DestResolver) cacheGet(key string) (cached, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.cache[key]
	if ok && !r.cfg.Now().Before(c.expires) {
		delete(r.cache, key)
		return cached{}, false
	}
	return c, ok
}

func (r *DestResolver) cachePut(key string, a []netip.AddrPort, err error) {
	if err != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return // a timeout says nothing about the name
	}
	ttl := r.cfg.CacheTTL
	if err != nil {
		ttl = r.cfg.NegTTL
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cache) >= r.cfg.MaxCache {
		now := r.cfg.Now()
		for k, c := range r.cache {
			if !now.Before(c.expires) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= r.cfg.MaxCache {
			return // full of live entries: do not cache
		}
	}
	r.cache[key] = cached{addrs: a, err: err, expires: r.cfg.Now().Add(ttl)}
}

func (r *DestResolver) lookup(ctx context.Context, v syntax.Via, host string) ([]netip.AddrPort, error) {
	queries := 0
	query := func() error {
		if queries >= r.cfg.MaxLookups {
			return ErrNoAddr
		}
		queries++
		r.Stats.Queries.Add(1)
		return nil
	}
	var out []netip.AddrPort
	add := func(addrs []netip.Addr, port uint16) {
		// IPv4 first, then IPv6 (decision D-12), each in the order given
		sort.SliceStable(addrs, func(i, j int) bool { return addrs[i].Is4() && !addrs[j].Is4() })
		for _, a := range addrs {
			a = a.Unmap()
			if !r.usable(a) {
				r.Stats.Filtered.Add(1)
				continue
			}
			if len(out) < r.cfg.MaxAddrs {
				out = append(out, netip.AddrPortFrom(a, port))
			}
		}
	}
	hostAddrs := func(name string, port uint16) {
		if query() != nil {
			return
		}
		if a, err := r.cfg.Net.LookupNetIP(ctx, "ip", name); err == nil {
			add(a, port)
		}
	}
	if v.Port != 0 { // §5: a port means no SRV
		hostAddrs(host, uint16(v.Port))
	} else {
		service := "sip"
		if v.Transport == "TLS" {
			service = "sips"
		}
		proto := "tcp"
		if v.Transport == "UDP" {
			proto = "udp"
		}
		var srv []*net.SRV
		if query() == nil {
			_, srv, _ = r.cfg.Net.LookupSRV(ctx, service, proto, host)
		}
		if len(srv) == 1 && srv[0].Target == "." { // the domain says it has no such service
			return nil, ErrNoAddr
		}
		for i, s := range r.order(srv) {
			if i >= r.cfg.MaxTargets || len(out) >= r.cfg.MaxAddrs {
				break
			}
			t := strings.TrimSuffix(s.Target, ".")
			if validName(t) {
				hostAddrs(t, s.Port)
			}
		}
		if len(srv) == 0 { // no SRV: A/AAAA and the default port
			hostAddrs(host, uint16(DefaultPort(v.Transport)))
		}
	}
	if len(out) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, err // a timeout is not an answer about the name
		}
		return nil, ErrNoAddr
	}
	return out, nil
}

// order sorts SRV records by priority and, inside a priority, by a weighted
// random choice (RFC 2782).
func (r *DestResolver) order(in []*net.SRV) []*net.SRV {
	rest := append([]*net.SRV(nil), in...)
	sort.SliceStable(rest, func(i, j int) bool { return rest[i].Priority < rest[j].Priority })
	var out []*net.SRV
	for len(rest) > 0 {
		n := 1
		for n < len(rest) && rest[n].Priority == rest[0].Priority {
			n++
		}
		group := append([]*net.SRV(nil), rest[:n]...)
		rest = rest[n:]
		for len(group) > 0 {
			total := 0
			for _, s := range group {
				total += int(s.Weight)
			}
			pick := 0
			if total > 0 {
				x := int(r.cfg.Rand() * float64(total+1)) // 0..total, so weight 0 can still be chosen
				if x > total {
					x = total
				}
				acc := 0
				for i, s := range group {
					acc += int(s.Weight)
					if x <= acc {
						pick = i
						break
					}
				}
			}
			out = append(out, group[pick])
			group = append(group[:pick], group[pick+1:]...)
		}
	}
	return out
}
