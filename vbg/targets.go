package vbg

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Targets are the bot engine addresses (vbgw-protocol.md 1장): used in
// turn (round robin); one that fails to connect is skipped for Hold.
type Targets struct {
	URLs []string
	Hold time.Duration // default 30 s
	// TLS is the client config for probing wss:// and grpcs:// targets: the
	// probe completes the TLS handshake (BTL-007). Nil: the system's roots.
	TLS *tls.Config

	next   atomic.Uint64
	mu     sync.Mutex
	failed map[string]time.Time
	Stats  struct{ Failovers, Skipped atomic.Uint64 }
}

// NewTargets reads a comma-separated list of URLs.
func NewTargets(list string) *Targets {
	t := &Targets{}
	for _, u := range strings.Split(list, ",") {
		if u = strings.TrimSpace(u); u != "" {
			t.URLs = append(t.URLs, u)
		}
	}
	return t
}

func (t *Targets) hold() time.Duration {
	if t.Hold > 0 {
		return t.Hold
	}
	return 30 * time.Second
}

// order is the list to try for one session: from the next in turn, healthy
// ones first, then those still on hold (better than nothing).
func (t *Targets) order(now time.Time) []string {
	n := len(t.URLs)
	if n == 0 {
		return nil
	}
	start := int(t.next.Add(1)-1) % n
	t.mu.Lock()
	defer t.mu.Unlock()
	var good, held []string
	for i := 0; i < n; i++ {
		u := t.URLs[(start+i)%n]
		if until, ok := t.failed[u]; ok && now.Before(until) {
			held = append(held, u)
			t.Stats.Skipped.Add(1)
			continue
		}
		good = append(good, u)
	}
	return append(good, held...)
}

func (t *Targets) fail(u string, now time.Time) {
	t.mu.Lock()
	if t.failed == nil {
		t.failed = map[string]time.Time{}
	}
	t.failed[u] = now.Add(t.hold())
	t.mu.Unlock()
}

func (t *Targets) ok(u string) {
	t.mu.Lock()
	delete(t.failed, u)
	t.mu.Unlock()
}

// Healthy reports whether some address is not on hold: the bot engine can be
// reached (readiness, HAA-002). With no addresses it is false.
func (t *Targets) Healthy() bool {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, u := range t.URLs {
		if until, ok := t.failed[u]; !ok || !now.Before(until) {
			return true
		}
	}
	return false
}

// Probe opens a TCP connection to each address and closes it: one that does
// not answer is put on hold, one that does is taken off (HAA-002, HAA-005).
// For wss:// and grpcs:// it completes the TLS handshake too, so a bad
// certificate shows before a call (BTL-007). Only reachability: a session
// (and the token) is checked by the calls.
func (t *Targets) Probe(ctx context.Context, timeout time.Duration) {
	for _, u := range t.URLs {
		addr := hostPort(u)
		if addr == "" {
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, timeout)
		c, err := (&net.Dialer{}).DialContext(dctx, "tcp", addr)
		if err == nil && isTLSURL(u) {
			c, err = t.probeTLS(dctx, c, u)
		}
		cancel()
		if err != nil {
			t.fail(u, time.Now())
			continue
		}
		_ = c.Close()
		t.ok(u)
	}
}

// RunProbe probes every interval until ctx ends, first at once.
func (t *Targets) RunProbe(ctx context.Context, every time.Duration) {
	for {
		t.Probe(ctx, 2*time.Second)
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

func hostPort(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Host == "" {
		return ""
	}
	if p.Port() != "" {
		return p.Host
	}
	switch p.Scheme {
	case "ws":
		return net.JoinHostPort(p.Hostname(), "80")
	case "wss", "grpcs":
		return net.JoinHostPort(p.Hostname(), "443")
	}
	return ""
}

func isTLSURL(u string) bool {
	return strings.HasPrefix(u, "wss://") || strings.HasPrefix(u, "grpcs://")
}

func (t *Targets) probeTLS(ctx context.Context, c net.Conn, u string) (net.Conn, error) {
	p, _ := url.Parse(u)
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if t.TLS != nil {
		cfg = t.TLS.Clone()
	}
	cfg.ServerName = p.Hostname()
	if strings.HasPrefix(u, "grpcs://") {
		cfg.NextProtos = []string{"h2"}
	}
	tc := tls.Client(c, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	if strings.HasPrefix(u, "grpcs://") && tc.ConnectionState().NegotiatedProtocol != "h2" {
		_ = tc.Close()
		return nil, errors.New("vbg: grpcs server did not choose h2")
	}
	return tc, nil
}

// PlainPublic lists the ws:// and grpc:// targets whose host is not a
// loopback or private address: the bot link then crosses networks in
// clear text (D-23 assumed a private network; BTL-008). Host names are
// listed too: we cannot tell where they lead.
func PlainPublic(urls []string) []string {
	var out []string
	for _, u := range urls {
		p, err := url.Parse(u)
		if err != nil || (p.Scheme != "ws" && p.Scheme != "grpc") {
			continue
		}
		a, err := netip.ParseAddr(p.Hostname())
		if err == nil && (a.IsLoopback() || a.IsPrivate()) {
			continue
		}
		out = append(out, u)
	}
	return out
}
