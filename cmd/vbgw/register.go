package main

// Registrations to trunks (M5 F11): -register names a JSON file of
// registrars; each gets a ua.Registration on shard 0. Passwords come from
// environment variables the file names, never from the file.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"sipstack/auth"
	"sipstack/internal/shard"
	"sipstack/obs"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
	"sipstack/ua"
)

type regEntry struct {
	Name        string `json:"name"`
	Registrar   string `json:"registrar"`              // sip:pbx.example.com
	AOR         string `json:"aor"`                    // sip:1000@pbx.example.com
	NextHop     string `json:"next_hop"`               // host:port
	Transport   string `json:"transport,omitempty"`    // udp (default), tcp, tls
	User        string `json:"user,omitempty"`         // default the AOR user
	PasswordEnv string `json:"password_env,omitempty"` // environment variable with the password
	Expires     int    `json:"expires,omitempty"`      // seconds, default 3600
	Outbound    bool   `json:"outbound,omitempty"`     // RFC 5626
	RegID       int    `json:"reg_id,omitempty"`       // default the entry's position (1, 2, ...)
}

type regSet struct {
	regs     []*ua.Registration
	post     func(func()) error
	once     sync.Once
	finished chan struct{} // closed when every binding is removed or given up
}

// loadRegs reads the file and makes the registrations (not started). A bad
// file ends the program with 2.
func loadRegs(path, instanceFile, contact string, st *transaction.Stack, tp transport.Transport, sched shard.Scheduler, lg *slog.Logger) *regSet {
	rs := &regSet{post: func(fn func()) error { return st.PostShard(0, fn) }}
	if path == "" {
		return rs
	}
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "-register:", err)
		os.Exit(2)
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the file
	if err != nil {
		fail(err)
	}
	var f struct {
		Registrations []regEntry `json:"registrations"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		fail(err)
	}
	var instance string
	names := map[string]bool{}
	for i, e := range f.Registrations {
		cfg, err := regConfig(e, i, contact)
		if err != nil {
			fail(fmt.Errorf("registration %d (%q): %w", i+1, e.Name, err))
		}
		if err := uniqueName(names, cfg.Name); err != nil {
			fail(err)
		}
		if cfg.Outbound {
			if instance == "" {
				if instance, err = ua.LoadInstanceID(instanceFile); err != nil {
					fail(err)
				}
			}
			cfg.InstanceID = instance
			cfg.Ping = func(dst transport.Addr, timeout time.Duration, fn func(bool)) error {
				return transport.Ping(tp, dst, timeout, fn)
			}
		}
		cfg.Shard, cfg.Shards = 0, len(st.Loops())
		cfg.Log = lg
		rs.regs = append(rs.regs, ua.NewRegistration(cfg, st, sched, func(fn func()) { _ = st.PostShard(0, fn) }))
	}
	return rs
}

func regConfig(e regEntry, i int, contact string) (ua.RegConfig, error) {
	c := ua.RegConfig{Name: e.Name, Registrar: e.Registrar, AOR: e.AOR, Contact: contact, AuthUser: e.User,
		Expires: time.Duration(e.Expires) * time.Second, Outbound: e.Outbound, RegID: e.RegID}
	if c.Name == "" {
		c.Name = "reg" + strconv.Itoa(i+1)
	}
	if c.RegID == 0 {
		c.RegID = i + 1
	}
	if e.Registrar == "" || e.AOR == "" || e.NextHop == "" {
		return c, fmt.Errorf("registrar, aor and next_hop are required")
	}
	host, port, err := net.SplitHostPort(e.NextHop)
	if err != nil {
		return c, fmt.Errorf("next_hop %q: %w", e.NextHop, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil { // a name: resolved once at start (not on a shard)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ips, lerr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		cancel()
		if lerr != nil || len(ips) == 0 {
			return c, fmt.Errorf("next_hop %q does not resolve", host)
		}
		ip = ips[0]
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return c, fmt.Errorf("next_hop port %q", port)
	}
	c.NextHop.Remote = netip.AddrPortFrom(ip.Unmap(), uint16(p))
	switch e.Transport {
	case "", "udp":
		c.NextHop.Proto = transport.ProtoUDP
	case "tcp":
		c.NextHop.Proto = transport.ProtoTCP
	case "tls":
		c.NextHop.Proto, c.NextHop.Name = transport.ProtoTLS, host
	default:
		return c, fmt.Errorf("transport %q", e.Transport)
	}
	if e.PasswordEnv != "" {
		pw := os.Getenv(e.PasswordEnv)
		if pw == "" {
			return c, fmt.Errorf("environment variable %s is empty", e.PasswordEnv)
		}
		user := e.User
		if user == "" {
			if u, err := syntax.ParseURI(e.AOR); err == nil {
				user = u.User
			}
		}
		c.Credentials = auth.Static{User: user, Secret: pw}
	}
	return c, nil
}

// contactFor is the B leg Contact towards target: ;ob when the target is
// reached through a registrar that keeps our flow (OUT-003).
func (rs *regSet) contactFor(target string) string {
	u, err := syntax.ParseURI(target)
	if err != nil {
		return ""
	}
	for _, r := range rs.regs {
		if r.Serves(u.Host) && r.Outbound() {
			return r.DialogContact()
		}
	}
	return ""
}

// start sends the first REGISTERs.
func (rs *regSet) start() {
	for _, r := range rs.regs {
		_ = rs.post(r.Start)
	}
}

// notReady is the /readyz reason until every registration has been in
// place once (REG-019). A later loss is told by metrics and logs only: all
// nodes register with the same PBX, and taking them all out when it
// restarts would end the trunk calls too (service review V6).
func (rs *regSet) notReady() string {
	for _, r := range rs.regs {
		if !r.Registered() {
			return "registration " + r.Name()
		}
	}
	return ""
}

// uniqueName refuses a registration name seen before: each name is a
// metrics series (REG-021, service review V11).
func uniqueName(seen map[string]bool, name string) error {
	if seen[name] {
		return fmt.Errorf("two registrations are named %q", name)
	}
	seen[name] = true
	return nil
}

// stop removes every binding, waiting at most d (REG-020). The first call
// starts the removal; later calls wait for the same one, so the drain can
// start it (REG-022) and the shutdown wait for it.
func (rs *regSet) stop(d time.Duration) {
	if len(rs.regs) == 0 {
		return
	}
	rs.once.Do(func() {
		rs.finished = make(chan struct{})
		done := make(chan struct{}, len(rs.regs))
		for _, r := range rs.regs {
			r := r
			if rs.post(func() { r.Stop(func() { done <- struct{}{} }) }) != nil {
				done <- struct{}{}
			}
		}
		go func() {
			for range rs.regs {
				<-done
			}
			close(rs.finished)
		}()
	})
	select {
	case <-rs.finished:
	case <-time.After(d):
	}
}

// collect reports each registration (REG-019).
func (rs *regSet) collect(emit func(name, kind, help string, value float64, labels ...string)) {
	for _, r := range rs.regs {
		up := 0.0
		if r.State() == ua.RegRegistered {
			up = 1
		}
		ob := 0.0
		if r.Outbound() {
			ob = 1
		}
		emit("vbgw_registered", "gauge", "1 while the registration is in place", up, "trunk", r.Name())
		emit("vbgw_registration_outbound", "gauge", "1 while the registrar keeps our flow (RFC 5626)", ob, "trunk", r.Name())
		emit("vbgw_registration_failures_total", "counter", "failed REGISTERs", float64(r.Stats.Failed.Load()), "trunk", r.Name())
		emit("vbgw_registration_flow_failures_total", "counter", "flows lost (keepalive without an answer)", float64(r.Stats.FlowFailed.Load()), "trunk", r.Name())
	}
}

var _ obs.Collector = (&regSet{}).collect
