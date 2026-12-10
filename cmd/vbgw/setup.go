package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"sipstack/b2b"
	"sipstack/mctl"
	"sipstack/obs"
	"sipstack/syntax"
	"sipstack/ua"
)

// Pieces of main, kept apart so main reads as the order of start-up
// (design review: complexity of main).

// transferHostsFor checks the configured target URIs and returns the hosts a
// bot may transfer to: the -agent host, -transfer-to, and the hosts of
// -bot-lost and -bot-hangup (security review S2).
func transferHostsFor(agent, dns, transferTo, botLost, botHangup string) ([]string, error) {
	var hosts []string
	if agent != "" { // a bad target would turn every call into 503 (lab 20261202-100943)
		u, err := syntax.ParseURI(strings.ReplaceAll(agent, "{user}", "x"))
		if err != nil {
			return nil, fmt.Errorf("bad -agent URI: %s %v", agent, err)
		}
		// a host name needs DNS servers, or every call fails with 503 while
		// /readyz says ready (service review V4)
		if _, err := netip.ParseAddr(u.Host); err != nil && dns == "" {
			return nil, fmt.Errorf("-agent host %s is a name: give -dns", u.Host)
		}
		hosts = append(hosts, u.Host)
	}
	for _, h := range strings.Split(transferTo, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	for _, f := range []struct{ name, v string }{{"-bot-lost", botLost}, {"-bot-hangup", botHangup}} {
		if f.v == "" {
			continue
		}
		u, err := syntax.ParseURI(f.v)
		if err != nil {
			return nil, fmt.Errorf("bad %s URI: %v", f.name, err)
		}
		hosts = append(hosts, u.Host)
	}
	return hosts, nil
}

// newLogger makes the logger for -log (checked by checkCommon).
func newLogger(level string) *slog.Logger {
	switch level {
	case "off":
		return obs.Discard()
	case "debug":
		return obs.NewLogger(os.Stderr, slog.LevelDebug)
	}
	return obs.NewLogger(os.Stderr, slog.LevelInfo)
}

// mediaPool makes one node per -media address. Each keeps its own
// connection, which comes back after a loss; the calls of a process that
// stays away end (MCT-009, MCT-015).
func mediaPool(addrs string, base mctl.Config) *b2b.MediaPool {
	mm := &b2b.MediaPool{Poll: 2 * time.Second, Log: lifeLog}
	for _, a := range strings.Split(addrs, ",") {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		network, addr := "tcp", a
		if strings.HasPrefix(addr, "unix:") {
			network, addr = "unix", strings.TrimPrefix(addr, "unix:")
		}
		mm.Nodes = append(mm.Nodes, &b2b.MediaNode{Name: a, Dial: func(ctx context.Context, onEvt func(*mctl.Conn, *mctl.Msg)) (*mctl.Conn, error) {
			dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			cfg := base
			cfg.OnEvt = onEvt
			c, err := mctl.Dial(dctx, network, addr, cfg)
			if err == nil {
				say("media process %s at %s connected", c.Peer.Node, c.Peer.Addr)
			}
			return c, err
		}})
	}
	return mm
}

// dnsServers parses -dns: ip[:port], port 53 by default.
func dnsServers(list string) []netip.AddrPort {
	var servers []netip.AddrPort
	for _, f := range strings.Split(list, ",") {
		if f = strings.TrimSpace(f); f != "" {
			if !strings.Contains(f, ":") {
				f += ":53"
			}
			servers = append(servers, addrPort("-dns", f))
		}
	}
	return servers
}

// fromFunc gives the B leg's From: the caller's number when -from-caller is
// on (the agent sees the customer's number; the B leg's PAI carries it too,
// B2B-004), anonymous when withheld, else the gateway's own URI.
func fromFunc(fromCaller bool, from, host string) func(*ua.Call) string {
	return func(c *ua.Call) string {
		if !fromCaller {
			return from
		}
		id := c.CallerID()
		switch {
		case id.Restricted:
			return ua.AnonymousFrom
		case id.Number != "" && userSafe(id.Number):
			return "sip:" + id.Number + "@" + host
		}
		return from
	}
}

// targetFunc picks the B leg target for a call: -agent with {user} replaced
// by the called user (lab), or no B leg for users under -bot-prefix.
func targetFunc(agent, botPrefix string, fromFor func(*ua.Call) string) func(*ua.Call) (string, string, bool) {
	return func(c *ua.Call) (string, string, bool) {
		u := c.Req.RequestURI.User
		if botPrefix != "" && strings.HasPrefix(u, botPrefix) {
			return "", "", false
		}
		target := agent
		if strings.Contains(target, "{user}") && userSafe(u) && u != "" {
			target = strings.ReplaceAll(target, "{user}", u) // the dialled number picks the agent (lab)
		}
		return target, fromFor(c), true
	}
}

// wire tells each shard's B2BUA about the others, the dialer and its server;
// xs lets the servers find dialogs of other shards (Replaces, XSH).
func wire(tus []*tu, dialer *ua.Dialer, xs *ua.Shards) {
	peers := make([]*b2b.B2B, len(tus))
	for i, t := range tus {
		xs.Set(i, t.Server)
		peers[i] = t.b
	}
	for _, t := range tus {
		t.b.SetPeers(peers)
		t.b.SetDialer(dialer)
		t.b.SetServer(t.Server)
	}
}

// readiness is /readyz: not ready without media, without a bot engine when
// every call goes to the bot, near -max-calls, or when every media process
// is full or draining (HAA-002).
func readiness(mm *b2b.MediaPool, botOnly bool, calls func() int, maxCalls int, regs func() string) func() string {
	return func() string {
		if why := regs(); why != "" { // a trunk we must be registered with is not yet (REG-019)
			return why
		}
		botUp := -1 // not asked
		if botOnly {
			botUp = mm.BotUp()
		}
		if why := notReady(mm.Up(), botUp, calls(), maxCalls); why != "" {
			return why
		}
		if mm.Accepting() == 0 {
			return "media full or draining"
		}
		return ""
	}
}

// watchFatal passes the panic limit (OnFatal runs on a shard) to the admin
// server, so /healthz fails.
func watchFatal(fatal *atomic.Bool, adm *obs.Admin) {
	for range time.Tick(time.Second) {
		if fatal.Load() {
			adm.SetFatal()
			return
		}
	}
}

// printStats prints the counters as JSON lines every period (-stats).
func printStats(every time.Duration, tus []*tu, mm *b2b.MediaPool) {
	for range time.Tick(every) {
		var legs int
		var pairs, bLegs, removed, refused uint64
		var ls [10]uint64 // B2B-019
		for _, t := range tus {
			legs += t.b.Table.Len()
			s := &t.b.Table.Stats
			pairs, bLegs, removed, refused = pairs+s.Pairs.Load(), bLegs+s.BLegs.Load(), removed+s.Removed.Load(), refused+s.Refused.Load()
			x := &t.b.Stats
			for i, v := range []uint64{x.BAttempts.Load(), x.BAnswered.Load(), x.BFailed4xx.Load(), x.BFailed5xx.Load(), x.BFailed6xx.Load(),
				x.BNoAnswer.Load(), x.RingTimeouts.Load(), x.Orphans.Load(), x.Replaced.Load(), x.MediaLost.Load()} {
				ls[i] += v
			}
		}
		busy, _ := json.Marshal(mm.Busy())
		var rtt [6]uint64 // MCT-014
		for i := range rtt {
			rtt[i] = mctl.Totals.RTT[i].Load()
		}
		rttJSON, _ := json.Marshal(rtt)
		fmt.Printf("{\"t\":%q,\"b_attempts\":%d,\"b_answered\":%d,\"b_4xx\":%d,\"b_5xx\":%d,\"b_6xx\":%d,\"b_noanswer\":%d,\"ring_timeouts\":%d,\"orphans\":%d,\"replaced\":%d,\"media_lost_calls\":%d,\"mctl_rtt_1_5_20_100_500ms\":%s,\"mctl_timeouts\":%d}\n",
			time.Now().Format(time.RFC3339), ls[0], ls[1], ls[2], ls[3], ls[4], ls[5], ls[6], ls[7], ls[8], ls[9], rttJSON, mctl.Totals.Timeouts.Load())
		fmt.Printf("{\"t\":%q,\"legs\":%d,\"pairs\":%d,\"b_legs\":%d,\"removed\":%d,\"refused\":%d,\"media_up\":%d,\"media_busy\":%s,\"media_lost\":%d,\"media_reconnects\":%d,\"media_synced\":%d,\"media_ended\":%d,\"media_failovers\":%d,\"no_media\":%d}\n",
			time.Now().Format(time.RFC3339), legs, pairs, bLegs, removed, refused, mm.Up(), busy, mm.Stats.Lost.Load(), mm.Stats.Reconnects.Load(),
			mm.Stats.Synced.Load(), mm.Stats.Ended.Load(), mm.Stats.Failovers.Load(), mm.Stats.NoMedia.Load())
	}
}

// checkDTLS checks -dtls (DTL-001).
func checkDTLS(mode string) error {
	if mode != "accept" && mode != "off" {
		return errors.New("-dtls: accept or off")
	}
	return nil
}
