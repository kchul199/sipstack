package main

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"sipstack/internal/shard"
	"sipstack/resolve"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/ua"
)

// An outgoing call by name (M4 S2-07, RSV-022): with -call, echobot resolves
// the URI with its own DNS client (RFC 3263: NAPTR, SRV, A), calls it, and
// then behaves as for an incoming call (tone, echo, DTMF). A dead first
// server makes the UAC move on to the next one (RSV-010).

var (
	outInvites, outAnswered, outFailed atomic.Uint64
	theResolver                        *resolve.Resolver
	theUACs                            []*ua.UAC
)

// outStats are the fields of the stats line for outgoing calls.
func outStats() map[string]any {
	var fo uint64
	for _, u := range theUACs {
		fo += u.Stats.Failover.Load()
	}
	dq := uint64(0)
	if theResolver != nil {
		dq = theResolver.Stats.Queries.Load()
	}
	return map[string]any{"out_invites": outInvites.Load(), "out_answered": outAnswered.Load(), "out_failed": outFailed.Load(),
		"out_failover": fo, "dns_queries": dq}
}

func parseServers(s string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		if !strings.Contains(f, ":") {
			f += ":53"
		}
		a, err := netip.ParseAddrPort(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad -dns server:", f)
			os.Exit(2)
		}
		out = append(out, a)
	}
	return out
}

// setupOutbound builds one UAC per shard and the resolver; it must run
// before the stack starts.
func setupOutbound(tus []*tu, contact, dns string, trusted []netip.Prefix, loopback bool) {
	theResolver = resolve.New(resolve.Config{DNS: &resolve.Client{Servers: parseServers(dns)}, Transports: []string{resolve.UDP}, AllowLoopback: loopback})
	for i, x := range tus {
		u := ua.NewUAC(ua.UACConfig{Contact: contact, Shard: i, Locator: theResolver, Transport: resolve.UDP, TrustedPeers: trusted, Log: x.app.log}, nil)
		x.SetUAC(u)
		theUACs = append(theUACs, u)
	}
}

// outCall is the handler of one outgoing call.
type outCall struct {
	tus []*tu
	m   *call
}

func (o *outCall) app(c *ua.OutCall) *echoApp { return o.tus[shard.Index(c.CallID, len(o.tus))].app }

func (o *outCall) OnRinging(*ua.OutCall, int, bool) {}

func (o *outCall) OnAnswered(c *ua.OutCall, d *ua.Dialog, resp *syntax.Message) {
	ans, err := ua.TakeAnswer(o.m.neg, resp)
	if err != nil || ans == nil {
		_ = c.Hangup()
		return
	}
	outAnswered.Add(1)
	t := o.app(c)
	t.live[d] = o.m
	t.out[d] = c
	o.m.owner.Store(t)
	o.m.id.Store(c.CallID)
	o.m.acked = true // we sent the ACK: RTP may go out
	o.m.apply(ans)
	t.log.Info("outgoing call answered", "next_hop", d.NextHop().String())
}

func (o *outCall) OnFailed(c *ua.OutCall, code int, reason string) {
	outFailed.Add(1)
	_ = o.m.audio.Close()
	o.app(c).log.Info("outgoing call failed", "code", code, "reason", reason)
}

func (o *outCall) OnEnded(c *ua.OutCall, reason string) {
	t := o.app(c)
	for d, m := range t.live {
		if m == o.m {
			delete(t.live, d)
			delete(t.out, d)
		}
	}
	_ = o.m.audio.Close()
	t.log.Info("outgoing call ended", "reason", reason)
}

// placeCall starts the -call call after delay.
func placeCall(st *transaction.Stack, tus []*tu, target, from string, delay time.Duration) {
	time.Sleep(delay)
	d := ua.NewDialer(st, theUACs)
	m, err := tus[0].app.newCall()
	if err != nil {
		fmt.Fprintln(os.Stderr, "outgoing call: no media port:", err)
		return
	}
	o := ua.InviteOpts{Target: target, From: from, To: target}
	if err := o.SetOffer(m.neg, m.caps); err != nil {
		fmt.Fprintln(os.Stderr, "outgoing call: offer:", err)
		return
	}
	outInvites.Add(1)
	if _, err := d.Invite(o, &outCall{tus: tus, m: m}); err != nil {
		outFailed.Add(1)
		fmt.Fprintln(os.Stderr, "outgoing call:", err)
	}
}
