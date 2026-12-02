// Command vbgw is the VBGW signalling process (D-24): SIP, SDP negotiation,
// call policy and the B2BUA, with media in a separate process (cmd/vbgw-media)
// reached over mctl. M4 S3: incoming calls are bridged to -agent (B2BUA), or,
// without -agent, answered by the media process in echo mode (a stand-in
// for the bot engine, which arrives in S4).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"sipstack/b2b"
	"sipstack/internal/clock"
	"sipstack/internal/shard"
	"sipstack/mctl"
	"sipstack/obs"
	"sipstack/resolve"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
	"sipstack/ua"
)

type tu struct {
	*ua.Server
	b *b2b.B2B
}

// lateStack lets the UAS use the stack before it exists.
type lateStack struct{ st **transaction.Stack }

func (l lateStack) Send(r *syntax.Message, d netip.AddrPort, t transaction.TU) error {
	return (*l.st).Send(r, d, t)
}
func (l lateStack) SendACK(r *syntax.Message, d netip.AddrPort) error { return (*l.st).SendACK(r, d) }

func prefixes(s string) []netip.Prefix {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			p, err := netip.ParsePrefix(f)
			if err != nil {
				fmt.Fprintln(os.Stderr, "bad prefix:", f)
				os.Exit(2)
			}
			out = append(out, p)
		}
	}
	return out
}

// userSafe keeps the caller number to characters allowed unescaped in a
// SIP user part, so it can be pasted into a URI.
func userSafe(n string) bool {
	for _, r := range n {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || strings.ContainsRune("+-_.*#", r)) {
			return false
		}
	}
	return len(n) <= 32
}

func main() {
	listen := flag.String("listen", "127.0.0.1:5060", "SIP UDP address")
	advertise := flag.String("advertise", "", "host:port for Via and Contact (default -listen)")
	mediaAddr := flag.String("media", "127.0.0.1:7070", "media process mctl addresses, comma separated (host:port or unix:/path); calls go to the least loaded one (MCT-011)")
	mediaToken := flag.String("media-token", "", "token for the media process; prefer env VBGW_MEDIA_TOKEN, which ps does not show")
	agent := flag.String("agent", "", "B2BUA target URI for every incoming call; {user} is replaced by the called user (empty: echo mode)")
	dns := flag.String("dns", "", "DNS servers for -agent names, comma-separated ip[:port]")
	trusted := flag.String("trusted-peers", "", "comma-separated CIDRs: who may send INVITEs, and the PAI trust domain")
	shards := flag.Int("shards", 2, "shards")
	logLevel := flag.String("log", "info", "off, info, debug")
	bot := flag.Bool("bot", false, "answer calls without -agent with the media process's bot engine (VBG); otherwise echo")
	botPrefix := flag.String("bot-prefix", "", "with -agent: called users starting with this go to the bot (or echo), not to an agent (lab)")
	fromCaller := flag.Bool("from-caller", true, "B leg From user is the caller's number (vbgw when unknown, anonymous when withheld)")
	stats := flag.Duration("stats", 0, "print counters as a JSON line on stdout this often (0: off)")
	record := flag.Bool("record", false, "record every agent bridge: the media process writes a two-channel WAV (vbgw-media -record-dir, ANC-013)")
	adminAddr := flag.String("admin", "", "address of the /healthz /readyz /metrics server, empty = off (HAA-001; bind to loopback or the LB network)")
	maxCalls := flag.Int("max-calls", 2000, "calls at most; over it new INVITEs get 503, /readyz says overloaded from 90 % (HAA-002)")
	drain := flag.Duration("drain", 120*time.Second, "on SIGTERM (hard time): calls still up then, except those bridged to an agent, hear the farewell and get BYE (HAA-004; 0: stop at once)")
	drainSoft := flag.Duration("drain-soft", 60*time.Second, "on SIGTERM: the bot is told to finish within this; bot calls still up then hear the farewell and get BYE")
	maxTx := flag.Int("max-tx", 0, "live SIP transactions per shard at most; over it 503 (0: the stack default, docs/sizing.md)")
	srcRate := flag.Float64("src-rate", 0, "max SIP messages per second per source address, 0 = off")
	srcBurst := flag.Int("src-burst", 0, "burst of that limit (default 2*rate)")
	srcExempt := flag.String("src-exempt", "", "comma-separated prefixes never rate-limited (the PBX/SBC)")
	fatalPanics := flag.Int("fatal-panics", 20, "panics in one minute that make /healthz fail and start the drain, so the node is restarted (operations-faults.md; 0: off)")
	botHangup := flag.String("bot-hangup", "", "URI a call is bridged to when its bot ends the session (VBG-007; empty: BYE). Its host is allowed as a transfer target")
	botLost := flag.String("bot-lost", "", "URI a call is bridged to when its bot engine is lost mid-call (VBG-010; empty: BYE). Its host is allowed as a transfer target")
	transferTo := flag.String("transfer-to", "", "comma-separated hosts a bot may transfer to, besides the caller's side and the -agent host (security review S2)")
	open := flag.Bool("open", false, "accept INVITEs from anyone when -trusted-peers is empty on a non-loopback -listen (lab only; security review S3)")
	drainAgent := flag.Duration("drain-agent", 5*time.Minute, "on SIGTERM: agent calls that could not be handed to the caller's side get the farewell and BYE after this")
	flag.Parse()

	if *mediaToken == "" {
		*mediaToken = os.Getenv("VBGW_MEDIA_TOKEN") // security review S11
	}
	var transferHosts []string
	if *agent != "" { // a bad target would turn every call into 503 (lab 20261202-100943)
		u, err := syntax.ParseURI(strings.ReplaceAll(*agent, "{user}", "x"))
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad -agent URI:", *agent, err)
			os.Exit(2)
		}
		// a host name needs DNS servers, or every call fails with 503 while
		// /readyz says ready (service review V4)
		if _, err := netip.ParseAddr(u.Host); err != nil && *dns == "" {
			fmt.Fprintln(os.Stderr, "-agent host", u.Host, "is a name: give -dns")
			os.Exit(2)
		}
		transferHosts = append(transferHosts, u.Host)
	}
	for _, h := range strings.Split(*transferTo, ",") {
		if h = strings.TrimSpace(h); h != "" {
			transferHosts = append(transferHosts, h)
		}
	}
	for name, v := range map[string]string{"-bot-lost": *botLost, "-bot-hangup": *botHangup} {
		if v == "" {
			continue
		}
		u, err := syntax.ParseURI(v)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad", name, "URI:", err)
			os.Exit(2)
		}
		transferHosts = append(transferHosts, u.Host)
	}
	if err := checkPeers(*listen, *trusted, *open); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	checkCommon(*shards, *logLevel)
	lg := obs.Discard()
	if *logLevel != "off" {
		lvl := slog.LevelInfo
		if *logLevel == "debug" {
			lvl = slog.LevelDebug
		}
		lg = obs.NewLogger(os.Stderr, lvl)
	}
	adv := *advertise
	if adv == "" {
		adv = *listen
	}
	host, _, _ := strings.Cut(adv, ":")
	epoch := uint64(time.Now().UnixNano())
	mids := &b2b.MidSource{Epoch: epoch}

	// the media processes first: without one no call can be answered (HAA-002).
	// Each keeps its own connection, which comes back after a loss; the calls of
	// a process that stays away end (MCT-009, MCT-015).
	mm := &b2b.MediaPool{Poll: 2 * time.Second, Log: lifeLog}
	for _, a := range strings.Split(*mediaAddr, ",") {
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
			c, err := mctl.Dial(dctx, network, addr, mctl.Config{Role: mctl.RoleSignal, Node: host, Epoch: epoch, Token: *mediaToken, OnEvt: onEvt})
			if err == nil {
				say("media process %s at %s connected", c.Peer.Node, c.Peer.Addr)
			}
			return c, err
		}})
	}
	ctx, stopMedia := context.WithCancel(context.Background())
	defer stopMedia()

	var servers []netip.AddrPort
	for _, f := range strings.Split(*dns, ",") {
		if f = strings.TrimSpace(f); f != "" {
			if !strings.Contains(f, ":") {
				f += ":53"
			}
			servers = append(servers, addrPort("-dns", f))
		}
	}
	res := resolve.New(resolve.Config{DNS: &resolve.Client{Servers: servers}, Transports: []string{resolve.UDP}})

	tp := transport.NewUDP(transport.UDPConfig{Listen: addrPort("-listen", *listen), Clock: clock.Real{}, Log: lg})
	tus := make([]*tu, *shards)
	var uacs []*ua.UAC
	var st *transaction.Stack
	post := func(callID string, fn func()) error { return st.Post(callID, fn) }
	// fault isolation: too many panics mark the process unhealthy and drain it
	// (service review V7); the admin server, made later, reads fatal
	var fatal atomic.Bool
	sigSelf := make(chan os.Signal, 1)
	fault := transaction.FaultConfig{ShutdownAfter: *fatalPanics, ShutdownWindow: time.Minute, OnFatal: func() {
		fatal.Store(true)
		say("vbgw: too many panics, draining for a restart")
		select {
		case sigSelf <- syscall.SIGTERM:
		default:
		}
	}}
	st = transaction.NewStack(transaction.StackConfig{Shards: *shards, Tick: 10 * time.Millisecond, SentBy: adv, Log: lg,
		Timers: transaction.Config{MaxTransactions: *maxTx}, Fault: fault,
		SourceLimit: transaction.SourceLimit{Rate: *srcRate, Burst: *srcBurst, Exempt: prefixes(*srcExempt)},
		NewTU: func(i int, sched shard.Scheduler) transaction.TU {
			t := &tu{}
			cfg := b2b.Config{Media: mm, Mids: mids, Post: post, Shard: i, Shards: *shards, Host: host, Log: lg,
				MaxLegs: perShardLegs(*maxCalls, *shards), Record: *record, TransferHosts: transferHosts, BotLostTarget: *botLost, BotHangupTarget: *botHangup}
			from := "sip:vbgw@" + adv
			// the agent sees the customer's number (the B leg's PAI carries it too, B2B-004)
			fromFor := func(c *ua.Call) string {
				if !*fromCaller {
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
			cfg.From, cfg.Bot = fromFor, *bot
			if *agent != "" {
				target := *agent
				cfg.Target = func(c *ua.Call) (string, string, bool) {
					if *botPrefix != "" && strings.HasPrefix(c.Req.RequestURI.User, *botPrefix) {
						return "", "", false
					}
					target := target
					if u := c.Req.RequestURI.User; strings.Contains(target, "{user}") && userSafe(u) && u != "" {
						target = strings.ReplaceAll(target, "{user}", u) // the dialled number picks the agent (lab)
					}
					return target, fromFor(c), true
				}
			}
			t.b = b2b.New(cfg)
			uas := ua.NewUAS(ua.Config{Log: lg, Shard: i, OnACK: t.b.OnACK}, tp, lateStack{&st}, sched)
			t.Server = ua.NewServer(ua.ServerConfig{Contact: "sip:vbgw@" + adv, TrustedPeers: prefixes(*trusted)}, uas, t.b)
			u := ua.NewUAC(ua.UACConfig{Contact: "sip:vbgw@" + adv, Shard: i, Locator: res, TrustedPeers: prefixes(*trusted), Log: lg}, sched)
			t.SetUAC(u)
			uacs = append(uacs, u)
			tus[i] = t
			return t
		}}, tp, clock.Real{}, nil)
	dialer := ua.NewDialer(st, uacs)
	xs := ua.NewShards(*shards, post) // dialogs of other shards: Replaces (XSH)
	peers := make([]*b2b.B2B, len(tus))
	for i, t := range tus {
		xs.Set(i, t.Server)
		peers[i] = t.b
	}
	for _, t := range tus {
		t.b.SetPeers(peers)
	}
	for i, t := range tus {
		cfg := t.b // the B2BUA of shard i gets the dialer and the server
		_ = i
		cfg.SetDialer(dialer)
		cfg.SetServer(t.Server)
	}
	mm.OnEvent = func(callID, mid, op string, a json.RawMessage) {
		t := tus[shard.Index(callID, len(tus))]
		_ = st.Post(callID, func() { t.b.OnMediaEvent(callID, mid, op, a) })
	}
	mm.Run(ctx)
	for _, t := range tus {
		t.b.StartSweeper(ctx) // one-legged pairs (B2B-018)
	}
	for i := 0; i < 50 && mm.Up() == 0; i++ {
		time.Sleep(200 * time.Millisecond)
	}
	if mm.Up() == 0 {
		fmt.Fprintln(os.Stderr, "media process: none reachable at", *mediaAddr)
		os.Exit(1)
	}
	if err := st.Start(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	say("vbgw listening on %s", tp.LocalAddr())
	callsNow := func() int {
		n := 0
		for _, t := range tus {
			n += t.b.Table.Calls()
		}
		return n
	}
	if *adminAddr != "" {
		adm := obs.NewAdmin(st.Collect, tp.Collect, gwCollector(tus, mm), res.Collect)
		adm.Draining = st.Draining
		adm.Drain = func() { // POST /drain: as SIGTERM (HAA-003)
			select {
			case sigSelf <- syscall.SIGTERM:
			default: // already asked
			}
		}
		botOnly := *bot && *agent == "" // every call goes to the bot engine
		adm.NotReady = func() string {
			botUp := -1 // not asked
			if botOnly {
				botUp = mm.BotUp()
			}
			if why := notReady(mm.Up(), botUp, callsNow(), *maxCalls); why != "" {
				return why
			}
			if mm.Accepting() == 0 {
				return "media full or draining"
			}
			return ""
		}
		adm.SetReady(true) // after the media connected and the SIP socket is open (HAA-005)
		go func() {        // OnFatal runs on a shard: the admin learns it here
			for range time.Tick(time.Second) {
				if fatal.Load() {
					adm.SetFatal()
					return
				}
			}
		}()
		go func() {
			if err := adm.Server(*adminAddr).ListenAndServe(); err != nil {
				say("admin: %v", err)
			}
		}()
	}
	if *stats > 0 {
		go func() {
			for range time.Tick(*stats) {
				var legs int
				var pairs, bLegs, removed, refused uint64
				for _, t := range tus {
					legs += t.b.Table.Len()
					s := &t.b.Table.Stats
					pairs, bLegs, removed, refused = pairs+s.Pairs.Load(), bLegs+s.BLegs.Load(), removed+s.Removed.Load(), refused+s.Refused.Load()
				}
				busy, _ := json.Marshal(mm.Busy())
				var ls [10]uint64 // B2B-019
				for _, t := range tus {
					x := &t.b.Stats
					for i, v := range []uint64{x.BAttempts.Load(), x.BAnswered.Load(), x.BFailed4xx.Load(), x.BFailed5xx.Load(), x.BFailed6xx.Load(),
						x.BNoAnswer.Load(), x.RingTimeouts.Load(), x.Orphans.Load(), x.Replaced.Load(), x.MediaLost.Load()} {
						ls[i] += v
					}
				}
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
		}()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		if s := <-sigSelf; s != nil {
			sig <- s
		}
	}()
	if sg := <-sig; sg == syscall.SIGTERM && *drain > 0 {
		gracefulStop(st, tus, callsNow, sig, stages(*drainSoft, *drain, *drainAgent))
	}
	_ = st.Stop(context.Background())
	if fatal.Load() {
		os.Exit(3) // non-zero: the supervisor restarts us (operations-faults.md 6)
	}
}

// drainStages are the times after SIGTERM (operations-vbgw.md 2장).
type drainStages struct{ soft, hard, agent time.Duration }

// stages orders the times: soft <= hard <= agent.
func stages(soft, hard, agent time.Duration) drainStages {
	if soft > hard {
		soft = hard
	}
	if agent < hard {
		agent = hard
	}
	return drainStages{soft, hard, agent}
}

// gracefulStop is the drain (HAA-003, HAA-004): /readyz, OPTIONS and new
// INVITEs answer 503 so the front end sends elsewhere; calls not answered
// yet get 503 + Retry-After (tried on another node); bots hear shutdown;
// agent calls are handed to the caller's side (REFER with Replaces). Calls
// still up at soft (bot), hard (all but agent calls) and agent (all) hear
// the farewell and get BYE with Reason. It returns as soon as no call is
// left. A second signal goes to the last stage at once.
func gracefulStop(st *transaction.Stack, tus []*tu, calls func() int, sig chan os.Signal, d drainStages) {
	t0 := time.Now()
	sctx, scancel := context.WithTimeout(context.Background(), d.agent+30*time.Second)
	defer scancel()
	go func() { _, _ = st.Drain(sctx) }()
	say("draining: calls %d wait up to %s", calls(), d.agent)
	var n b2b.DrainCount
	ch := make(chan b2b.DrainCount, len(tus))
	for _, t := range tus {
		t.b.Drain(d.soft, func(c b2b.DrainCount) { ch <- c })
	}
	for range tus {
		select {
		case c := <-ch:
			n.Rejected, n.Notified, n.HandingOff, n.Waiting = n.Rejected+c.Rejected, n.Notified+c.Notified, n.HandingOff+c.HandingOff, n.Waiting+c.Waiting
		case <-time.After(2 * time.Second):
		}
	}
	say("drain: rejected (not answered) %d, bot told %d, agent calls handing off %d, others %d", n.Rejected, n.Notified, n.HandingOff, n.Waiting)
	hurry := make(chan struct{})
	go func() {
		select {
		case <-sig:
			close(hurry)
		case <-sctx.Done():
		}
	}()
	wind := func(stage int) int {
		k := 0
		ch := make(chan int, len(tus))
		for _, t := range tus {
			t.b.Wind(stage, func(c int) { ch <- c })
		}
		for range tus {
			select {
			case c := <-ch:
				k += c
			case <-time.After(2 * time.Second):
			}
		}
		return k
	}
	windStages(t0, d, calls, func(stage int) int {
		k := wind(stage)
		say("drain %s time: farewell to %d calls", stageName(stage), k)
		return k
	}, hurry)
	// the farewells play (at most 15 s), then the BYEs; whatever is left is cut
	ctx, cancel := context.WithTimeout(context.Background(), 17*time.Second)
	waitCalls(ctx, calls)
	cancel()
	say("drain over: calls ended with BYE: %d after %s", shutdownAll(tus, 2*time.Second), time.Since(t0).Round(time.Second))
}

// windStages runs the drain stages after t0 (operations-vbgw.md 2장): it waits
// until each stage's time or until no call is left; calls still up get that
// stage's farewell through wind. hurry closed jumps to the last stage. It
// returns the stages it wound, in order (function review F12).
func windStages(t0 time.Time, d drainStages, calls func() int, wind func(stage int) int, hurry <-chan struct{}) []int {
	var done []int
	for i, at := range []time.Duration{d.soft, d.hard, d.agent} {
		ctx, cancel := context.WithDeadline(context.Background(), t0.Add(at))
		go func() {
			select {
			case <-hurry:
				cancel()
			case <-ctx.Done():
			}
		}()
		waitCalls(ctx, calls)
		cancel()
		if calls() == 0 {
			break
		}
		stage := []int{b2b.WindBot, b2b.WindHard, b2b.WindAgent}[i]
		select {
		case <-hurry:
			stage = b2b.WindAgent
		default:
		}
		wind(stage)
		done = append(done, stage)
		if stage == b2b.WindAgent {
			break
		}
	}
	return done
}

func stageName(stage int) string {
	switch stage {
	case b2b.WindBot:
		return "soft"
	case b2b.WindHard:
		return "hard"
	}
	return "agent"
}

// perShardLegs is the leg limit of one shard for max calls in all (two legs
// a call; Call-IDs spread unevenly over the shards, so some room each).
func perShardLegs(maxCalls, shards int) int {
	if maxCalls <= 0 {
		return 0
	}
	n := (2*maxCalls + shards - 1) / shards
	return n + n/10 + 2
}

// notReady is the /readyz reason after draining (HAA-002): no media process,
// no media process that reaches its bot engine (botUp 0; -1 when calls do not
// need one), or 90 % of max calls in use.
func notReady(mediaUp, botUp, calls, maxCalls int) string {
	switch {
	case mediaUp == 0:
		return "no media process"
	case botUp == 0:
		return "no bot engine"
	case maxCalls > 0 && calls*10 >= maxCalls*9:
		return "overloaded"
	}
	return ""
}

// waitCalls returns when no call is left or ctx ends.
func waitCalls(ctx context.Context, calls func() int) {
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for calls() > 0 {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// shutdownAll ends the calls of every shard with BYE and waits up to wait
// for the shards to answer (HAA-004).
func shutdownAll(tus []*tu, wait time.Duration) int {
	ch := make(chan int, len(tus))
	for _, t := range tus {
		t.b.Shutdown(func(n int) { ch <- n })
	}
	n := 0
	deadline := time.After(wait)
	for range tus {
		select {
		case k := <-ch:
			n += k
		case <-deadline:
			return n
		}
	}
	time.Sleep(300 * time.Millisecond) // the BYEs leave before Stop
	return n
}

// gwCollector reports the B2BUA, media pool and mctl counters for /metrics.
func gwCollector(tus []*tu, mm *b2b.MediaPool) obs.Collector {
	return func(emit func(name, kind, help string, value float64, labels ...string)) {
		var legs, calls int
		var pairs, refused uint64
		var ls [18]uint64
		for _, t := range tus {
			legs += t.b.Table.Len()
			calls += t.b.Table.Calls()
			pairs += t.b.Table.Stats.Pairs.Load()
			refused += t.b.Table.Stats.Refused.Load()
			x := &t.b.Stats
			for i, v := range []uint64{x.BAttempts.Load(), x.BAnswered.Load(), x.BFailed4xx.Load(), x.BFailed5xx.Load(), x.BFailed6xx.Load(),
				x.BNoAnswer.Load(), x.RingTimeouts.Load(), x.Orphans.Load(), x.MediaLost.Load(),
				x.Replaced.Load(), x.BotCalls.Load(), x.DrainRejected.Load(), x.BotNotified.Load(), x.HandedOff.Load(), x.HandoffFailed.Load(),
				x.Farewells.Load(), x.TransfersRefused.Load(), x.ReplacesRefused.Load()} {
				ls[i] += v
			}
		}
		emit("vbgw_calls", "gauge", "calls in progress", float64(calls))
		emit("vbgw_legs", "gauge", "B2BUA legs in progress", float64(legs))
		emit("vbgw_calls_total", "counter", "incoming calls accepted by the B2BUA", float64(pairs))
		emit("vbgw_calls_refused_total", "counter", "legs refused for the call limit", float64(refused))
		emit("vbgw_b_attempts_total", "counter", "B legs placed", float64(ls[0]))
		emit("vbgw_b_answered_total", "counter", "B legs answered", float64(ls[1]))
		for i, c := range []string{"4xx", "5xx", "6xx"} {
			emit("vbgw_b_failed_total", "counter", "B legs failed by class", float64(ls[2+i]), "class", c)
		}
		emit("vbgw_b_noanswer_total", "counter", "B legs without a final response", float64(ls[5]))
		emit("vbgw_ring_timeouts_total", "counter", "B legs cancelled after the ring limit", float64(ls[6]))
		emit("vbgw_orphans_total", "counter", "one-legged pairs ended by the sweeper", float64(ls[7]))
		emit("vbgw_media_lost_calls_total", "counter", "calls ended because their media process was lost", float64(ls[8]))
		emit("vbgw_media_up", "gauge", "connected media processes", float64(mm.Up()))
		for i, b := range mm.Busy() {
			emit("vbgw_media_busy", "gauge", "legs per media process", float64(b), "node", mm.Nodes[i].Name)
		}
		emit("vbgw_media_failovers_total", "counter", "allocations moved to another media process", float64(mm.Stats.Failovers.Load()))
		emit("vbgw_mctl_timeouts_total", "counter", "mctl commands without a reply", float64(mctl.Totals.Timeouts.Load()))
		// a Prometheus histogram: cumulative buckets, _sum and _count (service review V11)
		var cum uint64
		for i, le := range []string{"0.001", "0.005", "0.02", "0.1", "0.5", "+Inf"} {
			cum += mctl.Totals.RTT[i].Load()
			emit("vbgw_mctl_rtt_seconds", "histogram", "mctl command round trip", float64(cum), obs.Suffix, "_bucket", "le", le)
		}
		emit("vbgw_mctl_rtt_seconds", "histogram", "mctl command round trip", float64(mctl.Totals.RTTSum.Load())/1e9, obs.Suffix, "_sum")
		emit("vbgw_mctl_rtt_seconds", "histogram", "mctl command round trip", float64(cum), obs.Suffix, "_count")
		for _, c := range []struct {
			name, help string
			v          uint64
		}{
			{"vbgw_replaced_total", "A legs moved to a new dialog by Replaces", ls[9]},
			{"vbgw_bot_calls_total", "calls answered by the bot engine", ls[10]},
			{"vbgw_drain_rejected_total", "calls refused with 503 at the drain", ls[11]},
			{"vbgw_drain_bot_notified_total", "bot calls told to finish at the drain", ls[12]},
			{"vbgw_drain_handed_off_total", "agent calls handed to the caller's side at the drain", ls[13]},
			{"vbgw_drain_handoff_failed_total", "agent calls whose hand-off failed", ls[14]},
			{"vbgw_drain_farewells_total", "calls ended with the farewell", ls[15]},
			{"vbgw_transfers_refused_total", "bot transfer targets refused by the allow list", ls[16]},
			{"vbgw_replaces_refused_total", "Replaces from another device than the dialog's peer", ls[17]},
			{"vbgw_media_lost_total", "media process connections lost", mm.Stats.Lost.Load()},
			{"vbgw_media_reconnects_total", "media process connections made again", mm.Stats.Reconnects.Load()},
			{"vbgw_media_ended_total", "legs ended because their media process stayed away", mm.Stats.Ended.Load()},
			{"vbgw_no_media_total", "allocations with no media process to take them", mm.Stats.NoMedia.Load()},
		} {
			emit(c.name, "counter", c.help, float64(c.v))
		}
	}
}

// checkPeers refuses to listen beyond loopback with no access list: every
// INVITE from anywhere would reach the bot or an agent (security review S3,
// service review V8). -open allows it for a lab.
func checkPeers(listen, trusted string, open bool) error {
	if strings.TrimSpace(trusted) != "" || open {
		return nil
	}
	ap, err := netip.ParseAddrPort(listen)
	if err != nil {
		return fmt.Errorf("bad -listen %q: %v", listen, err)
	}
	if ap.Addr().IsLoopback() {
		return nil
	}
	return fmt.Errorf("-listen %s is not loopback and -trusted-peers is empty: give the PBX/SBC addresses (or -open for a lab)", listen)
}

// addrPort parses a host:port flag or ends the program with a clear message
// (service review V9: these used to panic).
func addrPort(name, v string) netip.AddrPort {
	ap, err := netip.ParseAddrPort(v)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad %s %q: want ip:port\n", name, v)
		os.Exit(2)
	}
	return ap
}

// checkCommon refuses -shards below 1 and an unknown -log level.
func checkCommon(shards int, logLevel string) {
	if shards < 1 {
		fmt.Fprintln(os.Stderr, "-shards must be 1 or more")
		os.Exit(2)
	}
	switch logLevel {
	case "off", "info", "debug":
	default:
		fmt.Fprintf(os.Stderr, "bad -log %q: off, info or debug\n", logLevel)
		os.Exit(2)
	}
}

// say writes an operational line (start, connections, drain) as JSON on
// stderr, always, whatever -log says: log collectors parse one format and
// the lab tools look for these texts (service review V12).
var say = func(format string, a ...any) {
	lifeLog.Info(fmt.Sprintf(format, a...))
}

var lifeLog = obs.NewLogger(os.Stderr, slog.LevelInfo).With("module", "main")
