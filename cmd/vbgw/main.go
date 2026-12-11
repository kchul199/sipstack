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
	"sipstack/internal/buildinfo"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"sipstack/b2b"
	"sipstack/cdr"
	"sipstack/internal/adminapi"
	"sipstack/internal/clock"
	"sipstack/internal/shard"
	"sipstack/internal/tlsflag"
	"sipstack/mctl"
	"sipstack/obs"
	"sipstack/resolve"
	"sipstack/sbc"
	"sipstack/sdp"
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

// SendHop and SendACKTo let dialogs on TLS keep their transport (TLS-006).
func (l lateStack) SendHop(r *syntax.Message, h transaction.Hop, t transaction.TU) (transaction.Ref, error) {
	return (*l.st).SendHop(r, h, t)
}
func (l lateStack) SendACKTo(r *syntax.Message, d transport.Addr) error {
	return (*l.st).SendACKTo(r, d)
}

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
	maxCalls := flag.Int("max-calls", 500, "calls at most (default fits vbgw-media's 1000 legs with agent bridges, PRF-003; sizing.md M6); over it new INVITEs get 503, /readyz says overloaded from 90 % (HAA-002)")
	drain := flag.Duration("drain", 120*time.Second, "on SIGTERM (hard time): calls still up then, except those bridged to an agent, hear the farewell and get BYE (HAA-004; 0: stop at once)")
	drainSoft := flag.Duration("drain-soft", 60*time.Second, "on SIGTERM: the bot is told to finish within this; bot calls still up then hear the farewell and get BYE")
	maxTx := flag.Int("max-tx", 0, "live SIP transactions per shard at most; over it 503 (0: the stack default, docs/sizing.md)")
	srcRate := flag.Float64("src-rate", 0, "max SIP messages per second per source address, 0 = off")
	srcBurst := flag.Int("src-burst", 0, "burst of that limit (default 2*rate)")
	srcExempt := flag.String("src-exempt", "", "comma-separated prefixes never rate-limited (the PBX/SBC)")
	fatalPanics := flag.Int("fatal-panics", 20, "panics in one minute that make /healthz fail and start the drain, so the node is restarted (operations-faults.md; 0: off)")
	sbcRules := flag.String("sbc-rules", "", "SBC rule file (JSON, M5 F4): trunks, admission, header and number rules, codecs, SRTP per trunk; reloaded on SIGHUP")
	regFile := flag.String("register", "", "JSON file of registrars to register with (M5 F11): name, registrar, aor, next_hop, transport, user, password_env, expires, outbound; empty = none")
	instanceFile := flag.String("instance-file", "vbgw.instance", "where the SIP Outbound instance id (urn:uuid) is kept across restarts (RFC 5626, OUT-001)")
	iceLite := flag.Bool("ice", false, "answer callers that offer ICE (browsers over -ws-listen/-wss-listen) as an ICE-lite agent: credentials, one host candidate, rtcp-mux (M5 F9)")
	cdrDir := flag.String("cdr-dir", "", "directory for call detail records (JSON lines, rotated by -cdr-max-mb and -cdr-max-age; M5 F5), empty = none")
	cdrMaxMB := flag.Int("cdr-max-mb", 100, "rotate the CDR file at this size")
	cdrMaxAge := flag.Duration("cdr-max-age", time.Hour, "rotate the CDR file at this age")
	cdrHook := flag.String("cdr-hook", "", "URL records are POSTed to in batches (JSON lines; token from VBGW_CDR_TOKEN; https is verified)")
	cdrRaw := flag.Bool("cdr-raw-numbers", false, "write numbers in records unmasked (personal data: needs a reason, CDR-003)")
	dtlsMode := flag.String("dtls", "accept", "DTLS-SRTP from callers (browsers): accept (answer UDP/TLS/RTP/SAVPF offers when the media process has a DTLS certificate) or off (488 as before); trunk legs never get DTLS (DTL-001)")
	srtpMode := flag.String("srtp", "off", "SRTP with SDES keys on both legs (RFC 3711, 4568): off, optional (answer RTP/SAVP offers, offer RTP/AVP) or required (RTP/SAVP only; plain offers get 488)")
	botHangup := flag.String("bot-hangup", "", "URI a call is bridged to when its bot ends the session (VBG-007; empty: BYE). Its host is allowed as a transfer target")
	botLost := flag.String("bot-lost", "", "URI a call is bridged to when its bot engine is lost mid-call (VBG-010; empty: BYE). Its host is allowed as a transfer target")
	transferTo := flag.String("transfer-to", "", "comma-separated hosts a bot may transfer to, besides the caller's side and the -agent host (security review S2)")
	open := flag.Bool("open", false, "accept INVITEs from anyone when -trusted-peers is empty on a non-loopback -listen (lab only; security review S3)")
	drainAgent := flag.Duration("drain-agent", 5*time.Minute, "on SIGTERM: agent calls that could not be handed to the caller's side get the farewell and BYE after this")
	var tlsF tlsflag.Flags
	tlsF.Register(flag.CommandLine)
	var admF adminapi.Flags
	admF.Register(flag.CommandLine)
	var wsF tlsflag.WSFlags
	wsF.RegisterWS(flag.CommandLine)
	showVersion := buildinfo.Flag(flag.CommandLine) // PKG-001
	flag.Parse()
	buildinfo.Exit(*showVersion, "vbgw", os.Stdout)
	say("%s", buildinfo.Line("vbgw")) // PKG-002: the first line of the log
	// SIGHUP means "reload" here, never "exit": with nothing to reload it is
	// taken and dropped (the watchers that reload add their own channel;
	// service review V3)
	signal.Notify(make(chan os.Signal, 1), syscall.SIGHUP)

	if *mediaToken == "" {
		*mediaToken = os.Getenv("VBGW_MEDIA_TOKEN") // security review S11
	}
	transferHosts, err := transferHostsFor(*agent, *dns, *transferTo, *botLost, *botHangup)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	badFlag(checkPeers(*listen, *trusted, *open))
	checkCommon(*shards, *logLevel)
	badFlag(checkDTLS(*dtlsMode))
	srtpPolicy, ok := sdp.ParseSRTPPolicy(*srtpMode)
	if !ok {
		fmt.Fprintln(os.Stderr, "-srtp must be off, optional or required")
		os.Exit(2)
	}
	sbcEng, err := sbc.LoadFlag(*sbcRules)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	go sbcEng.WatchHUP(*sbcRules, lifeLog)
	badFlag(cdr.CheckFlags(*cdrMaxMB, *cdrMaxAge, *cdrHook))
	admLn, err := adminapi.Listen(*adminAddr) // opened now: a wrong address is a bad flag (V10)
	badFlag(err)
	lg := newLogger(*logLevel)
	cdrW, err := cdr.Open(cdr.Config{Dir: *cdrDir, MaxBytes: int64(*cdrMaxMB) << 20, MaxAge: *cdrMaxAge, RawNumbers: *cdrRaw,
		Hook: *cdrHook, HookToken: os.Getenv("VBGW_CDR_TOKEN"), Log: lg})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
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
	mm := mediaPool(*mediaAddr, mctl.Config{Role: mctl.RoleSignal, Node: host, Epoch: epoch, Token: *mediaToken})
	ctx, stopMedia := context.WithCancel(context.Background())
	defer stopMedia()

	servers := dnsServers(*dns)
	protos := []string{resolve.UDP}
	tp := transport.NewUDP(transport.UDPConfig{Listen: addrPort("-listen", *listen), Clock: clock.Real{}, Log: lg})
	var stp transport.Transport = tp
	cols := []obs.Collector{tp.Collect}
	contactTLS := ""
	reload := adminapi.FileItem("sbc", *sbcRules, sbcEng.Reload) // POST /reload (ADM-006, ADM-010)
	bt, err := tlsflag.Transports(tp, &tlsF, &wsF, transport.TCPConfig{Clock: clock.Real{}, Log: lg}, func(m string) { say("%s", m) })
	if err != nil { // TLS (F1), ws and wss (F7) next to UDP
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	stp, cols = bt.T, append(cols, bt.Cols...)
	if bt.TLS != nil {
		protos, contactTLS = append(protos, resolve.TLS), tlsF.Contact("vbgw")
	}
	if bt.Store != nil {
		reload = append(reload, adminapi.Item{Name: "tls", Fn: bt.Store.Reload})
	}
	admTLS := admF.MustTLS()
	res := resolve.New(resolve.Config{DNS: &resolve.Client{Servers: servers}, Transports: protos})
	tus := make([]*tu, *shards)
	var uacs []*ua.UAC
	var st *transaction.Stack
	var sched0 shard.Scheduler
	var regs *regSet // set before the stack starts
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
	st = transaction.NewStack(transaction.StackConfig{Shards: *shards, Tick: 10 * time.Millisecond, SentBy: adv, TLSSentBy: tlsF.SentBy(), Log: lg,
		Timers: transaction.Config{MaxTransactions: *maxTx}, Fault: fault,
		SourceLimit: transaction.SourceLimit{Rate: *srcRate, Burst: *srcBurst, Exempt: prefixes(*srcExempt)},
		NewTU: func(i int, sched shard.Scheduler) transaction.TU {
			if i == 0 {
				sched0 = sched // registrations live on shard 0
			}
			t := &tu{}
			cfg := b2b.Config{SRTP: srtpPolicy, ICE: *iceLite, DTLS: *dtlsMode == "accept", SBC: sbcEng, CDR: cdrW, BotEngine: botEngine(*bot), Media: mm, Mids: mids, Post: post, PostShard: func(i int, fn func()) error { return st.PostShard(i, fn) }, Shard: i, Shards: *shards, Host: host, Log: lg,
				MaxLegs: perShardLegs(*maxCalls, *shards), Record: *record, TransferHosts: transferHosts, BotLostTarget: *botLost, BotHangupTarget: *botHangup}
			cfg.ContactFor = func(target string) string { return regs.contactFor(target) } // OUT-003
			fromFor := fromFunc(*fromCaller, "sip:vbgw@"+adv, host)
			cfg.From, cfg.Bot = fromFor, *bot
			if *agent != "" {
				cfg.Target = targetFunc(*agent, *botPrefix, fromFor)
			}
			t.b = b2b.New(cfg)
			uas := ua.NewUAS(ua.Config{Log: lg, Shard: i, OnACK: t.b.OnACK}, stp, lateStack{&st}, sched)
			t.Server = ua.NewServer(ua.ServerConfig{Contact: "sip:vbgw@" + adv, ContactTLS: contactTLS, TrustedPeers: prefixes(*trusted)}, uas, t.b)
			u := ua.NewUAC(ua.UACConfig{Contact: "sip:vbgw@" + adv, ContactTLS: contactTLS, TLS: tlsF.On(), PreferTLS: tlsF.PreferTLS,
				Shard: i, Locator: res, TrustedPeers: prefixes(*trusted), Log: lg}, sched)
			t.SetUAC(u)
			uacs = append(uacs, u)
			tus[i] = t
			return t
		}}, stp, clock.Real{}, nil)
	regs = loadRegs(*regFile, *instanceFile, "sip:vbgw@"+adv, st, stp, sched0, lg)
	dialer := ua.NewDialer(st, uacs)
	wire(tus, dialer, ua.NewShards(*shards, post))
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
	regs.start()
	if tlsF.On() {
		say("vbgw listening on TLS %s", tlsF.Listen)
	}
	callsNow := func() int {
		n := 0
		for _, t := range tus {
			n += t.b.Table.Calls()
		}
		return n
	}
	if *adminAddr != "" {
		adm := obs.NewAdmin(append(cols, st.Collect, gwCollector(tus, mm), res.Collect, sbcEng.Collect, cdrW.Collect, regs.collect)...)
		adm.Draining = st.Draining
		adm.Drain = func() { // POST /drain: as SIGTERM (HAA-003)
			select {
			case sigSelf <- syscall.SIGTERM:
			default: // already asked
			}
		}
		adm.NotReady = readiness(mm, *bot && *agent == "", callsNow, *maxCalls, regs.notReady)
		adminRoutes(adm, st, tus, mm, reload)
		adm.SetReady(true) // after the media connected and the SIP socket is open (HAA-005)
		go watchFatal(&fatal, adm)
		go func() {
			if err := adminapi.ServeOn(admLn, adm.Server(*adminAddr), admTLS); err != nil {
				say("admin: %v", err)
			}
		}()
	}
	if *stats > 0 {
		go printStats(*stats, tus, mm)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		if s := <-sigSelf; s != nil {
			sig <- s
		}
	}()
	stopCalls(<-sig, *drain, func() { regs.stop(0) }, func() { gracefulStop(st, tus, callsNow, sig, stages(*drainSoft, *drain, *drainAgent)) },
		func() int { return shutdownAll(tus, 2*time.Second) })
	shutdown(regs, st, cdrW)
	if fatal.Load() {
		os.Exit(3) // non-zero: the supervisor restarts us (operations-faults.md 6)
	}
}

// badFlag ends the program with code 2 on a start check's error.
func badFlag(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

// stopCalls ends the calls on the stop signal: SIGTERM with a drain time
// starts removing the bindings, so the PBX stops sending new calls here, and
// drains (REG-022); SIGINT or -drain 0 still gives every call BYE and its
// record (function review F9, service review V15).
func stopCalls(sg os.Signal, drain time.Duration, unregister, graceful func(), endAll func() int) {
	if sg == syscall.SIGTERM && drain > 0 {
		unregister()
		graceful()
		return
	}
	if n := endAll(); n > 0 {
		say("stopping without drain: calls ended with BYE: %d", n)
	}
}

// shutdown ends the process's work in order: bindings removed while the
// stack still runs (REG-020), the stack, then the records (CDR-008).
func shutdown(regs *regSet, st *transaction.Stack, cdrW *cdr.Writer) {
	regs.stop(5 * time.Second)
	_ = st.Stop(context.Background())
	cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ccancel()
	if left := cdrW.Close(cctx); left > 0 {
		say("cdr: %d records not written at exit", left)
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
		var ls [23]uint64
		for _, t := range tus {
			legs += t.b.Table.Len()
			calls += t.b.Table.Calls()
			pairs += t.b.Table.Stats.Pairs.Load()
			refused += t.b.Table.Stats.Refused.Load()
			x := &t.b.Stats
			for i, v := range []uint64{x.BAttempts.Load(), x.BAnswered.Load(), x.BFailed4xx.Load(), x.BFailed5xx.Load(), x.BFailed6xx.Load(),
				x.BNoAnswer.Load(), x.RingTimeouts.Load(), x.Orphans.Load(), x.MediaLost.Load(),
				x.Replaced.Load(), x.BotCalls.Load(), x.DrainRejected.Load(), x.BotNotified.Load(), x.HandedOff.Load(), x.HandoffFailed.Load(),
				x.Farewells.Load(), x.TransfersRefused.Load(), x.ReplacesRefused.Load(), x.InfoDigits.Load(), x.InfoDigitsSent.Load(),
				x.Rekeys.Load(), x.RekeyFailed.Load(), x.DTLSFailed.Load()} {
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
			{"vbgw_info_digits_total", "DTMF digits received in SIP INFO (CMP-004)", ls[18]},
			{"vbgw_info_digits_sent_total", "DTMF digits sent in SIP INFO (CMP-004)", ls[19]},
			{"vbgw_srtp_rekeys_total", "SDES re-keying re-INVITEs sent (SRT-026)", ls[20]},
			{"vbgw_srtp_rekey_failed_total", "SDES re-keying refused or failed; the old keys go on to their limit (SRT-026)", ls[21]},
			{"vbgw_dtls_failed_calls_total", "calls ended for a failed or closed DTLS association (DTL-009)", ls[22]},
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

// botEngine names the bot side in records: the media process's bot engine.
func botEngine(on bool) string {
	if on {
		return "media"
	}
	return ""
}
