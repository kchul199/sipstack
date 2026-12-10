// Command sipproxy is the stateful SIP proxy (RFC 3261 §16) with forking
// (package proxy). Requests for -domain go to the static target table
// (-route); others go to their Request-URI. It Record-Routes by default.
//
//	sipproxy -listen 10.0.0.1:5060 -domain example.com \
//	  -route 'alice=sip:alice@10.0.0.2:5070|1,sip:alice@10.0.0.3:5070|0.5' \
//	  -route '*=sip:10.0.0.4:5080'
//
// Each -route is user=uri[|q][,uri[|q]...]; "*" is any user. Equal q go in
// parallel, higher q first (-parallel: all at once).
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sipstack/internal/buildinfo"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"sipstack/internal/adminapi"
	"sipstack/internal/certs"
	"sipstack/internal/clock"
	"sipstack/internal/shard"
	"sipstack/internal/tlsflag"
	"sipstack/obs"
	"sipstack/proxy"
	"sipstack/resolve"
	"sipstack/sbc"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

type routes []string

func (r *routes) String() string     { return strings.Join(*r, " ") }
func (r *routes) Set(v string) error { *r = append(*r, v); return nil }

// table parses the -route values into user -> targets.
func table(rs []string) (map[string][]proxy.Target, error) {
	out := map[string][]proxy.Target{}
	for _, r := range rs {
		user, list, ok := strings.Cut(r, "=")
		if !ok || user == "" || list == "" {
			return nil, fmt.Errorf("bad -route %q: want user=uri[|q][,...]", r)
		}
		for _, item := range strings.Split(list, ",") {
			u, qs, hasQ := strings.Cut(strings.TrimSpace(item), "|")
			uri, err := syntax.ParseURI(u)
			if err != nil {
				return nil, fmt.Errorf("bad -route URI %q: %v", u, err)
			}
			t := proxy.Target{URI: uri}
			if hasQ {
				if t.Q, err = strconv.ParseFloat(qs, 64); err != nil || t.Q < 0 || t.Q > 1 {
					return nil, fmt.Errorf("bad q %q", qs)
				}
			}
			out[user] = append(out[user], t)
		}
	}
	return out, nil
}

type tu struct{ *proxy.Proxy }

func main() {
	mode := flag.String("mode", "stateful", "stateful (transactions, forking) or stateless (§16.11: one target, nothing kept, PRX-023)")
	listen := flag.String("listen", "127.0.0.1:5060", "SIP address (UDP, and TCP with -tcp)")
	advertise := flag.String("advertise", "", "host:port for Via and Record-Route (default -listen)")
	useTCP := flag.Bool("tcp", false, "also listen on TCP at the same address")
	domains := flag.String("domain", "", "comma-separated domains this proxy routes by -route (its own address always counts)")
	var rs routes
	flag.Var(&rs, "route", "user=uri[|q][,uri[|q]...] (repeatable; user * is any)")
	parallel := flag.Bool("parallel", false, "fork to all targets at once (default: by q, equal q in parallel)")
	recurse := flag.Bool("recurse", false, "follow the Contacts of 3xx responses")
	rr := flag.Bool("record-route", true, "stay on the path of dialogs")
	timerC := flag.Duration("timer-c", 185*time.Second, "INVITE branch timer (more than 3 minutes)")
	serial := flag.Duration("serial-timeout", 0, "how long one serial group may take (0: Timer C only)")
	maxCtx := flag.Int("max-contexts", 5000, "requests in progress per shard; over it 503")
	dns := flag.String("dns", "", "DNS servers, comma-separated ip[:port]")
	shards := flag.Int("shards", 2, "shards")
	logLevel := flag.String("log", "info", "off, info, debug")
	adminAddr := flag.String("admin", "", "address of /healthz /readyz /metrics, empty = off")
	maxTx := flag.Int("max-tx", 0, "live transactions per shard at most; over it 503 (0: the stack default)")
	srcRate := flag.Float64("src-rate", 0, "max messages per second per source address, 0 = off")
	srcBurst := flag.Int("src-burst", 0, "burst of that limit (default 2*rate)")
	fatalPanics := flag.Int("fatal-panics", 20, "panics in one minute that make /healthz fail (0: off)")
	trusted := flag.String("trusted-peers", "", "comma-separated CIDRs of the trust domain: PAI from others is removed and not sent to others; they may only reach our domains (RFC 3325, security review S1)")
	forkCleanup := flag.Bool("fork-cleanup", false, "ACK and BYE the extra dialogs of a forked INVITE (a second 2xx still goes up; for UACs that leave them open, CMP-001)")
	relay := flag.Bool("relay", false, "let sources outside -trusted-peers send new requests to other domains (an open relay: lab only)")
	drain := flag.Duration("drain", 32*time.Second, "on SIGTERM: refuse new requests with 503 and wait this long for transactions to end")
	sbcRules := flag.String("sbc-rules", "", "SBC rules file (JSON: trunks, admission, header and number rules; reloaded on SIGHUP), empty = none (M5 F4)")
	hide := flag.Bool("hide-topology", false, "hide the upstream Vias, Record-Route entries and host-naming headers from the next hop (stateful mode, SBC-016)")
	hideKey := flag.String("hide-key", "", "topology key file (one or two lines of 64 hex digits, new then old; mode 0600) the proxy nodes share; reloaded on SIGHUP; empty = a random key per process (D-45)")
	var tlsF tlsflag.Flags
	tlsF.Register(flag.CommandLine)
	var admF adminapi.Flags
	admF.Register(flag.CommandLine)
	showVersion := buildinfo.Flag(flag.CommandLine) // PKG-001
	flag.Parse()
	buildinfo.Exit(*showVersion, "sipproxy", os.Stdout)
	say("%s", buildinfo.Line("sipproxy")) // PKG-002: the first line of the log
	// SIGHUP means "reload" here, never "exit": with nothing to reload it is
	// taken and dropped (the watchers that reload add their own channel;
	// service review V3)
	signal.Notify(make(chan os.Signal, 1), syscall.SIGHUP)
	var peers []netip.Prefix
	for _, c := range strings.Split(*trusted, ",") {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		pre, err := netip.ParsePrefix(c)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad -trusted-peers:", c, err)
			os.Exit(2)
		}
		peers = append(peers, pre)
	}

	sbcEng, sealer, reload := sbcSetup(*mode, *sbcRules, *hide, *hideKey) // reload: POST /reload (ADM-006, ADM-010)
	admTLS := admF.MustTLS()
	tbl, err := table(rs)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	checkCommon(*shards, *logLevel)
	admLn := mustListenAdmin(*adminAddr)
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
	var servers []netip.AddrPort
	for _, f := range strings.Split(*dns, ",") {
		if f = strings.TrimSpace(f); f != "" {
			if !strings.Contains(f, ":") {
				f += ":53"
			}
			servers = append(servers, addrPort("-dns", f))
		}
	}
	protos := []string{resolve.UDP}
	listenAP := addrPort("-listen", *listen)
	ifaces := []proxy.Iface{{Proto: transport.ProtoUDP, SentBy: adv, Local: listenAP}}
	mux := transport.NewMux()
	udp := transport.NewUDP(transport.UDPConfig{Listen: addrPort("-listen", *listen), Clock: clock.Real{}, Log: lg})
	_ = mux.Add(udp, transport.ProtoUDP)
	var tcp *transport.TCP
	if *useTCP {
		tcp = transport.NewTCP(transport.TCPConfig{Listen: addrPort("-listen", *listen)})
		_ = mux.Add(tcp, transport.ProtoTCP)
		protos = append(protos, resolve.TCP)
		ifaces = append(ifaces, proxy.Iface{Proto: transport.ProtoTCP, SentBy: adv, Local: listenAP})
	}
	var tlsTP *transport.TCP
	var tlsCols []obs.Collector
	if tlsF.On() { // SIP over TLS (F1): sips requests go only here (TLS-017)
		var tlsStore *certs.Store
		if tlsTP, tlsStore, err = tlsF.Build(transport.TCPConfig{Clock: clock.Real{}, Log: lg}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		_ = mux.Add(tlsTP, transport.ProtoTLS)
		protos = append(protos, resolve.TLS)
		ifaces = append(ifaces, proxy.Iface{Proto: transport.ProtoTLS, SentBy: tlsF.SentBy(), Local: addrPort("-tls-listen", tlsF.Listen)})
		tlsCols = []obs.Collector{tlsTP.Collect, tlsStore.Collect("sip_tls_cert_expiry_seconds")}
		go tlsflag.Watch(tlsStore, tlsF.Warn, func(m string) { say("%s", m) })
		reload = append(reload, adminapi.Item{Name: "tls", Fn: tlsStore.Reload})
	}
	res := resolve.New(resolve.Config{DNS: &resolve.Client{Servers: servers}, Transports: protos, Deterministic: *mode == "stateless"})
	var doms []string
	for _, d := range strings.Split(*domains, ",") {
		if d = strings.TrimSpace(d); d != "" {
			doms = append(doms, d)
		}
	}
	route := func(req *syntax.Message) ([]proxy.Target, int) {
		if ts := tbl[req.RequestURI.User]; len(ts) > 0 {
			return ts, 0
		}
		if ts := tbl["*"]; len(ts) > 0 {
			return ts, 0
		}
		return nil, 404
	}
	stats := &proxy.Stats{}
	switch *mode {
	case "stateful":
	case "stateless":
		runStateless(mux, udp, tcp, proxy.Config{Ifaces: ifaces, Domains: doms, RecordRoute: *rr, Route: route, Locator: res, Log: lg, Stats: stats, TrustedPeers: peers, Relay: *relay}, *adminAddr, admLn)
		return
	default:
		fmt.Fprintln(os.Stderr, "-mode: stateful or stateless")
		os.Exit(2)
	}
	var st *transaction.Stack
	post := func(callID string, fn func()) error { return st.Post(callID, fn) }
	var fatal atomic.Bool // service review V7: /healthz fails after too many panics
	sigSelf := make(chan os.Signal, 1)
	st = transaction.NewStack(transaction.StackConfig{Shards: *shards, Tick: 10 * time.Millisecond, SentBy: adv, TLSSentBy: tlsF.SentBy(), Log: lg,
		Timers:      transaction.Config{MaxTransactions: *maxTx},
		Fault:       transaction.FaultConfig{ShutdownAfter: *fatalPanics, ShutdownWindow: time.Minute, OnFatal: func() { fatal.Store(true) }},
		SourceLimit: transaction.SourceLimit{Rate: *srcRate, Burst: *srcBurst, Exempt: peers},
		NewTU: func(i int, sched shard.Scheduler) transaction.TU {
			return tu{proxy.New(proxy.Config{Ifaces: ifaces, Domains: doms, RecordRoute: *rr, Route: route, Parallel: *parallel, TrustedPeers: peers, Relay: *relay,
				Recurse3xx: *recurse, TimerC: *timerC, SerialTimeout: *serial, MaxContexts: *maxCtx, ForkCleanup: *forkCleanup,
				SBC: sbcEng, HideTopology: *hide, Sealer: sealer,
				Locator: res, Post: post, Log: lg, Stats: stats}, sendTo{&st}, sched)}
		}}, mux, clock.Real{}, nil)
	if err := st.Start(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	say("sipproxy listening on %s tcp: %v routes: %d", udp.LocalAddr(), *useTCP, len(tbl))
	go sbcEng.WatchHUP(*sbcRules, lifeLog)
	if *adminAddr != "" {
		cols := []obs.Collector{st.Collect, udp.Collect, stats.Collect, res.Collect, sbcEng.Collect}
		if tcp != nil {
			cols = append(cols, tcp.Collect)
		}
		cols = append(cols, tlsCols...)
		adm := obs.NewAdmin(cols...)
		adm.Draining = st.Draining
		adm.Drain = func() { // POST /drain: as SIGTERM (HAA-003)
			select {
			case sigSelf <- syscall.SIGTERM:
			default:
			}
		}
		if !adminapi.Setup(adm, "SIPPROXY_ADMIN_TOKEN", flag.CommandLine, obs.NewLogger(os.Stderr, slog.LevelInfo).With("module", "admin"), reload) {
			say("admin: SIPPROXY_ADMIN_TOKEN not set, management API off (probes and /metrics only)")
		}
		adm.SetReady(true)
		go func() {
			for range time.Tick(time.Second) {
				if fatal.Load() {
					adm.SetFatal()
					return
				}
			}
		}()
		go func() {
			if err := adminapi.ServeOn(admLn, adm.Server(*adminAddr), admTLS); err != nil {
				say("admin: %v", err)
			}
		}()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { sig <- <-sigSelf }()
	if sg := <-sig; sg == syscall.SIGTERM && *drain > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), *drain)
		n, _ := st.Drain(ctx)
		cancel()
		say("drained, transactions left: %d", n)
	}
	_ = st.Stop(context.Background())
}

// sbcSetup loads the SBC rules and makes the topology key (M5 F4); both
// need the stateful mode (D-45). It exits on a bad setting.
func sbcSetup(mode, rules string, hide bool, keyFile string) (*sbc.Engine, *sbc.Sealer, []adminapi.Item) {
	if keyFile != "" && !hide {
		fmt.Fprintln(os.Stderr, "-hide-key needs -hide-topology")
		os.Exit(2)
	}
	if mode == "stateless" && (hide || rules != "") {
		fmt.Fprintln(os.Stderr, "-hide-topology and -sbc-rules need -mode stateful: a stateless proxy keeps no request to restore the topology from or to hold a call slot")
		os.Exit(2)
	}
	e, err := sbc.LoadFlag(rules)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	e.Pending = true // max_calls counts INVITE transactions here (D-45)
	items := adminapi.FileItem("sbc", rules, e.Reload)
	if !hide {
		return e, nil, items
	}
	if keyFile != "" {
		s, err := sbc.LoadSealer(keyFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		go watchKey(s, keyFile, func(m string) { say("%s", m) })
		return e, s, append(items, adminapi.FileItem("hide_key", keyFile, s.Reload)...)
	}
	s, err := sbc.NewSealer()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	say("sipproxy: -hide-topology with a random key: in-dialog requests after a restart, or on another node, get 403 (give -hide-key to share a key)")
	return e, s, items
}

// watchKey reloads the topology key file on SIGHUP; a bad file keeps the
// keys in use.
func watchKey(s *sbc.Sealer, path string, say func(string)) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	for range ch {
		if err := s.Reload(path); err != nil {
			say("sipproxy: hide key not reloaded, keeping the old keys: " + err.Error())
			continue
		}
		say("sipproxy: hide key reloaded")
	}
}

// runStateless serves the stateless proxy until SIGINT or SIGTERM: nothing
// to drain, nothing kept.
func runStateless(mux *transport.Mux, udp *transport.UDP, tcp *transport.TCP, cfg proxy.Config, adminAddr string, admLn net.Listener) {
	s := proxy.NewStateless(cfg, func(m *syntax.Message, dst transport.Addr) error { return mux.Send(context.Background(), dst, m) })
	ctx, cancel := context.WithCancel(context.Background())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; cancel() }()
	if adminAddr != "" {
		cols := []obs.Collector{udp.Collect, cfg.Stats.Collect}
		if tcp != nil {
			cols = append(cols, tcp.Collect)
		}
		adm := obs.NewAdmin(cols...)
		adm.SetReady(true)
		go func() { _ = adm.Server(adminAddr).Serve(admLn) }()
	}
	say("sipproxy (stateless) starting")
	if err := proxy.RunStateless(ctx, mux, s); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// sendTo is the stack, which exists only after NewStack has made the TUs.
type sendTo struct{ st **transaction.Stack }

func (s sendTo) SendHop(in *syntax.Message, h transaction.Hop, t transaction.TU) (transaction.Ref, error) {
	return (*s.st).SendHop(in, h, t)
}
func (s sendTo) Cancel(ref transaction.Ref, t transaction.TU, errFn func(error)) error {
	return (*s.st).Cancel(ref, t, errFn)
}
func (s sendTo) SendStateless(m *syntax.Message, dst transport.Addr) error {
	return (*s.st).SendStateless(m, dst)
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

// mustListenAdmin opens the management port at start: a wrong -admin
// address ends the program with code 2 (service review V10).
func mustListenAdmin(addr string) net.Listener {
	ln, err := adminapi.Listen(addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	return ln
}
