// Command echouas is a minimal UAS built on the stack, for load and fault
// tests without a real PBX or SBC. INVITE gets 180 and 200, BYE and every
// other non-INVITE request gets 200, ACK is absorbed. It prints counters
// every -stats seconds as one JSON line.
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
	"runtime"
	"strings"
	"syscall"
	"time"

	"sipstack/internal/clock"
	"sipstack/internal/shard"
	"sipstack/obs"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
	"sipstack/ua"
)

// echoApp is the ua.Handler of the echo UAS: INVITE gets 180 and 200.
type echoApp struct{ ok, bye, cancelled uint64 }

func (t *echoApp) OnInvite(c *ua.Call) {
	if err := c.Ringing(); err != nil {
		return
	}
	if _, err := c.Accept("", nil); err == nil {
		t.ok++
	} else {
		_ = c.Reject(503)
	}
}
func (t *echoApp) OnCancelled(*ua.Call)            { t.cancelled++ }
func (t *echoApp) OnTerminated(*ua.Dialog, string) { t.bye++ }

// tu is the shard's transaction user: the ua.Server (2xx retransmission, ACK
// matching, CANCEL, BYE, OPTIONS, 481/501) plus the app counters.
type tu struct {
	*ua.Server
	app *echoApp
}

// lateStack lets the UAS use the stack before it exists (the stack is built
// with the UASes). It sends requests and the ACKs for 2xx to our re-INVITEs.
type lateStack struct{ st **transaction.Stack }

func (l lateStack) Send(r *syntax.Message, d netip.AddrPort, tu transaction.TU) error {
	return (*l.st).Send(r, d, tu)
}

func (l lateStack) SendACK(r *syntax.Message, d netip.AddrPort) error { return (*l.st).SendACK(r, d) }

func main() {
	listen := flag.String("listen", "127.0.0.1:5090", "UDP address")
	shards := flag.Int("shards", runtime.NumCPU(), "shards")
	queue := flag.Int("queue", 4096, "queue length per shard")
	readers := flag.Int("readers", 1, "UDP reader goroutines")
	stats := flag.Duration("stats", 5*time.Second, "stats interval, 0 = off")
	logLevel := flag.String("log", "info", "log level: off, info, debug (debug also writes masked message dumps)")
	adminAddr := flag.String("admin", "", "address of the /healthz /readyz /metrics server, empty = off (bind to loopback)")
	srcRate := flag.Float64("src-rate", 0, "max messages per second per source address, 0 = off")
	srcBurst := flag.Int("src-burst", 0, "burst size of that limit (default 2*rate)")
	srcExempt := flag.String("src-exempt", "", "comma-separated prefixes never limited (trusted PBX/SBC)")
	grace := flag.Duration("grace", 32*time.Second, "on SIGTERM: how long to let transactions finish before stopping")
	flag.Parse()

	var lg *slog.Logger
	var dumper *obs.Dumper
	switch *logLevel {
	case "off":
	case "info", "debug":
		lvl := slog.LevelInfo
		if *logLevel == "debug" {
			lvl = slog.LevelDebug
		}
		lg = obs.NewLogger(os.Stderr, lvl)
		if lvl == slog.LevelDebug {
			var err error
			if dumper, err = obs.NewDumper(obs.DumpConfig{}, clock.Real{}, lg); err != nil { // masked dumps only
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown -log value:", *logLevel)
		os.Exit(2)
	}
	tp := transport.NewUDP(transport.UDPConfig{Listen: netip.MustParseAddrPort(*listen), Readers: *readers, Clock: clock.Real{}, Log: lg})
	tus := make([]*tu, *shards)
	var st *transaction.Stack
	st = transaction.NewStack(transaction.StackConfig{Shards: *shards, QueueLen: *queue, Tick: 10 * time.Millisecond,
		SourceLimit: transaction.SourceLimit{Rate: *srcRate, Burst: *srcBurst, Exempt: parsePrefixes(*srcExempt)},
		Timers:      transaction.Config{}, SentBy: *listen, Log: lg, Dump: dumper,
		NewTU: func(i int, sched shard.Scheduler) transaction.TU {
			req := lateStack{&st}
			t := &tu{app: &echoApp{}}
			uas := ua.NewUAS(ua.Config{Log: lg, Shard: i}, tp, req, sched)
			t.Server = ua.NewServer(ua.ServerConfig{Contact: "sip:echo@" + *listen, Known: []string{"REGISTER", "SUBSCRIBE"}}, uas, t.app)
			tus[i] = t
			return t
		}}, tp, clock.Real{}, nil)
	if err := st.Start(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "echouas listening on", tp.LocalAddr())
	if *adminAddr != "" {
		cols := []obs.Collector{st.Collect, tp.Collect}
		for _, x := range tus {
			cols = append(cols, x.UAS.Collect, x.Server.Collect)
		}
		adm := obs.NewAdmin(cols...)
		adm.Draining = st.Draining
		adm.SetReady(true)
		go func() {
			if err := adm.Server(*adminAddr).ListenAndServe(); err != nil {
				fmt.Fprintln(os.Stderr, "admin:", err)
			}
		}()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	var tick <-chan time.Time
	if *stats > 0 {
		tick = time.NewTicker(*stats).C
	}
	for {
		select {
		case <-tick:
			emit(tp, st, tus)
		case sg := <-sig:
			if sg == syscall.SIGTERM && *grace > 0 { // graceful: refuse new work, let the rest finish
				ctx, cancel := context.WithTimeout(context.Background(), *grace)
				n, _ := st.Drain(ctx)
				cancel()
				fmt.Fprintln(os.Stderr, "drained, transactions left:", n)
			}
			emit(tp, st, tus)
			_ = st.Stop(context.Background())
			return
		}
	}
}

func emit(tp *transport.UDP, st *transaction.Stack, tus []*tu) {
	var rtx, ackn, unm, atmo, dlg uint64
	for _, x := range tus {
		rtx += x.UAS.Retransmits.Load()
		ackn += x.UAS.Confirmed.Load()
		unm += x.UAS.Unmatched.Load()
		atmo += x.UAS.AckTimeouts.Load()
		dlg += uint64(x.UAS.Live())
	}
	runtime.GC() // heap after collection, so growth shows leaks and not garbage
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	b, _ := json.Marshal(map[string]any{
		"t": time.Now().Unix(), "rx": tp.Stats.RxPackets.Load(), "tx": tp.Stats.TxPackets.Load(),
		"parse_err": tp.Stats.ParseErrors.Load(), "unrouted": st.Unrouted.Load(), "unidentified": st.Unidentified.Load(),
		"limited": st.Limited(), "panics": st.Panics.Load(), "queues": st.QueueLens(),
		"rtx": rtx, "acks": ackn, "ack_unmatched": unm, "ack_timeouts": atmo, "dialogs": dlg, "strays": st.Strays(), "rate_limited": st.RateLimited.Load(), "absorbed": st.Absorbed(), "heap_mb": ms.HeapAlloc >> 20, "goroutines": runtime.NumGoroutine(),
	})
	fmt.Println(string(b))
}

func parsePrefixes(s string) []netip.Prefix {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad -src-exempt prefix:", f)
			os.Exit(2)
		}
		out = append(out, p)
	}
	return out
}
