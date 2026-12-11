// Command vbgw-media is the VBGW media process (D-24): it holds the RTP ports
// and media sessions and is driven by the signalling process (cmd/vbgw) over
// mctl. See docs/media-process.md.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sipstack/internal/buildinfo"
	"strings"
	"syscall"
	"time"

	"sipstack/dtls"
	"sipstack/internal/certs"
	"sipstack/internal/rtmetrics"
	"sipstack/media"
	"sipstack/mediasrv"
	"sipstack/vbg"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:7070", "mctl address: host:port, or unix:/path for a Unix socket")
	mediaIP := flag.String("media-ip", "", "IP address for RTP, given to the signalling process for the SDP (required)")
	rtpMin := flag.Int("rtp-min", 20000, "first RTP port")
	rtpMax := flag.Int("rtp-max", 29999, "last RTP port")
	token := flag.String("token", "", "shared token the signalling process must present (needed when -listen is not loopback); prefer env VBGW_MEDIA_TOKEN, which ps does not show")
	node := flag.String("node", "", "name of this media process (default host name)")
	maxCalls := flag.Int("max-calls", 1000, "calls held at most")
	tone := flag.Int("tone", 50, "echo mode only: frames of 440 Hz tone before the echo")
	botURL := flag.String("bot", "", "bot engine: ws(s)://host:port/path or grpc(s)://host:port; several separated by commas are used in turn, a failed one skipped for 30 s (VBG)")
	botToken := flag.String("bot-token", "", "bearer token for the bot engine (or env VBGW_BOT_TOKEN)")
	stats := flag.Duration("stats", 0, "print counters as a JSON line on stdout this often (0: off)")
	recordDir := flag.String("record-dir", "", "directory for recordings of bridged calls (<call ID>.wav, two channels; empty: off, ANC-013)")
	recordMax := flag.Duration("record-max", 4*time.Hour, "longest recording")
	recordMinFree := flag.Int64("record-min-free", 1<<30, "bytes that must stay free in -record-dir; below it no recording starts (-1: no check)")
	farewellPath := flag.String("farewell", "", "farewell prompt played when a drained call ends: WAV, PCM 16-bit mono 8000 Hz, at most 15 s (empty or missing file: a built-in chime)")
	botCA := flag.String("bot-ca", "", "CA certificates (PEM) of wss:// and grpcs:// bot engines (default: the system's)")
	botCert := flag.String("bot-cert", "", "client certificate (PEM) for wss:// and grpcs:// bot engines; reloaded on SIGHUP")
	botKey := flag.String("bot-key", "", "key of -bot-cert")
	botProbe := flag.Duration("bot-probe", 5*time.Second, "check that each bot engine accepts TCP this often; vbgw is not ready when none does (HAA-002, 0: off)")
	adminAddr := flag.String("admin", "", "address of /healthz /readyz /metrics, empty = off (service review V11; bind to loopback or the management network)")
	botRate := flag.Int("bot-rate", 8000, "audio rate to and from the bot engine: 8000 or 16000 (bot protocol v0.4, VBG-030)")
	dtlsTimeout := flag.Duration("dtls-timeout", 10*time.Second, "longest DTLS handshake of a DTLS-SRTP leg; past it the leg ends (DTL-009)")
	dtlsMax := flag.Int("dtls-max-handshakes", 200, "DTLS handshakes in progress at most; more wait for a slot (DTL-021)")
	drain := flag.Duration("drain", 6*time.Minute, "on SIGTERM: refuse new calls (vbgw uses another media process) and wait this long for calls to end (0: stop at once). Longer than vbgw's -drain-agent plus the farewell, so a node stopped as a whole still plays it (service review V1)")
	showVersion := buildinfo.Flag(flag.CommandLine) // PKG-001
	flag.Parse()
	buildinfo.Exit(*showVersion, "vbgw-media", os.Stdout)
	say("%s", buildinfo.Line("vbgw-media")) // PKG-002: the first line of the log
	// SIGHUP means "reload" here, never "exit": with nothing to reload it is
	// taken and dropped (the watchers that reload add their own channel;
	// service review V3)
	signal.Notify(make(chan os.Signal, 1), syscall.SIGHUP)

	if *token == "" {
		*token = os.Getenv("VBGW_MEDIA_TOKEN") // security review S11
	}
	var admLn net.Listener
	if *adminAddr != "" { // opened now: a wrong address is a bad flag (service review V10)
		var err error
		if admLn, err = net.Listen("tcp", *adminAddr); err != nil {
			fmt.Fprintln(os.Stderr, "-admin:", err)
			os.Exit(2)
		}
	}
	ip, err := netip.ParseAddr(*mediaIP)
	if err != nil {
		fmt.Fprintln(os.Stderr, "-media-ip is required:", err)
		os.Exit(2)
	}
	if err := checkMediaIP(ip); err != nil { // service review V2
		fmt.Fprintln(os.Stderr, "-media-ip:", err)
		os.Exit(2)
	}
	if *botRate != 8000 && *botRate != 16000 {
		fmt.Fprintln(os.Stderr, "-bot-rate: 8000 or 16000")
		os.Exit(2)
	}
	if *dtlsTimeout <= 0 || *dtlsMax <= 0 {
		fmt.Fprintln(os.Stderr, "-dtls-timeout and -dtls-max-handshakes must be above 0")
		os.Exit(2)
	}
	dtlsCert, err := dtls.NewCertificate(30 * 24 * time.Hour) // one per process (DTL-008, D-57 ④); the key stays here
	if err != nil {
		fmt.Fprintln(os.Stderr, "dtls certificate:", err)
		os.Exit(1)
	}
	if *rtpMin < 1024 || *rtpMax <= *rtpMin {
		fmt.Fprintln(os.Stderr, "bad RTP port range")
		os.Exit(2)
	}
	network, addr, err := listenAddr(*listen, *token)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *node == "" {
		*node, _ = os.Hostname()
	}
	l, err := net.Listen(network, addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *botToken == "" {
		*botToken = os.Getenv("VBGW_BOT_TOKEN")
	}
	if err := prepareRecordDir(*recordDir); err != nil {
		fmt.Fprintln(os.Stderr, "record-dir:", err)
		os.Exit(2)
	}
	farewell, err := loadFarewell(*farewellPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	targets := vbg.NewTargets(*botURL)
	botTLS, botStore, err := botTLSConfig(*botCA, *botCert, *botKey)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if botStore != nil {
		go reloadOnHUP(botStore)
	}
	targets.TLS = botTLS
	for _, u := range vbg.PlainPublic(targets.URLs) { // BTL-008
		say("bot engine %s is not on a private network and not TLS: use wss:// or grpcs://", u)
	}
	if len(targets.URLs) > 0 && *botProbe > 0 {
		go targets.RunProbe(context.Background(), *botProbe) // vbgw's readiness (HAA-002)
	}
	srv := mediasrv.New(mediasrv.Config{Pool: &media.PortPool{Min: *rtpMin, Max: *rtpMax, IP: ip}, Node: *node,
		Epoch: uint64(time.Now().UnixNano()), Token: *token, MaxCalls: *maxCalls, Tone: *tone,
		Bot: vbg.Config{URL: *botURL, Targets: targets, Token: *botToken, Dial: (&vbg.Dialer{TLS: botTLS}).Dial}, Farewell: farewell, RecordDir: *recordDir, RecordMax: *recordMax, RecordMinFree: *recordMinFree, BotRate: *botRate,
		DTLSCert: dtlsCert, DTLSTimeout: *dtlsTimeout, DTLSMaxHandshakes: *dtlsMax})
	say("vbgw-media listening on %s %s", network, addr)
	go func() { _ = srv.Serve(l) }()
	if *adminAddr != "" {
		go serveAdmin(admLn, srv)
	}
	if *stats > 0 {
		go printStats(*stats, srv)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	if sg := <-sig; sg == syscall.SIGTERM && *drain > 0 {
		waitDrain(srv, *drain, sig)
	}
	_ = l.Close()
	say("vbgw-media stopping, %s", srv)
}

// listenAddr splits -listen into network and address. A TCP address that is
// not loopback needs a token (MCT-013).
func listenAddr(listen, token string) (network, addr string, err error) {
	if strings.HasPrefix(listen, "unix:") {
		addr = strings.TrimPrefix(listen, "unix:")
		_ = os.Remove(addr)
		return "unix", addr, nil
	}
	if token == "" {
		h, _, err := net.SplitHostPort(listen)
		hip, perr := netip.ParseAddr(strings.Trim(h, "[]"))
		if err != nil || perr != nil || !hip.IsLoopback() {
			return "", "", errors.New("-token is required when -listen is not a loopback address (MCT-013)")
		}
	}
	return "tcp", listen, nil
}

// prepareRecordDir makes the recording directory; recordings hold callers'
// voices, so a directory other local users can list is reported (security
// review S10). Empty: recording is off.
func prepareRecordDir(dir string) error {
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Stat(dir); err == nil && fi.Mode().Perm()&0o077 != 0 {
		say("record-dir: %s is %v; 0700 is advised", dir, fi.Mode().Perm())
	}
	return nil
}

// loadFarewell reads the farewell prompt; a missing file means the built-in
// chime (nil), a bad one is an error.
func loadFarewell(path string) ([]int16, error) {
	if path == "" {
		return nil, nil
	}
	f, err := mediasrv.LoadWAV(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		say("farewell: no file %s - using the built-in chime", path)
		return nil, nil
	case err != nil:
		return nil, err
	}
	say("farewell: %s, %.1f s", path, float64(len(f))/8000)
	return f, nil
}

func serveAdmin(ln net.Listener, srv *mediasrv.Server) {
	hs := &http.Server{Handler: adminHandler(srv), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	if err := hs.Serve(ln); err != nil {
		say("admin: %v", err)
	}
}

// printStats prints the counters as JSON lines every period.
func printStats(every time.Duration, srv *mediasrv.Server) {
	for range time.Tick(every) {
		st, v := &srv.Stats, &vbg.Counters
		fmt.Printf("{\"t\":%q,\"bot_sessions\":%d,\"bot_connect_failed\":%d,\"bot_auth_failed\":%d,\"bot_lost\":%d,\"to_bot\":%d,\"to_bot_dropped\":%d,\"from_bot\":%d,\"played\":%d,\"bot_ctl_in\":%d,\"bot_unknown\":%d,\"bot_rejected\":%d,\"bot_protocol_errors\":%d}\n",
			time.Now().Format(time.RFC3339), v.Sessions.Load(), v.ConnectFailed.Load(), v.AuthFailed.Load(), v.Lost.Load(), v.FramesToBot.Load(),
			v.DroppedToBot.Load(), v.FramesFromBot.Load(), v.PlayedFrames.Load(), v.CtlIn.Load(), v.Unknown.Load(), v.Rejected.Load(), v.ProtocolErrors.Load())
		fmt.Printf("{\"t\":%q,\"calls\":%d,\"allocs\":%d,\"starts\":%d,\"releases\":%d,\"lease_expired\":%d,\"renewed\":%d,\"orphans\":%d,\"refused\":%d,"+
			"\"rx_packets\":%d,\"rx_bad_pt\":%d,\"rx_cn\":%d,\"rx_filled\":%d,\"tx_packets\":%d,\"farewell_frames\":%d,\"recordings\":%d,\"record_failed\":%d,\"record_no_space\":%d,"+
			"\"srtp_calls\":%d,\"srtp_auth_failed\":%d,\"srtp_replayed\":%d,\"srtp_key_limit\":%d,\"srtp_key_warn\":%d}\n",
			time.Now().Format(time.RFC3339), srv.Calls(), st.Allocs.Load(), st.Starts.Load(), st.Releases.Load(),
			st.LeaseExpired.Load(), st.Renewed.Load(), st.Orphans.Load(), st.Refused.Load(),
			st.RxPackets.Load(), st.RxBadPT.Load(), st.RxCN.Load(), st.RxFilled.Load(), st.TxPackets.Load(), st.FarewellFrames.Load(), st.Recordings.Load(), st.RecordFailed.Load(), st.RecordNoSpace.Load(),
			st.SRTPCalls.Load(), st.SRTPAuthFail.Load(), st.SRTPReplay.Load(), st.SRTPKeyLimit.Load(), st.SRTPKeyWarn.Load())
	}
}

// waitDrain refuses new calls (vbgw uses another media process) and waits up
// to d for the calls here to end; a second signal stops the wait. Calls left
// end when the process does: vbgw sees the loss and sends BYE (MCT-015).
func waitDrain(srv *mediasrv.Server, d time.Duration, sig <-chan os.Signal) {
	srv.SetDraining(true)
	say("vbgw-media draining: calls %d wait up to %s", srv.Calls(), d)
	end := time.Now().Add(d)
	for srv.Calls() > 0 && time.Now().Before(end) {
		select {
		case <-sig:
			end = time.Now()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// checkMediaIP: the address goes into every SDP answer and RTP binds to it,
// so it must be a unicast address of this host (0.0.0.0 in c= tells the
// peer to hold; a foreign one makes every call fail with "no free RTP port").
func checkMediaIP(ip netip.Addr) error {
	if ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("%s is not a unicast address", ip)
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil // cannot tell: the first bind will say
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if x, ok := netip.AddrFromSlice(n.IP); ok && x.Unmap() == ip.Unmap() {
				return nil
			}
		}
	}
	return fmt.Errorf("%s is not an address of this host", ip)
}

// adminHandler serves /healthz, /readyz and /metrics (Prometheus text) for
// the media process (service review V11). It is built from the standard
// library only: obs would link SIP code into this process (D-24).
func adminHandler(srv *mediasrv.Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if srv.Draining() {
			http.Error(w, "draining", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ready\n")
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = io.WriteString(w, mediaMetrics(srv))
	})
	return mux
}

// mediaMetrics renders the media process's counters.
func mediaMetrics(srv *mediasrv.Server) string {
	st, v := &srv.Stats, &vbg.Counters
	var b strings.Builder
	put := func(name, kind, help string, val float64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n%s %g\n", name, help, name, kind, name, val)
	}
	rtmetrics.Collect(func(name, kind, help string, v float64, _ ...string) { put(name, kind, help, v) }) // SOK-009
	buildinfo.Collect(func(name, kind, help string, _ float64, l ...string) {                             // PKG-002
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n%s{%s=%q,%s=%q,%s=%q} 1\n", name, help, name, kind, name, l[0], l[1], l[2], l[3], l[4], l[5])
	})
	put("vbgw_media_calls", "gauge", "legs held", float64(srv.Calls()))
	if na := srv.DTLSCertNotAfter(); !na.IsZero() {
		put("vbgw_media_dtls_cert_expiry_seconds", "gauge", "seconds until the DTLS certificate expires; it is made at start for 30 days (DTL-008)", time.Until(na).Seconds())
	}
	put("vbgw_media_ports_in_use", "gauge", "RTP ports leased (SOK-002)", float64(srv.PortsInUse()))
	put("vbgw_bot_sessions", "gauge", "bot engine sessions open (SOK-002)", float64(v.Live.Load()))
	for _, c := range []struct {
		name, help string
		v          uint64
	}{
		{"vbgw_media_allocs_total", "port leases", st.Allocs.Load()},
		{"vbgw_media_starts_total", "sessions started", st.Starts.Load()},
		{"vbgw_media_releases_total", "legs released", st.Releases.Load()},
		{"vbgw_media_lease_expired_total", "leases that ran out before start", st.LeaseExpired.Load()},
		{"vbgw_media_orphans_total", "legs freed after the signalling process was lost", st.Orphans.Load()},
		{"vbgw_media_refused_total", "allocations refused (limit, draining, no ports)", st.Refused.Load()},
		{"vbgw_media_rx_packets_total", "RTP packets received by released legs", st.RxPackets.Load()},
		{"vbgw_media_tx_packets_total", "RTP packets sent by released legs", st.TxPackets.Load()},
		{"vbgw_media_recordings_total", "recordings started", st.Recordings.Load()},
		{"vbgw_media_record_failed_total", "recordings that failed to start or finish", st.RecordFailed.Load()},
		{"vbgw_media_record_no_space_total", "recordings refused for want of disk space", st.RecordNoSpace.Load()},
		{"vbgw_media_farewell_frames_total", "farewell frames played", st.FarewellFrames.Load()},
		{"vbgw_media_srtp_calls_total", "released legs that used SRTP (SRT-022)", st.SRTPCalls.Load()},
		{"vbgw_media_srtp_auth_failed_total", "SRTP and SRTCP packets refused for the tag", st.SRTPAuthFail.Load()},
		{"vbgw_media_srtp_replayed_total", "SRTP and SRTCP packets refused as replayed or too old", st.SRTPReplay.Load()},
		{"vbgw_media_srtp_key_limit_total", "packets refused past the master key's limit", st.SRTPKeyLimit.Load()},
		{"vbgw_media_srtp_key_warn_total", "master keys that reached 90 % of their limit (SRT-008)", st.SRTPKeyWarn.Load()},
		{"vbgw_bot_sessions_total", "bot engine sessions opened", v.Sessions.Load()},
		{"vbgw_bot_connect_failed_total", "bot engine connections that failed", v.ConnectFailed.Load()},
		{"vbgw_bot_auth_failed_total", "bot engine sessions refused for the token", v.AuthFailed.Load()},
		{"vbgw_bot_tls_failed_total", "bot engine connections failed in the TLS handshake (BTL-006)", v.TLSFailed.Load()},
		{"vbgw_bot_lost_total", "bot engine sessions lost mid-call", v.Lost.Load()},
		{"vbgw_bot_frames_dropped_total", "audio frames to the bot dropped (queue full)", v.DroppedToBot.Load()},
		{"vbgw_bot_protocol_errors_total", "bot engine protocol errors", v.ProtocolErrors.Load()},
	} {
		put(c.name, "counter", c.help, float64(c.v))
	}
	dtlsMetrics(&b, srv, put)
	return b.String()
}

// dtlsMetrics renders the DTLS counters (DTL-020): handshakes by result,
// their total time, those in progress and those that waited for a slot.
func dtlsMetrics(b *strings.Builder, srv *mediasrv.Server, put func(name, kind, help string, val float64)) {
	st := &srv.Stats
	const h = "vbgw_media_dtls_handshakes_total"
	fmt.Fprintf(b, "# HELP %s DTLS handshakes by result (DTL-020)\n# TYPE %s counter\n", h, h)
	for _, r := range []struct {
		l string
		v uint64
	}{{"ok", st.DTLSOK.Load()}, {"timeout", st.DTLSTimeout.Load()}, {"fingerprint", st.DTLSFingerprint.Load()}, {"alert", st.DTLSAlert.Load()},
		{"no_profile", st.DTLSNoProfile.Load()}, {"limit", st.DTLSLimit.Load()}, {"proto", st.DTLSProto.Load()}} {
		fmt.Fprintf(b, "%s{result=%q} %d\n", h, r.l, r.v)
	}
	put("vbgw_media_dtls_handshake_ms_total", "counter", "time of the finished DTLS handshakes, ms (with result ok, the mean)", float64(st.DTLSMillis.Load()))
	put("vbgw_media_dtls_in_progress", "gauge", "DTLS handshakes holding a slot of -dtls-max-handshakes", float64(srv.HandshakesInProgress()))
	put("vbgw_media_dtls_waited_total", "counter", "DTLS associations that waited for a handshake slot (DTL-021)", float64(srv.HandshakesWaited()))
	put("vbgw_media_dtls_wait_dropped_total", "counter", "RTP and RTCP of released legs dropped while waiting for DTLS keys (DTL-012)", float64(st.DTLSWaitDropped.Load()))
	put("vbgw_media_dtls_dropped_total", "counter", "DTLS datagrams of released legs dropped (no association, another path)", float64(st.DTLSDropped.Load()))
}

// say writes an operational line as JSON on stderr, always (service review V12).
var say = func(format string, a ...any) {
	lifeLog.Info(fmt.Sprintf(format, a...))
}

var lifeLog = slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})).With("module", "media")

// botTLSConfig is the TLS client config for wss:// and grpcs:// bot
// engines: our roots (-bot-ca) and client certificate (-bot-cert, -bot-key),
// which SIGHUP reloads for the sessions that follow (BTL-003, BTL-004,
// BTL-009). A bad file is an error (exit 2).
func botTLSConfig(caFile, certFile, keyFile string) (*tls.Config, *certs.Store, error) {
	c := certs.Base()
	if caFile != "" {
		pool, err := certs.Pool(caFile)
		if err != nil {
			return nil, nil, err
		}
		c.RootCAs = pool
	}
	c.CipherSuites = nil // the bot engine's choice among Go's defaults; versions stay 1.2+
	if (certFile == "") != (keyFile == "") {
		return nil, nil, errors.New("-bot-cert and -bot-key go together")
	}
	if certFile == "" {
		return c, nil, nil
	}
	store, err := certs.Load(certFile, keyFile)
	if err != nil {
		return nil, nil, err
	}
	c.GetClientCertificate = store.GetClientCertificate
	return c, store, nil
}

func reloadOnHUP(store *certs.Store) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	for range hup {
		if err := store.Reload(); err != nil {
			say("bot client certificate reload failed, keeping the old one: %v", err)
			continue
		}
		say("bot client certificate reloaded, valid until %s", store.Expiry().Format(time.RFC3339))
	}
}
