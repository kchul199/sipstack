// Command vbgw-media is the VBGW media process (D-24): it holds the RTP ports
// and media sessions and is driven by the signalling process (cmd/vbgw) over
// mctl. See docs/media-process.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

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
	botURL := flag.String("bot", "", "bot engine: ws://host:port/path or grpc://host:port; several separated by commas are used in turn, a failed one skipped for 30 s (VBG)")
	botToken := flag.String("bot-token", "", "bearer token for the bot engine (or env VBGW_BOT_TOKEN)")
	stats := flag.Duration("stats", 0, "print counters as a JSON line on stdout this often (0: off)")
	recordDir := flag.String("record-dir", "", "directory for recordings of bridged calls (<call ID>.wav, two channels; empty: off, ANC-013)")
	recordMax := flag.Duration("record-max", 4*time.Hour, "longest recording")
	recordMinFree := flag.Int64("record-min-free", 1<<30, "bytes that must stay free in -record-dir; below it no recording starts (-1: no check)")
	farewellPath := flag.String("farewell", "", "farewell prompt played when a drained call ends: WAV, PCM 16-bit mono 8000 Hz, at most 15 s (empty or missing file: a built-in chime)")
	botProbe := flag.Duration("bot-probe", 5*time.Second, "check that each bot engine accepts TCP this often; vbgw is not ready when none does (HAA-002, 0: off)")
	drain := flag.Duration("drain", 6*time.Minute, "on SIGTERM: refuse new calls (vbgw uses another media process) and wait this long for calls to end (0: stop at once). Longer than vbgw's -drain-agent plus the farewell, so a node stopped as a whole still plays it (service review V1)")
	flag.Parse()

	if *token == "" {
		*token = os.Getenv("VBGW_MEDIA_TOKEN") // security review S11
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
	if *rtpMin < 1024 || *rtpMax <= *rtpMin {
		fmt.Fprintln(os.Stderr, "bad RTP port range")
		os.Exit(2)
	}
	network, addr := "tcp", *listen
	if strings.HasPrefix(addr, "unix:") {
		network, addr = "unix", strings.TrimPrefix(addr, "unix:")
		_ = os.Remove(addr)
	}
	if network == "tcp" && *token == "" {
		h, _, err := net.SplitHostPort(addr)
		hip, perr := netip.ParseAddr(strings.Trim(h, "[]"))
		if err != nil || perr != nil || !hip.IsLoopback() {
			fmt.Fprintln(os.Stderr, "-token is required when -listen is not a loopback address (MCT-013)")
			os.Exit(2)
		}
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
	if *recordDir != "" {
		if err := os.MkdirAll(*recordDir, 0o700); err != nil {
			fmt.Fprintln(os.Stderr, "record-dir:", err)
			os.Exit(2)
		}
		if fi, err := os.Stat(*recordDir); err == nil && fi.Mode().Perm()&0o077 != 0 {
			// recordings hold callers' voices: other local users should not list them (security review S10)
			fmt.Fprintf(os.Stderr, "record-dir: %s is %v; 0700 is advised\n", *recordDir, fi.Mode().Perm())
		}
	}
	var farewell []int16
	if *farewellPath != "" {
		f, err := mediasrv.LoadWAV(*farewellPath)
		switch {
		case errors.Is(err, os.ErrNotExist):
			fmt.Fprintln(os.Stderr, "farewell: no file", *farewellPath, "- using the built-in chime")
		case err != nil:
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		default:
			farewell = f
			fmt.Fprintf(os.Stderr, "farewell: %s, %.1f s\n", *farewellPath, float64(len(f))/8000)
		}
	}
	targets := vbg.NewTargets(*botURL)
	if len(targets.URLs) > 0 && *botProbe > 0 {
		go targets.RunProbe(context.Background(), *botProbe) // vbgw's readiness (HAA-002)
	}
	srv := mediasrv.New(mediasrv.Config{Pool: &media.PortPool{Min: *rtpMin, Max: *rtpMax, IP: ip}, Node: *node,
		Epoch: uint64(time.Now().UnixNano()), Token: *token, MaxCalls: *maxCalls, Tone: *tone,
		Bot: vbg.Config{URL: *botURL, Targets: targets, Token: *botToken}, Farewell: farewell, RecordDir: *recordDir, RecordMax: *recordMax, RecordMinFree: *recordMinFree})
	fmt.Fprintln(os.Stderr, "vbgw-media listening on", network, addr)
	go func() { _ = srv.Serve(l) }()
	if *stats > 0 {
		go func() {
			for range time.Tick(*stats) {
				st, v := &srv.Stats, &vbg.Counters
				fmt.Printf("{\"t\":%q,\"bot_sessions\":%d,\"bot_connect_failed\":%d,\"bot_auth_failed\":%d,\"bot_lost\":%d,\"to_bot\":%d,\"to_bot_dropped\":%d,\"from_bot\":%d,\"played\":%d,\"bot_ctl_in\":%d,\"bot_unknown\":%d,\"bot_rejected\":%d,\"bot_protocol_errors\":%d}\n",
					time.Now().Format(time.RFC3339), v.Sessions.Load(), v.ConnectFailed.Load(), v.AuthFailed.Load(), v.Lost.Load(), v.FramesToBot.Load(),
					v.DroppedToBot.Load(), v.FramesFromBot.Load(), v.PlayedFrames.Load(), v.CtlIn.Load(), v.Unknown.Load(), v.Rejected.Load(), v.ProtocolErrors.Load())
				fmt.Printf("{\"t\":%q,\"calls\":%d,\"allocs\":%d,\"starts\":%d,\"releases\":%d,\"lease_expired\":%d,\"renewed\":%d,\"orphans\":%d,\"refused\":%d,"+
					"\"rx_packets\":%d,\"rx_bad_pt\":%d,\"rx_cn\":%d,\"rx_filled\":%d,\"tx_packets\":%d,\"farewell_frames\":%d,\"recordings\":%d,\"record_failed\":%d,\"record_no_space\":%d}\n",
					time.Now().Format(time.RFC3339), srv.Calls(), st.Allocs.Load(), st.Starts.Load(), st.Releases.Load(),
					st.LeaseExpired.Load(), st.Renewed.Load(), st.Orphans.Load(), st.Refused.Load(),
					st.RxPackets.Load(), st.RxBadPT.Load(), st.RxCN.Load(), st.RxFilled.Load(), st.TxPackets.Load(), st.FarewellFrames.Load(), st.Recordings.Load(), st.RecordFailed.Load(), st.RecordNoSpace.Load())
			}
		}()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	if sg := <-sig; sg == syscall.SIGTERM && *drain > 0 {
		// new calls go to the other media processes; the calls here finish
		// (or end after -drain: vbgw sees the loss and sends BYE, MCT-015)
		srv.SetDraining(true)
		fmt.Fprintln(os.Stderr, "vbgw-media draining: calls", srv.Calls(), "wait up to", *drain)
		end := time.Now().Add(*drain)
		for srv.Calls() > 0 && time.Now().Before(end) {
			select {
			case <-sig:
				end = time.Now()
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	_ = l.Close()
	fmt.Fprintln(os.Stderr, "vbgw-media stopping,", srv)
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
