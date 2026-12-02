// Command botengine runs the test bot engine (S4-08) for smoke tests and the
// lab: WebSocket and gRPC (h2c) servers with the scripted bot of package
// botengine. It prints one JSON line per ended session on stdout (no numbers:
// counts and reasons only).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"sipstack/test/botengine"
)

func main() {
	wsAddr := flag.String("ws", "127.0.0.1:8080", "WebSocket listen address (empty: off)")
	grpcAddr := flag.String("grpc", "127.0.0.1:9090", "gRPC h2c listen address (empty: off)")
	token := flag.String("token", "", "required bearer token")
	transfer := flag.String("transfer", "", "transfer target for DTMF 9")
	mode := flag.String("mode", "bridge", "transfer mode for DTMF 9: refer, bridge or attended (7 is refer, 8 attended)")
	onShutdown := flag.String("on-shutdown", "hangup", "on the gateway's shutdown notice: hangup, transfer or ignore")
	flag.Parse()
	e := &botengine.Engine{Token: *token, Transfer: *transfer, Mode: *mode, OnShutdown: *onShutdown}
	for _, l := range []struct {
		addr  string
		serve func(net.Listener) error
	}{{*wsAddr, e.ServeWS}, {*grpcAddr, e.ServeGRPC}} {
		if l.addr == "" {
			continue
		}
		ln, err := net.Listen("tcp", l.addr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		go func() { _ = l.serve(ln) }()
		fmt.Fprintln(os.Stderr, "botengine listening on", ln.Addr())
	}
	done := map[int]bool{}
	tick := time.NewTicker(time.Second)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	for {
		select {
		case <-sig:
			return
		case <-tick.C:
			for i, r := range e.Sessions() {
				if done[i] || r.End == nil {
					continue
				}
				done[i] = true
				out := map[string]any{"session": i + 1, "transport": r.Transport, "frames_in": r.FramesIn, "frames_out": r.FramesOut,
					"digits": len(r.Digits), "marks": len(r.Marks), "transfer_results": len(r.Results), "end": r.End.Reason}
				if r.Shutdown != nil {
					out["shutdown_deadline_ms"] = r.Shutdown.DeadlineMs
				}
				if len(r.Results) > 0 {
					out["transfer_ok"], out["transfer_code"] = r.Results[0].OK, r.Results[0].SIPCode
				}
				b, _ := json.Marshal(out)
				fmt.Println(string(b))
			}
		}
	}
}
