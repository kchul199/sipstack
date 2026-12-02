// Command ltest is the system under test for the TCP "L" requirements
// (TCP-007, TCP-014, TCP-015, LIM-002, LIM-003): a real TCP listener with the
// transaction stack, answering OPTIONS with 200. A request with "X-Delay: <ms>"
// is answered that much later, so the client can close its connection first
// (TCP-015). The client side is test/ltest/ltest.py, run over real sockets
// from several loopback source addresses.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"sipstack/internal/clock"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

type tu struct{ st *transaction.Stack }

func (u *tu) OnRequest(tx transaction.ServerTx, req *syntax.Message) {
	resp := syntax.NewResponse(req, 200, "")
	resp.EnsureToTag("lt")
	d, _ := req.Headers.Get("X-Delay")
	ms, _ := strconv.Atoi(d)
	if ms <= 0 {
		_ = tx.Respond(resp)
		return
	}
	id, _ := req.CallID()
	time.AfterFunc(time.Duration(ms)*time.Millisecond, func() {
		_ = u.st.Post(id, func() { _ = tx.Respond(resp) })
	})
}
func (u *tu) OnResponse(transaction.ClientTx, *syntax.Message) {}
func (u *tu) OnTimeout(transaction.Tx)                         {}
func (u *tu) OnTransportError(transaction.Tx, error)           {}
func (u *tu) OnTerminated(transaction.Tx)                      {}
func (u *tu) OnStray(transport.Inbound)                        {}

func main() {
	listen := flag.String("listen", "127.0.0.1:5070", "TCP address")
	maxConns := flag.Int("max-conns", 8, "MaxConns (LIM-002)")
	perSrc := flag.Int("per-source", 3, "MaxConnsPerSource (LIM-003)")
	flag.Parse()
	tcp := transport.NewTCP(transport.TCPConfig{Listen: netip.MustParseAddrPort(*listen), MaxConns: *maxConns, MaxConnsPerSource: *perSrc})
	u := &tu{}
	st := transaction.NewStack(transaction.StackConfig{Shards: 2, Tick: 5 * time.Millisecond, QueueLen: 1024, Proto: transport.ProtoTCP},
		tcp, clock.Real{}, func(int) transaction.TU { return u })
	u.st = st
	if err := st.Start(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	st.SetSentBy(*listen)
	fmt.Println("ltest listening", tcp.LocalAddr())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1)
	for s := range sig {
		if s == syscall.SIGUSR1 { // print the counters for the client
			fmt.Printf("STATS accepted=%d dialed=%d rejected=%d rejected_source=%d\n",
				tcp.Stats.Accepted.Load(), tcp.Stats.Dialed.Load(), tcp.Stats.Rejected.Load(), tcp.Stats.RejectedSource.Load())
			continue
		}
		break
	}
	_ = st.Stop(context.Background())
}
