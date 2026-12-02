package transaction

import (
	"fmt"
	"testing"
	"time"

	"sipstack/syntax"
	"sipstack/transport"
)

// guardTU fails the test when a transaction is used after Terminated or
// terminated twice.
type guardTU struct {
	t    *testing.T
	term map[Tx]int
	srv  []ServerTx
}

func (g *guardTU) used(tx Tx, what string) {
	if g.term[tx] > 0 {
		g.t.Errorf("%s on terminated transaction %v", what, tx.Key())
	}
}
func (g *guardTU) OnRequest(tx ServerTx, req *syntax.Message) {
	g.used(tx, "OnRequest")
	g.srv = append(g.srv, tx)
}
func (g *guardTU) OnResponse(tx ClientTx, r *syntax.Message) { g.used(tx, "OnResponse") }
func (g *guardTU) OnTimeout(tx Tx)                           { g.used(tx, "OnTimeout") }
func (g *guardTU) OnTransportError(tx Tx, err error)         { g.used(tx, "OnTransportError") }
func (g *guardTU) OnTerminated(tx Tx) {
	g.used(tx, "OnTerminated")
	g.term[tx]++
}

// req: TMR-009, TMR-007
// Random event sequences must not panic, must not touch a terminated
// transaction, and must leave no timers behind.
func FuzzTransactionEvents(f *testing.F) {
	f.Add([]byte{7, 0, 0, 0, 40, 2, 0, 180, 0, 200})
	f.Add([]byte{1, 0, 3, 200, 0, 40, 4, 0, 0, 255})
	f.Add([]byte{6, 1, 3, 0, 0, 255, 6, 1, 0, 255, 5, 0, 0, 255})
	f.Add([]byte{7, 1, 0, 2, 0, 0, 2, 1, 200, 0, 255})
	f.Fuzz(func(t *testing.T, data []byte) {
		tu := &fuzzTU{guardTU: guardTU{t: t, term: map[Tx]int{}}}
		e := newEnvTU(t, Config{}, tu)
		next := func() byte {
			if len(data) == 0 {
				return 0
			}
			b := data[0]
			data = data[1:]
			return b
		}
		for len(data) > 0 {
			op := next() % 8
			a, b := next(), next()
			method := "INVITE"
			if a%2 == 1 {
				method = "OPTIONS"
			}
			branch := fmt.Sprintf("z9hG4bK%c%d", "cs"[a/2%2], a/4%4)
			switch op {
			case 0: // advance
				e.adv(time.Duration(b) * 20 * time.Millisecond)
			case 1: // inbound request (new or retransmission)
				e.in(request(t, method, branch, "call"+branch, 1), e.udp())
			case 2: // inbound response
				code := 100 + int(b)%6*100 + int(b)%7
				if code > 699 {
					code = 699
				}
				e.in(respond(request(t, method, branch, "call"+branch, 1), code), e.udp())
			case 3: // TU answers its newest server transaction
				if n := len(tu.srv); n > 0 {
					tx := tu.srv[n-1]
					code := 100 + int(b)%6*100
					if b%5 == 0 {
						code = 180
					}
					tx.Respond(respond(tx.Request(), code))
				}
			case 4: // inbound ACK
				e.in(ackFor(request(t, "INVITE", branch, "call"+branch, 1), branch), e.udp())
			case 5: // transport failure on or off
				if b%2 == 0 {
					e.tp.fail = errSend
				} else {
					e.tp.fail = nil
				}
			case 6: // inbound request over TCP
				e.in(request(t, method, branch, "call"+branch, 1), e.tcp())
			case 7: // new client transaction
				e.m.NewClient(request(t, method, branch, "call"+branch, 1), e.udp(), tu)
			}
		}
		e.tp.fail = nil
		e.adv(400 * time.Second) // past the 5 minute TU timeout plus Timer H
		// An INVITE client transaction in Proceeding has no timer by RFC 3261
		// (Timer C or a CANCEL belongs to the TU); everything else, server
		// transactions included (they hit the TU timeout), must be gone.
		for k, c := range e.m.clients {
			if c.State() != Proceeding || k.Method != "INVITE" {
				t.Errorf("client transaction %v alive in %v after 300s", k, c.State())
			}
		}
		if len(e.m.servers) != 0 {
			t.Errorf("%d server transactions left", len(e.m.servers))
		}
		if e.w.Active() != 0 {
			t.Errorf("%d timers left", e.w.Active())
		}
		if got, want := e.m.Len(), len(e.m.servers)+len(e.m.clients); got != want {
			t.Errorf("Len %d vs %d", got, want)
		}
	})
}

type fuzzTU struct{ guardTU }

func (g *guardTU) OnStray(in transport.Inbound) {}
