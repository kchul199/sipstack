package transport

import (
	"context"
	"errors"
	"fmt"

	"sipstack/syntax"
)

// Mux presents several transports (UDP, TCP, TLS ...) as one Transport. Send
// goes to the transport registered for the destination's protocol; Start and
// Stop act on all of them. The stack above sees one Transport, so adding a
// protocol needs no change there (design review R-04).
//
// Send contract (every Transport): Send must not block on the network for
// long. It returns when the message is written or queued, or fails; a slow
// peer must not stall the shard goroutine that calls it. UDP writes a datagram
// directly; stream transports queue into a bounded per-connection write queue
// and fail with an error when it is full (LIM-001).
type Mux struct {
	byProto map[Proto]Transport
	order   []Proto
}

// ErrNoTransport is returned by Send when no transport handles the protocol.
var ErrNoTransport = errors.New("transport: no transport for protocol")

// NewMux builds an empty Mux; add transports with Add before Start.
func NewMux() *Mux { return &Mux{byProto: map[Proto]Transport{}} }

// Add registers t for the given protocols. A protocol may have one transport.
func (m *Mux) Add(t Transport, protos ...Proto) error {
	if len(protos) == 0 {
		return errors.New("transport: Mux.Add needs at least one protocol")
	}
	for _, p := range protos {
		if _, dup := m.byProto[p]; dup {
			return fmt.Errorf("transport: protocol %s already registered", p)
		}
	}
	for _, p := range protos {
		m.byProto[p] = t
		m.order = append(m.order, p)
	}
	return nil
}

// Has reports whether a transport is registered for p.
func (m *Mux) Has(p Proto) bool { _, ok := m.byProto[p]; return ok }

// Send routes by dst.Proto.
func (m *Mux) Send(ctx context.Context, dst Addr, msg *syntax.Message) error {
	t, ok := m.byProto[dst.Proto]
	if !ok {
		return fmt.Errorf("%w %s", ErrNoTransport, dst.Proto)
	}
	return t.Send(ctx, dst, msg)
}

// transports lists each distinct transport once, in registration order.
func (m *Mux) transports() []Transport {
	var out []Transport
	seen := map[Transport]bool{}
	for _, p := range m.order {
		if t := m.byProto[p]; !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// Start starts every transport with h. If one fails, the ones already started
// are stopped again and the error is returned.
func (m *Mux) Start(ctx context.Context, h Handler) error {
	if len(m.byProto) == 0 {
		return errors.New("transport: Mux has no transport")
	}
	var started []Transport
	for _, t := range m.transports() {
		if err := t.Start(ctx, h); err != nil {
			for _, s := range started {
				_ = s.Stop(ctx)
			}
			return err
		}
		started = append(started, t)
	}
	return nil
}

// Stop stops every transport and returns the first error.
func (m *Mux) Stop(ctx context.Context) error {
	var first error
	for _, t := range m.transports() {
		if err := t.Stop(ctx); err != nil && first == nil {
			first = err
		}
	}
	return first
}
