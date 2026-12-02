package transport

import (
	"context"
	"errors"
	"testing"

	"sipstack/syntax"
)

type recT struct {
	started, stopped int
	sent             int
	failStart        error
}

func (r *recT) Start(context.Context, Handler) error { r.started++; return r.failStart }
func (r *recT) Stop(context.Context) error           { r.stopped++; return nil }
func (r *recT) Send(context.Context, Addr, *syntax.Message) error {
	r.sent++
	return nil
}

// req: OPS-013
func TestMuxRoutesByProtocol(t *testing.T) {
	u, s := &recT{}, &recT{}
	m := NewMux()
	if err := m.Add(u, ProtoUDP); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(s, ProtoTCP, ProtoTLS); err != nil {
		t.Fatal(err)
	}
	if m.Add(&recT{}, ProtoUDP) == nil {
		t.Fatal("second transport for UDP accepted")
	}
	ctx := context.Background()
	msg := &syntax.Message{}
	for _, p := range []Proto{ProtoUDP, ProtoTCP, ProtoTLS, ProtoTLS} {
		if err := m.Send(ctx, Addr{Proto: p}, msg); err != nil {
			t.Fatal(err)
		}
	}
	if u.sent != 1 || s.sent != 3 {
		t.Fatalf("udp %d stream %d", u.sent, s.sent)
	}
	if err := m.Send(ctx, Addr{Proto: ProtoWS}, msg); !errors.Is(err, ErrNoTransport) {
		t.Fatalf("err %v", err)
	}
	if err := m.Start(ctx, nil); err != nil || u.started != 1 || s.started != 1 { // s serves two protocols but starts once
		t.Fatalf("start: %v u=%d s=%d", err, u.started, s.started)
	}
	m.Stop(ctx)
	if u.stopped != 1 || s.stopped != 1 {
		t.Fatalf("stop u=%d s=%d", u.stopped, s.stopped)
	}
}

// req: OPS-013
func TestMuxStartFailureStopsTheOthers(t *testing.T) {
	a, b := &recT{}, &recT{failStart: errors.New("bind")}
	m := NewMux()
	m.Add(a, ProtoUDP)
	m.Add(b, ProtoTCP)
	if err := m.Start(context.Background(), nil); err == nil {
		t.Fatal("start error swallowed")
	}
	if a.stopped != 1 {
		t.Fatal("started transport left running")
	}
	if NewMux().Start(context.Background(), nil) == nil {
		t.Fatal("empty Mux started")
	}
}
