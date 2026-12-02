package mctl

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Commands of one call run in the order they were sent, even when an
// earlier one is slow; another call is not held up (DoAsync sends at once).
// req: MCT-004
func TestCommandsInOrderPerCall(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srvDone := make(chan *Conn, 1)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		nc, err := l.Accept()
		if err != nil {
			return
		}
		c, err := Accept(nc, Config{Role: RoleMedia, OnCmd: func(_ *Conn, m *Msg) (any, *Error) {
			if m.Op == "slow" {
				time.Sleep(100 * time.Millisecond)
			}
			mu.Lock()
			seen = append(seen, m.Call+":"+m.Op)
			mu.Unlock()
			return nil, nil
		}})
		if err == nil {
			srvDone <- c
		}
	}()
	c, err := Dial(context.Background(), "tcp", l.Addr().String(), Config{Role: RoleSignal})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var wg sync.WaitGroup
	for _, op := range []string{"slow", "transfer_result", "release"} {
		wg.Add(1)
		c.DoAsync(op, "c-1-1", nil, time.Second, func(json.RawMessage, error) { wg.Done() })
	}
	wg.Add(1)
	c.DoAsync("fast", "c-1-2", nil, time.Second, func(json.RawMessage, error) { wg.Done() })
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	got := strings.Join(seen, " ")
	if !strings.HasPrefix(got, "c-1-2:fast") || !strings.HasSuffix(got, "c-1-1:slow c-1-1:transfer_result c-1-1:release") {
		t.Fatalf("order %q", got)
	}
}

// Round trips land in the buckets; timeouts are counted (MCT-014).
// req: MCT-014
func TestRTTTotals(t *testing.T) {
	var before uint64
	for i := range Totals.RTT {
		before += Totals.RTT[i].Load()
	}
	observe(500 * time.Microsecond)
	observe(3 * time.Millisecond)
	observe(time.Second)
	if Totals.RTT[0].Load() == 0 || Totals.RTT[1].Load() == 0 || Totals.RTT[5].Load() == 0 {
		t.Fatal("buckets")
	}
	var after uint64
	for i := range Totals.RTT {
		after += Totals.RTT[i].Load()
	}
	if after-before != 3 {
		t.Fatalf("counted %d", after-before)
	}
}
