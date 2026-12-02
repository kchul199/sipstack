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

// A media process that stops reading must not hold up the caller of DoAsync
// (a signalling shard): commands are queued for the writer goroutine, and a
// full queue ends the connection instead of blocking (design review D3).
// req: MCT-007
func TestDoAsyncDoesNotBlockOnStalledPeer(t *testing.T) {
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
		// answer hello, then never read again
		peer, err := ReadFrame(nc)
		if err != nil || peer.T != KindHello {
			return
		}
		_ = WriteFrame(nc, &Msg{T: KindHello, V: Version, Role: RoleMedia})
		time.Sleep(5 * time.Second)
		_ = nc.Close()
	}()
	c, err := Dial(context.Background(), "tcp", l.Addr().String(), Config{Role: RoleSignal, Dead: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	big := strings.Repeat("x", 4000)
	var worst time.Duration
	for i := 0; i < 2*sendQueue; i++ {
		t0 := time.Now()
		c.DoAsync("alloc", "c-1-1", map[string]string{"pad": big}, time.Second, func(json.RawMessage, error) {})
		if d := time.Since(t0); d > worst {
			worst = d
		}
	}
	if worst > 200*time.Millisecond {
		t.Fatalf("DoAsync blocked for %v", worst)
	}
	select {
	case <-c.Done():
		if c.Err() != ErrBusy {
			t.Fatalf("closed with %v", c.Err())
		}
	case <-time.After(4 * time.Second):
		t.Fatal("connection not closed when the queue filled")
	}
}
