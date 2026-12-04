package transport

// Flow keepalives for SIP Outbound (RFC 5626 §4.4, M5 F11): a STUN Binding
// on the UDP socket (OUT-005) and a double CRLF on a connection (OUT-004).
// fn reports whether the peer answered within timeout; it runs on a timer
// or reader goroutine, so the caller posts it to its shard.

import (
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"sipstack/stun"
)

// ErrNoPing: the transport cannot ping that destination.
var ErrNoPing = errors.New("transport: no keepalive for this destination")

// Pinger is a transport that can test a flow.
type Pinger interface {
	Ping(dst Addr, timeout time.Duration, fn func(ok bool)) error
}

// Ping tests the flow to dst on t (or on the transport a Mux has for it).
func Ping(t Transport, dst Addr, timeout time.Duration, fn func(ok bool)) error {
	if m, ok := t.(*Mux); ok {
		x, ok := m.byProto[dst.Proto]
		if !ok {
			return ErrNoPing
		}
		t = x
	}
	p, ok := t.(Pinger)
	if !ok {
		return ErrNoPing
	}
	return p.Ping(dst, timeout, fn)
}

// stunPings are the STUN keepalives of a UDP transport in flight.
type stunPings struct {
	mu   sync.Mutex
	wait map[[12]byte]func(bool)
}

const maxPings = 1024

// Ping sends a STUN Binding request to dst from the SIP socket (OUT-005).
func (u *UDP) Ping(dst Addr, timeout time.Duration, fn func(ok bool)) error {
	if u.conn == nil {
		return ErrStopped
	}
	var tx [12]byte
	_, _ = rand.Read(tx[:])
	u.pings.mu.Lock()
	if u.pings.wait == nil {
		u.pings.wait = map[[12]byte]func(bool){}
	}
	if len(u.pings.wait) >= maxPings {
		u.pings.mu.Unlock()
		return ErrWriteQueueFull
	}
	var once atomic.Bool
	done := func(ok bool) {
		if once.CompareAndSwap(false, true) {
			fn(ok)
		}
	}
	u.pings.wait[tx] = done
	u.pings.mu.Unlock()
	req := stun.New(stun.BindingRequest, tx).Fingerprint().Bytes()
	if _, err := u.conn.WriteToUDPAddrPort(req, dst.Remote); err != nil {
		u.pings.mu.Lock()
		delete(u.pings.wait, tx)
		u.pings.mu.Unlock()
		return err
	}
	u.Stats.Pings.Add(1)
	time.AfterFunc(timeout, func() {
		u.pings.mu.Lock()
		_, still := u.pings.wait[tx]
		delete(u.pings.wait, tx)
		u.pings.mu.Unlock()
		if still {
			u.Stats.PingsLost.Add(1)
			done(false)
		}
	})
	return nil
}

// stunIn takes a STUN message that reached the SIP socket: the answer to
// one of our keepalives (anything else is dropped).
func (u *UDP) stunIn(b []byte) {
	m, err := stun.Parse(b)
	if err != nil || m.Type != stun.BindingSuccess {
		u.Stats.Dropped.Add(1)
		return
	}
	u.pings.mu.Lock()
	fn := u.pings.wait[m.TxID]
	delete(u.pings.wait, m.TxID)
	u.pings.mu.Unlock()
	if fn != nil {
		fn(true)
	}
}

// Ping sends a double CRLF on the connection to dst and waits for the
// single CRLF (OUT-004). It needs a connection open to dst.
func (t *TCP) Ping(dst Addr, timeout time.Duration, fn func(ok bool)) error {
	t.mu.Lock()
	var c *tconn
	if dst.Conn != 0 {
		c = t.conns[dst.Conn]
	} else {
		c = t.out[t.keyFor(dst)]
	}
	t.mu.Unlock()
	if c == nil {
		return ErrConnClosed
	}
	sent := time.Now().UnixNano()
	if err := c.enqueue([]byte("\r\n\r\n")); err != nil {
		return err
	}
	t.Stats.Pings.Add(1)
	time.AfterFunc(timeout, func() {
		ok := c.lastCRLF.Load() >= sent
		if !ok {
			t.Stats.PingsLost.Add(1)
		}
		fn(ok)
	})
	return nil
}
