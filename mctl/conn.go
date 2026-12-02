package mctl

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Config sets one side of a connection.
type Config struct {
	Role, Node string
	Epoch      uint64 // changes every process start (MCT-010)
	Token      string // shared secret; checked by the media side when set (MCT-013)
	// Heartbeat is the ping interval (default 1 s); Dead is how long silence
	// means the peer is gone (default 3 s) (MCT-008, D-29).
	Heartbeat, Dead time.Duration
	// Timeout bounds a command without its own deadline (default 500 ms, MCT-004).
	Timeout time.Duration
	// OnCmd answers commands (media side). The commands of one call run one
	// after another in the order they came; different calls run at the same
	// time, so a slow start (waiting for the bot engine) holds up neither
	// pings nor other calls. A nil error means ok.
	OnCmd func(c *Conn, m *Msg) (any, *Error)
	// OnEvt takes events (signalling side), on the reader goroutine.
	OnEvt func(c *Conn, m *Msg)
	// OnClose runs once when the connection ends, with the reason.
	OnClose func(c *Conn, err error)
	// Hello fills the media fields of our hello (addr, ports, calls, draining).
	Hello func(m *Msg)
}

func (c *Config) defaults() {
	if c.Heartbeat <= 0 {
		c.Heartbeat = time.Second
	}
	if c.Dead <= 0 {
		c.Dead = 3 * time.Second
	}
	if c.Timeout <= 0 {
		c.Timeout = 500 * time.Millisecond
	}
}

// Errors of a connection.
var (
	ErrDead    = errors.New("mctl: peer silent past the dead interval")
	ErrClosed  = errors.New("mctl: connection closed")
	ErrTimeout = errors.New("mctl: no response in time")
	// ErrBusy: the send queue is full (the peer stopped reading); the
	// connection is closed so its calls are cleaned up like a lost peer.
	ErrBusy = errors.New("mctl: send queue full")
)

// sendQueue bounds the frames waiting for the writer goroutine.
const sendQueue = 4096

// Stats count connection events (MCT-014).
type Stats struct {
	Sent, Received, Timeouts, Late, BadFrames atomic.Uint64
}

// RTTBounds are the upper bounds of the round-trip buckets; the last bucket
// takes the rest (MCT-014).
var RTTBounds = []time.Duration{time.Millisecond, 5 * time.Millisecond, 20 * time.Millisecond, 100 * time.Millisecond, 500 * time.Millisecond}

// Totals add up every connection of the process: command round-trip times
// by bucket and timeouts (MCT-014).
var Totals struct {
	RTT      [6]atomic.Uint64
	RTTSum   atomic.Int64 // nanoseconds, for a histogram's _sum
	Timeouts atomic.Uint64
}

func observe(d time.Duration) {
	Totals.RTTSum.Add(int64(d))
	for i, b := range RTTBounds {
		if d <= b {
			Totals.RTT[i].Add(1)
			return
		}
	}
	Totals.RTT[len(RTTBounds)].Add(1)
}

// Conn is one established control connection.
type Conn struct {
	cfg   Config
	nc    net.Conn
	Peer  Msg // the peer's hello
	Stats Stats

	wmu     sync.Mutex
	wq      chan *Msg   // frames for the writer goroutine once started
	running atomic.Bool // start ran: sends go through wq
	mu      sync.Mutex
	pending map[uint64]chan *Msg
	nextID  uint64
	qmu     sync.Mutex
	queues  map[string][]*Msg // commands of one call wait their turn (in order)
	seq     atomic.Uint64
	last    atomic.Int64 // unix nano of the last frame from the peer
	closed  chan struct{}
	once    sync.Once
	err     error
}

// Dial connects to a media process and exchanges hello (signalling side).
func Dial(ctx context.Context, network, addr string, cfg Config) (*Conn, error) {
	var d net.Dialer
	nc, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	cfg.defaults()
	c := newConn(nc, cfg)
	if err := c.send(c.hello()); err != nil {
		_ = nc.Close()
		return nil, err
	}
	_ = nc.SetReadDeadline(time.Now().Add(cfg.Dead))
	peer, err := ReadFrame(nc)
	if err != nil || peer.T != KindHello {
		_ = nc.Close()
		if err == nil {
			err = ErrFrame
		}
		return nil, err
	}
	if peer.Err != nil {
		_ = nc.Close()
		return nil, peer.Err
	}
	if major(peer.V) != major(Version) {
		_ = nc.Close()
		return nil, &Error{Code: ErrVersion, Msg: peer.V}
	}
	c.Peer = *peer
	c.start()
	return c, nil
}

// Accept takes a hello on nc and answers it (media side). A wrong version
// or token gets an error frame and the connection is closed (MCT-003, MCT-013).
func Accept(nc net.Conn, cfg Config) (*Conn, error) {
	cfg.defaults()
	_ = nc.SetReadDeadline(time.Now().Add(cfg.Dead))
	peer, err := ReadFrame(nc)
	if err != nil || peer.T != KindHello {
		_ = nc.Close()
		if err == nil {
			err = ErrFrame
		}
		return nil, err
	}
	c := newConn(nc, cfg)
	reject := func(e *Error) (*Conn, error) {
		_ = c.send(&Msg{T: KindHello, V: Version, Role: cfg.Role, Err: e})
		_ = nc.Close()
		return nil, e
	}
	if major(peer.V) != major(Version) {
		return reject(&Error{Code: ErrVersion, Msg: peer.V})
	}
	if cfg.Token != "" && subtle.ConstantTimeCompare([]byte(cfg.Token), []byte(peer.Token)) != 1 {
		return reject(&Error{Code: ErrAuth})
	}
	c.Peer = *peer
	if err := c.send(c.hello()); err != nil {
		_ = nc.Close()
		return nil, err
	}
	c.start()
	return c, nil
}

func newConn(nc net.Conn, cfg Config) *Conn {
	c := &Conn{cfg: cfg, nc: nc, pending: map[uint64]chan *Msg{}, closed: make(chan struct{}), wq: make(chan *Msg, sendQueue)}
	c.last.Store(time.Now().UnixNano())
	return c
}

func (c *Conn) hello() *Msg {
	m := &Msg{T: KindHello, V: Version, Role: c.cfg.Role, Node: c.cfg.Node, Epoch: c.cfg.Epoch, Token: c.cfg.Token}
	if c.cfg.Role == RoleMedia {
		m.Token = ""
	}
	if c.cfg.Hello != nil {
		c.cfg.Hello(m)
	}
	return m
}

func (c *Conn) start() {
	_ = c.nc.SetReadDeadline(time.Time{})
	c.last.Store(time.Now().UnixNano())
	c.running.Store(true)
	go c.writeLoop()
	go c.readLoop()
	go c.heartbeat()
}

// writeLoop writes queued frames in order. A failed or timed-out write may
// have left half a frame on the wire, so it ends the connection (design
// review D3).
func (c *Conn) writeLoop() {
	for {
		select {
		case <-c.closed:
			return
		case m := <-c.wq:
			if err := c.write(m); err != nil {
				c.shut(err)
				return
			}
		}
	}
}

// Done is closed when the connection has ended.
func (c *Conn) Done() <-chan struct{} { return c.closed }

// Err is why the connection ended (nil while open).
func (c *Conn) Err() error {
	select {
	case <-c.closed:
		return c.err
	default:
		return nil
	}
}

// Close ends the connection.
func (c *Conn) Close() error { c.shut(ErrClosed); return nil }

func (c *Conn) shut(err error) {
	c.once.Do(func() {
		c.err = err
		_ = c.nc.Close()
		close(c.closed)
		c.mu.Lock()
		for id, ch := range c.pending {
			close(ch)
			delete(c.pending, id)
		}
		c.mu.Unlock()
		if c.cfg.OnClose != nil {
			c.cfg.OnClose(c, err)
		}
	})
}

// send queues m for the writer goroutine without waiting on the socket, so a
// signalling shard never blocks on a media process that stopped reading
// (design review D3). Before start (hello) it writes directly.
func (c *Conn) send(m *Msg) error {
	if !c.running.Load() {
		return c.write(m)
	}
	select {
	case <-c.closed:
		return c.Err()
	default:
	}
	select {
	case c.wq <- m:
		return nil
	default:
		c.shut(ErrBusy)
		return ErrBusy
	}
}

func (c *Conn) write(m *Msg) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.nc.SetWriteDeadline(time.Now().Add(c.cfg.Dead))
	if err := WriteFrame(c.nc, m); err != nil {
		return err
	}
	c.Stats.Sent.Add(1)
	return nil
}

func (c *Conn) heartbeat() {
	t := time.NewTicker(c.cfg.Heartbeat)
	defer t.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-t.C:
			if time.Since(time.Unix(0, c.last.Load())) > c.cfg.Dead { // MCT-008
				c.shut(ErrDead)
				return
			}
			if err := c.send(&Msg{T: KindPing}); err != nil {
				c.shut(err)
				return
			}
		}
	}
}

func (c *Conn) readLoop() {
	for {
		m, err := ReadFrame(c.nc)
		if err != nil {
			if errors.Is(err, ErrFrame) {
				c.Stats.BadFrames.Add(1)
			}
			c.shut(err)
			return
		}
		c.last.Store(time.Now().UnixNano())
		c.Stats.Received.Add(1)
		switch m.T {
		case KindPing:
			_ = c.send(&Msg{T: KindPong})
		case KindRes:
			c.mu.Lock()
			ch := c.pending[m.ID]
			delete(c.pending, m.ID)
			c.mu.Unlock()
			if ch == nil {
				c.Stats.Late.Add(1) // after its timeout: dropped and counted
				continue
			}
			ch <- m
		case KindCmd:
			c.dispatch(m)
		case KindEvt:
			if c.cfg.OnEvt != nil {
				c.cfg.OnEvt(c, m)
			}
		}
	}
}

// dispatch runs the commands of one call one after another, in the order
// they came (a transfer_result before the release that follows it), and
// different calls at the same time: a slow start does not hold up others.
func (c *Conn) dispatch(m *Msg) {
	if m.Call == "" {
		go c.answer(m)
		return
	}
	c.qmu.Lock()
	if c.queues == nil {
		c.queues = map[string][]*Msg{}
	}
	q, busy := c.queues[m.Call]
	c.queues[m.Call] = append(q, m)
	c.qmu.Unlock()
	if busy {
		return // the call's worker takes it next
	}
	go func(call string) {
		for {
			c.qmu.Lock()
			q := c.queues[call]
			if len(q) == 0 {
				delete(c.queues, call)
				c.qmu.Unlock()
				return
			}
			next := q[0]
			c.queues[call] = q[1:]
			c.qmu.Unlock()
			c.answer(next)
		}
	}(m.Call)
}

func (c *Conn) answer(m *Msg) {
	res := &Msg{T: KindRes, ID: m.ID}
	if c.cfg.OnCmd == nil {
		res.Err = &Error{Code: ErrUnknownOp, Msg: m.Op}
	} else if v, e := c.cfg.OnCmd(c, m); e != nil {
		res.Err = e
	} else {
		res.OK = true
		if v != nil {
			b, err := json.Marshal(v)
			if err != nil {
				res.OK, res.Err = false, &Error{Code: ErrBadArgs, Msg: err.Error()}
			} else {
				res.A = b
			}
		}
	}
	_ = c.send(res)
}

// Do sends a command and waits for its response (MCT-004). The result is
// unmarshalled into out when it is not nil. ctx without a deadline gets
// Config.Timeout.
func (c *Conn) Do(ctx context.Context, op, call string, args, out any) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.cfg.Timeout)
		defer cancel()
	}
	t0 := time.Now()
	id, ch, err := c.post(op, call, args)
	if err != nil {
		return err
	}
	return c.wait(ctx, id, ch, out, t0)
}

// post sends a command and returns where its response will come.
func (c *Conn) post(op, call string, args any) (uint64, chan *Msg, error) {
	m := &Msg{T: KindCmd, Op: op, Call: call}
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return 0, nil, err
		}
		m.A = b
	}
	ch := make(chan *Msg, 1)
	c.mu.Lock()
	c.nextID++
	m.ID = c.nextID
	c.pending[m.ID] = ch
	c.mu.Unlock()
	if err := c.send(m); err != nil {
		c.drop(m.ID)
		return 0, nil, err
	}
	return m.ID, ch, nil
}

func (c *Conn) wait(ctx context.Context, id uint64, ch chan *Msg, out any, t0 time.Time) error {
	select {
	case res, ok := <-ch:
		if !ok {
			return ErrClosed
		}
		observe(time.Since(t0))
		if res.Err != nil {
			return res.Err
		}
		if out != nil && len(res.A) > 0 {
			return json.Unmarshal(res.A, out)
		}
		return nil
	case <-ctx.Done():
		c.drop(id)
		c.Stats.Timeouts.Add(1)
		Totals.Timeouts.Add(1)
		return ErrTimeout
	}
}

// DoAsync sends the command now, so commands leave in the order of the
// calls, and waits for the response on its own goroutine; fn gets the raw
// result. The signalling shard uses it and posts fn's work back to itself:
// no shard goroutine waits on the media process (MCT-007).
func (c *Conn) DoAsync(op, call string, args any, timeout time.Duration, fn func(json.RawMessage, error)) {
	if timeout <= 0 {
		timeout = c.cfg.Timeout
	}
	t0 := time.Now()
	id, ch, err := c.post(op, call, args)
	if err != nil {
		go fn(nil, err)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		var raw json.RawMessage
		err := c.wait(ctx, id, ch, &raw, t0)
		fn(raw, err)
	}()
}

func (c *Conn) drop(id uint64) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

// Event sends an event for call; events carry a sequence number per
// connection (MCT-007).
func (c *Conn) Event(op, call string, args any) error {
	m := &Msg{T: KindEvt, Op: op, Call: call, Seq: c.seq.Add(1)}
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return err
		}
		m.A = b
	}
	return c.send(m)
}
