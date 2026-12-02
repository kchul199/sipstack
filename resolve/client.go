package resolve

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// Querier asks one question. *Client is the real one; tests give a fake.
type Querier interface {
	Query(ctx context.Context, name string, t Type) (*Message, error)
}

// ErrServers means no DNS server gave an answer (RSV-021).
var ErrServers = errors.New("resolve: no DNS server answered")

// ClientStats are the counters of a Client.
type ClientStats struct {
	Queries, Timeouts, Spoofed, Truncated, ServerFail atomic.Uint64
}

// Client is a stub resolver over UDP with TCP retry (RSV-013, RSV-021, RSV-023).
type Client struct {
	// Servers are tried in order; a timeout, SERVFAIL or REFUSED moves to the next.
	Servers []netip.AddrPort
	// Timeout is the wait for one server (default 1 s).
	Timeout time.Duration
	// Dialer opens the sockets; nil uses a plain net.Dialer.
	Dialer interface {
		DialContext(ctx context.Context, network, address string) (net.Conn, error)
	}
	Stats ClientStats
}

func (c *Client) dial(ctx context.Context, network string, a netip.AddrPort) (net.Conn, error) {
	if c.Dialer != nil {
		return c.Dialer.DialContext(ctx, network, a.String())
	}
	var d net.Dialer
	return d.DialContext(ctx, network, a.String())
}

// Query asks name/t of each server in turn. NXDOMAIN and NODATA are answers,
// not failures: the caller sees them in RCode and the empty sections.
func (c *Client) Query(ctx context.Context, name string, t Type) (*Message, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = time.Second
	}
	for _, srv := range c.Servers {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		qctx, cancel := context.WithTimeout(ctx, timeout)
		m, err := c.ask(qctx, srv, name, t)
		cancel()
		if err != nil {
			var ne net.Error
			if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
				c.Stats.Timeouts.Add(1)
			}
			continue
		}
		if m.RCode == RCodeServFail || m.RCode == RCodeRefused {
			c.Stats.ServerFail.Add(1)
			continue
		}
		return m, nil
	}
	return nil, ErrServers
}

func newID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:]) // crypto/rand: the query ID is a defence against spoofing (RFC 5452)
	return binary.BigEndian.Uint16(b[:])
}

// ask runs one exchange with srv: UDP, and TCP when the answer is truncated.
func (c *Client) ask(ctx context.Context, srv netip.AddrPort, name string, t Type) (*Message, error) {
	c.Stats.Queries.Add(1)
	id := newID()
	q, err := BuildQuery(id, name, t)
	if err != nil {
		return nil, err
	}
	m, err := c.exchange(ctx, "udp", srv, q, id, name, t)
	if err != nil {
		return nil, err
	}
	if m.Truncated { // RSV-023: the whole answer comes over TCP
		c.Stats.Truncated.Add(1)
		return c.exchange(ctx, "tcp", srv, q, id, name, t)
	}
	return m, nil
}

func (c *Client) exchange(ctx context.Context, network string, srv netip.AddrPort, q []byte, id uint16, name string, t Type) (*Message, error) {
	conn, err := c.dial(ctx, network, srv)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if network == "tcp" {
		buf := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(q)), uint16(len(q)))
		if _, err := conn.Write(append(buf, q...)); err != nil {
			return nil, ctxErr(ctx, err)
		}
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return nil, ctxErr(ctx, err)
		}
		b := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return nil, ctxErr(ctx, err)
		}
		m, err := Parse(b)
		if err != nil || !c.matches(m, id, name, t) {
			return nil, ErrFormat
		}
		return m, nil
	}
	if _, err := conn.Write(q); err != nil {
		return nil, ctxErr(ctx, err)
	}
	b := make([]byte, maxUDPLen)
	for { // a connected UDP socket only takes datagrams from srv (RSV-023)
		n, err := conn.Read(b)
		if err != nil {
			return nil, ctxErr(ctx, err)
		}
		m, err := Parse(b[:n])
		if err != nil || !c.matches(m, id, name, t) {
			c.Stats.Spoofed.Add(1) // not the answer to our question: keep waiting
			continue
		}
		return m, nil
	}
}

// matches checks ID and question (RFC 5452 §4.1, RSV-023).
func (c *Client) matches(m *Message, id uint16, name string, t Type) bool {
	return m.Response && m.ID == id && m.Question.Name == canonical(name) && m.Question.Type == t
}

func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
