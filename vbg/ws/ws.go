// Package ws is a WebSocket client (RFC 6455) for the bot engine link
// (VBG-011..019). Only what the gateway needs: ws:// and wss:// (M5 F2), one
// sub-protocol, text and binary messages, ping/pong and close.
package ws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6455 §4.2.2 requires SHA-1 for Sec-WebSocket-Accept (not a security use)
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Opcodes (§5.2).
const (
	OpCont   = 0x0
	OpText   = 0x1
	OpBinary = 0x2
	OpClose  = 0x8
	OpPing   = 0x9
	OpPong   = 0xA
)

// Close codes (§7.4.1).
const (
	CloseNormal    = 1000
	CloseProtocol  = 1002
	CloseBadData   = 1007
	ClosePolicy    = 1008
	CloseTooBig    = 1009
	CloseNoStatus  = 1005
	CloseAbnormal  = 1006
	acceptGUID     = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	defaultMaxSize = 64 << 10
)

// Errors.
var (
	ErrHandshake = errors.New("ws: handshake failed")
	ErrClosed    = errors.New("ws: closed")
)

// CloseError is the close frame the peer sent, or the one we sent.
type CloseError struct {
	Code   int
	Reason string
}

func (e *CloseError) Error() string { return fmt.Sprintf("ws: close %d %s", e.Code, e.Reason) }

// Config sets up a connection.
type Config struct {
	URL          string // ws://host:port/path
	Protocol     string // sub-protocol to request and require (VBG-012)
	Token        string // Authorization: Bearer (VBG-008)
	MaxMessage   int    // default 64 KiB (VBG-019)
	PingInterval time.Duration
	IdleTimeout  time.Duration // nothing received for this long: close (VBG-016)
	Dialer       *net.Dialer
	Rand         io.Reader // mask keys and the handshake key (default crypto/rand)
	// TLS is the client config for wss:// URLs (BTL-001): roots, client
	// certificate, versions. Nil: the system's roots. The server's
	// certificate is checked for the URL's host.
	TLS *tls.Config
}

// Stats count what the connection did.
type Stats struct {
	PingsIn, PongsIn, PingsOut atomic.Uint64
	MsgsIn, MsgsOut            atomic.Uint64
}

// Conn is a client connection. Read from one goroutine and write from
// others: writes are serialized.
type Conn struct {
	cfg   Config
	c     net.Conn
	br    *bufio.Reader
	wmu   sync.Mutex
	rnd   io.Reader
	Stats Stats

	closeOnce sync.Once
	closed    chan struct{}
	tcpOnce   sync.Once
	tcpTimer  *time.Timer // closes TCP after closeLinger when we started the closing handshake
	sentClose atomic.Bool
	lastRx    atomic.Int64 // unix nanos
	frag      []byte       // message being assembled
	fragOp    int
}

// maxHandshake bounds the server's handshake answer (status line and headers).
const maxHandshake = 16 << 10

// closeLinger is how long we wait for the server's close after ours.
const closeLinger = time.Second

// handshakeLimit reads at most n bytes while n >= 0; n < 0 lifts the limit.
type handshakeLimit struct {
	r io.Reader
	n int
}

func (l *handshakeLimit) Read(p []byte) (int, error) {
	if l.n < 0 {
		return l.r.Read(p)
	}
	if l.n == 0 {
		return 0, errors.New("ws: handshake answer too long")
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	k, err := l.r.Read(p)
	l.n -= k
	return k, err
}

// AcceptKey is Sec-WebSocket-Accept for key (§4.2.2).
func AcceptKey(key string) string {
	h := sha1.Sum([]byte(key + acceptGUID)) //nolint:gosec // RFC 6455 §4.2.2
	return base64.StdEncoding.EncodeToString(h[:])
}

// Dial opens the TCP connection and runs the opening handshake (§4.1).
func Dial(ctx context.Context, cfg Config) (*Conn, *http.Response, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Host == "" {
		return nil, nil, fmt.Errorf("%w: bad URL", ErrHandshake)
	}
	if cfg.MaxMessage <= 0 {
		cfg.MaxMessage = defaultMaxSize
	}
	if cfg.PingInterval == 0 {
		cfg.PingInterval = 10 * time.Second
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 30 * time.Second
	}
	rnd := cfg.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), map[string]string{"ws": "80", "wss": "443"}[u.Scheme])
	}
	d := cfg.Dialer
	if d == nil {
		d = &net.Dialer{}
	}
	nc, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = nc.SetDeadline(dl)
	}
	if u.Scheme == "wss" {
		if nc, err = clientTLS(ctx, nc, cfg.TLS, u.Hostname()); err != nil {
			return nil, nil, err
		}
	}
	var k [16]byte
	if _, err := io.ReadFull(rnd, k[:]); err != nil {
		_ = nc.Close()
		return nil, nil, err
	}
	key := base64.StdEncoding.EncodeToString(k[:])
	path := u.RequestURI()
	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", path, u.Host, key)
	if cfg.Protocol != "" {
		fmt.Fprintf(&sb, "Sec-WebSocket-Protocol: %s\r\n", cfg.Protocol)
	}
	if cfg.Token != "" {
		fmt.Fprintf(&sb, "Authorization: Bearer %s\r\n", cfg.Token)
	}
	sb.WriteString("\r\n")
	if _, err := io.WriteString(nc, sb.String()); err != nil {
		_ = nc.Close()
		return nil, nil, err
	}
	// the handshake answer is read through a byte limit (security review S7:
	// endless header lines grew the heap without bound); frames after it are not
	lim := &handshakeLimit{r: nc, n: maxHandshake}
	br := bufio.NewReader(lim)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = nc.Close()
		return nil, nil, err
	}
	lim.n = -1
	fail := func(why string) (*Conn, *http.Response, error) {
		_ = nc.Close()
		return nil, resp, fmt.Errorf("%w: %s", ErrHandshake, why)
	}
	switch {
	case resp.StatusCode != http.StatusSwitchingProtocols:
		return fail(fmt.Sprintf("status %d", resp.StatusCode))
	case !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket"):
		return fail("no Upgrade: websocket")
	case !headerHas(resp.Header, "Connection", "upgrade"):
		return fail("no Connection: Upgrade")
	case subtle.ConstantTimeCompare([]byte(resp.Header.Get("Sec-WebSocket-Accept")), []byte(AcceptKey(key))) != 1:
		return fail("bad Sec-WebSocket-Accept")
	case resp.Header.Get("Sec-WebSocket-Extensions") != "":
		return fail("extension we did not ask for")
	case cfg.Protocol != "" && resp.Header.Get("Sec-WebSocket-Protocol") != cfg.Protocol:
		return fail("sub-protocol not " + cfg.Protocol)
	}
	_ = nc.SetDeadline(time.Time{})
	c := &Conn{cfg: cfg, c: nc, br: br, rnd: rnd, closed: make(chan struct{})}
	c.lastRx.Store(time.Now().UnixNano())
	go c.keepalive()
	return c, resp, nil
}

func headerHas(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// keepalive pings every PingInterval and closes when nothing came for
// IdleTimeout (VBG-016).
func (c *Conn) keepalive() {
	t := time.NewTicker(c.cfg.PingInterval)
	defer t.Stop()
	for {
		select {
		case <-c.closed:
			return
		case now := <-t.C:
			if now.Sub(time.Unix(0, c.lastRx.Load())) >= c.cfg.IdleTimeout {
				_ = c.CloseWith(CloseAbnormal, "idle")
				return
			}
			if c.writeFrame(OpPing, []byte("k")) == nil {
				c.Stats.PingsOut.Add(1)
			}
		}
	}
}

// AppendFrame appends one client frame: FIN set, masked with key (§5.2, §5.3).
func AppendFrame(b []byte, op int, payload []byte, key [4]byte) []byte {
	b = append(b, 0x80|byte(op))
	n := len(payload)
	switch {
	case n < 126:
		b = append(b, 0x80|byte(n))
	case n <= 0xffff:
		b = append(b, 0x80|126, byte(n>>8), byte(n))
	default:
		b = append(b, 0x80|127)
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	b = append(b, key[:]...)
	start := len(b)
	b = append(b, payload...)
	for i := range payload {
		b[start+i] ^= key[i&3]
	}
	return b
}

func (c *Conn) writeFrame(op int, payload []byte) error {
	var key [4]byte
	if _, err := io.ReadFull(c.rnd, key[:]); err != nil { // a new key per frame (VBG-015)
		return err
	}
	frame := AppendFrame(make([]byte, 0, len(payload)+14), op, payload, key)
	c.wmu.Lock()
	defer c.wmu.Unlock()
	select {
	case <-c.closed:
		return ErrClosed
	default:
	}
	_ = c.c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := c.c.Write(frame)
	return err
}

// WriteText sends a text message (a JSON control message).
func (c *Conn) WriteText(b []byte) error {
	if c.sentClose.Load() {
		return ErrClosed
	}
	c.Stats.MsgsOut.Add(1)
	return c.writeFrame(OpText, b)
}

// WriteBinary sends a binary message (audio).
func (c *Conn) WriteBinary(b []byte) error {
	if c.sentClose.Load() {
		return ErrClosed
	}
	c.Stats.MsgsOut.Add(1)
	return c.writeFrame(OpBinary, b)
}

// CloseWith sends a close frame with code (1000 ours, 1008, 1009, §7.4) and
// closes the TCP connection. 1005/1006 are never sent on the wire.
func (c *Conn) CloseWith(code int, reason string) error { return c.closeWith(code, reason, true) }

// closeWith sends the close frame (when the code goes on the wire) and ends
// the connection. When we start the closing handshake (linger) the TCP
// connection stays open up to closeLinger so the server's close frame and
// TCP close can come first (RFC 6455 §7.1.1; rfc review R11): the reader
// sees that close and ends it at once. Answers to the server's close and
// protocol errors close at once.
func (c *Conn) closeWith(code int, reason string, linger bool) error {
	var err error
	sent := false
	if code != CloseAbnormal && code != CloseNoStatus && c.sentClose.CompareAndSwap(false, true) {
		p := binary.BigEndian.AppendUint16(nil, uint16(code))
		if len(reason) > 123 {
			reason = reason[:123]
		}
		err = c.writeFrame(OpClose, append(p, reason...))
		sent = err == nil
	}
	c.closeOnce.Do(func() {
		close(c.closed)
		if linger && sent {
			c.tcpTimer = time.AfterFunc(closeLinger, c.closeTCP)
			return
		}
		c.closeTCP()
	})
	if !linger { // the handshake is over (their close came, or an error): no more waiting
		c.closeTCP()
	}
	return err
}

func (c *Conn) closeTCP() {
	c.tcpOnce.Do(func() {
		c.wmu.Lock()
		_ = c.c.Close()
		c.wmu.Unlock()
	})
}

// Close is CloseWith(1000).
func (c *Conn) Close() error { return c.CloseWith(CloseNormal, "") }

// ReadMessage returns the next data message (OpText or OpBinary). Control
// frames are handled on the way (§5.5). On a protocol error it closes with
// the right code and returns a *CloseError carrying it.
func (c *Conn) ReadMessage() (int, []byte, error) {
	for {
		h, payload, err := readFrame(c.br, c.cfg.MaxMessage)
		if err != nil {
			var ce *CloseError
			if errors.As(err, &ce) {
				_ = c.closeWith(ce.Code, ce.Reason, false)
				return 0, nil, ce
			}
			_ = c.closeWith(CloseAbnormal, "", false)
			return 0, nil, err
		}
		c.lastRx.Store(time.Now().UnixNano())
		switch h.op {
		case OpPing:
			c.Stats.PingsIn.Add(1)
			_ = c.writeFrame(OpPong, payload) // same content (VBG-016)
			continue
		case OpPong:
			c.Stats.PongsIn.Add(1)
			continue
		case OpClose:
			code, reason := CloseNoStatus, ""
			if len(payload) >= 2 {
				code, reason = int(binary.BigEndian.Uint16(payload)), string(payload[2:])
			}
			if len(payload) == 1 || !utf8.ValidString(reason) || (len(payload) >= 2 && !validCloseCode(code)) {
				_ = c.closeWith(CloseProtocol, "bad close", false)
				return 0, nil, &CloseError{Code: CloseProtocol}
			}
			echo := code // answer with the same code (VBG-017)
			if code == CloseNoStatus {
				echo = CloseNormal
			}
			_ = c.closeWith(echo, "", false)
			return 0, nil, &CloseError{Code: code, Reason: reason}
		case OpText, OpBinary:
			if c.fragOp != 0 {
				return c.fail(CloseProtocol, "new message inside a fragmented one")
			}
			if !h.fin {
				// fragOp marks the message in progress: a first fragment may be
				// empty (RFC 6455 §5.4; rfc review R10)
				c.frag, c.fragOp = append(make([]byte, 0, len(payload)), payload...), h.op
				continue
			}
			return c.deliver(h.op, payload)
		case OpCont:
			if c.fragOp == 0 {
				return c.fail(CloseProtocol, "continuation without a message")
			}
			if len(c.frag)+len(payload) > c.cfg.MaxMessage {
				return c.fail(CloseTooBig, "message too big") // VBG-019
			}
			c.frag = append(c.frag, payload...)
			if h.fin {
				msg, op := c.frag, c.fragOp
				c.frag, c.fragOp = nil, 0
				return c.deliver(op, msg)
			}
		default:
			return c.fail(CloseProtocol, "reserved opcode")
		}
	}
}

func (c *Conn) deliver(op int, msg []byte) (int, []byte, error) {
	if op == OpText && !utf8.Valid(msg) {
		return c.fail(CloseBadData, "text is not UTF-8") // VBG-018
	}
	c.Stats.MsgsIn.Add(1)
	return op, msg, nil
}

func (c *Conn) fail(code int, why string) (int, []byte, error) {
	_ = c.closeWith(code, why, false)
	return 0, nil, &CloseError{Code: code, Reason: why}
}

func validCloseCode(code int) bool {
	switch {
	case code >= 3000 && code <= 4999:
		return true
	case code >= 1000 && code <= 1014:
		return code != 1004 && code != 1005 && code != 1006
	}
	return false
}

type header struct {
	fin bool
	op  int
}

// readFrame reads one server frame. Server frames must not be masked and
// must not set reserved bits (VBG-013); control frames are at most 125
// bytes and not fragmented (VBG-014).
func readFrame(r io.Reader, max int) (header, []byte, error) {
	var h header
	var b [8]byte
	if _, err := io.ReadFull(r, b[:2]); err != nil {
		return h, nil, err
	}
	h.fin, h.op = b[0]&0x80 != 0, int(b[0]&0x0f)
	if b[0]&0x70 != 0 {
		return h, nil, &CloseError{Code: CloseProtocol, Reason: "reserved bits"}
	}
	if b[1]&0x80 != 0 {
		return h, nil, &CloseError{Code: CloseProtocol, Reason: "masked server frame"}
	}
	n := uint64(b[1] & 0x7f)
	switch n {
	case 126:
		if _, err := io.ReadFull(r, b[:2]); err != nil {
			return h, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:2]))
		if n < 126 {
			return h, nil, &CloseError{Code: CloseProtocol, Reason: "length not minimal"}
		}
	case 127:
		if _, err := io.ReadFull(r, b[:8]); err != nil {
			return h, nil, err
		}
		n = binary.BigEndian.Uint64(b[:8])
		if n>>63 != 0 || n <= 0xffff {
			return h, nil, &CloseError{Code: CloseProtocol, Reason: "bad 64-bit length"}
		}
	}
	if h.op >= 8 {
		if !h.fin || n > 125 {
			return h, nil, &CloseError{Code: CloseProtocol, Reason: "bad control frame"}
		}
	}
	if n > uint64(max) {
		return h, nil, &CloseError{Code: CloseTooBig, Reason: "frame too big"}
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return h, nil, err
	}
	return h, p, nil
}

// clientTLS runs the TLS handshake of a wss connection, checking the
// server's certificate for host (RFC 6455 §4.1, RFC 6125; BTL-001).
func clientTLS(ctx context.Context, nc net.Conn, base *tls.Config, host string) (net.Conn, error) {
	var c *tls.Config
	if base != nil {
		c = base.Clone()
	} else {
		c = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if c.ServerName == "" {
		c.ServerName = host
	}
	tc := tls.Client(nc, c)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = nc.Close()
		return nil, err
	}
	return tc, nil
}
