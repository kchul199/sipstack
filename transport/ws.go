package transport

// SIP over WebSocket (RFC 7118, M5 F7): the TCP transport's connections,
// limits and idle handling, with the WebSocket opening handshake after TCP
// (and TLS for wss) and one SIP message per WebSocket message. We are the
// server: browsers connect to us; we never dial a WebSocket. Requests to a
// WebSocket client go on the connection it opened (the dialog's peer,
// WSK-007).

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"sipstack/internal/wsframe"
	"sipstack/syntax"
)

// WSConfig turns a TCP transport into the WebSocket transport.
type WSConfig struct {
	// Origins are the allowed Origin header values ("*": any). Empty: only
	// requests without an Origin (non-browser clients) (WSK-003).
	Origins []string
	// MaxMessage bounds one WebSocket message (default 64 KiB, WSK-010).
	MaxMessage int
	// HandshakeTimeout bounds the HTTP upgrade (default 10 s).
	HandshakeTimeout time.Duration
}

func (c *WSConfig) defaults() {
	if c.MaxMessage <= 0 {
		c.MaxMessage = 64 << 10
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = 10 * time.Second
	}
}

// Errors of the WebSocket transport.
var (
	ErrWSNoConn  = errors.New("transport: no WebSocket connection to that peer (we do not dial WebSockets)")
	ErrWSClosed  = errors.New("transport: WebSocket closed by the peer")
	errWSRefused = errors.New("transport: WebSocket handshake refused")
)

// WSStats are the counters only the WebSocket transport has.
type WSStats struct {
	Upgrades, UpgradeRefused, OriginRefused, ProtocolErrors, TooBig, Pings uint64
}

// wsHTTPMax bounds the upgrade request.
const wsHTTPMax = 16 << 10

// wsLoop serves an accepted WebSocket connection: the upgrade, then
// messages until it ends.
func (c *tconn) wsLoop() {
	br, err := c.wsAccept()
	if err != nil {
		c.close(err)
		return
	}
	var frag []byte
	fragOp := 0
	for {
		msg, err := c.wsRead(br, &frag, &fragOp)
		if err != nil {
			c.close(err)
			return
		}
		if msg != nil {
			c.deliver(msg)
		}
	}
}

// wsAccept runs the server side of the opening handshake (RFC 6455 §4.2,
// RFC 7118 §4.1, WSK-001..003) and returns the reader for frames.
func (c *tconn) wsAccept() (*bufio.Reader, error) {
	t := c.t
	ws := t.cfg.WS
	_ = c.nc.SetReadDeadline(time.Now().Add(ws.HandshakeTimeout))
	lr := &io.LimitedReader{R: c.nc, N: wsHTTPMax}
	hbr := bufio.NewReaderSize(lr, 4096)
	req, err := http.ReadRequest(hbr)
	if err != nil {
		t.wsCount(func(s *WSStats) { s.UpgradeRefused++ })
		return nil, c.wsRefuse(http.StatusBadRequest, "bad upgrade request", err)
	}
	code, why := wsCheck(req, ws.Origins)
	if code != 0 {
		t.wsCount(func(s *WSStats) {
			s.UpgradeRefused++
			if code == http.StatusForbidden {
				s.OriginRefused++
			}
		})
		return nil, c.wsRefuse(code, why, errWSRefused)
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsframe.AcceptKey(req.Header.Get("Sec-WebSocket-Key")) + "\r\n" +
		"Sec-WebSocket-Protocol: sip\r\n\r\n"
	if _, err := c.nc.Write([]byte(resp)); err != nil { // the write loop has nothing queued yet
		return nil, err
	}
	t.wsCount(func(s *WSStats) { s.Upgrades++ })
	c.touch()
	// frames the client sent right behind its request are in hbr's buffer
	rest, _ := hbr.Peek(hbr.Buffered())
	return bufio.NewReaderSize(io.MultiReader(bytes.NewReader(append([]byte(nil), rest...)), c.nc), 4096), nil
}

// wsCheck checks an upgrade request; code 0 means accept.
func wsCheck(req *http.Request, origins []string) (int, string) {
	switch {
	case req.Method != http.MethodGet:
		return http.StatusMethodNotAllowed, "GET only"
	case !headerToken(req.Header, "Upgrade", "websocket") || !headerToken(req.Header, "Connection", "upgrade"):
		return http.StatusBadRequest, "not a WebSocket upgrade"
	case req.Header.Get("Sec-WebSocket-Version") != "13":
		return http.StatusUpgradeRequired, "version 13 only"
	}
	if k, err := base64.StdEncoding.DecodeString(req.Header.Get("Sec-WebSocket-Key")); err != nil || len(k) != 16 {
		return http.StatusBadRequest, "bad Sec-WebSocket-Key"
	}
	if !headerToken(req.Header, "Sec-WebSocket-Protocol", "sip") { // RFC 7118 §4.1 (WSK-002)
		return http.StatusBadRequest, "the sip sub-protocol is required"
	}
	if o := req.Header.Get("Origin"); !originAllowed(o, origins) { // RFC 6455 §10.2 (WSK-003)
		return http.StatusForbidden, "origin not allowed"
	}
	return 0, ""
}

func originAllowed(o string, allowed []string) bool {
	if o == "" {
		return true
	}
	for _, a := range allowed {
		if a == "*" || strings.EqualFold(a, o) {
			return true
		}
	}
	return false
}

// headerToken reports whether a comma-separated header holds token.
func headerToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, p := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(p), token) {
				return true
			}
		}
	}
	return false
}

// wsRefuse answers a refused upgrade and returns err to close with.
func (c *tconn) wsRefuse(code int, why string, err error) error {
	_ = c.nc.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = fmt.Fprintf(c.nc, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(why), why)
	return fmt.Errorf("%w: %s", err, why)
}

// wsRead returns the next SIP message, or nil when a frame was handled
// inside (ping, pong, a fragment, a bad message answered with 400). An
// error ends the connection; protocol errors send their close code first.
func (c *tconn) wsRead(br *bufio.Reader, frag *[]byte, fragOp *int) (*syntax.Message, error) {
	t := c.t
	max := t.cfg.WS.MaxMessage
	for {
		if err := c.idleDeadline(); err != nil {
			return nil, err
		}
		if _, err := br.Peek(1); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if c.idleExpired() {
					c.wsClose(wsframe.CloseGoingAway, "idle")
					return nil, ErrIdle
				}
				continue
			}
			return nil, err
		}
		break
	}
	c.touch()
	_ = c.nc.SetReadDeadline(time.Now().Add(t.cfg.MsgTimeout))
	h, p, err := wsframe.ReadFrame(br, max, true) // client frames are masked (WSK-005)
	if err != nil {
		var ce *wsframe.CloseError
		if errors.As(err, &ce) {
			_ = c.wsFail(ce.Code, ce.Reason)
		}
		return nil, err
	}
	switch h.Op {
	case wsframe.OpPing: // WSK-009
		t.wsCount(func(s *WSStats) { s.Pings++ })
		_ = c.enqueue(wsframe.AppendServerFrame(nil, wsframe.OpPong, p))
		return nil, nil
	case wsframe.OpPong:
		return nil, nil
	case wsframe.OpClose:
		code := wsframe.CloseNormal
		if len(p) >= 2 {
			if code = int(binary.BigEndian.Uint16(p)); !wsframe.ValidCloseCode(code) {
				code = wsframe.CloseProtocol
			}
		}
		c.wsClose(code, "")
		return nil, ErrWSClosed
	case wsframe.OpText, wsframe.OpBinary:
		if *fragOp != 0 {
			return nil, c.wsFail(wsframe.CloseProtocol, "new message inside a fragmented one")
		}
		if !h.Fin {
			*frag, *fragOp = append((*frag)[:0], p...), h.Op
			return nil, nil
		}
		return c.wsMessage(h.Op, p)
	case wsframe.OpCont:
		if *fragOp == 0 {
			return nil, c.wsFail(wsframe.CloseProtocol, "continuation without a message")
		}
		if len(*frag)+len(p) > max {
			return nil, c.wsFail(wsframe.CloseTooBig, "message too big")
		}
		*frag = append(*frag, p...)
		if !h.Fin {
			return nil, nil
		}
		op, msg := *fragOp, *frag
		*frag, *fragOp = nil, 0
		return c.wsMessage(op, msg)
	}
	return nil, c.wsFail(wsframe.CloseProtocol, "reserved opcode")
}

// wsMessage turns one WebSocket message into one SIP message (RFC 7118 §5,
// WSK-004): a message that holds less or more than one SIP message ends
// the connection.
func (c *tconn) wsMessage(op int, b []byte) (*syntax.Message, error) {
	t := c.t
	if op == wsframe.OpText && !utf8.Valid(b) {
		return nil, c.wsFail(wsframe.CloseBadData, "text is not UTF-8")
	}
	t.Stats.RxMessages.Add(1)
	t.Stats.RxBytes.Add(uint64(len(b)))
	end := bytes.Index(b, crlf2)
	if end < 0 {
		t.Stats.ParseErrors.Add(1)
		return nil, c.wsFail(wsframe.CloseProtocol, "not a whole SIP message")
	}
	head := b[:end+4]
	if clen, err := contentLength(head); err == nil && len(head)+clen != len(b) {
		t.Stats.ParseErrors.Add(1)
		return nil, c.wsFail(wsframe.CloseProtocol, "not exactly one SIP message")
	}
	msg, perr := syntax.ParseMessage(b, t.cfg.Limits)
	if perr != nil {
		t.Stats.ParseErrors.Add(1)
		act := syntax.Dispose(perr, msg, syntax.Stream)
		if act.Respond != 0 && msg != nil && msg.IsRequest {
			c.respond(msg, act.Respond)
		}
		if act.Close {
			return nil, c.wsFail(wsframe.CloseProtocol, "bad SIP message")
		}
		return nil, nil
	}
	return msg, nil
}

// wsFail sends a close frame with code and returns the error to close with.
func (c *tconn) wsFail(code int, why string) error {
	c.t.wsCount(func(s *WSStats) {
		if code == wsframe.CloseTooBig {
			s.TooBig++
		} else {
			s.ProtocolErrors++
		}
	})
	c.wsClose(code, why)
	return &wsframe.CloseError{Code: code, Reason: why}
}

// wsClose queues our close frame and lets the write loop send it.
func (c *tconn) wsClose(code int, why string) {
	p := binary.BigEndian.AppendUint16(nil, uint16(code))
	if len(why) > 123 {
		why = why[:123]
	}
	_ = c.enqueue(wsframe.AppendServerFrame(nil, wsframe.OpClose, append(p, why...)))
	_ = c.flushAndClose(nil)
}

// frame wraps an outgoing SIP message for this connection.
func (t *TCP) frame(b []byte) []byte {
	if t.cfg.WS == nil {
		return b
	}
	return wsframe.AppendServerFrame(make([]byte, 0, len(b)+10), wsframe.OpText, b)
}

// wsConnTo finds the connection a WebSocket client opened from remote: the
// way to a peer we only know by address (we never dial, WSK-007).
func (t *TCP) wsConnTo(dst Addr) *tconn {
	for _, c := range t.conns {
		if c.remote == dst.Remote {
			return c
		}
	}
	return nil
}

func (t *TCP) wsCount(fn func(*WSStats)) {
	t.wsMu.Lock()
	fn(&t.wsStats)
	t.wsMu.Unlock()
}

func (t *TCP) collectWS(emit func(name, kind, help string, value float64, labels ...string)) {
	t.wsMu.Lock()
	s := t.wsStats
	t.wsMu.Unlock()
	m := t.metric
	emit(m+"_upgrades_total", "counter", "WebSocket upgrades accepted.", float64(s.Upgrades))
	emit(m+"_upgrade_refused_total", "counter", "WebSocket upgrades refused (bad request, sub-protocol, origin).", float64(s.UpgradeRefused))
	emit(m+"_origin_refused_total", "counter", "WebSocket upgrades refused for their Origin.", float64(s.OriginRefused))
	emit(m+"_protocol_errors_total", "counter", "Connections closed for a WebSocket or framing error.", float64(s.ProtocolErrors))
	emit(m+"_too_big_total", "counter", "Connections closed for a message over the limit (1009).", float64(s.TooBig))
	emit(m+"_pings_answered_total", "counter", "WebSocket pings answered (the keepalives we send are <m>_pings_total).", float64(s.Pings))
}
