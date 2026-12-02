package ws

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// server is a raw test server: it answers the handshake as told and then
// lets the test write frames and read the client's (masked) frames.
type server struct {
	l      net.Listener
	conns  chan *sconn
	accept func(key string) string
	status int
	proto  string
	req    chan *http.Request
}

type sconn struct {
	net.Conn
	br *bufio.Reader
}

func newServer(t *testing.T) *server {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{l: l, conns: make(chan *sconn, 4), accept: AcceptKey, status: 101, proto: "vbgw.v0", req: make(chan *http.Request, 4)}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			br := bufio.NewReader(c)
			r, err := http.ReadRequest(br)
			if err != nil {
				_ = c.Close()
				continue
			}
			s.req <- r
			fmt.Fprintf(c, "HTTP/1.1 %d X\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n", s.status, s.accept(r.Header.Get("Sec-WebSocket-Key")))
			if s.proto != "" {
				fmt.Fprintf(c, "Sec-WebSocket-Protocol: %s\r\n", s.proto)
			}
			_, _ = io.WriteString(c, "\r\n")
			s.conns <- &sconn{c, br}
		}
	}()
	return s
}

func (s *server) url() string { return "ws://" + s.l.Addr().String() + "/v0/session" }

func dial(t *testing.T, s *server, mod func(*Config)) (*Conn, *sconn) {
	t.Helper()
	cfg := Config{URL: s.url(), Protocol: "vbgw.v0", Token: "tok"}
	if mod != nil {
		mod(&cfg)
	}
	c, _, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, <-s.conns
}

// serverFrame is an unmasked frame as a server sends it.
func serverFrame(fin bool, op int, p []byte) []byte {
	b0 := byte(op)
	if fin {
		b0 |= 0x80
	}
	b := []byte{b0}
	switch n := len(p); {
	case n < 126:
		b = append(b, byte(n))
	case n <= 0xffff:
		b = append(b, 126, byte(n>>8), byte(n))
	default:
		b = append(b, 127)
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	return append(b, p...)
}

// clientFrame reads one masked frame from the client.
func clientFrame(t *testing.T, s *sconn) (op int, key [4]byte, p []byte) {
	t.Helper()
	_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
	var h [2]byte
	if _, err := io.ReadFull(s.br, h[:]); err != nil {
		t.Fatal(err)
	}
	if h[1]&0x80 == 0 {
		t.Fatal("client frame not masked")
	}
	n := int(h[1] & 0x7f)
	if n == 126 {
		var e [2]byte
		_, _ = io.ReadFull(s.br, e[:])
		n = int(binary.BigEndian.Uint16(e[:]))
	} else if n == 127 {
		var e [8]byte
		_, _ = io.ReadFull(s.br, e[:])
		n = int(binary.BigEndian.Uint64(e[:]))
	}
	_, _ = io.ReadFull(s.br, key[:])
	p = make([]byte, n)
	_, _ = io.ReadFull(s.br, p)
	for i := range p {
		p[i] ^= key[i&3]
	}
	return int(h[0] & 0x0f), key, p
}

// req: VBG-011, VBG-012, VBG-008
func TestHandshake(t *testing.T) {
	s := newServer(t)
	c, _ := dial(t, s, nil)
	r := <-s.req
	k := r.Header.Get("Sec-WebSocket-Key")
	if raw, err := decodeKey(k); err != nil || len(raw) != 16 || r.Header.Get("Sec-WebSocket-Version") != "13" ||
		r.Header.Get("Sec-WebSocket-Protocol") != "vbgw.v0" || r.Header.Get("Authorization") != "Bearer tok" || r.URL.Path != "/v0/session" {
		t.Fatalf("request %v", r.Header)
	}
	_ = c.Close()
	// RFC 6455 §1.3 example
	if AcceptKey("dGhlIHNhbXBsZSBub25jZQ==") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatal("accept key")
	}
	for name, mod := range map[string]func(*server){
		"bad accept":     func(s *server) { s.accept = func(string) string { return "x" } },
		"no protocol":    func(s *server) { s.proto = "" },
		"other protocol": func(s *server) { s.proto = "chat" },
		"401":            func(s *server) { s.status = 401 },
	} {
		s := newServer(t)
		mod(s)
		_, resp, err := Dial(context.Background(), Config{URL: s.url(), Protocol: "vbgw.v0"})
		if !errors.Is(err, ErrHandshake) {
			t.Errorf("%s: %v", name, err)
		}
		if name == "401" && (resp == nil || resp.StatusCode != 401) {
			t.Errorf("401 not reported")
		}
	}
}

func decodeKey(k string) ([]byte, error) { return base64.StdEncoding.DecodeString(k) }

// req: VBG-015
func TestOurFramesMasked(t *testing.T) {
	s := newServer(t)
	c, sc := dial(t, s, nil)
	_ = c.WriteText([]byte(`{"type":"start"}`))
	_ = c.WriteBinary(bytes.Repeat([]byte{1}, 320))
	_ = c.WriteBinary(bytes.Repeat([]byte{2}, 70000))
	op1, k1, p1 := clientFrame(t, sc)
	op2, k2, p2 := clientFrame(t, sc)
	op3, _, p3 := clientFrame(t, sc)
	if op1 != OpText || string(p1) != `{"type":"start"}` || op2 != OpBinary || len(p2) != 320 || op3 != OpBinary || len(p3) != 70000 {
		t.Fatalf("frames %d %d %d", op1, op2, op3)
	}
	if k1 == k2 {
		t.Fatal("same mask key twice")
	}
}

// req: VBG-013, VBG-014, VBG-016
func TestReadFragmentsAndControl(t *testing.T) {
	s := newServer(t)
	c, sc := dial(t, s, nil)
	var w []byte
	w = append(w, serverFrame(false, OpText, []byte(`{"type":`))...)
	w = append(w, serverFrame(true, OpPing, []byte("hb"))...) // inside the fragmented message
	w = append(w, serverFrame(false, OpCont, []byte(`"clear"`))...)
	w = append(w, serverFrame(true, OpCont, []byte(`}`))...)
	w = append(w, serverFrame(true, OpBinary, bytes.Repeat([]byte{7}, 640))...)
	w = append(w, serverFrame(true, OpBinary, bytes.Repeat([]byte{8}, 300))...) // 16-bit length
	_, _ = sc.Write(w)
	op, m, err := c.ReadMessage()
	if err != nil || op != OpText || string(m) != `{"type":"clear"}` {
		t.Fatalf("%d %q %v", op, m, err)
	}
	if op, _, pong := clientFrame(t, sc); op != OpPong || string(pong) != "hb" {
		t.Fatalf("pong %d %q", op, pong)
	}
	if op, m, _ := c.ReadMessage(); op != OpBinary || len(m) != 640 {
		t.Fatal("binary")
	}
	if _, m, _ := c.ReadMessage(); len(m) != 300 {
		t.Fatal("16-bit length")
	}
}

func readCloseCode(t *testing.T, sc *sconn) int {
	t.Helper()
	for {
		op, _, p := clientFrame(t, sc)
		if op == OpClose {
			return int(binary.BigEndian.Uint16(p))
		}
	}
}

// req: VBG-013, VBG-017, VBG-018, VBG-019
func TestProtocolErrors(t *testing.T) {
	big := serverFrame(true, OpBinary, make([]byte, 70000))
	for name, tc := range map[string]struct {
		in   []byte
		code int
	}{
		"masked":          {[]byte{0x82, 0x81, 1, 2, 3, 4, 5}, CloseProtocol},
		"reserved bits":   {[]byte{0xc2, 0x00}, CloseProtocol},
		"bad utf-8":       {serverFrame(true, OpText, []byte{0xff, 0xfe}), CloseBadData},
		"too big":         {big, CloseTooBig},
		"long ping":       {serverFrame(true, OpPing, make([]byte, 126)), CloseProtocol},
		"fragmented ping": {serverFrame(false, OpPing, nil), CloseProtocol},
		"orphan cont":     {serverFrame(true, OpCont, []byte("x")), CloseProtocol},
		"opcode 3":        {serverFrame(true, 3, nil), CloseProtocol},
		"non-minimal":     {[]byte{0x82, 126, 0, 5, 1, 2, 3, 4, 5}, CloseProtocol},
	} {
		s := newServer(t)
		c, sc := dial(t, s, nil)
		_, _ = sc.Write(tc.in)
		_, _, err := c.ReadMessage()
		var ce *CloseError
		if !errors.As(err, &ce) || ce.Code != tc.code {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := readCloseCode(t, sc); got != tc.code {
			t.Errorf("%s: sent close %d", name, got)
		}
	}
	// the peer closes: we answer with the same code and stop
	s := newServer(t)
	c, sc := dial(t, s, nil)
	_, _ = sc.Write(serverFrame(true, OpClose, append([]byte{0x03, 0xe8}, "bye"...)))
	_, _, err := c.ReadMessage()
	var ce *CloseError
	if !errors.As(err, &ce) || ce.Code != 1000 || ce.Reason != "bye" || readCloseCode(t, sc) != 1000 {
		t.Fatalf("close: %v", err)
	}
	if c.WriteText([]byte("x")) == nil {
		t.Fatal("write after close")
	}
}

// req: VBG-016
func TestKeepalive(t *testing.T) {
	s := newServer(t)
	c, sc := dial(t, s, func(cfg *Config) { cfg.PingInterval = 30 * time.Millisecond; cfg.IdleTimeout = 200 * time.Millisecond })
	if op, _, _ := clientFrame(t, sc); op != OpPing {
		t.Fatalf("no ping: %d", op)
	}
	go func() { _, _, _ = c.ReadMessage() }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-c.closed:
			if c.Stats.PingsOut.Load() < 2 {
				t.Fatal("pings")
			}
			return
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
	t.Fatal("silent server not closed")
}

func FuzzWSFrame(f *testing.F) {
	f.Add(serverFrame(true, OpText, []byte(`{"type":"clear"}`)))
	f.Add(serverFrame(false, OpBinary, make([]byte, 300)))
	f.Add([]byte{0x88, 0x02, 0x03, 0xe8})
	f.Add([]byte{0x82, 127, 0, 0, 0, 0, 0, 1, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		for i := 0; i < 8; i++ {
			if _, _, err := readFrame(r, 1<<16); err != nil {
				return
			}
		}
	})
}

// A fragmented message may start with an empty fragment (RFC 6455 §5.4;
// rfc review R10).
// req: VBG-013
func TestEmptyFirstFragment(t *testing.T) {
	s := newServer(t)
	c, sc := dial(t, s, nil)
	_, _ = sc.Write(serverFrame(false, OpBinary, nil))
	_, _ = sc.Write(serverFrame(true, OpCont, []byte("hi")))
	op, msg, err := c.ReadMessage()
	if err != nil || op != OpBinary || string(msg) != "hi" {
		t.Fatalf("%d %q %v", op, msg, err)
	}
}

// After our close frame the TCP connection waits for the server's close
// (RFC 6455 §7.1.1; rfc review R11): the server still reads our close, can
// answer it, and then the client goes; without an answer it goes after
// closeLinger.
// req: VBG-017
func TestCloseWaitsForServer(t *testing.T) {
	s := newServer(t)
	c, sc := dial(t, s, nil)
	done := make(chan struct{})
	go func() { _, _, _ = c.ReadMessage(); close(done) }()
	t0 := time.Now()
	_ = c.Close()
	if code := readCloseCode(t, sc); code != CloseNormal {
		t.Fatalf("close code %d", code)
	}
	_, _ = sc.Write(serverFrame(true, OpClose, binary.BigEndian.AppendUint16(nil, CloseNormal)))
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("reader did not end on the server's close")
	}
	if time.Since(t0) >= closeLinger {
		t.Fatal("waited the full linger although the server answered")
	}
}

// The handshake answer is read through a byte limit: endless header lines
// end the dial instead of growing the heap (security review S7).
// req: VBG-012
func TestHandshakeAnswerLimited(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = http.ReadRequest(bufio.NewReader(c))
		_, _ = io.WriteString(c, "HTTP/1.1 101 X\r\n")
		line := "X-Pad: " + string(bytes.Repeat([]byte("a"), 4000)) + "\r\n"
		for i := 0; i < 100; i++ {
			if _, err := io.WriteString(c, line); err != nil {
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, _, err := Dial(ctx, Config{URL: "ws://" + l.Addr().String() + "/x"}); err == nil {
		t.Fatal("400 KB of headers accepted")
	}
}
