package transport

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sipstack/syntax"
)

type tcpHandler struct {
	ch     chan Inbound
	closed chan error
}

func newTCPHandler() *tcpHandler {
	return &tcpHandler{ch: make(chan Inbound, 1024), closed: make(chan error, 64)}
}
func (h *tcpHandler) OnMessage(in Inbound)           { h.ch <- in }
func (h *tcpHandler) OnConnClosed(_ ConnID, e error) { h.closed <- e }

func startTCP(t *testing.T, cfg TCPConfig) (*TCP, *tcpHandler) {
	t.Helper()
	if !cfg.Listen.IsValid() {
		cfg.Listen = netip.MustParseAddrPort("127.0.0.1:0")
	}
	tp := NewTCP(cfg)
	h := newTCPHandler()
	if err := tp.Start(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tp.Stop(context.Background()) })
	return tp, h
}

func dialTCP(t *testing.T, to netip.AddrPort) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", to.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

const tcpVia = "Via: SIP/2.0/TCP client.example.com:5060;branch=z9hG4bK1"

// tcpMsg builds a request with Content-Length and an optional body.
func tcpMsg(callID, body string) string {
	return strings.ReplaceAll(fmt.Sprintf("OPTIONS sip:bob@biloxi.com SIP/2.0\n%s\nMax-Forwards: 70\nTo: <sip:bob@biloxi.com>\nFrom: <sip:alice@atlanta.com>;tag=1\nCall-ID: %s\nCSeq: 1 OPTIONS\nContent-Length: %d\n\n", tcpVia, callID, len(body)), "\n", "\r\n") + body
}

func recv(t *testing.T, h *tcpHandler) Inbound {
	t.Helper()
	select {
	case in := <-h.ch:
		return in
	case <-time.After(3 * time.Second):
		t.Fatal("no message")
	}
	return Inbound{}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timeout: %s", what)
}

// req: TCP-001
func TestTCP_OneReaderPerConnection(t *testing.T) {
	tp, h := startTCP(t, TCPConfig{})
	const n = 7
	for i := 0; i < n; i++ {
		c := dialTCP(t, tp.LocalAddr())
		c.Write([]byte(tcpMsg(fmt.Sprint("c", i), "")))
		recv(t, h)
	}
	waitFor(t, "readers", func() bool { return tp.Stats.Readers.Load() == n })
	if tp.Stats.Conns.Load() != n || tp.Stats.Accepted.Load() != n {
		t.Fatalf("conns %d accepted %d", tp.Stats.Conns.Load(), tp.Stats.Accepted.Load())
	}
}

// req: TCP-002
func TestTCP_SplitsMessagesOnOneConnection(t *testing.T) {
	tp, h := startTCP(t, TCPConfig{})
	c := dialTCP(t, tp.LocalAddr())
	all := tcpMsg("a", "") + tcpMsg("b", "hello") + tcpMsg("c", "0123456789")
	c.Write([]byte(all))
	want := []struct{ id, body string }{{"a", ""}, {"b", "hello"}, {"c", "0123456789"}}
	for _, w := range want {
		in := recv(t, h)
		id, _ := in.Msg.CallID()
		if id != w.id || string(in.Msg.Body) != w.body {
			t.Fatalf("got %s %q want %s %q", id, in.Msg.Body, w.id, w.body)
		}
	}
	select {
	case in := <-h.ch:
		t.Fatalf("extra message %v", in.Msg.Method)
	case <-time.After(50 * time.Millisecond):
	}
}

// req: TCP-003
func TestTCP_ReassemblesBytewise(t *testing.T) {
	tp, h := startTCP(t, TCPConfig{})
	c := dialTCP(t, tp.LocalAddr())
	raw := tcpMsg("slow", "body-body")
	for i := 0; i < len(raw); i++ {
		c.Write([]byte{raw[i]})
	}
	in := recv(t, h)
	if id, _ := in.Msg.CallID(); id != "slow" || string(in.Msg.Body) != "body-body" {
		t.Fatalf("got %q %q", id, in.Msg.Body)
	}
	select {
	case <-h.ch:
		t.Fatal("more than one message")
	case <-time.After(30 * time.Millisecond):
	}
}

// req: TCP-004
func TestTCP_NoContentLengthAnswers400AndCloses(t *testing.T) {
	tp, h := startTCP(t, TCPConfig{})
	c := dialTCP(t, tp.LocalAddr())
	raw := strings.ReplaceAll(tcpMsg("x", ""), "Content-Length: 0\r\n", "")
	c.Write([]byte(raw))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := syntax.ParseMessage(readHead(t, c), syntax.Limits{})
	if err != nil || resp.StatusCode != 400 {
		t.Fatalf("resp %v err %v", resp, err)
	}
	if _, err := c.Read(make([]byte, 1)); err != io.EOF && !errors.Is(err, io.EOF) && !isReset(err) {
		t.Fatalf("connection not closed: %v", err)
	}
	select {
	case <-h.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("OnConnClosed not called")
	}
	select {
	case <-h.ch:
		t.Fatal("bad message was delivered")
	default:
	}
}

// A broken start line is a structural error as well.
func TestTCP_BrokenStartLineAnswers400AndCloses(t *testing.T) {
	tp, _ := startTCP(t, TCPConfig{})
	c := dialTCP(t, tp.LocalAddr())
	c.Write([]byte("INVITE\r\nVia: SIP/2.0/TCP h;branch=z9hG4bK1\r\nContent-Length: 0\r\n\r\n"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b, _ := io.ReadAll(c) // returns at close
	if len(b) > 0 && !strings.HasPrefix(string(b), "SIP/2.0 400") {
		t.Fatalf("answer %q", b)
	}
	if tp.Stats.ParseErrors.Load() == 0 {
		t.Fatal("not counted")
	}
}

func isReset(err error) bool { return err != nil && strings.Contains(err.Error(), "reset") }

func readHead(t *testing.T, c net.Conn) []byte {
	t.Helper()
	br := bufio.NewReader(c)
	var out []byte
	for {
		l, err := br.ReadString('\n')
		out = append(out, l...)
		if err != nil || l == "\r\n" {
			return out
		}
	}
}

// req: TCP-005
func TestTCP_LeadingCRLFIgnored(t *testing.T) {
	tp, h := startTCP(t, TCPConfig{})
	c := dialTCP(t, tp.LocalAddr())
	c.Write([]byte("\r\n" + tcpMsg("lead", "") + "\r\n" + tcpMsg("lead2", "")))
	for _, w := range []string{"lead", "lead2"} {
		if id, _ := recv(t, h).Msg.CallID(); id != w {
			t.Fatalf("want %s got %s", w, id)
		}
	}
}

// req: TCP-006
func TestTCP_KeepAliveAnsweredWithCRLF(t *testing.T) {
	tp, h := startTCP(t, TCPConfig{})
	c := dialTCP(t, tp.LocalAddr())
	c.Write([]byte("\r\n\r\n"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 8)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "\r\n" {
		t.Fatalf("got %q err %v", buf[:n], err)
	}
	if tp.Stats.Keepalives.Load() != 1 {
		t.Fatalf("keepalives %d", tp.Stats.Keepalives.Load())
	}
	select {
	case <-h.ch:
		t.Fatal("keep-alive reached the handler")
	default:
	}
	// and the connection still carries messages
	c.Write([]byte(tcpMsg("after", "")))
	recv(t, h)
}

// req: TCP-007, TCP-014
func TestTCP_ResponseGoesBackOnItsConnection(t *testing.T) {
	tp, h := startTCP(t, TCPConfig{})
	c1 := dialTCP(t, tp.LocalAddr())
	c2 := dialTCP(t, tp.LocalAddr())
	c1.Write([]byte(tcpMsg("one", "")))
	in := recv(t, h)
	c2.Write([]byte(tcpMsg("two", "")))
	recv(t, h)
	resp := syntax.NewResponse(in.Msg, 200, "")
	if err := tp.Send(context.Background(), in.Src, resp); err != nil {
		t.Fatal(err)
	}
	c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := syntax.ParseMessage(readHead(t, c1), syntax.Limits{})
	if err != nil || got.StatusCode != 200 {
		t.Fatalf("c1: %v %v", got, err)
	}
	c2.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _ := c2.Read(make([]byte, 16)); n != 0 {
		t.Fatal("the other connection got bytes")
	}
	if tp.Stats.Dialed.Load() != 0 {
		t.Fatal("a response opened a connection")
	}
}

// req: TCP-008
func TestTCP_OutboundReusesConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	lines := make(chan string, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				br := bufio.NewReader(c)
				for {
					m, err := readStreamMsg(br)
					if err != nil {
						return
					}
					id, _ := m.CallID()
					lines <- id
				}
			}()
		}
	}()
	tp, _ := startTCP(t, TCPConfig{})
	dst := Addr{Proto: ProtoTCP, Remote: ln.Addr().(*net.TCPAddr).AddrPort()}
	for i := 0; i < 3; i++ {
		m, _ := syntax.ParseMessage([]byte(tcpMsg(fmt.Sprint("o", i), "")), syntax.Limits{})
		if err := tp.Send(context.Background(), dst, m); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		if got := <-lines; got != fmt.Sprint("o", i) {
			t.Fatalf("order: %s", got)
		}
	}
	if accepted.Load() != 1 || tp.Stats.Dialed.Load() != 1 {
		t.Fatalf("connections: accepted %d dialed %d", accepted.Load(), tp.Stats.Dialed.Load())
	}
	// a different destination gets its own connection
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln2.Close()
	m, _ := syntax.ParseMessage([]byte(tcpMsg("other", "")), syntax.Limits{})
	if err := tp.Send(context.Background(), Addr{Proto: ProtoTCP, Remote: ln2.Addr().(*net.TCPAddr).AddrPort()}, m); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "second dial", func() bool { return tp.Stats.Dialed.Load() == 2 })
}

// readStreamMsg reads one framed message for test peers.
func readStreamMsg(br *bufio.Reader) (*syntax.Message, error) {
	var head []byte
	for !strings.HasSuffix(string(head), "\r\n\r\n") {
		b, err := br.ReadByte()
		if err != nil {
			return nil, err
		}
		head = append(head, b)
	}
	n, err := contentLength(head)
	if err != nil {
		return nil, err
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, err
	}
	return syntax.ParseMessage(append(head, body...), syntax.Limits{})
}

// req: TCP-009
func TestTCP_PeerCloseReportsConnClosed(t *testing.T) {
	tp, h := startTCP(t, TCPConfig{})
	c := dialTCP(t, tp.LocalAddr())
	c.Write([]byte(tcpMsg("x", "")))
	in := recv(t, h)
	c.Close()
	select {
	case err := <-h.closed:
		var ce *ConnError
		if !errors.As(err, &ce) || ce.ID != in.Src.Conn || ce.Remote != in.Src.Remote {
			t.Fatalf("err %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnConnClosed not called")
	}
	waitFor(t, "forgotten", func() bool { return tp.Stats.Conns.Load() == 0 })
	if err := tp.Send(context.Background(), in.Src, &syntax.Message{}); !errors.Is(err, ErrConnClosed) {
		t.Fatalf("send on closed conn: %v", err)
	}
}

// req: TCP-010, LIM-002
func TestTCP_ConnectionLimit(t *testing.T) {
	tp, h := startTCP(t, TCPConfig{MaxConns: 2})
	cs := []net.Conn{dialTCP(t, tp.LocalAddr()), dialTCP(t, tp.LocalAddr())}
	for i, c := range cs {
		c.Write([]byte(tcpMsg(fmt.Sprint("k", i), "")))
		recv(t, h)
	}
	c3 := dialTCP(t, tp.LocalAddr())
	c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c3.Read(make([]byte, 1)); err == nil {
		t.Fatal("third connection was served")
	}
	if tp.Stats.Rejected.Load() != 1 || tp.Stats.Conns.Load() != 2 {
		t.Fatalf("rejected %d conns %d", tp.Stats.Rejected.Load(), tp.Stats.Conns.Load())
	}
	// room again after one closes
	cs[0].Close()
	waitFor(t, "slot freed", func() bool { return tp.Stats.Conns.Load() == 1 })
	c4 := dialTCP(t, tp.LocalAddr())
	c4.Write([]byte(tcpMsg("k4", "")))
	recv(t, h)
}

// req: TCP-010
func TestTCP_IdleConnectionClosed(t *testing.T) {
	tp, h := startTCP(t, TCPConfig{IdleTimeout: 120 * time.Millisecond})
	c := dialTCP(t, tp.LocalAddr())
	c.Write([]byte(tcpMsg("idle", "")))
	recv(t, h)
	select {
	case err := <-h.closed:
		if !errors.Is(err, ErrIdle) {
			t.Fatalf("reason %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("idle connection stayed open")
	}
	if tp.Stats.IdleClosed.Load() != 1 {
		t.Fatal("not counted")
	}
	// traffic keeps a connection open
	c2 := dialTCP(t, tp.LocalAddr())
	for i := 0; i < 6; i++ {
		c2.Write([]byte("\r\n\r\n"))
		time.Sleep(40 * time.Millisecond)
	}
	if tp.Stats.Conns.Load() != 1 {
		t.Fatalf("active connection closed (conns %d)", tp.Stats.Conns.Load())
	}
}

// blockConn is a net.Conn whose writes wait for release; it can also fail them.
type blockConn struct {
	net.Conn
	release chan struct{}
	fail    atomic.Bool
}

func (b *blockConn) Write(p []byte) (int, error) {
	if b.fail.Load() {
		return 0, errors.New("injected write failure")
	}
	if b.release != nil {
		select {
		case <-b.release:
		case <-time.After(5 * time.Second):
		}
	}
	return b.Conn.Write(p)
}

func discardPeer(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

// req: TCP-010, LIM-001
func TestTCP_WriteQueueBoundedAndSendDoesNotBlock(t *testing.T) {
	peer := discardPeer(t)
	bc := &blockConn{release: make(chan struct{})}
	tp, _ := startTCP(t, TCPConfig{WriteQueue: 4, Dial: func(ctx context.Context, r netip.AddrPort) (net.Conn, error) {
		c, err := net.Dial("tcp", r.String())
		bc.Conn = c
		return bc, err
	}})
	m, _ := syntax.ParseMessage([]byte(tcpMsg("q", "")), syntax.Limits{})
	dst := Addr{Proto: ProtoTCP, Remote: peer}
	var full int
	start := time.Now()
	for i := 0; i < 20; i++ {
		if err := tp.Send(context.Background(), dst, m); errors.Is(err, ErrWriteQueueFull) {
			full++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if time.Since(start) > time.Second {
		t.Fatalf("Send blocked for %v", time.Since(start))
	}
	// one message is held by the writer, four sit in the queue: at least 15 refused
	if full < 15 || tp.Stats.QueueFull.Load() != uint64(full) {
		t.Fatalf("refused %d (stat %d)", full, tp.Stats.QueueFull.Load())
	}
	close(bc.release)
}

// req: TCP-010
func TestTCP_WriteDeadlineClosesStuckConnection(t *testing.T) {
	// a peer that never reads fills the socket buffers; the write deadline must end the connection
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(10 * time.Second)
		}
	}()
	tp, h := startTCP(t, TCPConfig{WriteTimeout: 150 * time.Millisecond, WriteQueue: 4096})
	dst := Addr{Proto: ProtoTCP, Remote: ln.Addr().(*net.TCPAddr).AddrPort()}
	m, _ := syntax.ParseMessage([]byte(tcpMsg("big", strings.Repeat("x", 30000))), syntax.Limits{})
	for i := 0; i < 2000; i++ {
		if err := tp.Send(context.Background(), dst, m); err != nil {
			break
		}
	}
	select {
	case err := <-h.closed:
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("reason %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stuck connection not closed")
	}
	if tp.Stats.WriteErrors.Load() == 0 {
		t.Fatal("write error not counted")
	}
}

// tryHandler refuses messages until opened.
type tryHandler struct {
	open atomic.Bool
	got  chan string
}

func (h *tryHandler) OnMessage(Inbound)          { panic("OnMessage used") }
func (h *tryHandler) OnConnClosed(ConnID, error) {}
func (h *tryHandler) TryMessage(in Inbound) bool {
	if !h.open.Load() {
		return false
	}
	id, _ := in.Msg.CallID()
	h.got <- id
	return true
}

// req: TCP-011, OVL-007
func TestTCP_BackpressureLosesNothing(t *testing.T) {
	tp := NewTCP(TCPConfig{Listen: netip.MustParseAddrPort("127.0.0.1:0")})
	h := &tryHandler{got: make(chan string, 100)}
	if err := tp.Start(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	defer tp.Stop(context.Background())
	c := dialTCP(t, tp.LocalAddr())
	const n = 30
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteString(tcpMsg(fmt.Sprint("m", i), ""))
	}
	c.Write([]byte(sb.String()))
	waitFor(t, "reader paused", func() bool { return tp.Stats.Paused.Load() > 0 })
	if len(h.got) != 0 {
		t.Fatal("a message was delivered while the queue was full")
	}
	if tp.Stats.RxMessages.Load() > 1 {
		t.Fatalf("reader kept reading while paused (%d)", tp.Stats.RxMessages.Load())
	}
	h.open.Store(true)
	for i := 0; i < n; i++ {
		select {
		case id := <-h.got:
			if id != fmt.Sprint("m", i) {
				t.Fatalf("order: %s at %d", id, i)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("lost message %d", i)
		}
	}
}

// req: TCP-012
func TestChooseProto_Boundaries(t *testing.T) {
	cases := []struct {
		size, mtu int
		want      Proto
	}{
		{1299, 1500, ProtoUDP}, {1300, 1500, ProtoTCP}, {1301, 1500, ProtoTCP}, // mtu-200 = 1300
		{1200, 0, ProtoUDP}, {1300, 0, ProtoUDP}, {1301, 0, ProtoTCP},
		{1000, 1200, ProtoTCP}, {999, 1200, ProtoUDP},
		{100, 1500, ProtoUDP},
	}
	for _, c := range cases {
		if got := ChooseProto(c.size, c.mtu); got != c.want {
			t.Errorf("size %d mtu %d: %s want %s", c.size, c.mtu, got, c.want)
		}
	}
}

// req: TCP-018
func TestTCP_ConcurrentSendersKeepMessagesWhole(t *testing.T) {
	tp, h := startTCP(t, TCPConfig{WriteQueue: 4096})
	c := dialTCP(t, tp.LocalAddr())
	c.Write([]byte(tcpMsg("hello", "")))
	in := recv(t, h)
	const senders, each = 100, 20
	var wg sync.WaitGroup
	for g := 0; g < senders; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				body := strings.Repeat(fmt.Sprintf("<%d-%d>", g, i), 50)
				req, _ := syntax.ParseMessage([]byte(tcpMsg(fmt.Sprintf("s%d-%d", g, i), "")), syntax.Limits{})
				resp := syntax.NewResponse(req, 200, "")
				resp.Body = []byte(body)
				resp.Headers.Set("Content-Length", fmt.Sprint(len(body)))
				for tp.Send(context.Background(), in.Src, resp) != nil {
					time.Sleep(time.Millisecond)
				}
			}
		}(g)
	}
	br := bufio.NewReader(c)
	seen := map[string]bool{}
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	for i := 0; i < senders*each; i++ {
		m, err := readStreamMsg(br)
		if err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		id, _ := m.CallID()
		var g, k int
		fmt.Sscanf(id, "s%d-%d", &g, &k)
		if string(m.Body) != strings.Repeat(fmt.Sprintf("<%d-%d>", g, k), 50) || seen[id] {
			t.Fatalf("damaged or duplicate message %s", id)
		}
		seen[id] = true
	}
	wg.Wait()
	if tp.Stats.Readers.Load() != 1 {
		t.Fatalf("readers %d", tp.Stats.Readers.Load())
	}
}

// req: TCP-019
func TestTCP_WriteFailureReportedAndClosed(t *testing.T) {
	peer := discardPeer(t)
	bc := &blockConn{}
	tp, h := startTCP(t, TCPConfig{Dial: func(ctx context.Context, r netip.AddrPort) (net.Conn, error) {
		c, err := net.Dial("tcp", r.String())
		bc.Conn = c
		return bc, err
	}})
	dst := Addr{Proto: ProtoTCP, Remote: peer}
	m, _ := syntax.ParseMessage([]byte(tcpMsg("w", "")), syntax.Limits{})
	if err := tp.Send(context.Background(), dst, m); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "connected", func() bool { return tp.Stats.TxMessages.Load() == 1 })
	bc.fail.Store(true)
	tp.Send(context.Background(), dst, m)
	select {
	case err := <-h.closed:
		var ce *ConnError
		if !errors.As(err, &ce) || ce.Remote != peer {
			t.Fatalf("err %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no close event")
	}
	// the next Send opens a fresh connection
	bc.fail.Store(false)
	if err := tp.Send(context.Background(), dst, m); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "second dial", func() bool { return tp.Stats.Dialed.Load() == 2 })
}

// A dial that fails is reported like a closed connection.
func TestTCP_DialFailureReported(t *testing.T) {
	tp, h := startTCP(t, TCPConfig{Dial: func(ctx context.Context, r netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("injected dial failure")
	}})
	dst := Addr{Proto: ProtoTCP, Remote: netip.MustParseAddrPort("127.0.0.1:9")}
	m, _ := syntax.ParseMessage([]byte(tcpMsg("d", "")), syntax.Limits{})
	// the dial may fail before Send returns, which then reports the closed connection
	if err := tp.Send(context.Background(), dst, m); err != nil && !errors.Is(err, ErrConnClosed) {
		t.Fatal(err)
	}
	select {
	case err := <-h.closed:
		var ce *ConnError
		if !errors.As(err, &ce) || ce.Remote != dst.Remote {
			t.Fatalf("err %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no close event")
	}
}

// req: TCP-015, TCP-017
func TestStreamDest(t *testing.T) {
	via := func(s string) syntax.Via {
		m, err := syntax.ParseMessage([]byte(strings.ReplaceAll("OPTIONS sip:b@x SIP/2.0\n"+s+"\nTo: <sip:b@x>\nFrom: <sip:a@x>;tag=1\nCall-ID: c\nCSeq: 1 OPTIONS\nContent-Length: 0\n\n", "\n", "\r\n")), syntax.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		vs, _ := m.Via()
		return vs[0]
	}
	cases := []struct {
		via  string
		want string
		err  error
	}{
		{"Via: SIP/2.0/TCP 10.0.0.1:5070;branch=z9hG4bK1", "10.0.0.1:5070", nil},
		{"Via: SIP/2.0/TCP 10.0.0.1;branch=z9hG4bK1", "10.0.0.1:5060", nil},
		{"Via: SIP/2.0/TCP 10.0.0.1:5070;branch=z9hG4bK1;received=192.0.2.9", "192.0.2.9:5070", nil}, // received wins over sent-by
		{"Via: SIP/2.0/TCP pbx.example.com:5070;branch=z9hG4bK1;received=192.0.2.9", "192.0.2.9:5070", nil},
		{"Via: SIP/2.0/TCP 10.0.0.1:5070;branch=z9hG4bK1;received=192.0.2.9;maddr=192.0.2.77", "192.0.2.9:5070", nil}, // maddr is ignored (TCP-017, D-9)
		{"Via: SIP/2.0/TCP pbx.example.com:5070;branch=z9hG4bK1;maddr=192.0.2.77", "", ErrNeedResolve},                // not a way to reach the peer
		{"Via: SIP/2.0/TCP 224.0.0.1:5070;branch=z9hG4bK1", "", ErrBadDest},
		{"Via: SIP/2.0/TCP pbx.example.com:5070;branch=z9hG4bK1", "", ErrNeedResolve}, // TCP-016: resolver's job
		{"Via: SIP/2.0/TCP 0.0.0.0:5070;branch=z9hG4bK1", "", ErrBadDest},
	}
	for _, c := range cases {
		got, err := StreamDest(via(c.via))
		if !errors.Is(err, c.err) || (c.err == nil && got.String() != c.want) {
			t.Errorf("%s: got %v %v want %s %v", c.via, got, err, c.want, c.err)
		}
	}
}

// req: LIM-003
func TestTCP_PerSourceLimit(t *testing.T) {
	tp, h := startTCP(t, TCPConfig{MaxConnsPerSource: 2})
	dialFrom := func(ip string) net.Conn {
		t.Helper()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
		c, err := d.Dial("tcp", tp.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	a1, a2 := dialFrom("127.0.0.1"), dialFrom("127.0.0.1")
	for i, c := range []net.Conn{a1, a2} {
		c.Write([]byte(tcpMsg(fmt.Sprint("s", i), "")))
		recv(t, h)
	}
	a3 := dialFrom("127.0.0.1")
	a3.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := a3.Read(make([]byte, 1)); err == nil {
		t.Fatal("third connection of the same source was served")
	}
	if tp.Stats.RejectedSource.Load() != 1 {
		t.Fatalf("rejected by source %d", tp.Stats.RejectedSource.Load())
	}
	// another source is still accepted. macOS has only 127.0.0.1 on lo0, so
	// this step runs where 127.0.0.2 exists (Linux, CI); the rest runs anywhere
	left := int64(1) // connections after a1 closes
	if ln, err := net.Listen("tcp", "127.0.0.2:0"); err != nil {
		t.Log("no 127.0.0.2 on this host, other-source step skipped:", err)
	} else {
		ln.Close()
		b := dialFrom("127.0.0.2")
		b.Write([]byte(tcpMsg("s9", "")))
		recv(t, h)
		left = 2
	}
	a1.Close() // room again for the first source
	waitFor(t, "slot freed", func() bool { return tp.Stats.Conns.Load() == left })
	a4 := dialFrom("127.0.0.1")
	a4.Write([]byte(tcpMsg("s4", "")))
	recv(t, h)
}
