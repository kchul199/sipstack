package transport

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"sipstack/internal/wsframe"
	"sipstack/syntax"
)

const wsKey = "dGhlIHNhbXBsZSBub25jZQ==" // RFC 6455 §1.3

// wsUpgrade sends an upgrade request with extra headers and returns the
// status line and headers of the answer, and a reader for what follows.
func wsUpgrade(t *testing.T, c net.Conn, extra string) (*http.Response, *bufio.Reader) {
	t.Helper()
	req := "GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" + extra + "\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return resp, br
}

const wsGood = "Sec-WebSocket-Key: " + wsKey + "\r\nSec-WebSocket-Protocol: sip\r\n"

func startWS(t *testing.T, mod func(*WSConfig)) (*TCP, *tcpHandler) {
	ws := &WSConfig{Origins: []string{"https://app.example.com"}}
	if mod != nil {
		mod(ws)
	}
	return startTCP(t, TCPConfig{WS: ws})
}

func wsDial(t *testing.T, tp *TCP) (net.Conn, *bufio.Reader) {
	t.Helper()
	c := dialTCP(t, tp.LocalAddr())
	resp, br := wsUpgrade(t, c, wsGood+"Origin: https://app.example.com\r\n")
	if resp.StatusCode != 101 {
		t.Fatalf("upgrade %d", resp.StatusCode)
	}
	return c, br
}

func clientFrame(op int, p []byte, fin bool) []byte {
	b := wsframe.AppendFrame(nil, op, p, [4]byte{1, 2, 3, 4})
	if !fin {
		b[0] &^= 0x80
	}
	return b
}

func readServer(t *testing.T, br *bufio.Reader) (wsframe.Header, []byte) {
	t.Helper()
	h, p, err := wsframe.ReadFrame(br, 1<<20, false) // server frames are not masked (WSK-005)
	if err != nil {
		t.Fatal(err)
	}
	return h, p
}

func wsSIP(callID, via string) string {
	return strings.ReplaceAll(fmt.Sprintf("OPTIONS sip:bob@example.com SIP/2.0\nVia: SIP/2.0/WS %s;branch=z9hG4bKws1\nMax-Forwards: 70\nTo: <sip:bob@example.com>\nFrom: <sip:alice@example.com>;tag=1\nCall-ID: %s\nCSeq: 1 OPTIONS\nContent-Length: 0\n\n", via, callID), "\n", "\r\n")
}

// The upgrade: the Accept value of RFC 6455's example, the sip
// sub-protocol back; a bad key, no sip sub-protocol, an origin not on the
// list are refused.
// req: WSK-001, WSK-002, WSK-003
func TestWSUpgrade(t *testing.T) {
	tp, _ := startWS(t, nil)
	c := dialTCP(t, tp.LocalAddr())
	resp, _ := wsUpgrade(t, c, wsGood)
	if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" || resp.Header.Get("Sec-WebSocket-Protocol") != "sip" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	for _, c := range []struct {
		extra string
		code  int
	}{
		{"Sec-WebSocket-Key: c2hvcnQ=\r\nSec-WebSocket-Protocol: sip\r\n", 400},
		{"Sec-WebSocket-Key: " + wsKey + "\r\nSec-WebSocket-Protocol: chat\r\n", 400},
		{wsGood + "Origin: https://evil.example\r\n", 403},
		{wsGood + "Origin: https://app.example.com\r\n", 101},
	} {
		conn := dialTCP(t, tp.LocalAddr())
		if r, _ := wsUpgrade(t, conn, c.extra); r.StatusCode != c.code {
			t.Errorf("%q: %d, want %d", c.extra, r.StatusCode, c.code)
		}
	}
	// no origin list: only clients without an Origin
	tp2, _ := startWS(t, func(w *WSConfig) { w.Origins = nil })
	if r, _ := wsUpgrade(t, dialTCP(t, tp2.LocalAddr()), wsGood+"Origin: https://app.example.com\r\n"); r.StatusCode != 403 {
		t.Fatalf("origin with an empty list: %d", r.StatusCode)
	}
	waitFor(t, "counters", func() bool {
		tp.wsMu.Lock()
		defer tp.wsMu.Unlock()
		return tp.wsStats.OriginRefused == 1 && tp.wsStats.Upgrades == 2
	})
}

// One SIP message per WebSocket message, text or binary, whole or in
// fragments; the request gets received= on its Via and comes from a WS
// address; the answer goes back on the connection as one unmasked text
// frame; two messages in one, or half of one, close the connection.
// req: WSK-004, WSK-005, WSK-006, WSK-007
func TestWSMessages(t *testing.T) {
	tp, h := startWS(t, nil)
	c, br := wsDial(t, tp)
	m := wsSIP("ws-1@x", "df7jal23ls0d.invalid")
	_, _ = c.Write(clientFrame(wsframe.OpText, []byte(m), true))
	in := recv(t, h)
	v, _ := in.Msg.Via()
	if in.Src.Proto != ProtoWS || in.Src.Conn == 0 || v[0].Transport != "WS" || !strings.Contains(v[0].String(), "received=127.0.0.1") {
		t.Fatalf("src %+v via %v", in.Src, v[0])
	}
	resp := syntax.NewResponse(in.Msg, 200, "")
	if err := tp.Send(context.Background(), in.Src, resp); err != nil {
		t.Fatal(err)
	}
	// a request to the client by its address alone finds its connection
	if err := tp.Send(context.Background(), Addr{Proto: ProtoWS, Remote: in.Src.Remote}, in.Msg); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SIP/2.0 200", "OPTIONS sip:"} {
		hd, p := readServer(t, br)
		if hd.Op != wsframe.OpText || !hd.Fin || !strings.HasPrefix(string(p), want) {
			t.Fatalf("frame %+v %q", hd, p)
		}
	}
	// fragments, binary
	b := []byte(wsSIP("ws-2@x", "x.invalid"))
	_, _ = c.Write(clientFrame(wsframe.OpBinary, b[:10], false))
	_, _ = c.Write(clientFrame(wsframe.OpPing, []byte("p"), true)) // a control frame between fragments
	_, _ = c.Write(clientFrame(wsframe.OpCont, b[10:], true))
	if in := recv(t, h); hdrv(in.Msg, "Call-ID") != "ws-2@x" {
		t.Fatal("fragmented message")
	}
	if hd, p := readServer(t, br); hd.Op != wsframe.OpPong || string(p) != "p" { // WSK-009
		t.Fatalf("pong %+v %q", hd, p)
	}
	// two SIP messages in one WebSocket message: close 1002
	_, _ = c.Write(clientFrame(wsframe.OpText, []byte(wsSIP("a@x", "x.invalid")+wsSIP("b@x", "x.invalid")), true))
	if hd, p := readServer(t, br); hd.Op != wsframe.OpClose || binary.BigEndian.Uint16(p) != wsframe.CloseProtocol {
		t.Fatalf("two in one: %+v %q", hd, p)
	}
	// no connection to the client: requests to it fail (we do not dial)
	waitFor(t, "closed", func() bool { return tp.Stats.Conns.Load() == 0 })
	if err := tp.Send(context.Background(), Addr{Proto: ProtoWS, Remote: in.Src.Remote}, in.Msg); !errors.Is(err, ErrWSNoConn) {
		t.Fatalf("after close: %v", err)
	}
	// half a message, and an unmasked client frame
	for _, bad := range [][]byte{
		clientFrame(wsframe.OpText, []byte("OPTIONS sip:x SIP/2.0\r\nVia: SIP/2.0/WS"), true),
		wsframe.AppendServerFrame(nil, wsframe.OpText, []byte(wsSIP("c@x", "x.invalid"))),
	} {
		c, br := wsDial(t, tp)
		_, _ = c.Write(bad)
		if hd, p := readServer(t, br); hd.Op != wsframe.OpClose || binary.BigEndian.Uint16(p) != wsframe.CloseProtocol {
			t.Fatalf("bad %q: %+v %q", bad[:8], hd, p)
		}
	}
}

func hdrv(m *syntax.Message, h string) string { v, _ := m.Headers.Get(h); return v }

// A closed connection ends what was going on it with a transport error;
// a message over the limit gets 1009; a client's close is answered;
// connections per source are bounded; an idle one is closed.
// req: WSK-008, WSK-009, WSK-010
func TestWSLimitsAndClose(t *testing.T) {
	tp, h := startWS(t, func(w *WSConfig) { w.MaxMessage = 1024 })
	c, br := wsDial(t, tp)
	_, _ = c.Write(clientFrame(wsframe.OpText, make([]byte, 2000), true))
	if hd, p := readServer(t, br); hd.Op != wsframe.OpClose || binary.BigEndian.Uint16(p) != wsframe.CloseTooBig {
		t.Fatalf("too big: %+v %q", hd, p)
	}
	select {
	case err := <-h.closed:
		var ce *ConnError
		if !errors.As(err, &ce) {
			t.Fatalf("close reason %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no OnConnClosed")
	}
	c, br = wsDial(t, tp)
	_, _ = c.Write(clientFrame(wsframe.OpClose, binary.BigEndian.AppendUint16(nil, 1000), true))
	if hd, p := readServer(t, br); hd.Op != wsframe.OpClose || binary.BigEndian.Uint16(p) != 1000 {
		t.Fatalf("close echo %+v %q", hd, p)
	}
	// per source
	tp2, _ := startTCP(t, TCPConfig{WS: &WSConfig{Origins: []string{"*"}}, MaxConnsPerSource: 1})
	c1, _ := wsDial(t, tp2)
	_ = c1
	c2 := dialTCP(t, tp2.LocalAddr())
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Fatal("second connection from one source served")
	}
	// idle
	tp3, _ := startTCP(t, TCPConfig{WS: &WSConfig{}, IdleTimeout: 100 * time.Millisecond})
	c3 := dialTCP(t, tp3.LocalAddr())
	resp, br3 := wsUpgrade(t, c3, wsGood)
	if resp.StatusCode != 101 {
		t.Fatal(resp.StatusCode)
	}
	if hd, p := readServer(t, br3); hd.Op != wsframe.OpClose || binary.BigEndian.Uint16(p) != wsframe.CloseGoingAway {
		t.Fatalf("idle: %+v %q", hd, p)
	}
	if tp3.Stats.IdleClosed.Load() == 0 {
		waitFor(t, "idle count", func() bool { return tp3.Stats.IdleClosed.Load() == 1 })
	}
}

// wss: the TLS transport's certificate, then the upgrade; the source is WSS.
// req: WSK-011
func TestWSS(t *testing.T) {
	r := newTLSRig(t)
	tp, h := r.start(t, r.srv, func(c *TCPConfig) { c.WS = &WSConfig{} })
	c := r.dial(t, tp.LocalAddr(), nil)
	resp, _ := wsUpgrade(t, c, wsGood)
	if resp.StatusCode != 101 {
		t.Fatal(resp.StatusCode)
	}
	_, _ = c.Write(clientFrame(wsframe.OpText, []byte(wsSIP("wss@x", "x.invalid")), true))
	if in := recv(t, h); in.Src.Proto != ProtoWSS || tp.Proto() != ProtoWSS {
		t.Fatalf("%+v", in.Src)
	}
	_ = netip.AddrPort{}
}

// A WebSocket listener's metrics name each series once: its answered pings
// and the keepalives the TCP layer sends are two series (service review V4).
// req: WSK-009
func TestWSMetricsUnique(t *testing.T) {
	tp, _ := startWS(t, nil)
	seen := map[string]bool{}
	tp.Collect(func(name, _, _ string, _ float64, labels ...string) {
		k := name + fmt.Sprint(labels)
		if seen[k] {
			t.Errorf("series %s twice", k)
		}
		seen[k] = true
	})
	if !seen["sip_ws_pings_answered_total[]"] {
		t.Fatalf("no answered-pings series: %v", seen)
	}
}
