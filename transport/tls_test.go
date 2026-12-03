package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"sipstack/internal/certs"
	"sipstack/internal/certs/certtest"
	"sipstack/syntax"
)

type tlsRig struct {
	ca  *certtest.CA
	srv *certtest.Pair // sip:example.com, 127.0.0.1
	cli *certtest.Pair // sip:client.example
}

func newTLSRig(t *testing.T) *tlsRig {
	ca := certtest.NewCA(t, "test ca")
	return &tlsRig{ca: ca,
		srv: ca.Issue(t, certtest.Leaf{URIs: []string{"sip:example.com"}, IPs: []string{"127.0.0.1"}}, ""),
		cli: ca.Issue(t, certtest.Leaf{URIs: []string{"sip:client.example"}}, "")}
}

func (r *tlsRig) store(t *testing.T, p *certtest.Pair) *certs.Store {
	s, err := certs.Load(p.CertFile, p.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (r *tlsRig) start(t *testing.T, p *certtest.Pair, mod func(*TCPConfig)) (*TCP, *tcpHandler) {
	cfg := TCPConfig{TLS: &TLSConfig{Cert: r.store(t, p), Roots: r.ca.Pool}}
	if mod != nil {
		mod(&cfg)
	}
	return startTCP(t, cfg)
}

// dial is a plain crypto/tls client to the transport.
func (r *tlsRig) dial(t *testing.T, to netip.AddrPort, mine *certtest.Pair) *tls.Conn {
	t.Helper()
	cfg := certs.ClientConfig(certs.Base(), nil, r.ca.Pool, "example.com", false)
	if mine != nil {
		pair := mine.TLS
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", to.String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// Messages over TLS are framed like TCP; the source is TLS; the response
// goes back on the connection the request came on.
// req: TLS-001, TLS-004
func TestTLS_FramingAndResponsePath(t *testing.T) {
	r := newTLSRig(t)
	tp, h := r.start(t, r.srv, nil)
	if tp.Proto() != ProtoTLS {
		t.Fatal("proto")
	}
	c := r.dial(t, tp.LocalAddr(), nil)
	all := tcpMsg("a", "") + tcpMsg("b", "hello")
	for i := 0; i < len(all); i += 7 { // in pieces
		end := i + 7
		if end > len(all) {
			end = len(all)
		}
		_, _ = c.Write([]byte(all[i:end]))
	}
	a, b := recv(t, h), recv(t, h)
	if a.Src.Proto != ProtoTLS || string(b.Msg.Body) != "hello" || a.Src.Conn == 0 {
		t.Fatalf("src %+v body %q", a.Src, b.Msg.Body)
	}
	if err := tp.Send(context.Background(), a.Src, syntax.NewResponse(a.Msg, 200, "")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := readStreamMsg(bufio.NewReader(c))
	if err != nil || got.StatusCode != 200 {
		t.Fatal(got, err)
	}
	// the connection gone: a Send to it fails, and the stack falls back to the Via (TCP-016)
	_ = c.Close()
	waitFor(t, "closed", func() bool { return tp.Stats.Conns.Load() == 0 })
	if err := tp.Send(context.Background(), a.Src, syntax.NewResponse(a.Msg, 200, "")); !errors.Is(err, ErrConnClosed) {
		t.Fatalf("send to a closed connection: %v", err)
	}
}

// Our outbound TLS connection checks the server for the SIP domain asked,
// is reused for the same address and domain, and a new one is opened for
// another domain at the same address.
// req: TLS-002, TLS-003
func TestTLS_OutboundReuse(t *testing.T) {
	r := newTLSRig(t)
	srv, h := r.start(t, r.srv, nil)
	cli, _ := r.start(t, r.cli, func(c *TCPConfig) { c.Listen = netip.AddrPort{} })
	dst := Addr{Proto: ProtoTLS, Remote: srv.LocalAddr(), Name: "example.com"}
	for i := 0; i < 3; i++ {
		m, _ := syntax.ParseMessage([]byte(tcpMsg(fmt.Sprint("o", i), "")), syntax.Limits{})
		if err := cli.Send(context.Background(), dst, m); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		if id, _ := recv(t, h).Msg.CallID(); id != fmt.Sprint("o", i) {
			t.Fatalf("order %s", id)
		}
	}
	if cli.Stats.Dialed.Load() != 1 || srv.Stats.Accepted.Load() != 1 {
		t.Fatalf("dialed %d accepted %d", cli.Stats.Dialed.Load(), srv.Stats.Accepted.Load())
	}
	// same address by IP: the certificate has the IP too, so it passes, on its own connection
	m, _ := syntax.ParseMessage([]byte(tcpMsg("ip", "")), syntax.Limits{})
	if err := cli.Send(context.Background(), Addr{Proto: ProtoTLS, Remote: srv.LocalAddr()}, m); err != nil {
		t.Fatal(err)
	}
	recv(t, h)
	if cli.Stats.Dialed.Load() != 2 || cli.Stats.TLS13.Load()+cli.Stats.TLS12.Load() != 2 {
		t.Fatalf("dialed %d", cli.Stats.Dialed.Load())
	}
}

// A server whose certificate does not name the domain: the connection is
// closed, the stack is told (it then tries the next target), and the
// reason is counted.
// req: TLS-015, TLS-024
func TestTLS_VerifyFailureReported(t *testing.T) {
	r := newTLSRig(t)
	srv, h := r.start(t, r.srv, nil)
	cli, ch := r.start(t, r.cli, func(c *TCPConfig) { c.Listen = netip.AddrPort{} })
	m, _ := syntax.ParseMessage([]byte(tcpMsg("x", "")), syntax.Limits{})
	if err := cli.Send(context.Background(), Addr{Proto: ProtoTLS, Remote: srv.LocalAddr(), Name: "other.example"}, m); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ch.closed:
		var ce *ConnError
		if !errors.As(err, &ce) || ce.Remote != srv.LocalAddr() {
			t.Fatalf("closed with %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no OnConnClosed")
	}
	select {
	case <-h.ch:
		t.Fatal("message delivered to a server that did not prove the name")
	case <-time.After(50 * time.Millisecond):
	}
	if cli.Stats.HSName.Load() != 1 || cli.Stats.DialFailed.Load() != 1 {
		t.Fatalf("name failures %d", cli.Stats.HSName.Load())
	}
	var lines []string
	cli.Collect(func(name, _, _ string, v float64, l ...string) {
		lines = append(lines, fmt.Sprintf("%s %v %v", name, l, v))
	})
	all := strings.Join(lines, "\n")
	for _, want := range []string{"sip_tls_handshake_failed_total [reason name] 1", "sip_tls_connections", "sip_tls_handshakes_total [version 1.3]"} {
		if !strings.Contains(all, want) {
			t.Fatalf("metrics lack %q:\n%s", want, all)
		}
	}
}

// Mutual TLS: with require, a client without a certificate is refused and
// one with a valid certificate gets through, its domain on the source.
// req: TLS-016
func TestTLS_ClientAuth(t *testing.T) {
	r := newTLSRig(t)
	tp, h := r.start(t, r.srv, func(c *TCPConfig) { c.TLS.ClientAuth = ClientAuthRequire })
	cfg := certs.ClientConfig(certs.Base(), nil, r.ca.Pool, "example.com", false)
	c, err := tls.Dial("tcp", tp.LocalAddr().String(), cfg)
	if err == nil {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte(tcpMsg("nocert", "")))
		_, err = c.Read(make([]byte, 1)) // TLS 1.3: the refusal arrives after the client's flight
		c.Close()
	}
	if err == nil {
		t.Fatal("client without certificate accepted")
	}
	waitFor(t, "counted", func() bool { return tp.Stats.HSNoCert.Load()+tp.Stats.HSOther.Load() == 1 })
	ok := r.dial(t, tp.LocalAddr(), r.cli)
	_, _ = ok.Write([]byte(tcpMsg("cert", "")))
	if in := recv(t, h); in.Src.Name != "client.example" {
		t.Fatalf("client domain %q", in.Src.Name)
	}
	// a certificate from another CA is refused as well
	other := certtest.NewCA(t, "other").Issue(t, certtest.Leaf{URIs: []string{"sip:evil.example"}}, "")
	pair := other.TLS
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
	if c, err := tls.Dial("tcp", tp.LocalAddr().String(), cfg); err == nil {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte(tcpMsg("evil", "")))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("foreign client certificate accepted")
		}
		c.Close()
	}
	waitFor(t, "chain counted", func() bool { return tp.Stats.HSChain.Load() == 1 })
}

// A client that connects and says nothing is closed after the handshake
// timeout; beyond MaxHandshakes in progress, new connections are closed at
// once.
// req: TLS-007
func TestTLS_HandshakeLimits(t *testing.T) {
	r := newTLSRig(t)
	tp, _ := r.start(t, r.srv, func(c *TCPConfig) { c.TLS.HandshakeTimeout = 200 * time.Millisecond; c.TLS.MaxHandshakes = 1 })
	silent := dialTCP(t, tp.LocalAddr())
	waitFor(t, "handshaking", func() bool { return tp.Stats.Handshaking.Load() == 1 })
	second := dialTCP(t, tp.LocalAddr())
	_ = second.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := second.Read(make([]byte, 1)); err == nil {
		t.Fatal("second connection served")
	}
	if tp.Stats.HandshakeRefused.Load() != 1 {
		t.Fatalf("refused %d", tp.Stats.HandshakeRefused.Load())
	}
	_ = silent.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	if _, err := silent.Read(make([]byte, 1)); err == nil || time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("silent connection: %v after %v", err, time.Since(start))
	}
	waitFor(t, "timeout counted", func() bool { return tp.Stats.HSTimeout.Load() == 1 })
}

// The TCP rules hold on TLS: idle connections are closed, and one source
// cannot hold more than its share.
// req: TLS-005
func TestTLS_IdleAndPerSource(t *testing.T) {
	r := newTLSRig(t)
	tp, _ := r.start(t, r.srv, func(c *TCPConfig) { c.IdleTimeout = 150 * time.Millisecond; c.MaxConnsPerSource = 1 })
	c := r.dial(t, tp.LocalAddr(), nil)
	_, _ = c.Write([]byte(tcpMsg("x", "")))
	second := dialTCP(t, tp.LocalAddr())
	_ = second.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := second.Read(make([]byte, 1)); err == nil {
		t.Fatal("second connection from the source served")
	}
	waitFor(t, "idle close", func() bool { return tp.Stats.IdleClosed.Load() == 1 })
	if tp.Stats.RejectedSource.Load() != 1 {
		t.Fatalf("per-source %d", tp.Stats.RejectedSource.Load())
	}
}

// A Mux sends TLS destinations on the TLS transport.
// req: TLS-006
func TestTLS_Mux(t *testing.T) {
	r := newTLSRig(t)
	srv, h := r.start(t, r.srv, nil)
	cli := NewTCP(TCPConfig{TLS: &TLSConfig{Roots: r.ca.Pool}})
	plain := NewTCP(TCPConfig{})
	mx := NewMux()
	if err := mx.Add(plain, ProtoTCP); err != nil {
		t.Fatal(err)
	}
	if err := mx.Add(cli, ProtoTLS); err != nil {
		t.Fatal(err)
	}
	if err := mx.Start(context.Background(), newTCPHandler()); err != nil {
		t.Fatal(err)
	}
	defer mx.Stop(context.Background())
	m, _ := syntax.ParseMessage([]byte(tcpMsg("mux", "")), syntax.Limits{})
	if err := mx.Send(context.Background(), Addr{Proto: ProtoTLS, Remote: srv.LocalAddr(), Name: "example.com"}, m); err != nil {
		t.Fatal(err)
	}
	if in := recv(t, h); in.Src.Proto != ProtoTLS || plain.Stats.Dialed.Load() != 0 {
		t.Fatal("not on TLS")
	}
}
