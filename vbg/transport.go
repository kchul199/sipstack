package vbg

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"sipstack/vbg/grpc"
	"sipstack/vbg/ws"
)

// Transport carries the session's messages over one connection. Send is
// called from one goroutine, Recv from another.
type Transport interface {
	Send(m *Msg) error
	Recv() (*Msg, error)
	// Close ends the link: WebSocket close 1000, gRPC half-close (then
	// cancel). code is a WebSocket close code (1000, 1008, 1009).
	Close(code int)
}

// Method is the gRPC method of v0.
const Method = "/vbgw.v0.Bot/Session"

// GRPCHeaderWait is how long Dial waits for a gRPC server's response
// headers before it goes on without them.
var GRPCHeaderWait = 500 * time.Millisecond

// Subprotocol is the WebSocket sub-protocol of v0.
const Subprotocol = "vbgw.v0"

// Dial connects to a bot engine at u with the system's roots for TLS.
func Dial(ctx context.Context, u, token string, maxMessage int) (Transport, error) {
	return plainDialer.Dial(ctx, u, token, maxMessage)
}

var plainDialer = &Dialer{}

// Dialer connects to bot engines: ws:// and wss://, grpc:// (h2c) and
// grpcs:// (HTTP/2 over TLS) (BTL-001, BTL-002). TLS gives the roots and the
// client certificate for the TLS ones; nil uses the system's roots. Its
// Dial method is a Config.Dial.
type Dialer struct {
	TLS  *tls.Config
	once sync.Once
	tr   *http.Transport
}

func (d *Dialer) grpcTLS() *http.Transport {
	d.once.Do(func() { d.tr = grpc.NewTLSTransport(d.TLS) })
	return d.tr
}

// Dial connects to the bot engine at u.
func (d *Dialer) Dial(ctx context.Context, u, token string, maxMessage int) (Transport, error) {
	p, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	switch p.Scheme {
	case "ws", "wss":
		c, _, err := ws.Dial(ctx, ws.Config{URL: u, Protocol: Subprotocol, Token: token, MaxMessage: maxMessage, TLS: d.TLS})
		if err != nil {
			return nil, err
		}
		return &wsT{c: c}, nil
	case "grpc", "grpcs":
		gc := grpc.Config{Addr: p.Host, Method: Method, Token: token, MaxMessage: maxMessage}
		if p.Scheme == "grpcs" {
			gc.TLS, gc.Transport = true, d.grpcTLS()
			if p.Port() == "" {
				gc.Addr = net.JoinHostPort(p.Hostname(), "443")
			}
		}
		s, err := grpc.Open(context.Background(), gc)
		if err != nil {
			return nil, err
		}
		if err := s.Wait(GRPCHeaderWait); err != nil { // refused (token, method) before we answer the call (D-28)
			s.Close()
			return nil, err
		}
		return &grpcT{s: s}, nil
	}
	return nil, fmt.Errorf("vbg: bot engine URL must be ws://, wss://, grpc:// or grpcs://, not %q", strings.SplitN(u, ":", 2)[0])
}

// IsTLS reports whether err came from the TLS handshake (certificate not
// trusted or not for the host, no h2 by ALPN, alerts) (BTL-006).
func IsTLS(err error) bool {
	var cv *tls.CertificateVerificationError
	var he x509.HostnameError
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var al tls.AlertError
	var rh tls.RecordHeaderError
	if errors.As(err, &cv) || errors.As(err, &he) || errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &al) || errors.As(err, &rh) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "tls: ") || strings.Contains(s, "x509: ") || strings.Contains(s, "ALPN")
}

type wsT struct{ c *ws.Conn }

func (t *wsT) Send(m *Msg) error {
	if m.Type == TAudio {
		return t.c.WriteBinary(m.PCM)
	}
	b, err := EncodeJSON(m)
	if err != nil {
		return err
	}
	return t.c.WriteText(b)
}

func (t *wsT) Recv() (*Msg, error) {
	op, b, err := t.c.ReadMessage()
	if err != nil {
		return nil, err
	}
	if op == ws.OpBinary {
		return &Msg{Type: TAudio, PCM: b}, nil
	}
	return DecodeJSON(b)
}

func (t *wsT) Close(code int) { _ = t.c.CloseWith(code, "") }

type grpcT struct{ s *grpc.Stream }

func (t *grpcT) Send(m *Msg) error {
	b, err := EncodeGateway(m)
	if err != nil {
		return err
	}
	return t.s.Send(b)
}

func (t *grpcT) Recv() (*Msg, error) {
	b, err := t.s.Recv()
	if err != nil {
		return nil, err
	}
	return DecodeBot(b)
}

// Close half-closes (VBG-023) and cancels after a grace period, so the bot
// engine can finish with its status.
func (t *grpcT) Close(int) {
	_ = t.s.CloseSend()
	time.AfterFunc(2*time.Second, t.s.Close)
}

// IsAuth says whether err is the bot engine refusing our token (VBG-008).
func IsAuth(err error) bool {
	var st *grpc.Status
	if errors.As(err, &st) {
		return st.Code == grpc.Unauthenticated
	}
	return strings.Contains(err.Error(), "status 401")
}
