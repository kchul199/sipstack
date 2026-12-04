package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"time"

	"sipstack/internal/certs"
)

// SIP over TLS (RFC 3261 §26.3.1, RFC 5922, F1): the TCP transport with
// connections wrapped in crypto/tls. Framing, limits, idle handling and the
// per-source connection limit are the TCP ones (TLS-001, TLS-005).

// ClientAuth is what a TLS server asks of its clients (TLS-016).
type ClientAuth int

const (
	ClientAuthNone    ClientAuth = iota // no client certificate asked
	ClientAuthRequest                   // asked; checked when one is sent
	ClientAuthRequire                   // must be sent and valid
)

// ErrHandshakeTimeout closes a connection whose handshake took too long.
var ErrHandshakeTimeout = errors.New("transport: TLS handshake timed out")

// TLSConfig configures the TLS side of a TCP transport.
type TLSConfig struct {
	Cert *certs.Store // our certificate: served, and offered for mutual TLS
	// Roots are the CAs that sign the peers' certificates (servers we
	// connect to and clients that present one). Nil: the system's roots.
	Roots *x509.CertPool
	// ClientAuth: whether inbound clients must present a certificate.
	ClientAuth ClientAuth
	// Wildcard lets *.example.com speak for sip.example.com (RFC 5922 §7.2
	// says no; TLS-014).
	Wildcard bool
	// HandshakeTimeout bounds one handshake (default 5 s); MaxHandshakes
	// bounds inbound handshakes in progress (default 256): more are closed
	// at once (TLS-007).
	HandshakeTimeout time.Duration
	MaxHandshakes    int
}

func (c *TLSConfig) defaults() {
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = 5 * time.Second
	}
	if c.MaxHandshakes <= 0 {
		c.MaxHandshakes = 256
	}
}

// server is the config of inbound connections.
func (c *TLSConfig) server() *tls.Config {
	sc := certs.Base()
	if c.Cert != nil {
		sc.GetCertificate = c.Cert.GetCertificate
	}
	switch c.ClientAuth {
	case ClientAuthRequire:
		sc.ClientAuth = tls.RequireAnyClientCert
	case ClientAuthRequest:
		sc.ClientAuth = tls.RequestClientCert
	}
	if c.ClientAuth != ClientAuthNone {
		sc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 && c.ClientAuth == ClientAuthRequest {
				return nil
			}
			_, err := certs.Verify(cs, c.Roots, x509.ExtKeyUsageClientAuth)
			return err
		}
	}
	return sc
}

// keyFor is the outbound connection a Send to dst uses: for TLS the name
// is part of it, defaulting to the address (TLS-003).
func (t *TCP) keyFor(dst Addr) outKey {
	if t.cfg.TLS == nil {
		return outKey{remote: dst.Remote}
	}
	name := dst.Name
	if name == "" {
		name = dst.Remote.Addr().Unmap().String()
	}
	return outKey{remote: dst.Remote, name: name}
}

// clientHandshake runs the client side on a dialed connection, checking the
// server's certificate for name (TLS-002, TLS-011~015).
func (t *TCP) clientHandshake(nc net.Conn, name string) (net.Conn, error) {
	cfg := t.cfg.TLS
	tc := tls.Client(nc, certs.ClientConfig(certs.Base(), cfg.Cert, cfg.Roots, name, cfg.Wildcard))
	ctx, cancel := context.WithTimeout(context.Background(), cfg.HandshakeTimeout)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = nc.Close()
		t.countFailure(ctx, err)
		return nil, err
	}
	t.countDone(tc)
	return tc, nil
}

// serverHandshake runs the server side of an accepted connection and keeps
// the domain the client's certificate was verified for (TLS-016).
func (t *TCP) serverHandshake(c *tconn, tc *tls.Conn) error {
	t.Stats.Handshaking.Add(1)
	defer t.Stats.Handshaking.Add(-1)
	ctx, cancel := context.WithTimeout(context.Background(), t.cfg.TLS.HandshakeTimeout)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		t.countFailure(ctx, err)
		return err
	}
	t.countDone(tc)
	if pc := tc.ConnectionState().PeerCertificates; len(pc) > 0 {
		if ds := certs.Domains(pc[0]); len(ds) > 0 {
			c.mu.Lock()
			c.name = ds[0]
			c.mu.Unlock()
		}
	}
	return nil
}

func (t *TCP) countDone(tc *tls.Conn) {
	t.Stats.Handshakes.Add(1)
	if tc.ConnectionState().Version == tls.VersionTLS13 {
		t.Stats.TLS13.Add(1)
	} else {
		t.Stats.TLS12.Add(1)
	}
}

func (t *TCP) countFailure(ctx context.Context, err error) {
	if ctx.Err() != nil {
		t.Stats.HSTimeout.Add(1)
		return
	}
	switch certs.Reason(err) {
	case "chain":
		t.Stats.HSChain.Add(1)
	case "name":
		t.Stats.HSName.Add(1)
	case "none":
		t.Stats.HSNoCert.Add(1)
	default:
		t.Stats.HSOther.Add(1)
	}
	t.log.Debug("tls handshake failed", "err", clip(err.Error(), 200))
}

func (t *TCP) collectTLS(emit func(name, kind, help string, value float64, labels ...string)) {
	s := &t.Stats
	emit("sip_tls_handshakes_total", "counter", "TLS handshakes completed.", float64(s.TLS12.Load()), "version", "1.2")
	emit("sip_tls_handshakes_total", "counter", "TLS handshakes completed.", float64(s.TLS13.Load()), "version", "1.3")
	for _, x := range []struct {
		r string
		v uint64
	}{{"chain", s.HSChain.Load()}, {"name", s.HSName.Load()}, {"no_cert", s.HSNoCert.Load()}, {"timeout", s.HSTimeout.Load()},
		{"other", s.HSOther.Load()}, {"too_many", s.HandshakeRefused.Load()}} {
		emit("sip_tls_handshake_failed_total", "counter", "TLS handshakes that failed, by reason.", float64(x.v), "reason", x.r)
	}
	emit("sip_tls_handshaking", "gauge", "Inbound TLS handshakes in progress.", float64(s.Handshaking.Load()))
}
