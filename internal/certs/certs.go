// Package certs holds the TLS certificates of a process: our own key pair,
// which can be swapped without a restart (D-42, TLS-021~023), the CAs we
// trust, and the RFC 5922 rules for whether a peer's certificate speaks for
// a SIP domain (TLS-011~014). It uses the standard library only and knows
// nothing of SIP messages, so the media process can use it too (D-24).
package certs

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Store is our certificate and key. Handshakes read it through
// GetCertificate or GetClientCertificate; Reload replaces it for the
// handshakes that follow, connections already open keep theirs (TLS-022).
type Store struct {
	certFile, keyFile string
	cur               atomic.Pointer[loaded]
	mu                sync.Mutex // serialises Reload
	Stats             struct{ Reloads, ReloadFailed atomic.Uint64 }
}

type loaded struct {
	pair *tls.Certificate
	leaf *x509.Certificate
}

// Load reads a PEM certificate chain and its key. A missing file, a key that
// does not match or a certificate that is not valid now is an error, so a
// process with a bad certificate does not start (TLS-021).
func Load(certFile, keyFile string) (*Store, error) {
	s := &Store{certFile: certFile, keyFile: keyFile}
	l, err := read(certFile, keyFile, time.Now())
	if err != nil {
		return nil, err
	}
	s.cur.Store(l)
	return s, nil
}

func read(certFile, keyFile string, now time.Time) (*loaded, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("certs: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("certs: %w", err)
	}
	switch {
	case now.After(leaf.NotAfter):
		return nil, fmt.Errorf("certs: %s expired on %s", certFile, leaf.NotAfter.Format(time.RFC3339))
	case now.Before(leaf.NotBefore):
		return nil, fmt.Errorf("certs: %s is not valid before %s", certFile, leaf.NotBefore.Format(time.RFC3339))
	}
	pair.Leaf = leaf
	return &loaded{pair: &pair, leaf: leaf}, nil
}

// Reload reads the files again. On any error the certificate in use stays
// and the error is returned (TLS-022).
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := read(s.certFile, s.keyFile, time.Now())
	if err != nil {
		s.Stats.ReloadFailed.Add(1)
		return err
	}
	s.cur.Store(l)
	s.Stats.Reloads.Add(1)
	return nil
}

// Certificate is the key pair in use.
func (s *Store) Certificate() *tls.Certificate { return s.cur.Load().pair }

// Leaf is the end-entity certificate in use.
func (s *Store) Leaf() *x509.Certificate { return s.cur.Load().leaf }

// GetCertificate is for tls.Config.GetCertificate (server side).
func (s *Store) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.Certificate(), nil
}

// GetClientCertificate is for tls.Config.GetClientCertificate (mutual TLS).
func (s *Store) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return s.Certificate(), nil
}

// Expiry is when our certificate stops being valid.
func (s *Store) Expiry() time.Time { return s.Leaf().NotAfter }

// Collect reports the time left on our certificate (TLS-023) under the
// given metric name, e.g. sip_tls_cert_expiry_seconds.
func (s *Store) Collect(name string) func(emit func(name, kind, help string, value float64, labels ...string)) {
	return func(emit func(name, kind, help string, value float64, labels ...string)) {
		emit(name, "gauge", "Seconds until our TLS certificate expires.", time.Until(s.Expiry()).Seconds())
		emit(name+"_reloads_total", "counter", "Certificate reloads.", float64(s.Stats.Reloads.Load()), "result", "ok")
		emit(name+"_reloads_total", "counter", "Certificate reloads.", float64(s.Stats.ReloadFailed.Load()), "result", "failed")
	}
}

// ExpiryWarning returns a message when our certificate expires within warn,
// and "" otherwise. Callers log it once a day (TLS-023).
func (s *Store) ExpiryWarning(now time.Time, warn time.Duration) string {
	left := s.Expiry().Sub(now)
	if left > warn {
		return ""
	}
	return fmt.Sprintf("TLS certificate %s expires in %d days (%s)", s.certFile, int(left.Hours()/24), s.Expiry().Format(time.RFC3339))
}

// Pool reads the PEM CA certificates we trust. An empty file name means the
// system's roots (TLS-011).
func Pool(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return x509.SystemCertPool()
	}
	b, err := os.ReadFile(caFile) //nolint:gosec // G304: the operator names the CA file
	if err != nil {
		return nil, fmt.Errorf("certs: %w", err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, errors.New("certs: no certificate in " + caFile)
	}
	return p, nil
}
