package certs

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// Reasons a peer certificate is refused; the transport counts them (TLS-015).
var (
	ErrNoCert = errors.New("certs: peer sent no certificate")
	ErrChain  = errors.New("certs: peer certificate chain not trusted")
	ErrName   = errors.New("certs: peer certificate does not name the SIP domain")
)

// Reason names the class of a verification error for metrics: "chain",
// "name", "none" or "other".
func Reason(err error) string {
	switch {
	case errors.Is(err, ErrChain):
		return "chain"
	case errors.Is(err, ErrName):
		return "name"
	case errors.Is(err, ErrNoCert):
		return "none"
	}
	return "other"
}

// Verify checks the chain of the peer's certificate against roots for the
// given use (x509.ExtKeyUsageServerAuth when we are the client) and returns
// the SIP domains the certificate speaks for (RFC 5922 §7.1).
func Verify(cs tls.ConnectionState, roots *x509.CertPool, usage x509.ExtKeyUsage) ([]string, error) {
	if len(cs.PeerCertificates) == 0 {
		return nil, ErrNoCert
	}
	leaf := cs.PeerCertificates[0]
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrChain, err)
	}
	return Domains(leaf), nil
}

// Domains lists the SIP domains a certificate speaks for (RFC 5922 §7.1):
// the host parts of its subjectAltName SIP URIs when it has any, else its
// subjectAltName DNS names, else (no subjectAltName at all) its CN. IP
// address SANs are listed too, for peers reached by IP. Names are lower case.
func Domains(c *x509.Certificate) []string {
	var out []string
	for _, u := range c.URIs {
		if h, ok := sipHost(u); ok {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		for _, d := range c.DNSNames {
			out = append(out, strings.ToLower(d))
		}
	}
	noSAN := len(c.URIs) == 0 && len(c.DNSNames) == 0 && len(c.IPAddresses) == 0 && len(c.EmailAddresses) == 0
	if noSAN && c.Subject.CommonName != "" {
		out = append(out, strings.ToLower(c.Subject.CommonName))
	}
	for _, ip := range c.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap().String())
		}
	}
	return out
}

func sipHost(u *url.URL) (string, bool) {
	if u.Scheme != "sip" && u.Scheme != "sips" {
		return "", false
	}
	// sip:example.com has the host in Opaque; sip:user@example.com too
	s := u.Opaque
	if s == "" {
		s = u.Host
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.IndexAny(s, ";?"); i >= 0 {
		s = s[:i]
	}
	if h, _, ok := strings.Cut(s, ":"); ok && !strings.HasPrefix(s, "[") {
		s = h
	}
	s = strings.Trim(strings.ToLower(s), "[]")
	return s, s != ""
}

// Match reports whether one of the certificate's domains is the SIP domain
// (or IP address) we wanted (RFC 5922 §7.2). A wildcard name (*.example.com)
// counts only when wildcard is set, and then for one label (TLS-014).
func Match(domains []string, want string, wildcard bool) bool {
	want = strings.Trim(strings.ToLower(strings.TrimSuffix(want, ".")), "[]")
	if a, err := netip.ParseAddr(want); err == nil {
		want = a.Unmap().String()
	}
	for _, d := range domains {
		d = strings.TrimSuffix(d, ".")
		if d == want {
			return true
		}
		if wildcard && strings.HasPrefix(d, "*.") {
			if i := strings.IndexByte(want, '.'); i > 0 && want[i:] == d[1:] {
				return true
			}
		}
	}
	return false
}

// ClientConfig is the tls.Config for connecting to the SIP domain name (or
// an IP address): our certificate for mutual TLS when mine is set, SNI for
// names only (TLS-002), and the RFC 5922 check of the peer in place of Go's
// host name check (TLS-011~014). base gives versions and suites.
func ClientConfig(base *tls.Config, mine *Store, roots *x509.CertPool, name string, wildcard bool) *tls.Config {
	c := base.Clone()
	c.InsecureSkipVerify = true // VerifyConnection below does the whole check
	if _, err := netip.ParseAddr(strings.Trim(name, "[]")); err != nil {
		c.ServerName = name
	}
	if mine != nil {
		c.GetClientCertificate = mine.GetClientCertificate
	}
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		ds, err := Verify(cs, roots, x509.ExtKeyUsageServerAuth)
		if err != nil {
			return err
		}
		if !Match(ds, name, wildcard) {
			return fmt.Errorf("%w %q (it names %v)", ErrName, name, ds)
		}
		return nil
	}
	return c
}

// Base is the protocol part of every TLS config of this module: TLS 1.2 and
// 1.3 only, and for 1.2 ECDHE key exchange with AEAD ciphers only (RFC
// 9325 §4.2, TLS-008, TLS-009). Go does no renegotiation as a server, no
// 0-RTT and no compression; the client side refuses renegotiation too
// (TLS-010).
func Base() *tls.Config {
	return &tls.Config{
		MinVersion:    tls.VersionTLS12,
		Renegotiation: tls.RenegotiateNever,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}
}
