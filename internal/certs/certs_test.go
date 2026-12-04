package certs

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"sipstack/internal/certs/certtest"
)

// A bad certificate stops the start: missing file, key of another pair,
// expired, not yet valid.
// req: TLS-021
func TestLoadChecks(t *testing.T) {
	ca := certtest.NewCA(t, "ca")
	good := ca.Issue(t, certtest.Leaf{DNS: []string{"sip.example.com"}}, "")
	other := ca.Issue(t, certtest.Leaf{DNS: []string{"x"}}, "")
	old := ca.Issue(t, certtest.Leaf{DNS: []string{"x"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour)}, "")
	early := ca.Issue(t, certtest.Leaf{DNS: []string{"x"}, NotBefore: time.Now().Add(time.Hour)}, "")
	if s, err := Load(good.CertFile, good.KeyFile); err != nil || s.Leaf().DNSNames[0] != "sip.example.com" {
		t.Fatal(err)
	}
	for name, c := range map[string][2]string{
		"missing": {good.CertFile + ".no", good.KeyFile}, "mismatch": {good.CertFile, other.KeyFile},
		"expired": {old.CertFile, old.KeyFile}, "not yet": {early.CertFile, early.KeyFile},
	} {
		if _, err := Load(c[0], c[1]); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Reload takes a new certificate for the handshakes that follow; a failed
// reload keeps the one in use.
// req: TLS-022
func TestReload(t *testing.T) {
	ca := certtest.NewCA(t, "ca")
	dir := t.TempDir()
	a := ca.Issue(t, certtest.Leaf{DNS: []string{"a"}}, dir)
	s, err := Load(a.CertFile, a.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	held := s.Certificate() // what an open connection keeps
	b := ca.Issue(t, certtest.Leaf{DNS: []string{"b"}}, dir)
	if err := os.WriteFile(a.CertFile, b.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.KeyFile, b.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(); err != nil || s.Leaf().DNSNames[0] != "b" || held.Leaf.DNSNames[0] != "a" {
		t.Fatal(err, s.Leaf().DNSNames)
	}
	if err := os.WriteFile(a.KeyFile, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(); err == nil || s.Leaf().DNSNames[0] != "b" || s.Stats.ReloadFailed.Load() != 1 {
		t.Fatal("failed reload replaced the certificate", err)
	}
	c, _ := s.GetCertificate(nil)
	if c.Leaf.DNSNames[0] != "b" {
		t.Fatal("GetCertificate")
	}
}

// Time left is a metric, and a warning inside the warning window.
// req: TLS-023
func TestExpiry(t *testing.T) {
	ca := certtest.NewCA(t, "ca")
	p := ca.Issue(t, certtest.Leaf{DNS: []string{"a"}, NotAfter: time.Now().Add(10 * 24 * time.Hour)}, "")
	s, _ := Load(p.CertFile, p.KeyFile)
	if w := s.ExpiryWarning(time.Now(), 30*24*time.Hour); !strings.Contains(w, "expires in 9 days") && !strings.Contains(w, "expires in 10 days") {
		t.Fatalf("warning %q", w)
	}
	if w := s.ExpiryWarning(time.Now(), 5*24*time.Hour); w != "" {
		t.Fatalf("early warning %q", w)
	}
	var got float64
	s.Collect("sip_tls_cert_expiry_seconds")(func(name, _, _ string, v float64, _ ...string) {
		if name == "sip_tls_cert_expiry_seconds" {
			got = v
		}
	})
	if got < 9*24*3600 || got > 10*24*3600 {
		t.Fatalf("metric %v", got)
	}
}

// The domains of a certificate: SIP URI SANs first, then DNS SANs, CN only
// without any SAN; IP SANs for peers reached by IP.
// req: TLS-013
func TestDomains(t *testing.T) {
	ca := certtest.NewCA(t, "ca")
	cert := func(l certtest.Leaf) *x509.Certificate {
		p := ca.Issue(t, l, "")
		c, _ := x509.ParseCertificate(p.TLS.Certificate[0])
		return c
	}
	cases := []struct {
		l    certtest.Leaf
		want string
	}{
		{certtest.Leaf{CN: "cn.example", URIs: []string{"sip:Example.COM", "https://web.example"}, DNS: []string{"dns.example"}}, "[example.com]"},
		{certtest.Leaf{CN: "cn.example", URIs: []string{"sips:alice@b.example:5061;transport=tls"}}, "[b.example]"},
		{certtest.Leaf{CN: "cn.example", DNS: []string{"DNS.example", "two.example"}}, "[dns.example two.example]"},
		{certtest.Leaf{CN: "cn.example"}, "[cn.example]"},
		{certtest.Leaf{CN: "cn.example", IPs: []string{"10.0.0.5"}}, "[10.0.0.5]"},
	}
	for _, c := range cases {
		if got := strings.Join(Domains(cert(c.l)), " "); "["+got+"]" != c.want {
			t.Errorf("%+v: %s", c.l, got)
		}
	}
}

// Wildcards do not speak for a SIP domain unless allowed, and then for one
// label; IPs match IP SANs; case and a trailing dot do not matter.
// req: TLS-014
func TestMatch(t *testing.T) {
	cases := []struct {
		ds   []string
		want string
		wild bool
		ok   bool
	}{
		{[]string{"example.com"}, "EXAMPLE.com.", false, true},
		{[]string{"*.example.com"}, "sip.example.com", false, false},
		{[]string{"*.example.com"}, "sip.example.com", true, true},
		{[]string{"*.example.com"}, "a.b.example.com", true, false},
		{[]string{"*.example.com"}, "example.com", true, false},
		{[]string{"10.0.0.5"}, "10.0.0.5", false, true},
		{[]string{"10.0.0.5"}, "10.0.0.6", false, false},
		{[]string{"2001:db8::1"}, "[2001:db8::1]", false, true},
	}
	for _, c := range cases {
		if Match(c.ds, c.want, c.wild) != c.ok {
			t.Errorf("%v %s wild=%v", c.ds, c.want, c.wild)
		}
	}
}

// A real handshake: the right name passes; another domain, an untrusted CA
// and a missing certificate fail with their reason; SNI only for names; the
// base config allows TLS 1.2 and 1.3 with AEAD suites only.
// req: TLS-002, TLS-008, TLS-009, TLS-011, TLS-012
func TestClientConfig(t *testing.T) {
	ca := certtest.NewCA(t, "ca")
	srv := ca.Issue(t, certtest.Leaf{URIs: []string{"sip:example.com"}, DNS: []string{"proxy1.example.com"}}, "")
	hs := func(name string, roots *x509.CertPool, scfg *tls.Config) (string, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		a, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		b, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		defer b.Close()
		var sni string
		if scfg == nil {
			scfg = Base()
			scfg.Certificates = []tls.Certificate{srv.TLS}
		}
		scfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) { sni = h.ServerName; return nil, nil }
		go func() { _ = tls.Server(b, scfg).Handshake() }()
		c := tls.Client(a, ClientConfig(Base(), nil, roots, name, false))
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		return sni, c.Handshake()
	}
	// SRV pointed at proxy1.example.com; we check against the SIP domain
	if sni, err := hs("example.com", ca.Pool, nil); err != nil || sni != "example.com" {
		t.Fatalf("good: %v sni=%q", err, sni)
	}
	if _, err := hs("other.com", ca.Pool, nil); Reason(err) != "name" {
		t.Fatalf("other domain: %v", err)
	}
	if _, err := hs("example.com", certtest.NewCA(t, "x").Pool, nil); Reason(err) != "chain" {
		t.Fatalf("untrusted: %v", err)
	}
	ipSrv := ca.Issue(t, certtest.Leaf{IPs: []string{"10.0.0.5"}}, "")
	cfg := Base()
	cfg.Certificates = []tls.Certificate{ipSrv.TLS}
	if sni, err := hs("10.0.0.5", ca.Pool, cfg); err != nil || sni != "" {
		t.Fatalf("by IP: %v sni=%q", err, sni)
	}
	old := Base()
	old.MinVersion, old.MaxVersion = tls.VersionTLS11, tls.VersionTLS11
	old.Certificates = []tls.Certificate{srv.TLS}
	if _, err := hs("example.com", ca.Pool, old); err == nil {
		t.Fatal("TLS 1.1 accepted")
	}
	cbc := Base()
	cbc.MaxVersion = tls.VersionTLS12
	cbc.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}
	cbc.Certificates = []tls.Certificate{srv.TLS}
	if _, err := hs("example.com", ca.Pool, cbc); err == nil {
		t.Fatal("CBC suite accepted")
	}
	if Reason(ErrNoCert) != "none" || Reason(os.ErrClosed) != "other" {
		t.Fatal("reasons")
	}
}

// The base config refuses renegotiation and sets no compression (Go has
// none); reviewed here so a change shows up.
// req: TLS-010
func TestBaseNoRenegotiation(t *testing.T) {
	b := Base()
	if b.Renegotiation != tls.RenegotiateNever || b.MinVersion != tls.VersionTLS12 || b.InsecureSkipVerify {
		t.Fatalf("%+v", b)
	}
}

// Pool reads a CA file; an empty name is the system pool; a file without a
// certificate is an error.
func TestPool(t *testing.T) {
	ca := certtest.NewCA(t, "ca")
	f := ca.WriteCA(t, t.TempDir())
	if p, err := Pool(f); err != nil || p == nil {
		t.Fatal(err)
	}
	bad := t.TempDir() + "/bad.pem"
	_ = os.WriteFile(bad, []byte("x"), 0o600)
	if _, err := Pool(bad); err == nil {
		t.Fatal("empty pool accepted")
	}
}
