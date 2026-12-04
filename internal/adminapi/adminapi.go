// Package adminapi is the part of the management API (M5 F6) that vbgw and
// sipproxy share: TLS for the admin server, GET /config and POST /reload.
package adminapi

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"

	"sipstack/internal/certs"
	"sipstack/obs"
)

// Flags are the admin server's TLS settings (ADM-002).
type Flags struct {
	Cert, Key, ClientCA string
}

// Register adds -admin-tls-cert, -admin-tls-key and -admin-client-ca.
func (f *Flags) Register(fs *flag.FlagSet) {
	fs.StringVar(&f.Cert, "admin-tls-cert", "", "certificate (PEM) of the admin server: with -admin-tls-key it serves HTTPS")
	fs.StringVar(&f.Key, "admin-tls-key", "", "private key (PEM) of the admin server")
	fs.StringVar(&f.ClientCA, "admin-client-ca", "", "CA bundle (PEM): admin clients must present a certificate it signed")
}

// TLSConfig is nil without a certificate.
func (f Flags) TLSConfig() (*tls.Config, error) {
	if f.Cert == "" && f.Key == "" {
		if f.ClientCA != "" {
			return nil, errors.New("-admin-client-ca needs -admin-tls-cert and -admin-tls-key")
		}
		return nil, nil
	}
	pair, err := tls.LoadX509KeyPair(f.Cert, f.Key)
	if err != nil {
		return nil, fmt.Errorf("admin TLS: %w", err)
	}
	c := certs.Base() // TLS 1.2+ with AEAD suites only, as SIP TLS (ADM-011, security review S10)
	c.Certificates = []tls.Certificate{pair}
	if f.ClientCA != "" {
		b, err := os.ReadFile(f.ClientCA) //nolint:gosec // G304: the operator names the CA file
		if err != nil {
			return nil, fmt.Errorf("admin client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New("admin client CA: no certificate in " + f.ClientCA)
		}
		c.ClientCAs, c.ClientAuth = pool, tls.RequireAndVerifyClientCert
	}
	return c, nil
}

// Serve runs srv, over TLS when the flags name a certificate.
func Serve(srv *http.Server, tc *tls.Config) error {
	if tc == nil {
		return srv.ListenAndServe()
	}
	srv.TLSConfig = tc
	return srv.ListenAndServeTLS("", "")
}

// Listen opens the management port at start, so a wrong -admin address
// ends the program with code 2 instead of leaving it without a management
// server (service review V10). An empty address gives a nil listener.
func Listen(addr string) (net.Listener, error) {
	if addr == "" {
		return nil, nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("-admin: %w", err)
	}
	return ln, nil
}

// ServeOn serves srv on a listener from Listen, with TLS when tc is set.
func ServeOn(ln net.Listener, srv *http.Server, tc *tls.Config) error {
	if tc == nil {
		return srv.Serve(ln)
	}
	srv.TLSConfig = tc
	return srv.ServeTLS(ln, "", "")
}

// Item is one thing POST /reload reloads.
type Item struct {
	Name string
	Fn   func() error
}

// Result is the answer of POST /reload: each item's outcome (ADM-006).
type Result struct {
	Items map[string]string `json:"items"` // "ok" or the error
}

// Reload runs every item; one failure makes the status 500. A failed item
// keeps its old value (the item's own rule).
func Reload(items []Item) (int, Result) {
	res, code := Result{Items: map[string]string{}}, http.StatusOK
	for _, it := range items {
		if err := it.Fn(); err != nil {
			res.Items[it.Name], code = err.Error(), http.StatusInternalServerError
			continue
		}
		res.Items[it.Name] = "ok"
	}
	return code, res
}

// Config is every flag's value, secrets masked (ADM-005).
func Config(fs *flag.FlagSet) map[string]string {
	v := map[string]string{}
	fs.VisitAll(func(f *flag.Flag) { v[f.Name] = f.Value.String() })
	return obs.MaskConfig(v)
}

// Setup protects adm with the token in the environment variable env and
// adds GET /config and POST /reload. It reports whether the API is on.
func Setup(adm *obs.Admin, env string, fs *flag.FlagSet, audit *slog.Logger, items []Item) bool {
	token := os.Getenv(env)
	adm.Protect(token, audit)
	adm.Handle("GET /config", func(*http.Request) (int, any) { return http.StatusOK, Config(fs) })
	adm.Handle("POST /reload", func(*http.Request) (int, any) { return Reload(items) })
	return token != ""
}

// MustTLS is TLSConfig for a main: a bad setting ends the program (exit 2).
func (f Flags) MustTLS() *tls.Config {
	c, err := f.TLSConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	return c
}

// FileItem is a reload item for a rules file; none when path is empty.
func FileItem(name, path string, reload func(string) error) []Item {
	if path == "" {
		return nil
	}
	return []Item{{Name: name, Fn: func() error { return reload(path) }}}
}
