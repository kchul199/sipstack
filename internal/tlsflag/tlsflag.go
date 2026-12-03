// Package tlsflag is the -tls-* command line of the SIP executables (vbgw,
// sipproxy, echobot): it builds the TLS transport from certificate files,
// reloads them on SIGHUP and warns before they expire (F1, D-42).
package tlsflag

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"sipstack/internal/certs"
	"sipstack/transport"
)

// Flags are the TLS options of one executable.
type Flags struct {
	Listen, Advertise, Cert, Key, CA, ClientAuth string
	Wildcard, PreferTLS                          bool
	Warn                                         time.Duration
}

// Register adds the flags to fs.
func (f *Flags) Register(fs *flag.FlagSet) {
	fs.StringVar(&f.Listen, "tls-listen", "", "SIP over TLS address ip:port (empty: no TLS)")
	fs.StringVar(&f.Advertise, "tls-advertise", "", "host:port of the TLS side in Via, Contact and Record-Route (default -tls-listen)")
	fs.StringVar(&f.Cert, "tls-cert", "", "our certificate chain (PEM); reloaded on SIGHUP")
	fs.StringVar(&f.Key, "tls-key", "", "the key of -tls-cert (PEM)")
	fs.StringVar(&f.CA, "tls-ca", "", "CA certificates (PEM) the peers' certificates must chain to (default: the system's)")
	fs.StringVar(&f.ClientAuth, "tls-client-auth", "none", "client certificates on inbound TLS: none, request or require")
	fs.BoolVar(&f.Wildcard, "tls-allow-wildcard", false, "let a *.example.com certificate speak for sip.example.com (RFC 5922 says no)")
	fs.BoolVar(&f.PreferTLS, "prefer-tls", false, "use TLS for sip: targets too when DNS offers it (NAPTR SIPS+D2T, _sips._tcp)")
	fs.DurationVar(&f.Warn, "tls-cert-warn", 30*24*time.Hour, "warn daily when our certificate expires within this")
}

// On reports whether TLS is configured.
func (f *Flags) On() bool { return f.Listen != "" }

// SentBy is our TLS host:port for Via, Contact and Record-Route.
func (f *Flags) SentBy() string {
	if f.Advertise != "" {
		return f.Advertise
	}
	return f.Listen
}

// ParseClientAuth reads -tls-client-auth.
func ParseClientAuth(s string) (transport.ClientAuth, error) {
	switch s {
	case "", "none":
		return transport.ClientAuthNone, nil
	case "request":
		return transport.ClientAuthRequest, nil
	case "require":
		return transport.ClientAuthRequire, nil
	}
	return 0, fmt.Errorf("bad -tls-client-auth %q: none, request or require", s)
}

// Build checks the flags and makes the TLS transport. A bad certificate,
// key, CA file or address is an error: the caller exits with 2 (TLS-021).
func (f *Flags) Build(base transport.TCPConfig) (*transport.TCP, *certs.Store, error) {
	if f.Cert == "" || f.Key == "" {
		return nil, nil, errors.New("-tls-listen needs -tls-cert and -tls-key")
	}
	ap, err := netip.ParseAddrPort(f.Listen)
	if err != nil {
		return nil, nil, fmt.Errorf("bad -tls-listen %q: want ip:port", f.Listen)
	}
	ca, err := ParseClientAuth(f.ClientAuth)
	if err != nil {
		return nil, nil, err
	}
	store, err := certs.Load(f.Cert, f.Key)
	if err != nil {
		return nil, nil, err
	}
	roots, err := certs.Pool(f.CA)
	if err != nil {
		return nil, nil, err
	}
	base.Listen = ap
	base.TLS = &transport.TLSConfig{Cert: store, Roots: roots, ClientAuth: ca, Wildcard: f.Wildcard}
	return transport.NewTCP(base), store, nil
}

// Watch reloads the certificate on SIGHUP and logs a warning once a day
// while it expires within warn (TLS-022, TLS-023). It runs until the
// process ends.
func Watch(store *certs.Store, warn time.Duration, logf func(string)) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	check := func() {
		if w := store.ExpiryWarning(time.Now(), warn); w != "" {
			logf(w)
		}
	}
	check()
	day := time.NewTicker(24 * time.Hour)
	for {
		select {
		case <-hup:
			if err := store.Reload(); err != nil {
				logf("TLS certificate reload failed, keeping the old one: " + err.Error())
				continue
			}
			logf("TLS certificate reloaded, valid until " + store.Expiry().Format(time.RFC3339))
			check()
		case <-day.C:
			check()
		}
	}
}
