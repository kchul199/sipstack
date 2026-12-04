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
	"strings"
	"syscall"
	"time"

	"sipstack/internal/certs"
	"sipstack/transport"
)

// Flags are the TLS options of one executable.
type Flags struct {
	Listen, Advertise, Cert, Key, CA, ClientAuth string
	ContactForm                                  string // -tls-contact: transport (default) or sips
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
	fs.StringVar(&f.ContactForm, "tls-contact", "transport", "our Contact on TLS calls: transport (sip:user@host:port;transport=tls, what most PBXs and SBCs expect) or sips (sips:user@host:port, RFC 5630); a sips: request gets a sips: Contact either way (D-47)")
	fs.BoolVar(&f.Wildcard, "tls-allow-wildcard", false, "let a *.example.com certificate speak for sip.example.com (RFC 5922 says no)")
	fs.BoolVar(&f.PreferTLS, "prefer-tls", false, "use TLS for sip: targets too when DNS offers it (NAPTR SIPS+D2T, _sips._tcp)")
	fs.DurationVar(&f.Warn, "tls-cert-warn", 30*24*time.Hour, "warn daily when our certificate expires within this")
}

// On reports whether TLS is configured.
func (f *Flags) On() bool { return f.Listen != "" }

// Contact is our Contact URI on TLS calls for user, "" without TLS. A
// sip: URI with a port and no transport would be reached over UDP by a
// peer that follows RFC 3263 (rfc review R3), so it is
// sip:...;transport=tls, or sips: with -tls-contact sips (D-47).
func (f *Flags) Contact(user string) string {
	if !f.On() {
		return ""
	}
	if f.ContactForm == "sips" {
		return "sips:" + user + "@" + f.SentBy()
	}
	return "sip:" + user + "@" + f.SentBy() + ";transport=tls"
}

// CheckContact checks -tls-contact.
func (f *Flags) CheckContact() error {
	switch f.ContactForm {
	case "", "sips", "transport":
		return nil
	}
	return fmt.Errorf("-tls-contact: %q is not transport or sips", f.ContactForm)
}

// Check checks the TLS flags that need no file: the Contact form, a
// positive -tls-cert-warn, and no certificate given without -tls-listen
// (service review V10).
func (f *Flags) Check() error {
	if err := f.CheckContact(); err != nil {
		return err
	}
	if f.Warn <= 0 {
		return fmt.Errorf("-tls-cert-warn: %v is not positive", f.Warn)
	}
	if !f.On() && (f.Cert != "" || f.Key != "") {
		return errors.New("-tls-cert and -tls-key need -tls-listen")
	}
	return nil
}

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

// WSFlags are SIP over WebSocket (RFC 7118, M5 F7): ws and wss listeners
// for browsers. wss uses the -tls-cert certificate (WSK-011).
type WSFlags struct {
	Listen, TLSListen, Origins string
}

// RegisterWS adds -ws-listen, -wss-listen and -ws-origins.
func (w *WSFlags) RegisterWS(fs *flag.FlagSet) {
	fs.StringVar(&w.Listen, "ws-listen", "", "SIP over WebSocket address ip:port (empty: none)")
	fs.StringVar(&w.TLSListen, "wss-listen", "", "SIP over secure WebSocket address ip:port, with -tls-cert and -tls-key (empty: none)")
	fs.StringVar(&w.Origins, "ws-origins", "", "comma-separated Origin values a browser may connect from (* any); empty: only clients without an Origin")
}

// Built is what the transport flags made next to UDP.
type Built struct {
	T      transport.Transport // the UDP transport alone, or a Mux of all
	TLS    *transport.TCP      // SIP over TLS, nil without -tls-listen
	WS     []*transport.TCP    // ws and wss listeners
	Store  *certs.Store        // the certificate, when TLS or wss loaded one
	Cols   []func(emit func(name, kind, help string, value float64, labels ...string))
	TLSOut bool // requests may go out on TLS
}

// Transports builds TLS (-tls-listen), ws and wss next to udp. A bad
// setting is an error: the caller exits with 2. The certificate is
// reloaded on SIGHUP (Watch, logf).
func Transports(udp *transport.UDP, f *Flags, w *WSFlags, base transport.TCPConfig, logf func(string)) (Built, error) {
	b := Built{T: udp}
	if err := f.Check(); err != nil {
		return b, err
	}
	mux := transport.NewMux()
	_ = mux.Add(udp, transport.ProtoUDP)
	extra := false
	if f.On() {
		tp, store, err := f.Build(base)
		if err != nil {
			return b, err
		}
		_ = mux.Add(tp, transport.ProtoTLS)
		b.TLS, b.Store, b.TLSOut, extra = tp, store, true, true
		b.Cols = append(b.Cols, tp.Collect)
	}
	if w != nil && w.Listen != "" {
		ap, err := netip.ParseAddrPort(w.Listen)
		if err != nil {
			return b, fmt.Errorf("bad -ws-listen %q: want ip:port", w.Listen)
		}
		cfg := base
		cfg.Listen, cfg.TLS, cfg.WS = ap, nil, &transport.WSConfig{Origins: splitList(w.Origins)}
		tp := transport.NewTCP(cfg)
		_ = mux.Add(tp, transport.ProtoWS)
		b.WS, extra = append(b.WS, tp), true
		b.Cols = append(b.Cols, tp.Collect)
	}
	if w != nil && w.TLSListen != "" {
		ap, err := netip.ParseAddrPort(w.TLSListen)
		if err != nil {
			return b, fmt.Errorf("bad -wss-listen %q: want ip:port", w.TLSListen)
		}
		if b.Store == nil {
			if f.Cert == "" || f.Key == "" {
				return b, errors.New("-wss-listen needs -tls-cert and -tls-key")
			}
			if b.Store, err = certs.Load(f.Cert, f.Key); err != nil {
				return b, err
			}
		}
		cfg := base
		cfg.Listen, cfg.TLS, cfg.WS = ap, &transport.TLSConfig{Cert: b.Store}, &transport.WSConfig{Origins: splitList(w.Origins)}
		tp := transport.NewTCP(cfg)
		_ = mux.Add(tp, transport.ProtoWSS)
		b.WS, extra = append(b.WS, tp), true
		b.Cols = append(b.Cols, tp.Collect)
	}
	if b.Store != nil {
		b.Cols = append(b.Cols, b.Store.Collect("sip_tls_cert_expiry_seconds"))
		go Watch(b.Store, f.Warn, logf)
	}
	if extra {
		b.T = mux
	}
	return b, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
