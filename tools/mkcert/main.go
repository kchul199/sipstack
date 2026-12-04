// mkcert makes a test CA and certificates for labs and smoke tests (F1,
// S1-11): ECDSA P-256 keys, PEM files. It is not for production
// certificates.
//
//	mkcert -dir out -ca                      # out/ca.pem, out/ca-key.pem
//	mkcert -dir out -name server -san sip:example.com,example.com,127.0.0.1
//	                                         # out/server.pem, out/server-key.pem, signed by out/ca*
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	dir := flag.String("dir", ".", "output directory")
	isCA := flag.Bool("ca", false, "make the CA (ca.pem, ca-key.pem)")
	name := flag.String("name", "", "file name of the certificate to issue (<name>.pem, <name>-key.pem)")
	sans := flag.String("san", "", "comma-separated names: sip:/sips: URIs, DNS names, IP addresses")
	days := flag.Int("days", 365, "validity in days (negative: already expired)")
	flag.Parse()
	if err := run(*dir, *isCA, *name, *sans, *days); err != nil {
		fmt.Fprintln(os.Stderr, "mkcert:", err)
		os.Exit(1)
	}
}

func run(dir string, isCA bool, name, sans string, days int) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return err
	}
	from, to := time.Now().Add(-time.Hour), time.Now().Add(time.Duration(days)*24*time.Hour)
	if days < 0 {
		from = to.Add(-48 * time.Hour)
	}
	tmpl := &x509.Certificate{SerialNumber: sn, NotBefore: from, NotAfter: to, KeyUsage: x509.KeyUsageDigitalSignature}
	parent, signer := tmpl, key
	if isCA {
		name = "ca"
		tmpl.Subject = pkix.Name{CommonName: "sipstack test CA"}
		tmpl.IsCA, tmpl.BasicConstraintsValid = true, true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	} else {
		if name == "" {
			return fmt.Errorf("-name is required without -ca")
		}
		tmpl.Subject = pkix.Name{CommonName: name}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		for _, s := range strings.Split(sans, ",") {
			switch s = strings.TrimSpace(s); {
			case s == "":
			case strings.HasPrefix(s, "sip:") || strings.HasPrefix(s, "sips:"):
				u, err := url.Parse(s)
				if err != nil {
					return err
				}
				tmpl.URIs = append(tmpl.URIs, u)
			case net.ParseIP(s) != nil:
				tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(s))
			default:
				tmpl.DNSNames = append(tmpl.DNSNames, s)
			}
		}
		caCert, caKey, err := loadCA(dir)
		if err != nil {
			return err
		}
		parent, signer = caCert, caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		return err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := write(filepath.Join(dir, name+".pem"), "CERTIFICATE", der); err != nil {
		return err
	}
	return write(filepath.Join(dir, name+"-key.pem"), "EC PRIVATE KEY", kder)
}

func loadCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, nil, fmt.Errorf("no CA in %s (run with -ca first): %w", dir, err)
	}
	kb, err := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
	if err != nil {
		return nil, nil, err
	}
	cp, _ := pem.Decode(cb)
	kp, _ := pem.Decode(kb)
	if cp == nil || kp == nil {
		return nil, nil, fmt.Errorf("bad CA files in %s", dir)
	}
	c, err := x509.ParseCertificate(cp.Bytes)
	if err != nil {
		return nil, nil, err
	}
	k, err := x509.ParseECPrivateKey(kp.Bytes)
	return c, k, err
}

func write(path, typ string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600)
}
