package adminapi

import (
	"crypto/tls"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sipstack/internal/certs/certtest"
	"sipstack/obs"
)

// GET /config masks secrets; POST /reload reports each item and is 500
// when one fails.
// req: ADM-005, ADM-006, ADM-010
func TestConfigAndReload(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.String("media-token", "t0k", "")
	fs.String("listen", "127.0.0.1:5060", "")
	t.Setenv("TEST_ADMIN_TOKEN", "s3cret")
	adm := obs.NewAdmin()
	bad := false
	on := Setup(adm, "TEST_ADMIN_TOKEN", fs, nil, []Item{
		{"sbc", func() error { return nil }},
		{"tls", func() error {
			if bad {
				return errors.New("no such file")
			}
			return nil
		}},
	})
	h := adm.Handler()
	do := func(method, path string) (int, string) {
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer s3cret")
		r.RemoteAddr = "192.0.2.9:1" + path[1:2]
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code, rec.Body.String()
	}
	if c, b := do("GET", "/config"); !on || c != 200 || strings.Contains(b, "t0k") || !strings.Contains(b, `"media-token":"***"`) || !strings.Contains(b, "127.0.0.1:5060") {
		t.Fatalf("config %d %s", c, b)
	}
	if c, b := do("POST", "/reload"); c != 200 || !strings.Contains(b, `"sbc":"ok"`) || !strings.Contains(b, `"tls":"ok"`) {
		t.Fatalf("reload %d %s", c, b)
	}
	bad = true
	if c, b := do("POST", "/reload"); c != 500 || !strings.Contains(b, `"sbc":"ok"`) || !strings.Contains(b, "no such file") {
		t.Fatalf("failed reload %d %s", c, b)
	}
}

// With a certificate the admin server speaks TLS; with a client CA it
// wants a client certificate.
// req: ADM-002
func TestAdminTLS(t *testing.T) {
	dir := t.TempDir()
	ca := certtest.NewCA(t, "admin CA")
	leaf := ca.Issue(t, certtest.Leaf{CN: "admin", IPs: []string{"127.0.0.1"}}, dir)
	cert, key, caFile := leaf.CertFile, leaf.KeyFile, ca.WriteCA(t, dir)
	if _, err := (Flags{ClientCA: caFile}).TLSConfig(); err == nil {
		t.Fatal("client CA without a certificate accepted")
	}
	tc, err := Flags{Cert: cert, Key: key, ClientCA: caFile}.TLSConfig()
	if err != nil || tc.ClientAuth != tls.RequireAndVerifyClientCert || len(tc.Certificates) != 1 {
		t.Fatalf("%v %+v", err, tc)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = tc
	srv.StartTLS()
	defer srv.Close()
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool, MinVersion: tls.VersionTLS12}}}
	if _, err := cl.Get(srv.URL); err == nil {
		t.Fatal("served a client without a certificate")
	}
}
