package tlsflag

import (
	"testing"
	"time"
)

// Our TLS Contact is sip: with transport=tls, or a sips: URI when asked
// (D-47); a sip: URI with a port and nothing else would be reached over
// UDP (rfc review R3). Another -tls-contact value is refused.
// req: TLS-019
func TestContact(t *testing.T) {
	f := Flags{Listen: "192.0.2.1:5061"}
	if c := f.Contact("vbgw"); c != "sip:vbgw@192.0.2.1:5061;transport=tls" {
		t.Fatal(c)
	}
	f.ContactForm = "sips"
	if c := f.Contact("vbgw"); c != "sips:vbgw@192.0.2.1:5061" {
		t.Fatal(c)
	}
	if (&Flags{}).Contact("x") != "" {
		t.Fatal("contact without TLS")
	}
	f.ContactForm = "tcp"
	if f.CheckContact() == nil {
		t.Fatal("bad -tls-contact accepted")
	}
}

// A non-positive -tls-cert-warn is refused at start; a certificate without
// -tls-listen is not (-wss-listen uses it) (service review V10).
// req: TLS-021, TLS-023
func TestCheck(t *testing.T) {
	if err := (&Flags{Warn: time.Hour}).Check(); err != nil {
		t.Fatal(err)
	}
	if err := (&Flags{Warn: time.Hour, Cert: "c.pem", Key: "k.pem"}).Check(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []Flags{{Warn: -5 * time.Hour}, {Warn: 0}} {
		if f.Check() == nil {
			t.Errorf("%+v accepted", f)
		}
	}
}
