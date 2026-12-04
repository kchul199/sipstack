package tlsflag

import "testing"

// Our TLS Contact is a sips: URI, or sip: with transport=tls when asked; a
// sip: URI with a port and nothing else would be reached over UDP (rfc
// review R3). Another -tls-contact value is refused.
// req: TLS-019
func TestContact(t *testing.T) {
	f := Flags{Listen: "192.0.2.1:5061"}
	if c := f.Contact("vbgw"); c != "sips:vbgw@192.0.2.1:5061" {
		t.Fatal(c)
	}
	f.ContactForm = "transport"
	if c := f.Contact("vbgw"); c != "sip:vbgw@192.0.2.1:5061;transport=tls" {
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
