package ua

import (
	"strings"
	"testing"

	"sipstack/sdp"
)

func mixed(parts ...string) string {
	return "--b1\r\n" + strings.Join(parts, "\r\n--b1\r\n") + "\r\n--b1--\r\n"
}

const isupPart = "Content-Type: application/isup;version=itu-t92+\r\nContent-Disposition: signal;handling=optional\r\n\r\n\x01\x00\x49\x00"

// A SIP-I INVITE (SDP beside ISUP) is answered from its SDP part (SDP-020).
// req: SDP-020
func TestUASMultipartOffer(t *testing.T) {
	a := &app{}
	_, s := newServer(t, a, ServerConfig{})
	n := sdp.NewNegotiator(5)
	// ISUP without a handling parameter is taken as optional too (D-62)
	body := mixed("Content-Type: application/sdp\r\n\r\n"+oanOffer, isupPart, "Content-Type: application/isup\r\nContent-Disposition: signal\r\n\r\n\x01")
	tx, err := inviteWith(t, s, a, "multipart/mixed;boundary=b1", body, n)
	if err != nil || last(tx).StatusCode != 200 || n.Remote() == nil {
		t.Fatalf("err %v codes %v", err, codes(tx))
	}
}

// A multipart body with no SDP part or a broken boundary gets 415 with
// Accept: application/sdp (SDP-021).
// req: SDP-021
func TestUASMultipartRejected(t *testing.T) {
	for _, c := range []struct{ ct, body string }{
		{"multipart/mixed;boundary=b1", mixed(isupPart)},
		{"multipart/mixed;boundary=b1", "--b1\r\nContent-Type: application/sdp\r\n\r\n" + oanOffer}, // never closed
		{"multipart/mixed", mixed("Content-Type: application/sdp\r\n\r\n" + oanOffer)},              // no boundary
		{"text/plain", "hello"},
		// a part we must understand and do not (RFC 5621 §8.1, rfc review R14)
		{"multipart/mixed;boundary=b1", mixed("Content-Type: application/sdp\r\n\r\n"+oanOffer, strings.Replace(isupPart, "handling=optional", "handling=required", 1))},
	} {
		a := &app{}
		_, s := newServer(t, a, ServerConfig{})
		tx, err := inviteWith(t, s, a, c.ct, c.body, sdp.NewNegotiator(5))
		r := last(tx)
		if acc, _ := r.Headers.Get("Accept"); err == nil || r.StatusCode != 415 || acc != SDPType {
			t.Errorf("%q: err %v code %d accept %q", c.body, err, r.StatusCode, acc)
		}
	}
}

func TestSDPPartQuotedBoundary(t *testing.T) {
	p, err := sdpPart(`multipart/mixed; boundary="b1"`, []byte("preamble\r\n"+mixed(isupPart, "Content-Type: application/sdp\r\n\r\nv=0\r\n")))
	if err != nil || string(p) != "v=0\r\n" {
		t.Fatalf("%q %v", p, err)
	}
}

// Any multipart body gives an SDP part inside the body or an error, never a
// panic.
func FuzzMultipartSDP(f *testing.F) {
	f.Add("b1", mixed("Content-Type: application/sdp\r\n\r\nv=0\r\n", isupPart))
	f.Add("b1", "--b1\r\n\r\n--b1--")
	f.Add("x", "--x--")
	f.Fuzz(func(t *testing.T, b, body string) {
		p, err := sdpPart("multipart/mixed;boundary="+b, []byte(body))
		if err == nil && (len(p) == 0 || len(p) > len(body)) {
			t.Fatalf("part of %d bytes from %d", len(p), len(body))
		}
	})
}

// A re-INVITE answered 415 carries Accept too (SDP-021).
// req: SDP-021
func TestRespondFinalAccept(t *testing.T) {
	tx := &fakeTx{req: invite(t, "")}
	if err := respondFinal(tx, tx.req, 415, nil); err != nil {
		t.Fatal(err)
	}
	if acc, _ := last(tx).Headers.Get("Accept"); acc != SDPType {
		t.Fatalf("Accept %q", acc)
	}
	tx = &fakeTx{req: invite(t, "")}
	_ = respondFinal(tx, tx.req, 415, []string{"Accept", "application/sdp, multipart/mixed"})
	if v := last(tx).Headers.Values("Accept"); len(v) != 2 || v[0] != SDPType || v[1] != "multipart/mixed" {
		t.Fatalf("our Accept changed or added: %v", v)
	}
}
