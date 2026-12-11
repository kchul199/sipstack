package ua

import (
	"net/netip"
	"testing"
)

// A 302 sends the same call (Call-ID, From tag, To) to the Contact with the
// highest q, as a new transaction with the next CSeq (UAC-018).
// req: UAC-018
func TestRedirectFollowsContact(t *testing.T) {
	r := newUACRig(t, nil, UACConfig{})
	first := r.cl.invites[0].req
	r.reply(first, 302, "Contact", "<sip:low@192.0.2.60>;q=0.2, <sip:bob@192.0.2.50:5070>;q=0.9")
	if len(r.cl.invites) != 2 {
		t.Fatalf("no new INVITE after 302: %d", len(r.cl.invites))
	}
	s := r.cl.invites[1]
	f1, _ := first.From()
	f2, _ := s.req.From()
	c1, _ := first.CallID()
	c2, _ := s.req.CallID()
	to, _ := s.req.Headers.Get("To")
	cseq, _ := s.req.Headers.Get("CSeq")
	if s.req.RequestURI.String() != "sip:bob@192.0.2.50:5070" || s.dst != netip.MustParseAddrPort("192.0.2.50:5070") ||
		c1 != c2 || f1.Tag() != f2.Tag() || to != "<sip:bob@example.com>" || cseq != "2 INVITE" || r.u.Stats.Redirected.Load() != 1 {
		t.Fatalf("redirected INVITE to %v:\n%s", s.dst, s.req.Bytes())
	}
	if len(r.app.failed) != 0 {
		t.Fatalf("failed %v", r.app.failed)
	}
}

// Redirects stop after three, never go back to a URI tried before, and a
// call may turn them off: the 3xx is then the call's failure (UAC-019).
// req: UAC-019
func TestRedirectLimits(t *testing.T) {
	r := newUACRig(t, nil, UACConfig{})
	hops := []string{"<sip:a@192.0.2.1>", "<sip:b@192.0.2.2>", "<sip:c@192.0.2.3>", "<sip:d@192.0.2.4>"}
	for i, h := range hops {
		r.reply(r.cl.invites[i].req, 302, "Contact", h)
	}
	if len(r.cl.invites) != 4 || len(r.app.failed) != 1 || r.app.failed[0] != 302 {
		t.Fatalf("after 4 redirects: %d INVITEs, failed %v", len(r.cl.invites), r.app.failed)
	}
	loop := newUACRig(t, nil, UACConfig{})
	loop.reply(loop.cl.invites[0].req, 302, "Contact", "<sip:a@192.0.2.1>")
	loop.reply(loop.cl.invites[1].req, 302, "Contact", "<sip:a@192.0.2.1>, <sip:bob@example.com>")
	if len(loop.cl.invites) != 2 || len(loop.app.failed) != 1 {
		t.Fatalf("loop: %d INVITEs, failed %v", len(loop.cl.invites), loop.app.failed)
	}
	off := newUACRig(t, func(o *InviteOpts) { o.NoRedirect = true }, UACConfig{})
	off.reply(off.cl.invites[0].req, 301, "Contact", "<sip:a@192.0.2.1>")
	if len(off.cl.invites) != 1 || len(off.app.failed) != 1 || off.app.failed[0] != 301 {
		t.Fatalf("NoRedirect: %d INVITEs, failed %v", len(off.cl.invites), off.app.failed)
	}
	for _, code := range []int{305, 380} { // not new targets (RFC 3261 §21.3.5, §21.3.6)
		x := newUACRig(t, nil, UACConfig{})
		x.reply(x.cl.invites[0].req, code, "Contact", "<sip:proxy@192.0.2.7>")
		if len(x.cl.invites) != 1 || len(x.app.failed) != 1 || x.app.failed[0] != code {
			t.Fatalf("%d: %d INVITEs, failed %v", code, len(x.cl.invites), x.app.failed)
		}
	}
	sips := newUACRig(t, func(o *InviteOpts) { o.Target = "sips:bob@example.com" }, UACConfig{TLS: true})
	sips.reply(sips.cl.invites[0].req, 302, "Contact", "<sip:bob@192.0.2.9>")
	if len(sips.cl.invites) != 1 {
		t.Fatal("sips call redirected to sip")
	}
}
