package ua

import (
	"net/netip"
	"strings"

	"sipstack/resolve"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// Where a request of the UA goes: an address with its transport and, for
// TLS, the SIP domain the peer's certificate must name (F1, TLS-012,
// TLS-017). The stack's SendHop and SendACKTo take that; a client that only
// has the address-only methods (older tests, wrappers) still works, on the
// stack's own transport.

type hopSender interface {
	SendHop(in *syntax.Message, h transaction.Hop, tu transaction.TU) (transaction.Ref, error)
}

type ackToSender interface {
	SendACKTo(in *syntax.Message, dst transport.Addr) error
}

func pinned(a transport.Addr) bool { return a.Proto != 0 || a.Name != "" || a.Conn != 0 }

// sendRef starts a client transaction towards hop.
func sendRef(cl interface {
	SendRef(req *syntax.Message, dst netip.AddrPort, tu transaction.TU) (transaction.Ref, error)
}, req *syntax.Message, hop transport.Addr, tu transaction.TU) (transaction.Ref, error) {
	if hs, ok := cl.(hopSender); ok && pinned(hop) {
		return hs.SendHop(req, transaction.Hop{Dst: hop}, tu)
	}
	return cl.SendRef(req, hop.Remote, tu)
}

// sendReq is sendRef for a Requester.
func sendReq(r Requester, req *syntax.Message, hop transport.Addr, tu transaction.TU) error {
	if hs, ok := r.(hopSender); ok && pinned(hop) {
		_, err := hs.SendHop(req, transaction.Hop{Dst: hop}, tu)
		return err
	}
	return r.Send(req, hop.Remote, tu)
}

// sendACK sends the ACK of a 2xx towards hop.
func sendACK(a interface {
	SendACK(req *syntax.Message, dst netip.AddrPort) error
}, ack *syntax.Message, hop transport.Addr) error {
	if s, ok := a.(ackToSender); ok && pinned(hop) {
		return s.SendACKTo(ack, hop)
	}
	return a.SendACK(ack, hop.Remote)
}

// ProtoOfURI is the transport a URI asks for: TLS for sips (RFC 3261
// §26.2.2, TLS-017) and for transport=tls, which we read but never write
// (RFC 5630 §3.2.2, TLS-019); TCP or UDP when the parameter says so; 0
// when the URI does not say.
func ProtoOfURI(u syntax.URI) transport.Proto {
	if u.Scheme == "sips" {
		return transport.ProtoTLS
	}
	for _, p := range u.Params {
		if strings.EqualFold(p.Name, "transport") {
			switch strings.ToLower(p.Value) {
			case "tls":
				return transport.ProtoTLS
			case "tcp":
				return transport.ProtoTCP
			case "udp":
				return transport.ProtoUDP
			case "ws": // RFC 7118 §5.2: only on the client's connection (WSK-007)
				return transport.ProtoWS
			case "wss":
				return transport.ProtoWSS
			}
		}
	}
	return 0
}

// protoOfTarget maps a resolver transport name.
func protoOfTarget(t string) transport.Proto {
	switch t {
	case resolve.TLS:
		return transport.ProtoTLS
	case resolve.TCP:
		return transport.ProtoTCP
	}
	return transport.ProtoUDP
}

// domainOf is the name a TLS peer must prove for u: its host when that is
// a name, "" for an IP address (the address itself is then checked).
func domainOf(u syntax.URI) string {
	h := strings.Trim(u.Host, "[]")
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	return strings.ToLower(h)
}

// Hop is where the dialog's next request goes: NextHop's address, with the
// transport the route or remote target asks for (a dialog set up on TLS
// stays on TLS), the connection it came on when it is the same peer, and
// the domain to check on TLS.
func (d *Dialog) Hop() transport.Addr {
	u := d.RemoteTarget
	if len(d.RouteSet) > 0 {
		if na, err := syntax.ParseNameAddr(d.RouteSet[0]); err == nil {
			u = na.URI
		}
	}
	a := transport.Addr{Remote: d.NextHop(), Proto: ProtoOfURI(u), Name: domainOf(u)}
	if a.Proto == 0 && d.Peer.Proto == transport.ProtoTLS {
		a.Proto = transport.ProtoTLS // no downgrade inside a TLS dialog
	}
	if a.Remote == d.Peer.Remote && (a.Proto == 0 || a.Proto == d.Peer.Proto) {
		a.Proto, a.Conn = d.Peer.Proto, d.Peer.Conn
		if a.Name == "" {
			a.Name = d.Peer.Name
		}
	}
	return a
}

// sipsContact turns our Contact into a sips URI for a sips request
// (RFC 5630 §3.1.3, TLS-018).
func sipsContact(c string) string {
	if strings.HasPrefix(c, "sip:") {
		c = "sips:" + c[4:]
	}
	// sips already says TLS; the deprecated parameter does not go with it (RFC 5630 §3.2.2)
	for _, p := range []string{";transport=tls", ";transport=TLS"} {
		c = strings.Replace(c, p, "", 1)
	}
	return c
}
