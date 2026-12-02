package transport

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"

	"sipstack/syntax"
)

// ErrNeedResolve is returned by ResponseDest when the response must go to a
// host name; resolving it is the resolver's job (RFC 3263).
var ErrNeedResolve = errors.New("transport: response destination is a host name")

// ErrBadDest means the Via names an address no response may go to (port 0,
// unspecified, multicast, or an address with a zone).
var ErrBadDest = errors.New("transport: response destination not allowed")

// RandomTag returns a random To tag for responses made without a transaction.
func RandomTag() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "e" // only reachable if the system random source fails
	}
	return hex.EncodeToString(b[:])
}

// DefaultPort is the port to use when a Via sent-by has none: 5060, and 5061
// for TLS (RFC 3261 §18.2.2, §19.1.2).
func DefaultPort(viaTransport string) int {
	if viaTransport == "TLS" {
		return 5061
	}
	return 5060
}

// ResponseDest chooses where a UDP response goes, from the top Via of the
// request it answers (RFC 3261 §18.2.2, RFC 3581 §4): the "received" address
// if present, else the sent-by host; the "rport" value as port if it has a
// value, else the sent-by port, else the default port.
func ResponseDest(v syntax.Via) (netip.AddrPort, error) {
	host := v.Host
	if r := v.Received(); r != "" {
		host = r
	}
	// RFC 5118 §4.5: "received" may come with or without brackets.
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, ErrNeedResolve
	}
	if addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.AddrPort{}, ErrBadDest
	}
	port := v.Port
	if present, rp := v.Rport(); present && rp > 0 {
		port = rp
	}
	if port == 0 {
		port = DefaultPort(v.Transport)
	}
	if port < 1 || port > 65535 {
		return netip.AddrPort{}, ErrBadDest
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
}

// StreamDest is where a response goes when the connection the request came on
// is gone (RFC 3261 §18.2.2, TCP-015, TCP-017): the "received" address, else
// the sent-by host; the port is the sent-by port, or the default (rport is a UDP
// matter). maddr is ignored (decision D-9): the peer could point it at a third
// party and make us connect there (TCP-017). A host name returns ErrNeedResolve:
// finding its address is the resolver's job (RFC 3263, TCP-016).
func StreamDest(v syntax.Via) (netip.AddrPort, error) {
	host := v.Host
	if r := v.Received(); r != "" {
		host = r
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, ErrNeedResolve
	}
	if addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.AddrPort{}, ErrBadDest
	}
	port := v.Port
	if port == 0 {
		port = DefaultPort(v.Transport)
	}
	if port < 1 || port > 65535 {
		return netip.AddrPort{}, ErrBadDest
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
}
