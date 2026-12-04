// Package transport moves SIP messages over the network. It knows framing and
// connections, not SIP semantics (design chapter 5).
package transport

import (
	"context"
	"net/netip"
	"time"

	"sipstack/syntax"
)

// Proto is the transport protocol.
type Proto uint8

const (
	ProtoUDP Proto = iota + 1
	ProtoTCP
	ProtoTLS
	ProtoWS
	ProtoWSS
)

func (p Proto) String() string {
	switch p {
	case ProtoUDP:
		return "UDP"
	case ProtoTCP:
		return "TCP"
	case ProtoTLS:
		return "TLS"
	case ProtoWS:
		return "WS"
	case ProtoWSS:
		return "WSS"
	}
	return "?"
}

// Reliable reports whether the protocol retransmits by itself (RFC 3261 §17).
func (p Proto) Reliable() bool { return p != ProtoUDP }

// ConnID identifies a connection of a stream transport.
type ConnID uint64

// Addr is a network endpoint.
type Addr struct {
	Proto  Proto
	Remote netip.AddrPort
	Local  netip.AddrPort
	Conn   ConnID // stream transports only
	// Name is, for TLS, the SIP domain a new connection's certificate must
	// name (RFC 5922; empty: Remote's IP) and, on what we receive, the domain
	// the client's certificate was verified for (TLS-012, TLS-016).
	Name string
}

// Inbound is a received message with where it came from.
type Inbound struct {
	Msg *syntax.Message
	Src Addr
	At  time.Time
}

// Handler receives what the transport reads.
type Handler interface {
	OnMessage(in Inbound)
	OnConnClosed(id ConnID, err error)
}

// Transport sends and receives SIP messages.
type Transport interface {
	Start(ctx context.Context, h Handler) error
	Send(ctx context.Context, dst Addr, m *syntax.Message) error
	Stop(ctx context.Context) error
}
