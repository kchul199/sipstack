package ua

import (
	"net/netip"
	"testing"

	"sipstack/syntax"
	"sipstack/transport"
)

// A dialog with a WebSocket client: its Contact is an .invalid host, so
// the next request goes on the connection the client opened (RFC 7118 §5.2).
// req: WSK-007
func TestHopWebSocket(t *testing.T) {
	u, err := syntax.ParseURI("sip:web@df7jal23ls0d.invalid;transport=ws")
	if err != nil {
		t.Fatal(err)
	}
	peer := transport.Addr{Proto: transport.ProtoWS, Remote: netip.MustParseAddrPort("192.0.2.7:51000"), Conn: 7}
	d := &Dialog{RemoteTarget: u, Peer: peer}
	if h := d.Hop(); h.Proto != transport.ProtoWS || h.Conn != 7 || h.Remote != peer.Remote {
		t.Fatalf("hop %+v", h)
	}
	if ProtoOfURI(u) != transport.ProtoWS {
		t.Fatal("transport=ws")
	}
	u.Params[0].Value = "wss"
	if ProtoOfURI(u) != transport.ProtoWSS {
		t.Fatal("transport=wss")
	}
}
