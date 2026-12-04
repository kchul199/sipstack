// Package wsframe is WebSocket framing (RFC 6455 §5): the opening
// handshake's accept key, frames for both directions and the close codes.
// The bot engine client (vbg/ws) and the SIP WebSocket transport (RFC 7118,
// transport) share it (WSK-012).
package wsframe

import (
	"crypto/sha1" //nolint:gosec // RFC 6455 §4.2.2 requires SHA-1 for Sec-WebSocket-Accept (not a security use)
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
)

// Opcodes (§5.2).
const (
	OpCont   = 0x0
	OpText   = 0x1
	OpBinary = 0x2
	OpClose  = 0x8
	OpPing   = 0x9
	OpPong   = 0xA
)

// Close codes (§7.4.1).
const (
	CloseNormal    = 1000
	CloseGoingAway = 1001
	CloseProtocol  = 1002
	CloseBadData   = 1007
	ClosePolicy    = 1008
	CloseTooBig    = 1009
	CloseNoStatus  = 1005
	CloseAbnormal  = 1006
	acceptGUID     = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// CloseError is the close frame the peer sent, or the one we sent.
type CloseError struct {
	Code   int
	Reason string
}

func (e *CloseError) Error() string { return fmt.Sprintf("ws: close %d %s", e.Code, e.Reason) }

// AcceptKey is Sec-WebSocket-Accept for key (§4.2.2).
func AcceptKey(key string) string {
	h := sha1.Sum([]byte(key + acceptGUID)) //nolint:gosec // RFC 6455 §4.2.2
	return base64.StdEncoding.EncodeToString(h[:])
}

// AppendFrame appends one client frame: FIN set, masked with key (§5.2, §5.3).
func AppendFrame(b []byte, op int, payload []byte, key [4]byte) []byte {
	b = appendHead(b, op, len(payload), 0x80)
	b = append(b, key[:]...)
	start := len(b)
	b = append(b, payload...)
	for i := range payload {
		b[start+i] ^= key[i&3]
	}
	return b
}

// AppendServerFrame appends one server frame: FIN set, not masked (§5.1).
func AppendServerFrame(b []byte, op int, payload []byte) []byte {
	return append(appendHead(b, op, len(payload), 0), payload...)
}

func appendHead(b []byte, op, n int, mask byte) []byte {
	b = append(b, 0x80|byte(op))
	switch {
	case n < 126:
		b = append(b, mask|byte(n))
	case n <= 0xffff:
		b = append(b, mask|126, byte(n>>8), byte(n))
	default:
		b = append(b, mask|127)
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	return b
}

// Header is what a frame says about itself.
type Header struct {
	Fin bool
	Op  int
}

// ReadFrame reads one frame. masked says what the peer must do: a server
// reads masked client frames (and unmasks them), a client reads unmasked
// server frames; the other kind is a protocol error (§5.1, WSK-005).
// Reserved bits, a length that is not minimal, and a control frame that is
// fragmented or longer than 125 bytes are errors too; a frame over max is
// CloseTooBig. Errors that close the connection are *CloseError.
func ReadFrame(r io.Reader, max int, masked bool) (Header, []byte, error) {
	var h Header
	var b [8]byte
	if _, err := io.ReadFull(r, b[:2]); err != nil {
		return h, nil, err
	}
	h.Fin, h.Op = b[0]&0x80 != 0, int(b[0]&0x0f)
	if b[0]&0x70 != 0 {
		return h, nil, &CloseError{Code: CloseProtocol, Reason: "reserved bits"}
	}
	if m := b[1]&0x80 != 0; m != masked {
		if m {
			return h, nil, &CloseError{Code: CloseProtocol, Reason: "masked server frame"}
		}
		return h, nil, &CloseError{Code: CloseProtocol, Reason: "unmasked client frame"}
	}
	n := uint64(b[1] & 0x7f)
	switch n {
	case 126:
		if _, err := io.ReadFull(r, b[:2]); err != nil {
			return h, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:2]))
		if n < 126 {
			return h, nil, &CloseError{Code: CloseProtocol, Reason: "length not minimal"}
		}
	case 127:
		if _, err := io.ReadFull(r, b[:8]); err != nil {
			return h, nil, err
		}
		n = binary.BigEndian.Uint64(b[:8])
		if n>>63 != 0 || n <= 0xffff {
			return h, nil, &CloseError{Code: CloseProtocol, Reason: "bad 64-bit length"}
		}
	}
	if h.Op >= 8 {
		if !h.Fin || n > 125 {
			return h, nil, &CloseError{Code: CloseProtocol, Reason: "bad control frame"}
		}
	}
	if n > uint64(max) {
		return h, nil, &CloseError{Code: CloseTooBig, Reason: "frame too big"}
	}
	var key [4]byte
	if masked {
		if _, err := io.ReadFull(r, key[:]); err != nil {
			return h, nil, err
		}
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return h, nil, err
	}
	if masked {
		for i := range p {
			p[i] ^= key[i&3]
		}
	}
	return h, p, nil
}

// ValidCloseCode reports whether a close frame may carry code (§7.4).
func ValidCloseCode(code int) bool {
	switch {
	case code >= 3000 && code <= 4999:
		return true
	case code >= 1000 && code <= 1014:
		return code != 1004 && code != 1005 && code != 1006
	}
	return false
}
