package wsframe

import (
	"bytes"
	"errors"
	"testing"
)

// Frames go both ways: a client frame is masked and read by the server
// side unmasked; a server frame is not masked; each side refuses the
// other kind (RFC 6455 §5.1). The bot client in vbg/ws reads with the
// same code (its tests and FuzzWSFrame run on it).
// req: WSK-005, WSK-012
func TestFrameDirections(t *testing.T) {
	msg := bytes.Repeat([]byte("sip"), 100) // a 16-bit length
	c := AppendFrame(nil, OpText, msg, [4]byte{9, 8, 7, 6})
	h, p, err := ReadFrame(bytes.NewReader(c), 1<<16, true)
	if err != nil || !h.Fin || h.Op != OpText || !bytes.Equal(p, msg) {
		t.Fatalf("client frame: %v %+v", err, h)
	}
	s := AppendServerFrame(nil, OpBinary, msg)
	if h, p, err := ReadFrame(bytes.NewReader(s), 1<<16, false); err != nil || h.Op != OpBinary || !bytes.Equal(p, msg) {
		t.Fatalf("server frame: %v", err)
	}
	var ce *CloseError
	if _, _, err := ReadFrame(bytes.NewReader(s), 1<<16, true); !errors.As(err, &ce) || ce.Code != CloseProtocol {
		t.Fatalf("unmasked client frame: %v", err)
	}
	if _, _, err := ReadFrame(bytes.NewReader(c), 1<<16, false); !errors.As(err, &ce) || ce.Code != CloseProtocol {
		t.Fatalf("masked server frame: %v", err)
	}
	if _, _, err := ReadFrame(bytes.NewReader(c), 100, true); !errors.As(err, &ce) || ce.Code != CloseTooBig {
		t.Fatalf("too big: %v", err)
	}
	if AcceptKey("dGhlIHNhbXBsZSBub25jZQ==") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatal("accept key")
	}
}

// FuzzWSServerRead reads client frames as the SIP WebSocket transport does.
func FuzzWSServerRead(f *testing.F) {
	f.Add(AppendFrame(nil, OpText, []byte("OPTIONS sip:a SIP/2.0\r\n\r\n"), [4]byte{1, 2, 3, 4}))
	f.Add([]byte{0x81, 0xfe, 0, 200, 1, 2, 3, 4})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		for i := 0; i < 8; i++ {
			if _, _, err := ReadFrame(r, 1<<16, true); err != nil {
				return
			}
		}
	})
}
