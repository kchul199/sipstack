// Package mctl is the control protocol between the signalling process
// (cmd/vbgw) and a media process (cmd/vbgw-media), v0 (docs/mctl-protocol.md,
// D-24, D-29, MCT-002..014). Frames are a 4-byte big-endian length and one
// JSON object. It uses the standard library only and is shared by both sides.
package mctl

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Version is the protocol version sent in hello; the major part must match.
const Version = "0.1"

// MaxFrame is the largest frame body (MCT-002).
const MaxFrame = 65536

// Message kinds (field t).
const (
	KindHello = "hello"
	KindCmd   = "cmd"
	KindRes   = "res"
	KindEvt   = "evt"
	KindPing  = "ping"
	KindPong  = "pong"
)

// Roles in hello.
const (
	RoleSignal = "signal"
	RoleMedia  = "media"
)

// Error codes (mctl-protocol.md 4장).
const (
	ErrBadArgs        = "bad_args"
	ErrUnknownCall    = "unknown_call"
	ErrStaleEpoch     = "stale_epoch"
	ErrNoPorts        = "no_ports"
	ErrDraining       = "draining"
	ErrLimit          = "limit"
	ErrBotUnavailable = "bot_unavailable"
	ErrCodec          = "codec"
	ErrVersion        = "version"
	ErrUnknownOp      = "unknown_op"
	ErrAuth           = "auth"
)

// Error is the err field of a failed response.
type Error struct {
	Code string `json:"code"`
	Msg  string `json:"msg,omitempty"`
}

func (e *Error) Error() string {
	if e.Msg == "" {
		return "mctl: " + e.Code
	}
	return "mctl: " + e.Code + ": " + e.Msg
}

// Msg is one frame. Fields not used by a kind stay empty.
type Msg struct {
	T    string          `json:"t"`
	ID   uint64          `json:"id,omitempty"`
	Op   string          `json:"op,omitempty"`
	Call string          `json:"call,omitempty"`
	Seq  uint64          `json:"seq,omitempty"`
	OK   bool            `json:"ok,omitempty"`
	A    json.RawMessage `json:"a,omitempty"`
	Err  *Error          `json:"err,omitempty"`

	// hello
	V        string `json:"v,omitempty"`
	Role     string `json:"role,omitempty"`
	Node     string `json:"node,omitempty"`
	Epoch    uint64 `json:"epoch,omitempty"`
	Token    string `json:"token,omitempty"`
	Addr     string `json:"addr,omitempty"`
	Ports    []int  `json:"ports,omitempty"`
	Calls    int    `json:"calls,omitempty"`
	Draining bool   `json:"draining,omitempty"`
}

// ErrFrame is returned for a frame that breaks the framing rules.
var ErrFrame = errors.New("mctl: bad frame")

// WriteFrame writes m as one frame.
func WriteFrame(w io.Writer, m *Msg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) > MaxFrame {
		return ErrFrame
	}
	out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(b)), uint32(len(b)))
	_, err = w.Write(append(out, b...))
	return err
}

// ReadFrame reads one frame. A length of 0 or over MaxFrame, or a body that
// is not a JSON object with a known kind, is ErrFrame: the caller closes the
// connection (MCT-002).
func ReadFrame(r io.Reader) (*Msg, error) {
	var l [4]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(l[:])
	if n == 0 || n > MaxFrame {
		return nil, ErrFrame
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return Decode(b)
}

// Decode parses a frame body.
func Decode(b []byte) (*Msg, error) {
	var m Msg
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, ErrFrame
	}
	switch m.T {
	case KindHello, KindCmd, KindRes, KindEvt, KindPing, KindPong:
	default:
		return nil, ErrFrame
	}
	return &m, nil
}

// major is the part of a version before the dot.
func major(v string) string {
	m, _, _ := strings.Cut(v, ".")
	return m
}
