// Package vbg connects a call's media to a bot engine (docs/vbgw-protocol.md,
// VBG). The gateway is the client (D-27): a WebSocket connection or a gRPC
// stream per call carries the same messages. It lives in the media process
// (D-24) and knows nothing of SIP.
package vbg

import (
	"encoding/json"
	"errors"
	"sort"
	"strconv"

	"sipstack/vbg/pb"
)

// Message types (vbgw-protocol.md 2장).
const (
	// gateway to bot
	TStart          = "start"
	TDTMF           = "dtmf"
	TTransferResult = "transfer_result"
	TEnd            = "end"
	TShutdown       = "shutdown" // 0.3: the gateway is stopping; finish by deadline_ms
	// bot to gateway
	TClear    = "clear"
	TTransfer = "transfer"
	TSendDTMF = "send_dtmf"
	THangup   = "hangup"
	// both
	TAudio = "audio"
	TMark  = "mark"
)

// Version is the protocol version in start.
const Version = "0.3" // 0.2: transfer mode "attended"; 0.3: shutdown notice

// FrameBytes is one 20 ms frame of 8 kHz 16-bit PCM (VBG-002).
const FrameBytes = 320

// AudioFormat describes the PCM stream.
type AudioFormat struct {
	Encoding string `json:"encoding"`
	Rate     uint32 `json:"rate"`
	Channels uint32 `json:"channels"`
	FrameMs  uint32 `json:"frame_ms"`
}

// DefaultAudio is the only format of v0.
var DefaultAudio = AudioFormat{Encoding: "pcm16le", Rate: 8000, Channels: 1, FrameMs: 20}

// Msg is one message in either direction. Type says which fields matter;
// an audio message carries PCM only. The JSON form is the WebSocket text
// frame; PCM goes in binary frames.
type Msg struct {
	Type           string            `json:"type"`
	SessionID      string            `json:"session_id,omitempty"`
	Direction      string            `json:"direction,omitempty"`
	From           string            `json:"from,omitempty"`
	To             string            `json:"to,omitempty"`
	CallerIDSource string            `json:"caller_id_source,omitempty"`
	Privacy        bool              `json:"privacy,omitempty"`
	Audio          *AudioFormat      `json:"audio,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Version        string            `json:"version,omitempty"`
	Digit          string            `json:"digit,omitempty"`
	DurationMs     uint32            `json:"duration_ms,omitempty"`
	Name           string            `json:"name,omitempty"`
	Cleared        bool              `json:"cleared,omitempty"`
	OK             bool              `json:"ok,omitempty"`
	SIPCode        uint32            `json:"sip_code,omitempty"`
	Reason         string            `json:"reason,omitempty"`
	Target         string            `json:"target,omitempty"`
	Mode           string            `json:"mode,omitempty"`
	Digits         string            `json:"digits,omitempty"`
	DeadlineMs     uint32            `json:"deadline_ms,omitempty"`
	PCM            []byte            `json:"-"`
}

// ErrMessage is a message the decoder cannot use.
var ErrMessage = errors.New("vbg: bad message")

// MarshalJSON-free helpers: the JSON form is plain encoding/json.

// DecodeJSON reads a control message (WebSocket text frame).
func DecodeJSON(b []byte) (*Msg, error) {
	m := &Msg{}
	if err := json.Unmarshal(b, m); err != nil {
		return nil, ErrMessage
	}
	if m.Type == "" || m.Type == TAudio {
		return nil, ErrMessage
	}
	return m, nil
}

// EncodeJSON writes a control message.
func EncodeJSON(m *Msg) ([]byte, error) { return json.Marshal(m) }

// oneof numbers of vbgw.proto
var gwNum = map[string]int{TStart: 1, TAudio: 2, TDTMF: 3, TMark: 4, TTransferResult: 5, TEnd: 6, TShutdown: 7}
var botNum = map[string]int{TAudio: 1, TClear: 2, TMark: 3, TTransfer: 4, TSendDTMF: 5, THangup: 6}

func invert(m map[string]int) map[int]string {
	out := map[int]string{}
	for k, v := range m {
		out[v] = k
	}
	return out
}

var gwType, botType = invert(gwNum), invert(botNum)

func appendMap(b []byte, num int, h map[string]string) []byte {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys) // stable bytes
	for _, k := range keys {
		var e []byte
		e = pb.AppendString(e, 1, k)
		e = pb.AppendString(e, 2, h[k])
		b = pb.AppendMessage(b, num, e)
	}
	return b
}

// body is the sub-message of m for its type.
func body(m *Msg, toBot bool) []byte {
	var b []byte
	switch m.Type {
	case TStart:
		b = pb.AppendString(b, 1, m.SessionID)
		b = pb.AppendString(b, 2, m.Direction)
		b = pb.AppendString(b, 3, m.From)
		b = pb.AppendString(b, 4, m.To)
		b = pb.AppendString(b, 5, m.CallerIDSource)
		b = pb.AppendBool(b, 6, m.Privacy)
		if m.Audio != nil {
			var a []byte
			a = pb.AppendString(a, 1, m.Audio.Encoding)
			a = pb.AppendUint(a, 2, uint64(m.Audio.Rate))
			a = pb.AppendUint(a, 3, uint64(m.Audio.Channels))
			a = pb.AppendUint(a, 4, uint64(m.Audio.FrameMs))
			b = pb.AppendMessage(b, 7, a)
		}
		b = appendMap(b, 8, m.Headers)
		b = pb.AppendString(b, 9, m.Version)
	case TAudio:
		if len(m.PCM) > 0 {
			b = pb.AppendBytes(b, 1, m.PCM)
		}
	case TDTMF:
		b = pb.AppendString(b, 1, m.Digit)
		b = pb.AppendUint(b, 2, uint64(m.DurationMs))
	case TMark:
		b = pb.AppendString(b, 1, m.Name)
		if toBot {
			b = pb.AppendBool(b, 2, m.Cleared)
		}
	case TTransferResult:
		b = pb.AppendBool(b, 1, m.OK)
		b = pb.AppendUint(b, 2, uint64(m.SIPCode))
		b = pb.AppendString(b, 3, m.Reason)
	case TEnd:
		b = pb.AppendString(b, 1, m.Reason)
		b = pb.AppendUint(b, 2, uint64(m.SIPCode))
	case TTransfer:
		b = pb.AppendString(b, 1, m.Target)
		b = pb.AppendString(b, 2, m.Mode)
		b = appendMap(b, 3, m.Headers)
	case TSendDTMF:
		b = pb.AppendString(b, 1, m.Digits)
		b = pb.AppendUint(b, 2, uint64(m.DurationMs))
	case THangup:
		b = pb.AppendString(b, 1, m.Reason)
	case TShutdown:
		b = pb.AppendUint(b, 1, uint64(m.DeadlineMs))
		b = pb.AppendString(b, 2, m.Reason)
	}
	return b
}

// EncodeGateway writes a GatewayMessage.
func EncodeGateway(m *Msg) ([]byte, error) {
	n, ok := gwNum[m.Type]
	if !ok {
		return nil, ErrMessage
	}
	return pb.AppendMessage(nil, n, body(m, true)), nil
}

// EncodeBot writes a BotMessage (for test bot engines).
func EncodeBot(m *Msg) ([]byte, error) {
	n, ok := botNum[m.Type]
	if !ok {
		return nil, ErrMessage
	}
	return pb.AppendMessage(nil, n, body(m, false)), nil
}

// DecodeGateway reads a GatewayMessage. A message whose oneof member we do
// not know has Type "" (the caller ignores and counts it, VBG-005).
func DecodeGateway(b []byte) (*Msg, error) { return decode(b, gwType) }

// DecodeBot reads a BotMessage.
func DecodeBot(b []byte) (*Msg, error) { return decode(b, botType) }

func decode(b []byte, types map[int]string) (*Msg, error) {
	m := &Msg{}
	r := pb.NewReader(b)
	for f, ok := r.Next(); ok; f, ok = r.Next() {
		t, known := types[f.Num]
		if !known || f.Type != pb.Bytes {
			continue // unknown field: skipped (VBG-024)
		}
		m.Type = t // oneof: the last one wins
		*m = Msg{Type: t}
		if err := decodeBody(m, f.Data); err != nil {
			return nil, err
		}
	}
	if r.Err() != nil {
		return nil, ErrMessage
	}
	return m, nil
}

func readMap(dst *map[string]string, b []byte) error {
	var k, v string
	r := pb.NewReader(b)
	for f, ok := r.Next(); ok; f, ok = r.Next() {
		if f.Type != pb.Bytes {
			continue
		}
		switch f.Num {
		case 1:
			k = string(f.Data)
		case 2:
			v = string(f.Data)
		}
	}
	if r.Err() != nil {
		return ErrMessage
	}
	if *dst == nil {
		*dst = map[string]string{}
	}
	(*dst)[k] = v
	return nil
}

func decodeBody(m *Msg, b []byte) error {
	r := pb.NewReader(b)
	for f, ok := r.Next(); ok; f, ok = r.Next() {
		s := func(dst *string) {
			if f.Type == pb.Bytes {
				*dst = string(f.Data)
			}
		}
		u := func(dst *uint32) {
			if f.Type == pb.Varint {
				*dst = uint32(f.U)
			}
		}
		bl := func(dst *bool) {
			if f.Type == pb.Varint {
				*dst = f.U != 0
			}
		}
		switch m.Type + ":" + strconv.Itoa(f.Num) {
		case "start:1":
			s(&m.SessionID)
		case "start:2":
			s(&m.Direction)
		case "start:3":
			s(&m.From)
		case "start:4":
			s(&m.To)
		case "start:5":
			s(&m.CallerIDSource)
		case "start:6":
			bl(&m.Privacy)
		case "start:7":
			if f.Type == pb.Bytes {
				a := &AudioFormat{}
				ar := pb.NewReader(f.Data)
				for g, ok := ar.Next(); ok; g, ok = ar.Next() {
					switch {
					case g.Num == 1 && g.Type == pb.Bytes:
						a.Encoding = string(g.Data)
					case g.Num == 2 && g.Type == pb.Varint:
						a.Rate = uint32(g.U)
					case g.Num == 3 && g.Type == pb.Varint:
						a.Channels = uint32(g.U)
					case g.Num == 4 && g.Type == pb.Varint:
						a.FrameMs = uint32(g.U)
					}
				}
				if ar.Err() != nil {
					return ErrMessage
				}
				m.Audio = a
			}
		case "start:8", "transfer:3":
			if f.Type == pb.Bytes {
				if err := readMap(&m.Headers, f.Data); err != nil {
					return err
				}
			}
		case "start:9":
			s(&m.Version)
		case "audio:1":
			if f.Type == pb.Bytes {
				m.PCM = append([]byte(nil), f.Data...)
			}
		case "dtmf:1":
			s(&m.Digit)
		case "dtmf:2", "send_dtmf:2":
			u(&m.DurationMs)
		case "mark:1":
			s(&m.Name)
		case "mark:2":
			bl(&m.Cleared)
		case "transfer_result:1":
			bl(&m.OK)
		case "transfer_result:2", "end:2":
			u(&m.SIPCode)
		case "transfer_result:3", "end:1", "hangup:1":
			s(&m.Reason)
		case "transfer:1":
			s(&m.Target)
		case "transfer:2":
			s(&m.Mode)
		case "send_dtmf:1":
			s(&m.Digits)
		case "shutdown:1":
			u(&m.DeadlineMs)
		case "shutdown:2":
			s(&m.Reason)
		}
	}
	if r.Err() != nil {
		return ErrMessage
	}
	return nil
}
