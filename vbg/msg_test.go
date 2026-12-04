package vbg

import (
	"bytes"
	"reflect"
	"testing"

	"sipstack/vbg/pb"
)

func gwSamples() []*Msg {
	return []*Msg{
		{Type: TStart, SessionID: "c-3-1", Direction: "inbound", To: "1588", CallerIDSource: "pai", Privacy: true,
			Audio: &DefaultAudio, Headers: map[string]string{"X-A": "1", "Diversion": "<sip:x>"}, Version: Version},
		{Type: TAudio, PCM: bytes.Repeat([]byte{1, 2}, 160)},
		{Type: TDTMF, Digit: "5", DurationMs: 120},
		{Type: TMark, Name: "m1", Cleared: true},
		{Type: TTransferResult, OK: true, SIPCode: 200, Reason: "ok"},
		{Type: TEnd, Reason: "caller_hangup"},
		{Type: TEnd, Reason: "caller_hangup", Q850: 16}, // v0.4 (RSN-003)
		{Type: TStart, SessionID: "c-3-2", Direction: "inbound", To: "1588", DivertedFrom: "0215552000", DiversionWhy: "no-answer", // v0.4 (VBG-028)
			Audio: &AudioFormat{Encoding: "pcm16le", Rate: 16000, Channels: 1, FrameMs: 20}, Version: Version},
		{Type: TShutdown, DeadlineMs: 60000, Reason: "gateway_shutdown"},
	}
}

func botSamples() []*Msg {
	return []*Msg{
		{Type: TAudio, PCM: bytes.Repeat([]byte{9}, 640)},
		{Type: TClear},
		{Type: TMark, Name: "m2"},
		{Type: TTransfer, Target: "sip:1002@pbx", Mode: "bridge", Headers: map[string]string{"User-to-User": "abc"}},
		{Type: TSendDTMF, Digits: "12#", DurationMs: 100},
		{Type: THangup, Reason: "done"},
	}
}

// req: VBG-024, VBG-005, VBG-028, RSN-003
func TestProtoRoundTrip(t *testing.T) {
	for _, m := range gwSamples() {
		b, err := EncodeGateway(m)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeGateway(b)
		if err != nil || !reflect.DeepEqual(got, m) {
			t.Fatalf("gateway %s: %+v %v", m.Type, got, err)
		}
	}
	for _, m := range botSamples() {
		b, err := EncodeBot(m)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeBot(b)
		if err != nil || !reflect.DeepEqual(got, m) {
			t.Fatalf("bot %s: %+v %v", m.Type, got, err)
		}
	}
}

// Bytes as protoc would write them, for messages simple enough to compute
// by hand: GatewayMessage{dtmf: {digit: "5", duration_ms: 120}}.
// req: VBG-024
func TestProtoKnownBytes(t *testing.T) {
	b, _ := EncodeGateway(&Msg{Type: TDTMF, Digit: "5", DurationMs: 120})
	if want := []byte{0x1a, 0x05, 0x0a, 0x01, '5', 0x10, 0x78}; !bytes.Equal(b, want) {
		t.Fatalf("% x want % x", b, want)
	}
	// BotMessage{clear: {}}: an empty member still says which one is set
	if b, _ := EncodeBot(&Msg{Type: TClear}); !bytes.Equal(b, []byte{0x12, 0x00}) {
		t.Fatalf("clear % x", b)
	}
}

// Unknown fields and unknown oneof members are skipped; the last oneof
// member wins (VBG-024).
// req: VBG-024
func TestProtoUnknown(t *testing.T) {
	var b []byte
	b = pb.AppendUint(b, 99, 7)                                  // unknown top-level field
	b = pb.AppendMessage(b, 77, []byte{0x08, 0x01})              // unknown member
	sub := pb.AppendString(pb.AppendUint(nil, 50, 1), 1, "late") // unknown inner field
	b = pb.AppendMessage(b, 6, sub)                              // hangup
	m, err := DecodeBot(b)
	if err != nil || m.Type != THangup || m.Reason != "late" {
		t.Fatalf("%+v %v", m, err)
	}
	b2 := append(append([]byte(nil), b...), pb.AppendMessage(nil, 2, nil)...) // then clear
	if m, _ := DecodeBot(b2); m.Type != TClear {
		t.Fatalf("oneof last: %+v", m)
	}
	if m, _ := DecodeBot(pb.AppendUint(nil, 99, 1)); m.Type != "" {
		t.Fatalf("nothing known: %+v", m)
	}
	if _, err := DecodeBot([]byte{0x0a, 0x09}); err == nil {
		t.Fatal("truncated accepted")
	}
}

// req: VBG-005
func TestJSON(t *testing.T) {
	m := &Msg{Type: TStart, SessionID: "s", Direction: "inbound", To: "1588", Privacy: true, Audio: &DefaultAudio, Version: Version}
	b, _ := EncodeJSON(m)
	got, err := DecodeJSON(b)
	if err != nil || !reflect.DeepEqual(got, m) {
		t.Fatalf("%s: %+v %v", b, got, err)
	}
	if m, err := DecodeJSON([]byte(`{"type":"whatever","new_field":1}`)); err != nil || m.Type != "whatever" {
		t.Fatal("unknown type must decode (and be ignored by the session)")
	}
	for _, bad := range []string{`{}`, `[1]`, `{"type":"audio"}`, `nope`} {
		if _, err := DecodeJSON([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func FuzzPB(f *testing.F) {
	for _, m := range botSamples() {
		b, _ := EncodeBot(m)
		f.Add(b)
	}
	for _, m := range gwSamples() {
		b, _ := EncodeGateway(m)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, err := DecodeBot(b); err == nil && m.Type != "" {
			if _, err := EncodeBot(m); err != nil {
				t.Fatal(err)
			}
		}
		_, _ = DecodeGateway(b)
	})
}
