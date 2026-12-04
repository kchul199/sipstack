package ua

import "testing"

// The dtmf-relay body both ways: Signal and Duration, 10 and 11 for * and #.
// req: CMP-004
func TestDTMFRelayBody(t *testing.T) {
	for in, want := range map[string]byte{"Signal=5\r\nDuration=160\r\n": '5', "signal= 10\n": '*', "Signal=11": '#', "Signal=a": 'A'} {
		d, _, err := ParseDTMFRelay([]byte(in))
		if err != nil || d != want {
			t.Fatalf("%q: %c %v", in, d, err)
		}
	}
	for _, bad := range []string{"", "Signal=12", "Signal=x", "Duration=100"} {
		if _, _, err := ParseDTMFRelay([]byte(bad)); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	d, ms, err := ParseDTMFRelay(DTMFRelayBody('#', 250))
	if err != nil || d != '#' || ms != 250 {
		t.Fatal(d, ms, err)
	}
}
