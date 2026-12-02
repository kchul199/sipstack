package main

import (
	"net/netip"
	"testing"
)

// -media-ip must be a unicast address of this host (service review V2).
// req: MCT-005
func TestCheckMediaIP(t *testing.T) {
	if err := checkMediaIP(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"0.0.0.0", "224.0.0.1", "192.0.2.123"} {
		if checkMediaIP(netip.MustParseAddr(s)) == nil {
			t.Errorf("%s accepted", s)
		}
	}
}
