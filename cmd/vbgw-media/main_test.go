package main

import (
	"net/netip"
	"os"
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

// A TCP mctl address off loopback needs a token; a Unix socket does not.
// req: MCT-013
func TestListenAddr(t *testing.T) {
	cases := []struct {
		listen, token, network string
		ok                     bool
	}{
		{"127.0.0.1:7070", "", "tcp", true},
		{"[::1]:7070", "", "tcp", true},
		{"10.0.0.5:7070", "", "", false},
		{"10.0.0.5:7070", "t", "tcp", true},
		{"unix:" + t.TempDir() + "/m.sock", "", "unix", true},
	}
	for _, c := range cases {
		n, _, err := listenAddr(c.listen, c.token)
		if (err == nil) != c.ok || n != c.network {
			t.Errorf("%s token=%q: %q %v", c.listen, c.token, n, err)
		}
	}
}

// A missing farewell file falls back to the chime; a bad one is an error.
// req: HAA-004
func TestLoadFarewell(t *testing.T) {
	if f, err := loadFarewell(""); f != nil || err != nil {
		t.Fatal(f, err)
	}
	if f, err := loadFarewell(t.TempDir() + "/none.wav"); f != nil || err != nil {
		t.Fatal(f, err)
	}
	bad := t.TempDir() + "/bad.wav"
	if err := os.WriteFile(bad, []byte("not a wav"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFarewell(bad); err == nil {
		t.Fatal("bad file accepted")
	}
}
