package main

import "testing"

// req: HAA-001, HAA-002
func TestNotReady(t *testing.T) {
	for _, c := range []struct {
		up, bot, calls, max int
		want                string
	}{
		{1, -1, 0, 100, ""},
		{0, -1, 0, 100, "no media process"},
		{2, 0, 0, 100, "no bot engine"},
		{2, 1, 89, 100, ""},
		{2, 1, 90, 100, "overloaded"},
		{1, -1, 5000, 0, ""},
	} {
		if got := notReady(c.up, c.bot, c.calls, c.max); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
	if perShardLegs(100, 2) != 112 || perShardLegs(0, 2) != 0 {
		t.Fatal(perShardLegs(100, 2))
	}
}

// Listening beyond loopback needs an access list, or -open (security review
// S3, service review V8).
// req: HAA-005
func TestCheckPeers(t *testing.T) {
	for _, c := range []struct {
		listen, trusted string
		open, ok        bool
	}{
		{"127.0.0.1:5060", "", false, true},
		{"0.0.0.0:5060", "", false, false},
		{"10.0.0.5:5060", "", false, false},
		{"10.0.0.5:5060", "10.0.0.0/24", false, true},
		{"0.0.0.0:5060", "", true, true},
	} {
		if err := checkPeers(c.listen, c.trusted, c.open); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
