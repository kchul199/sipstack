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
