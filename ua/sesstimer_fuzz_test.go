package ua

import (
	"testing"

	"sipstack/syntax"
)

// FuzzSessionHeaders: odd Session-Expires and Min-SE values never panic and a
// parsed interval is never negative.
func FuzzSessionHeaders(f *testing.F) {
	f.Add("1800;refresher=uac", "90")
	f.Add("", "-1")
	f.Add("99999999999999999999", ";;")
	f.Fuzz(func(t *testing.T, se, min string) {
		m := &syntax.Message{IsRequest: true, Method: "INVITE"}
		m.Headers.Add("Session-Expires", se)
		m.Headers.Add("Min-SE", min)
		if d, _, ok := parseSE(m); ok && d < 0 {
			t.Fatalf("negative %v", d)
		}
		if d, ok := parseMinSE(m); ok && d < 0 {
			t.Fatalf("negative %v", d)
		}
	})
}
