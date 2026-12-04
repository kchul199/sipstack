package syntax

import (
	"strconv"
	"strings"
)

// Q850Cause is the Q.850 cause value of the message's Reason header
// (RFC 3326 §2: Reason: Q.850;cause=16;text="..."), 0 without one. Several
// Reasons may come in one header or several; the first Q.850 one counts.
// A cause outside 1..127 or a value that is not a number is no cause
// (RSN-001).
func Q850Cause(m *Message) int {
	for _, v := range m.Headers.Values("Reason") {
		for _, r := range splitQuoted(v, ',') {
			parts := splitQuoted(r, ';')
			if len(parts) == 0 || !strings.EqualFold(strings.TrimSpace(parts[0]), "Q.850") {
				continue
			}
			for _, p := range parts[1:] {
				k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(k), "cause") {
					continue
				}
				if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n >= 1 && n <= 127 {
					return n
				}
				return 0
			}
		}
	}
	return 0
}

// splitQuoted splits s at sep outside double quotes.
func splitQuoted(s string, sep byte) []string {
	var out []string
	q, start := false, 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && q:
			i++
		case s[i] == '"':
			q = !q
		case s[i] == sep && !q:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}
