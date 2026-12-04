package syntax

import "testing"

// The Q.850 cause of Reason headers: one or several, in any order, with a
// quoted text that holds separators; bad values are no cause (RSN-001).
// req: RSN-001
func TestQ850Cause(t *testing.T) {
	for _, c := range []struct {
		hdrs []string
		want int
	}{
		{[]string{`Q.850;cause=16;text="Normal call clearing"`}, 16},
		{[]string{`SIP;cause=200;text="Call completed elsewhere", Q.850;cause=26`}, 26},
		{[]string{`SIP;cause=487`, `q.850 ; CAUSE = 17`}, 17},
		{[]string{`Q.850;text="a, b; c";cause=34`}, 34},
		{[]string{`Q.850;cause=0`}, 0},
		{[]string{`Q.850;cause=128`}, 0},
		{[]string{`Q.850;cause=x`}, 0},
		{[]string{`SIP;cause=480`}, 0},
		{nil, 0},
	} {
		m := &Message{IsRequest: true, Method: "BYE"}
		for _, h := range c.hdrs {
			m.Headers.Add("Reason", h)
		}
		if got := Q850Cause(m); got != c.want {
			t.Errorf("%q: %d, want %d", c.hdrs, got, c.want)
		}
	}
}
