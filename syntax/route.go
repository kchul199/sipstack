package syntax

import "strings"

// Routing is what a dispatcher needs to pick a shard.
type Routing struct {
	IsRequest bool
	CallID    string
	Branch    string // branch of the top Via
}

// ExtractRouting reads the Call-ID and the top Via branch of a datagram
// without parsing the body or any other header value. It uses the same start
// line and header scanner as ParseMessage (compact names, folding, any name
// case, repeated headers), so for every datagram ParseMessage accepts both
// give the same answer (SHD-005..007). A version or scheme problem in the
// start line is not reported here; the full parse reports it later.
func ExtractRouting(b []byte, lim Limits) (Routing, error) {
	m, _, _, _, _, err := parseHead(b, lim.withDefaults())
	if err != nil {
		return Routing{}, err
	}
	callID, err := m.CallID()
	if err != nil {
		return Routing{}, err
	}
	vals := m.Headers.Values("Via")
	if len(vals) == 0 {
		return Routing{}, herr(ErrMissingHeader, "Via", "no Via header")
	}
	v, err := parseVia(strings.TrimSpace(vals[0]))
	if err != nil {
		return Routing{}, err
	}
	return Routing{IsRequest: m.IsRequest, CallID: callID, Branch: v.Branch()}, nil
}
