package syntax

// Limits are the bounds the parser enforces. A zero field means "use the default".
type Limits struct {
	MaxMessageSize int // whole datagram or message
	MaxHeaderLine  int // one header line including folded continuations
	MaxHeaders     int // number of header lines (after unfolding)
	MaxBody        int
	MaxViaHops     int // number of Via values
}

// DefaultLimits are the initial values from design chapter 4.
func DefaultLimits() Limits {
	return Limits{MaxMessageSize: 64 << 10, MaxHeaderLine: 8 << 10, MaxHeaders: 128, MaxBody: 32 << 10, MaxViaHops: 70}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxMessageSize <= 0 {
		l.MaxMessageSize = d.MaxMessageSize
	}
	if l.MaxHeaderLine <= 0 {
		l.MaxHeaderLine = d.MaxHeaderLine
	}
	if l.MaxHeaders <= 0 {
		l.MaxHeaders = d.MaxHeaders
	}
	if l.MaxBody <= 0 {
		l.MaxBody = d.MaxBody
	}
	if l.MaxViaHops <= 0 {
		l.MaxViaHops = d.MaxViaHops
	}
	return l
}
