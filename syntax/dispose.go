package syntax

// TransportKind selects the error policy column of design chapter 4.
type TransportKind int

const (
	Datagram TransportKind = iota // UDP
	Stream                        // TCP, TLS, WS
)

// Action is what the transport layer should do with a message that failed to parse.
type Action struct {
	Respond int  // status code to answer with; 0 means send nothing
	Close   bool // close the connection afterwards (stream transports only)
}

// Dispose applies the error policy table of design chapter 4 (SYN-030).
//
// partial is the message returned by ParseMessage alongside the error (nil if
// none). err must be the error ParseMessage returned.
//
//	structural error / size limit:  datagram -> drop;   stream -> respond, then close
//	mandatory header missing/bad:   datagram -> 400 only for a request whose Via is readable;
//	                                stream   -> 400 for a request, keep the connection
//	bad version:                    request -> 505 (datagram: only if Via readable); response -> drop
func Dispose(err error, partial *Message, t TransportKind) Action {
	pe, ok := AsParseError(err)
	if !ok {
		return Action{}
	}
	if pe.Code.Structural() {
		if t == Datagram {
			return Action{}
		}
		return Action{Respond: pe.Status(), Close: true}
	}
	if partial == nil || !partial.IsRequest {
		return Action{} // responses are never answered
	}
	if partial.Method == "ACK" {
		return Action{} // an ACK is never answered (RFC 3261 §17.1.1.3, §17.2.1)
	}
	if t == Datagram {
		if v, verr := partial.Via(); verr != nil || len(v) == 0 {
			return Action{}
		}
	}
	return Action{Respond: pe.Status()}
}
