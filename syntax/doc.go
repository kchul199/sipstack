// Package syntax converts between bytes and SIP messages (RFC 3261 §7, §19, §20).
//
// It does no I/O, keeps no state and knows nothing about time. The same input
// bytes always give the same result. Header values are parsed lazily and the
// original bytes of untouched headers are preserved for serialization.
//
// Datagram semantics: ParseMessage treats its input as exactly one datagram
// (RFC 3261 §18.3). Stream transports must frame messages first (using the
// Content-Length of the header block) and then hand each complete message to
// ParseMessage.
package syntax
