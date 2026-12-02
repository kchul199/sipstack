package transaction

import (
	"errors"

	"sipstack/internal/shard"
	"sipstack/syntax"
	"sipstack/transport"
)

// State is a transaction state. The four machines share the names.
type State int

const (
	Calling State = iota + 1
	Trying
	Proceeding
	Completed
	Confirmed
	Accepted
	Terminated
)

func (s State) String() string {
	return [...]string{"?", "Calling", "Trying", "Proceeding", "Completed", "Confirmed", "Accepted", "Terminated"}[s]
}

// Key identifies a transaction. SentBy is used by server transactions only.
type Key struct {
	Branch string
	SentBy string
	Method syntax.Method // ACK is normalized to INVITE
}

// Tx is what every transaction offers.
type Tx interface {
	Key() Key
	State() State
}

// ServerTx is a server transaction.
type ServerTx interface {
	Tx
	Request() *syntax.Message
	// Respond sends a response. It fails if the state does not allow it.
	//
	// WARNING for INVITE: a 2xx sent here goes out once. The transaction does
	// NOT retransmit it (RFC 3261 §13.3.1.4, RFC 6026), and the ACK for it
	// arrives as a new transaction (OnStray). A TU that answers an INVITE with
	// 2xx must therefore use ua.UAS.Accept, which retransmits until the ACK
	// comes, matches the ACK and ends the call with a BYE after 64*T1. Only
	// 1xx and 3xx-6xx responses are safe to send with Respond directly.
	Respond(resp *syntax.Message) error
}

// ClientTx is a client transaction.
type ClientTx interface {
	Tx
	Request() *syntax.Message
}

// TU is the transaction user. Every callback runs on the shard goroutine and
// must not block.
type TU interface {
	OnRequest(tx ServerTx, req *syntax.Message)
	OnResponse(tx ClientTx, resp *syntax.Message)
	OnTimeout(tx Tx)
	OnTransportError(tx Tx, err error)
	OnTerminated(tx Tx)
	// OnStray gets messages no transaction matches: the ACK for a 2xx, late responses.
	OnStray(in transport.Inbound)
}

// CancelHandler is an optional TU interface. A CANCEL request is delivered
// through it, with the INVITE server transaction it targets (nil when there
// is none: answer 481, MAT-07/08). Without it, CANCEL arrives at OnRequest.
type CancelHandler interface {
	OnCancel(cancel ServerTx, target ServerTx)
}

var (
	// ErrBadState is returned when a response is not allowed in the current state.
	ErrBadState = errors.New("transaction: response not allowed in this state")
	// ErrProvisional is returned for a non-100 1xx on a non-INVITE server transaction (RFC 4320, NIST-12).
	ErrProvisional = errors.New("transaction: only 100 may be sent as provisional response to a non-INVITE request")
	// ErrNoVia is returned for a request without a usable top Via.
	ErrNoVia = errors.New("transaction: request has no Via with a branch")
)

// stopTimer cancels a timer and clears the variable.
func stopTimer(t *shard.Timer) {
	if *t != nil {
		(*t).Stop()
		*t = nil
	}
}

var (
	// ErrNoTransaction is returned by Cancel when no INVITE client transaction has that branch.
	ErrNoTransaction = errors.New("transaction: no such INVITE client transaction")
	// ErrTooLate is returned by Cancel when the INVITE already has a final response (RFC 3261 §9.1).
	ErrTooLate = errors.New("transaction: INVITE already has a final response")
)

// Ref names a client transaction started by Stack.SendRef: its top Via branch
// and the shard it lives on. Stack.Cancel needs it.
type Ref struct {
	Branch string
	Shard  int
}

// ErrLimit means the shard holds MaxTransactions transactions already (LIM-004).
var ErrLimit = errors.New("transaction: transaction limit reached")

var (
	// ErrNotAllowed is returned when RFC 4320 forbids the response: 408 to a non-INVITE request.
	ErrNotAllowed = errors.New("transaction: response code not allowed here (RFC 4320)")
	// ErrACK is returned by NewClient for ACK, which has no transaction of its own.
	ErrACK = errors.New("transaction: ACK has no client transaction")
)
