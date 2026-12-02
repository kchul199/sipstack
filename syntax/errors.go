package syntax

import (
	"errors"
	"fmt"
)

// ErrorCode classifies a parse failure.
type ErrorCode int

const (
	// Structural errors: the framing of the message can no longer be trusted.
	ErrMalformed        ErrorCode = iota + 1 // generic structure error (no blank line, bare CR/LF, empty input)
	ErrBadStartLine                          // request or status line cannot be parsed
	ErrBadStatus                             // status code is not a 3-digit number in 100..699
	ErrBadHeader                             // header line has no colon or an invalid name
	ErrBadContentLength                      // Content-Length is not a number, or conflicting values
	ErrMessageTooLarge                       // MaxMessageSize exceeded
	ErrLineTooLong                           // MaxHeaderLine exceeded
	ErrTooManyHeaders                        // MaxHeaders exceeded
	ErrBodyTooLarge                          // MaxBody exceeded
	ErrBadRequestURI                         // Request-URI cannot be parsed

	// Header-level errors: framing is intact, one header or the version is wrong.
	ErrTruncatedBody      // datagram shorter than Content-Length (the datagram edge still frames the message)
	ErrBadVersion         // version is not SIP/2.0
	ErrTooManyVia         // more than MaxViaHops Via values
	ErrMissingHeader      // a mandatory header is absent
	ErrBadHeaderValue     // a header value cannot be parsed
	ErrCSeqMethodMismatch // CSeq method differs from the request line method
	ErrUnsupportedScheme  // well-formed Request-URI with a scheme we do not handle (416)
)

var codeNames = map[ErrorCode]string{
	ErrMalformed: "malformed", ErrBadStartLine: "bad start line", ErrBadStatus: "bad status code",
	ErrBadHeader: "bad header", ErrBadContentLength: "bad Content-Length", ErrTruncatedBody: "truncated body",
	ErrMessageTooLarge: "message too large", ErrLineTooLong: "header line too long",
	ErrTooManyHeaders: "too many headers", ErrBodyTooLarge: "body too large", ErrBadRequestURI: "bad Request-URI",
	ErrBadVersion: "bad version", ErrTooManyVia: "too many Via", ErrMissingHeader: "missing header",
	ErrBadHeaderValue: "bad header value", ErrCSeqMethodMismatch: "CSeq method mismatch", ErrUnsupportedScheme: "unsupported URI scheme",
}

func (c ErrorCode) String() string {
	if s, ok := codeNames[c]; ok {
		return s
	}
	return fmt.Sprintf("ErrorCode(%d)", int(c))
}

// Structural reports whether the code means the message framing is unreliable.
func (c ErrorCode) Structural() bool { return c >= ErrMalformed && c <= ErrBadRequestURI }

// ParseError is the single error type returned by the parser (SYN-029).
type ParseError struct {
	Code   ErrorCode
	Offset int    // byte offset in the input where the problem was found
	Reason string // human readable detail
	Header string // header name for header-level errors, if any
}

func (e *ParseError) Error() string {
	if e.Header != "" {
		return fmt.Sprintf("syntax: %s (%s) at offset %d: %s", e.Code, e.Header, e.Offset, e.Reason)
	}
	return fmt.Sprintf("syntax: %s at offset %d: %s", e.Code, e.Offset, e.Reason)
}

// Status is the response code a UAS or proxy would use for this error.
func (e *ParseError) Status() int {
	switch e.Code {
	case ErrBadVersion:
		return 505
	case ErrUnsupportedScheme:
		return 416
	case ErrMessageTooLarge, ErrLineTooLong, ErrTooManyHeaders, ErrBodyTooLarge:
		return 513
	}
	return 400
}

func perr(code ErrorCode, off int, format string, a ...any) *ParseError {
	return &ParseError{Code: code, Offset: off, Reason: fmt.Sprintf(format, a...)}
}

func herr(code ErrorCode, header string, format string, a ...any) *ParseError {
	return &ParseError{Code: code, Header: header, Reason: fmt.Sprintf(format, a...)}
}

// AsParseError extracts the *ParseError from err, if any.
func AsParseError(err error) (*ParseError, bool) {
	var pe *ParseError
	if errors.As(err, &pe) {
		return pe, true
	}
	return nil, false
}
