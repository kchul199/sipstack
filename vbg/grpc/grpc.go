// Package grpc is a gRPC client for one bidirectional stream over h2c
// (HTTP/2 without TLS, D-23), built on the standard library's HTTP/2
// (Go 1.24 http.Protocols). Messages are opaque bytes; vbg encodes them
// with vbg/pb (VBG-020..023).
package grpc

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Status codes used here (grpc/codes).
const (
	OK              = 0
	Canceled        = 1
	Unknown         = 2
	Internal        = 13
	Unimplemented   = 12
	Unavailable     = 14
	Unauthenticated = 16
	ResourceExhaust = 8
)

// Status is a non-OK end of the stream (VBG-022).
type Status struct {
	Code    int
	Message string
}

func (s *Status) Error() string { return fmt.Sprintf("grpc: status %d: %s", s.Code, s.Message) }

// ErrClosed is returned after Close.
var ErrClosed = errors.New("grpc: stream closed")

// Config opens one stream.
type Config struct {
	Addr       string // host:port of the h2c server
	Method     string // e.g. /vbgw.v0.Bot/Session
	Token      string // authorization: Bearer (VBG-008)
	MaxMessage int    // default 64 KiB (VBG-023)
	Transport  *http.Transport
	// TLS makes this gRPC over TLS (grpcs://, BTL-002): HTTP/2 negotiated
	// with ALPN "h2", the server's certificate checked for Addr's host.
	// Transport, when set, must be one of NewTLSTransport.
	TLS bool
}

// NewTransport is an HTTP/2-only transport without TLS (prior knowledge).
func NewTransport() *http.Transport {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return &http.Transport{Protocols: p, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext}
}

var shared = NewTransport()

// NewTLSTransport is an HTTP/2-only transport over TLS: a server that does
// not choose "h2" by ALPN fails (BTL-002). c gives roots, client
// certificate and versions (nil: the system's roots).
func NewTLSTransport(c *tls.Config) *http.Transport {
	p := new(http.Protocols)
	p.SetHTTP2(true)
	if c == nil {
		c = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		c = c.Clone()
	}
	c.NextProtos = []string{"h2"}
	return &http.Transport{Protocols: p, TLSClientConfig: c, ForceAttemptHTTP2: true,
		DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, TLSHandshakeTimeout: 3 * time.Second}
}

var sharedTLS = NewTLSTransport(nil)

// Stream is one call. Send from one goroutine at a time (serialized anyway),
// Recv from one goroutine.
type Stream struct {
	cfg    Config
	pw     *io.PipeWriter
	cancel context.CancelFunc
	wmu    sync.Mutex
	ready  chan struct{} // closed when resp or err is set
	resp   *http.Response
	err    error
	once   sync.Once
}

// Open starts the stream. The response headers come later (servers send
// them with their first message): Recv waits for them, Send does not.
func Open(ctx context.Context, cfg Config) (*Stream, error) {
	if cfg.MaxMessage <= 0 {
		cfg.MaxMessage = 64 << 10
	}
	tr := cfg.Transport
	scheme := "http"
	if cfg.TLS {
		scheme = "https"
	}
	if tr == nil {
		tr = shared
		if cfg.TLS {
			tr = sharedTLS
		}
	}
	u := &url.URL{Scheme: scheme, Host: cfg.Addr, Path: cfg.Method}
	ctx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), pr)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	s := &Stream{cfg: cfg, pw: pw, cancel: cancel, ready: make(chan struct{})}
	go func() {
		resp, err := tr.RoundTrip(req)
		if err == nil {
			err = check(resp)
		}
		s.resp, s.err = resp, err
		close(s.ready)
	}()
	return s, nil
}

// check validates the response headers (VBG-020). A Trailers-Only answer
// carries grpc-status in the headers.
func check(r *http.Response) error {
	if r.ProtoMajor != 2 {
		_ = r.Body.Close()
		return &Status{Code: Unavailable, Message: "not HTTP/2"}
	}
	if st := statusOf(r.Header); st != nil && st.Code != OK {
		_ = r.Body.Close()
		return st
	}
	if r.StatusCode != http.StatusOK {
		_ = r.Body.Close()
		code := Unknown
		switch r.StatusCode { // HTTP to gRPC status mapping of the spec
		case 401:
			code = Unauthenticated
		case 403:
			code = 7
		case 404:
			code = Unimplemented
		case 429, 502, 503, 504:
			code = Unavailable
		}
		return &Status{Code: code, Message: "HTTP " + strconv.Itoa(r.StatusCode)}
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/grpc") {
		_ = r.Body.Close()
		return &Status{Code: Unknown, Message: "content-type " + ct}
	}
	return nil
}

func statusOf(h http.Header) *Status {
	v := h.Get("Grpc-Status")
	if v == "" {
		return nil
	}
	code, err := strconv.Atoi(v)
	if err != nil {
		code = Unknown
	}
	msg, err := url.PathUnescape(h.Get("Grpc-Message")) // percent-encoded (VBG-022)
	if err != nil {
		msg = h.Get("Grpc-Message")
	}
	if len(msg) > 256 {
		msg = msg[:256]
	}
	return &Status{Code: code, Message: msg}
}

// Wait waits up to d for the response headers. It returns their error (a
// refused token comes as a Trailers-Only UNAUTHENTICATED at once) or nil;
// nil also when none came yet, as servers may send headers only with their
// first message.
func (s *Stream) Wait(d time.Duration) error {
	select {
	case <-s.ready:
		return s.err
	case <-time.After(d):
		return nil
	}
}

// AppendMessage frames one message: 0 (not compressed), 4-byte length, body.
func AppendMessage(b, msg []byte) []byte {
	b = append(b, 0)
	b = binary.BigEndian.AppendUint32(b, uint32(len(msg)))
	return append(b, msg...)
}

// Send writes one message.
func (s *Stream) Send(msg []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, err := s.pw.Write(AppendMessage(make([]byte, 0, len(msg)+5), msg))
	if err != nil {
		return ErrClosed
	}
	return nil
}

// CloseSend half-closes our side (VBG-023: we half-close when the call ends).
func (s *Stream) CloseSend() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.pw.Close()
}

// Close ends the stream at once (RST_STREAM CANCEL).
func (s *Stream) Close() {
	s.once.Do(func() {
		_ = s.pw.CloseWithError(ErrClosed)
		s.cancel()
		select {
		case <-s.ready:
			if s.resp != nil {
				_ = s.resp.Body.Close()
			}
		default:
		}
	})
}

// Recv returns the next message, io.EOF when the server ended with OK, or
// a *Status.
func (s *Stream) Recv() ([]byte, error) {
	<-s.ready
	if s.err != nil {
		return nil, s.err
	}
	return ReadMessage(s.resp.Body, s.cfg.MaxMessage, func() error {
		if st := statusOf(s.resp.Trailer); st != nil && st.Code != OK {
			return st
		}
		if statusOf(s.resp.Trailer) == nil {
			return &Status{Code: Internal, Message: "no grpc-status"}
		}
		return io.EOF
	})
}

// ReadMessage reads one length-prefixed message. atEOF says what a clean
// end between messages means. A compressed message ends the stream with
// UNIMPLEMENTED (VBG-021); a too large one with RESOURCE_EXHAUSTED (VBG-023).
func ReadMessage(r io.Reader, max int, atEOF func() error) ([]byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		if err == io.EOF {
			return nil, atEOF()
		}
		return nil, &Status{Code: Internal, Message: "truncated message"}
	}
	if h[0] == 1 {
		return nil, &Status{Code: Unimplemented, Message: "compressed message"}
	}
	if h[0] != 0 {
		return nil, &Status{Code: Internal, Message: "bad flag"}
	}
	n := binary.BigEndian.Uint32(h[1:])
	if uint64(n) > uint64(max) {
		return nil, &Status{Code: ResourceExhaust, Message: "message too big"}
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, &Status{Code: Internal, Message: "truncated message"}
	}
	return b, nil
}
