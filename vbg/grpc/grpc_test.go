package grpc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// h2c test server from the standard library.
func serve(t *testing.T, h http.HandlerFunc) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: h, Protocols: p}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return l.Addr().String()
}

func open(t *testing.T, addr string) *Stream {
	s, err := Open(context.Background(), Config{Addr: addr, Method: "/vbgw.v0.Bot/Session", Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// echo server: answers each message with the same bytes, then OK.
func echo(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Content-Type") != "application/grpc" || r.Header.Get("Te") != "trailers" || r.Header.Get("Authorization") != "Bearer tok" || r.URL.Path != "/vbgw.v0.Bot/Session" || r.ProtoMajor != 2 {
		w.WriteHeader(400)
		return
	}
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
	w.WriteHeader(200)
	w.(http.Flusher).Flush()
	for {
		m, err := ReadMessage(r.Body, 1<<20, func() error { return io.EOF })
		if err != nil {
			break
		}
		_, _ = w.Write(AppendMessage(nil, m))
		w.(http.Flusher).Flush()
	}
	w.Header().Set("Grpc-Status", "0")
}

// req: VBG-020, VBG-021, VBG-023
func TestBidiStream(t *testing.T) {
	s := open(t, serve(t, echo))
	for i := 0; i < 50; i++ {
		msg := bytes.Repeat([]byte{byte(i)}, 320)
		if err := s.Send(msg); err != nil {
			t.Fatal(err)
		}
		got, err := s.Recv()
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("msg %d: %v", i, err)
		}
	}
	if err := s.CloseSend(); err != nil { // our half-close ends the server's loop
		t.Fatal(err)
	}
	if _, err := s.Recv(); err != io.EOF {
		t.Fatalf("end: %v", err)
	}
}

// req: VBG-022
func TestStatus(t *testing.T) {
	// trailers with an error and a percent-encoded message
	s := open(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
		w.WriteHeader(200)
		_, _ = w.Write(AppendMessage(nil, []byte("one")))
		w.Header().Set("Grpc-Status", "14")
		w.Header().Set("Grpc-Message", "bot%20gone%E2%9C%93")
	}))
	if m, err := s.Recv(); err != nil || string(m) != "one" {
		t.Fatal(m, err)
	}
	_, err := s.Recv()
	var st *Status
	if !errors.As(err, &st) || st.Code != Unavailable || st.Message != "bot gone✓" {
		t.Fatalf("%v", err)
	}
	// Trailers-Only (status in the headers), as for UNAUTHENTICATED
	s = open(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Status", "16")
		w.WriteHeader(200)
	}))
	if _, err := s.Recv(); !errors.As(err, &st) || st.Code != Unauthenticated {
		t.Fatalf("trailers-only: %v", err)
	}
	// not gRPC at all
	for name, h := range map[string]http.HandlerFunc{
		"http 404": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) },
		"content-type": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(200)
		},
		"no status": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/grpc")
			w.WriteHeader(200)
		},
	} {
		s := open(t, serve(t, h))
		if _, err := s.Recv(); !errors.As(err, &st) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// req: VBG-021, VBG-023
func TestBadMessages(t *testing.T) {
	for name, tc := range map[string]struct {
		raw  []byte
		code int
	}{
		"compressed": {[]byte{1, 0, 0, 0, 1, 'x'}, Unimplemented},
		"too big":    {[]byte{0, 0, 2, 0, 0}, ResourceExhaust},
		"truncated":  {[]byte{0, 0, 0, 0, 9, 'x'}, Internal},
	} {
		raw := tc.raw
		s := open(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/grpc")
			w.WriteHeader(200)
			_, _ = w.Write(raw)
		}))
		_, err := s.Recv()
		var st *Status
		if !errors.As(err, &st) || st.Code != tc.code {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Close cancels a stream the server keeps open.
func TestClose(t *testing.T) {
	done := make(chan struct{})
	s := open(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(done)
	}))
	_ = s.Send([]byte("x"))
	time.Sleep(50 * time.Millisecond)
	s.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not see the cancel")
	}
	if s.Send([]byte("y")) == nil {
		t.Fatal("send after close")
	}
}

func FuzzGRPCFrame(f *testing.F) {
	f.Add(AppendMessage(nil, []byte("hello")))
	f.Add([]byte{1, 0, 0, 0, 0})
	f.Add([]byte{0, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		for i := 0; i < 8; i++ {
			if _, err := ReadMessage(r, 1<<16, func() error { return io.EOF }); err != nil {
				return
			}
		}
	})
}
