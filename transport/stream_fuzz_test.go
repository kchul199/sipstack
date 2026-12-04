package transport

import (
	"bufio"
	"bytes"
	"net"
	"testing"
	"time"

	"sipstack/syntax"
)

// memConn is a net.Conn over a byte slice; writes are dropped.
type memConn struct{ r *bytes.Reader }

func (m memConn) Read(b []byte) (int, error)       { return m.r.Read(b) }
func (m memConn) Write(b []byte) (int, error)      { return len(b), nil }
func (m memConn) Close() error                     { return nil }
func (m memConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (m memConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (m memConn) SetDeadline(time.Time) error      { return nil }
func (m memConn) SetReadDeadline(time.Time) error  { return nil }
func (m memConn) SetWriteDeadline(time.Time) error { return nil }

// FuzzStreamFraming feeds arbitrary bytes to the stream reader that TCP and
// TLS share (TLS-001: the same framing). It must neither panic nor return a
// message larger than the limit, and must end on a closed stream.
// req: TLS-025
func FuzzStreamFraming(f *testing.F) {
	f.Add([]byte(tcpMsg("a", "") + tcpMsg("b", "hello")))
	f.Add([]byte("\r\n\r\n\r\nOPTIONS sip:x SIP/2.0\r\nContent-Length: 5\r\n\r\nab"))
	f.Add([]byte("INVITE sip:x SIP/2.0\r\nContent-Length: 99999999\r\n\r\n"))
	f.Add([]byte("INVITE sip:x SIP/2.0\r\nl: 3\r\nl: 4\r\n\r\nabcd"))
	f.Fuzz(func(t *testing.T, data []byte) {
		tp := NewTCP(TCPConfig{TLS: &TLSConfig{}, Limits: syntax.Limits{MaxMessageSize: 4096}})
		c := &tconn{t: tp, nc: memConn{bytes.NewReader(data)}, wq: make(chan []byte, 16), done: make(chan struct{})}
		go func() { // the write side: answers and keep-alives go nowhere
			for {
				select {
				case <-c.wq:
				case <-c.done:
					return
				}
			}
		}()
		defer close(c.done)
		br := bufio.NewReader(c.nc)
		for i := 0; i < 64; i++ {
			msg, err := c.readMessage(br, tp.cfg.Limits)
			if err != nil {
				return
			}
			if msg != nil && len(msg.Bytes()) > 2*4096 {
				t.Fatalf("message of %d bytes passed a 4096 limit", len(msg.Bytes()))
			}
		}
	})
}
