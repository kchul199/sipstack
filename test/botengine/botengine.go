// Package botengine is a bot engine for tests and the lab (VBG, S4-08): a
// WebSocket server and a gRPC (h2c) server speaking vbgw-protocol v0, with a
// simple scripted bot. It is a test tool, not product code.
//
// The scripted bot: on start it plays a short 440 Hz beep, then echoes what
// it hears. DTMF: 1 = mark, 2 = clear, * = send_dtmf "123", # = hangup,
// transfers to Engine.Transfer: 7 = refer, 8 = attended, 9 = Engine.Mode
// (default bridge).
package botengine

import (
	"bufio"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sipstack/vbg"
	"sipstack/vbg/grpc"
	"sipstack/vbg/ws"
)

// Engine is the bot engine.
type Engine struct {
	Token    string
	Transfer string // target for DTMF 9
	Mode     string // for DTMF 9: "refer", "bridge" or "attended" (default bridge)
	BeepMs   int    // default 500
	// OnShutdown is what the bot does on the gateway's shutdown notice (0.3):
	// "hangup" (default: a short goodbye beep, then hangup), "transfer"
	// (to Transfer, Mode) or "ignore" (the gateway's farewell ends the call).
	OnShutdown string
	// Script replaces the scripted bot (tests).
	Script func(s *Sess)

	mu       sync.Mutex
	sessions []*Record
	Stats    struct{ Sessions, Unauthorized atomic.Uint64 }
}

// Record is what one session saw, for tests and the lab summary.
type Record struct {
	mu        sync.Mutex
	Transport string
	Start     *vbg.Msg
	FramesIn  int
	FramesOut int
	InBytes   int // size of the last audio frame from the gateway
	Digits    string
	Results   []*vbg.Msg
	Marks     []*vbg.Msg
	End       *vbg.Msg
	Shutdown  *vbg.Msg
	Other     int
}

// View is a copy of a record.
type View struct {
	Transport           string
	Start               *vbg.Msg
	FramesIn, FramesOut int
	InBytes             int
	Digits              string
	Results, Marks      []*vbg.Msg
	End                 *vbg.Msg
	Shutdown            *vbg.Msg
	Other               int
}

// Snapshot copies the record.
func (r *Record) Snapshot() View {
	r.mu.Lock()
	defer r.mu.Unlock()
	return View{Transport: r.Transport, Start: r.Start, FramesIn: r.FramesIn, FramesOut: r.FramesOut, InBytes: r.InBytes, Digits: r.Digits,
		Results: append([]*vbg.Msg(nil), r.Results...), Marks: append([]*vbg.Msg(nil), r.Marks...), End: r.End, Shutdown: r.Shutdown, Other: r.Other}
}

// Sessions returns snapshots of all sessions so far.
func (e *Engine) Sessions() []View {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]View, len(e.sessions))
	for i, r := range e.sessions {
		out[i] = r.Snapshot()
	}
	return out
}

// Sess is one session as the bot sees it.
type Sess struct {
	Rec  *Record
	send func(*vbg.Msg) error
	recv func() (*vbg.Msg, error)
	wmu  sync.Mutex
}

// Send sends a message to the gateway.
func (s *Sess) Send(m *vbg.Msg) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if m.Type == vbg.TAudio {
		s.Rec.mu.Lock()
		s.Rec.FramesOut += len(m.PCM) / (vbg.FrameBytes * rateOf(s.Rec.Start) / 8000)
		s.Rec.mu.Unlock()
	}
	return s.send(m)
}

// Recv returns the next message from the gateway and records it.
func (s *Sess) Recv() (*vbg.Msg, error) {
	m, err := s.recv()
	if err != nil {
		return nil, err
	}
	r := s.Rec
	r.mu.Lock()
	switch m.Type {
	case vbg.TStart:
		r.Start = m
	case vbg.TAudio:
		r.FramesIn++
		r.InBytes = len(m.PCM)
	case vbg.TDTMF:
		r.Digits += m.Digit
	case vbg.TTransferResult:
		r.Results = append(r.Results, m)
	case vbg.TMark:
		r.Marks = append(r.Marks, m)
	case vbg.TEnd:
		r.End = m
	case vbg.TShutdown:
		r.Shutdown = m
	default:
		r.Other++
	}
	r.mu.Unlock()
	return m, nil
}

func (e *Engine) newSess(transport string, send func(*vbg.Msg) error, recv func() (*vbg.Msg, error)) *Sess {
	r := &Record{Transport: transport}
	e.mu.Lock()
	e.sessions = append(e.sessions, r)
	e.mu.Unlock()
	e.Stats.Sessions.Add(1)
	return &Sess{Rec: r, send: send, recv: recv}
}

func (e *Engine) authorized(h string) bool {
	if e.Token == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(h), []byte("Bearer "+e.Token)) == 1
}

// Beep is n ms of 440 Hz PCM at 8 kHz.
func Beep(ms int) []byte { return BeepAt(ms, 8000) }

// BeepAt is Beep at a rate of 8000 or 16000 Hz (bot protocol v0.4).
func BeepAt(ms, rate int) []byte {
	n := ms * rate / 1000
	n -= n % (rate / 50)
	b := make([]byte, 2*n)
	for i := 0; i < n; i++ {
		binary.LittleEndian.PutUint16(b[2*i:], uint16(int16(8000*math.Sin(2*math.Pi*440*float64(i)/float64(rate)))))
	}
	return b
}

// rateOf is the audio rate a start asks for (8000 when it says nothing).
func rateOf(m *vbg.Msg) int {
	if m != nil && m.Audio != nil && m.Audio.Rate == 16000 {
		return 16000
	}
	return 8000
}

// scripted is the default bot.
func (e *Engine) scripted(s *Sess) {
	m, err := s.Recv()
	if err != nil || m.Type != vbg.TStart {
		return
	}
	beep := e.BeepMs
	if beep == 0 {
		beep = 500
	}
	rate := rateOf(m)
	_ = s.Send(&vbg.Msg{Type: vbg.TAudio, PCM: BeepAt(beep, rate)})
	for {
		m, err := s.Recv()
		if err != nil {
			return
		}
		switch m.Type {
		case vbg.TAudio:
			_ = s.Send(&vbg.Msg{Type: vbg.TAudio, PCM: m.PCM}) // echo
		case vbg.TDTMF:
			switch m.Digit {
			case "1":
				_ = s.Send(&vbg.Msg{Type: vbg.TMark, Name: "m" + fmt.Sprint(time.Now().UnixMilli()%1000)})
			case "2":
				_ = s.Send(&vbg.Msg{Type: vbg.TClear})
			case "*":
				_ = s.Send(&vbg.Msg{Type: vbg.TSendDTMF, Digits: "123"})
			case "7", "8", "9":
				mode := map[string]string{"7": "refer", "8": "attended", "9": e.Mode}[m.Digit]
				if mode == "" {
					mode = "bridge"
				}
				_ = s.Send(&vbg.Msg{Type: vbg.TTransfer, Target: e.Transfer, Mode: mode})
			case "#":
				_ = s.Send(&vbg.Msg{Type: vbg.THangup, Reason: "caller pressed #"})
			}
		case vbg.TShutdown:
			switch e.OnShutdown {
			case "ignore":
			case "transfer":
				mode := e.Mode
				if mode == "" {
					mode = "bridge"
				}
				_ = s.Send(&vbg.Msg{Type: vbg.TTransfer, Target: e.Transfer, Mode: mode})
			default: // say goodbye (a short beep here), then hang up
				_ = s.Send(&vbg.Msg{Type: vbg.TAudio, PCM: BeepAt(300, rate)})
				go func() {
					time.Sleep(400 * time.Millisecond)
					_ = s.Send(&vbg.Msg{Type: vbg.THangup, Reason: "gateway shutdown"})
				}()
			}
		case vbg.TEnd:
			return
		}
	}
}

func (e *Engine) run(s *Sess) {
	if e.Script != nil {
		e.Script(s)
		return
	}
	e.scripted(s)
}

// ---------------------------------------------------------------- WebSocket

// ServeWS serves WebSocket sessions on l until it is closed.
func (e *Engine) ServeWS(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go e.wsConn(c)
	}
}

func (e *Engine) wsConn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	r, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if !e.authorized(r.Header.Get("Authorization")) {
		e.Stats.Unauthorized.Add(1)
		_, _ = io.WriteString(c, "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.Header.Get("Sec-WebSocket-Version") != "13" {
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	proto := ""
	for _, p := range strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",") {
		if strings.TrimSpace(p) == vbg.Subprotocol {
			proto = vbg.Subprotocol
		}
	}
	fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n", ws.AcceptKey(r.Header.Get("Sec-WebSocket-Key")))
	if proto != "" {
		fmt.Fprintf(c, "Sec-WebSocket-Protocol: %s\r\n", proto)
	}
	_, _ = io.WriteString(c, "\r\n")
	var wmu sync.Mutex
	write := func(op int, p []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		_, err := c.Write(frame(op, p))
		return err
	}
	var frag []byte
	var fragOp int
	recv := func() (*vbg.Msg, error) {
		for {
			fin, op, p, err := readMasked(br)
			if err != nil {
				return nil, err
			}
			switch op {
			case ws.OpPing:
				_ = write(ws.OpPong, p)
				continue
			case ws.OpPong:
				continue
			case ws.OpClose:
				_ = write(ws.OpClose, p)
				return nil, io.EOF
			case ws.OpCont:
				frag = append(frag, p...)
				if !fin {
					continue
				}
				p, op, frag = frag, fragOp, nil
			default:
				if !fin {
					frag, fragOp = append([]byte(nil), p...), op
					continue
				}
			}
			if op == ws.OpBinary {
				return &vbg.Msg{Type: vbg.TAudio, PCM: p}, nil
			}
			return vbg.DecodeJSON(p)
		}
	}
	send := func(m *vbg.Msg) error {
		if m.Type == vbg.TAudio {
			return write(ws.OpBinary, m.PCM)
		}
		b, err := vbg.EncodeJSON(m)
		if err != nil {
			return err
		}
		return write(ws.OpText, b)
	}
	e.run(e.newSess("ws", send, recv))
	_ = write(ws.OpClose, []byte{0x03, 0xe8})
}

// frame is an unmasked server frame.
func frame(op int, p []byte) []byte {
	b := []byte{0x80 | byte(op)}
	switch n := len(p); {
	case n < 126:
		b = append(b, byte(n))
	case n <= 0xffff:
		b = append(b, 126, byte(n>>8), byte(n))
	default:
		b = append(b, 127)
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	return append(b, p...)
}

// readMasked reads one client frame, which must be masked.
func readMasked(r io.Reader) (bool, int, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return false, 0, nil, err
	}
	if h[1]&0x80 == 0 {
		return false, 0, nil, errors.New("botengine: client frame not masked")
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var e [2]byte
		if _, err := io.ReadFull(r, e[:]); err != nil {
			return false, 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(e[:]))
	case 127:
		var e [8]byte
		if _, err := io.ReadFull(r, e[:]); err != nil {
			return false, 0, nil, err
		}
		n = binary.BigEndian.Uint64(e[:])
	}
	if n > 1<<20 {
		return false, 0, nil, errors.New("botengine: frame too big")
	}
	var k [4]byte
	if _, err := io.ReadFull(r, k[:]); err != nil {
		return false, 0, nil, err
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return false, 0, nil, err
	}
	for i := range p {
		p[i] ^= k[i&3]
	}
	return h[0]&0x80 != 0, int(h[0] & 0x0f), p, nil
}

// ---------------------------------------------------------------- gRPC

// ServeWSS serves WebSocket sessions over TLS (wss, BTL-001).
func (e *Engine) ServeWSS(l net.Listener, cfg *tls.Config) error {
	return e.ServeWS(tls.NewListener(l, cfg))
}

// ServeGRPCTLS serves gRPC sessions over TLS with HTTP/2 chosen by ALPN
// (grpcs, BTL-002).
func (e *Engine) ServeGRPCTLS(l net.Listener, cfg *tls.Config) error {
	c := cfg.Clone()
	c.NextProtos = []string{"h2"}
	p := new(http.Protocols)
	p.SetHTTP2(true)
	srv := &http.Server{Handler: http.HandlerFunc(e.grpcHandler), Protocols: p, TLSConfig: c}
	return srv.Serve(tls.NewListener(l, c))
}

// ServeGRPC serves gRPC sessions (h2c) on l until it is closed.
func (e *Engine) ServeGRPC(l net.Listener) error {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: http.HandlerFunc(e.grpcHandler), Protocols: p}
	return srv.Serve(l)
}

func (e *Engine) grpcHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != vbg.Method || r.ProtoMajor != 2 || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
		w.WriteHeader(404)
		return
	}
	w.Header().Set("Content-Type", "application/grpc")
	if !e.authorized(r.Header.Get("Authorization")) {
		e.Stats.Unauthorized.Add(1)
		w.Header().Set("Grpc-Status", "16")
		w.Header().Set("Grpc-Message", "bad token")
		w.WriteHeader(200)
		return
	}
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
	w.WriteHeader(200)
	fl := w.(http.Flusher)
	fl.Flush()
	send := func(m *vbg.Msg) error {
		b, err := vbg.EncodeBot(m)
		if err != nil {
			return err
		}
		if _, err := w.Write(grpc.AppendMessage(nil, b)); err != nil {
			return err
		}
		fl.Flush()
		return nil
	}
	recv := func() (*vbg.Msg, error) {
		b, err := grpc.ReadMessage(r.Body, 1<<20, func() error { return io.EOF })
		if err != nil {
			return nil, err
		}
		return vbg.DecodeGateway(b)
	}
	e.run(e.newSess("grpc", send, recv))
	w.Header().Set("Grpc-Status", "0")
}
