package resolve

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// req: RSV-013
func TestQueryAndParse(t *testing.T) {
	q, err := BuildQuery(0x1234, "Example.COM.", TypeNAPTR)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(q)
	if err != nil || m.ID != 0x1234 || m.Response || m.Question.Name != "example.com" || m.Question.Type != TypeNAPTR {
		t.Fatalf("query %+v %v", m, err)
	}
	if binary.BigEndian.Uint16(q[2:])&0x0100 == 0 {
		t.Fatal("RD not set")
	}
	resp := encode(&Message{ID: 7, Question: Question{Name: "example.com", Type: TypeNAPTR},
		Answers: []RR{
			{Name: "@ptr", Type: TypeNAPTR, TTL: 60, Order: 10, Preference: 20, Flags: "S", Service: "SIP+D2U", Target: "_sip._udp.example.com"},
			{Name: "_sip._udp.example.com", Type: TypeSRV, TTL: 30, Priority: 1, Weight: 2, Port: 5070, Target: "sip1.example.com"},
			{Name: "sip1.example.com", Type: TypeA, TTL: 30, Addr: netip.MustParseAddr("192.0.2.1")},
			{Name: "sip1.example.com", Type: TypeAAAA, TTL: 30, Addr: netip.MustParseAddr("2001:db8::1")},
			{Name: "www.example.com", Type: TypeCNAME, TTL: 5, Target: "example.com"},
		},
		Authority: []RR{{Name: "example.com", Type: TypeSOA, TTL: 100, Minimum: 42}}})
	m, err = Parse(resp)
	if err != nil {
		t.Fatal(err)
	}
	n := m.Answers[0]
	if n.Name != "example.com" || n.Order != 10 || n.Preference != 20 || n.Flags != "s" || n.Service != "sip+d2u" || n.Target != "_sip._udp.example.com" {
		t.Fatalf("NAPTR %+v", n)
	}
	s := m.Answers[1]
	if s.Priority != 1 || s.Weight != 2 || s.Port != 5070 || s.Target != "sip1.example.com" || s.TTL != 30 {
		t.Fatalf("SRV %+v", s)
	}
	if m.Answers[2].Addr.String() != "192.0.2.1" || m.Answers[3].Addr.String() != "2001:db8::1" || m.Answers[4].Target != "example.com" {
		t.Fatalf("A/AAAA/CNAME %+v", m.Answers[2:])
	}
	if m.Authority[0].Minimum != 42 || !m.Response {
		t.Fatalf("SOA %+v", m.Authority[0])
	}
}

// req: RSV-013
func TestParseRejectsMalformed(t *testing.T) {
	good := encode(&Message{ID: 1, Question: Question{Name: "a.example", Type: TypeA},
		Answers: []RR{{Name: "a.example", Type: TypeA, TTL: 1, Addr: netip.MustParseAddr("192.0.2.9")}}})
	cases := map[string][]byte{
		"short":       good[:5],
		"truncated":   good[:len(good)-2],
		"two qd":      func() []byte { b := append([]byte(nil), good...); b[5] = 2; return b }(),
		"many rr":     func() []byte { b := append([]byte(nil), good...); b[7] = 200; return b }(),
		"fwd pointer": append(append([]byte(nil), good[:headerLen]...), 0xc0, headerLen+5),
		"self loop":   append(append([]byte(nil), good[:headerLen]...), 0xc0, headerLen),
		"bad label":   append(append([]byte(nil), good[:headerLen]...), 0x80, 'a', 0),
		"long label":  append(append(append([]byte(nil), good[:headerLen]...), 64), make([]byte, 64)...),
	}
	for k, b := range cases {
		if _, err := Parse(b); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", k, err)
		}
	}
	if _, err := BuildQuery(1, string(make([]byte, 300)), TypeA); err == nil {
		t.Error("name over 255 bytes accepted")
	}
}

// req: RSV-013
func FuzzDNSMessage(f *testing.F) {
	f.Add(encode(&Message{ID: 1, Question: Question{Name: "x.example", Type: TypeSRV},
		Answers: []RR{{Name: "@ptr", Type: TypeSRV, Priority: 1, Port: 5060, Target: "a.example"}}}))
	q, _ := BuildQuery(9, "example.com", TypeNAPTR)
	f.Add(q)
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Parse(b)
		if err != nil {
			return
		}
		for _, rr := range append(append(m.Answers, m.Authority...), m.Additional...) {
			if len(rr.Name) > maxName || len(rr.Target) > maxName {
				t.Fatalf("name over limit: %d", len(rr.Name))
			}
		}
	})
}

// fakeServer answers on loopback UDP and TCP from fn. drop makes it stay
// silent; spoof makes it send a reply with a wrong ID first.
type fakeServer struct {
	udp    *net.UDPConn
	tcp    *net.TCPListener
	fn     func(q *Message) *Message
	drop   atomic.Bool
	spoof  atomic.Bool
	wrongQ atomic.Bool // first send an answer with the right ID for another question
	tcps   atomic.Int32
}

func newFakeServer(t *testing.T, fn func(q *Message) *Message) *fakeServer {
	t.Helper()
	u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: u.LocalAddr().(*net.UDPAddr).Port})
	if err != nil {
		t.Skip("TCP port taken:", err)
	}
	s := &fakeServer{udp: u, tcp: l, fn: fn}
	t.Cleanup(func() { _ = u.Close(); _ = l.Close() })
	go func() {
		b := make([]byte, 512)
		for {
			n, from, err := u.ReadFromUDP(b)
			if err != nil {
				return
			}
			q, err := Parse(b[:n])
			if err != nil || s.drop.Load() {
				continue
			}
			r := s.fn(q)
			r.ID, r.Question = q.ID, q.Question
			if s.spoof.Load() {
				bad := *r
				bad.ID++
				_, _ = u.WriteToUDP(encode(&bad), from)
			}
			if s.wrongQ.Load() {
				bad := *r
				bad.Question.Name = "evil.example."
				_, _ = u.WriteToUDP(encode(&bad), from)
			}
			_, _ = u.WriteToUDP(encode(r), from)
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.tcps.Add(1)
			go func() {
				defer func() { _ = c.Close() }()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				b := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, b); err != nil {
					return
				}
				q, _ := Parse(b)
				r := s.fn(q)
				r.ID, r.Question, r.Truncated = q.ID, q.Question, false
				out := encode(r)
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			}()
		}
	}()
	return s
}

func (s *fakeServer) addr() netip.AddrPort { return s.udp.LocalAddr().(*net.UDPAddr).AddrPort() }

func aRecord(q *Message) *Message {
	return &Message{Answers: []RR{{Name: q.Question.Name, Type: TypeA, TTL: 60, Addr: netip.MustParseAddr("192.0.2.7")}}}
}

// req: RSV-023
func TestClientChecksAnswerAndRetriesOverTCP(t *testing.T) {
	s := newFakeServer(t, aRecord)
	s.spoof.Store(true)
	c := &Client{Servers: []netip.AddrPort{s.addr()}, Timeout: time.Second}
	m, err := c.Query(context.Background(), "a.example", TypeA)
	if err != nil || len(m.Answers) != 1 {
		t.Fatalf("%v %+v", err, m)
	}
	if c.Stats.Spoofed.Load() != 1 {
		t.Fatalf("wrong-ID reply not ignored: %d", c.Stats.Spoofed.Load())
	}
	// truncated over UDP: the same question goes over TCP
	s2 := newFakeServer(t, func(q *Message) *Message { m := aRecord(q); m.Truncated = true; return m })
	c2 := &Client{Servers: []netip.AddrPort{s2.addr()}, Timeout: time.Second}
	m, err = c2.Query(context.Background(), "a.example", TypeA)
	if err != nil || m.Truncated || s2.tcps.Load() != 1 || c2.Stats.Truncated.Load() != 1 {
		t.Fatalf("TCP retry: %v %+v tcp=%d", err, m, s2.tcps.Load())
	}
}

// A reply with our ID but another question is not taken (RFC 5452 §4.1;
// function review F10: only the ID was tested).
// req: RSV-023
func TestClientChecksQuestion(t *testing.T) {
	s := newFakeServer(t, aRecord)
	s.wrongQ.Store(true)
	c := &Client{Servers: []netip.AddrPort{s.addr()}, Timeout: time.Second}
	m, err := c.Query(context.Background(), "a.example", TypeA)
	if err != nil || len(m.Answers) != 1 || m.Question.Name != canonical("a.example") || c.Stats.Spoofed.Load() != 1 {
		t.Fatalf("%v %+v spoofed=%d", err, m, c.Stats.Spoofed.Load())
	}
}

// req: RSV-021
func TestClientNextServer(t *testing.T) {
	dead := newFakeServer(t, aRecord)
	dead.drop.Store(true)
	failing := newFakeServer(t, func(*Message) *Message { return &Message{RCode: RCodeServFail} })
	ok := newFakeServer(t, aRecord)
	c := &Client{Servers: []netip.AddrPort{dead.addr(), failing.addr(), ok.addr()}, Timeout: 200 * time.Millisecond}
	m, err := c.Query(context.Background(), "a.example", TypeA)
	if err != nil || len(m.Answers) != 1 || c.Stats.Timeouts.Load() != 1 || c.Stats.ServerFail.Load() != 1 {
		t.Fatalf("%v timeouts=%d servfail=%d", err, c.Stats.Timeouts.Load(), c.Stats.ServerFail.Load())
	}
	// NXDOMAIN is an answer, not a server failure
	nx := newFakeServer(t, func(*Message) *Message { return &Message{RCode: RCodeNXDomain} })
	c2 := &Client{Servers: []netip.AddrPort{nx.addr(), ok.addr()}, Timeout: 200 * time.Millisecond}
	if m, err := c2.Query(context.Background(), "a.example", TypeA); err != nil || m.RCode != RCodeNXDomain {
		t.Fatalf("NXDOMAIN: %v %v", err, m)
	}
	c3 := &Client{Servers: []netip.AddrPort{dead.addr()}, Timeout: 100 * time.Millisecond}
	if _, err := c3.Query(context.Background(), "a.example", TypeA); !errors.Is(err, ErrServers) {
		t.Fatalf("all down: %v", err)
	}
}
