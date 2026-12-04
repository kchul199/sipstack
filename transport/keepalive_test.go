package transport

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"sipstack/stun"
	"sipstack/syntax"
)

// A STUN keepalive from the SIP socket: answered is ok, silence is a
// failed flow; the answer does not reach the SIP handler.
// req: OUT-005
func TestUDPPing(t *testing.T) {
	u, h := startUDP(t, UDPConfig{})
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { // a registrar's STUN server
		b := make([]byte, 1500)
		for {
			n, from, err := srv.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			m, err := stun.Parse(b[:n])
			if err != nil {
				continue
			}
			_, _ = srv.WriteToUDPAddrPort(stun.New(stun.BindingSuccess, m.TxID).XORMapped(from).Fingerprint().Bytes(), from)
		}
	}()
	res := make(chan bool, 2)
	dst := Addr{Proto: ProtoUDP, Remote: netip.MustParseAddrPort(srv.LocalAddr().String())}
	if err := Ping(u, dst, time.Second, func(ok bool) { res <- ok }); err != nil {
		t.Fatal(err)
	}
	if !<-res {
		t.Fatal("answered ping failed")
	}
	silent, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer silent.Close()
	_ = Ping(u, Addr{Proto: ProtoUDP, Remote: netip.MustParseAddrPort(silent.LocalAddr().String())}, 100*time.Millisecond, func(ok bool) { res <- ok })
	if <-res {
		t.Fatal("silence passed")
	}
	if len(h.ch) != 0 {
		t.Fatal("STUN reached the SIP handler")
	}
	if u.Stats.Pings.Load() != 2 || u.Stats.PingsLost.Load() != 1 {
		t.Fatal(u.Stats.Pings.Load(), u.Stats.PingsLost.Load())
	}
}

// A CRLF keepalive on a connection we opened: our TCP server side answers
// the double CRLF; a peer that does not answer fails the flow.
// req: OUT-004
func TestTCPPing(t *testing.T) {
	srv, _ := startTCP(t, TCPConfig{})
	cli, _ := startTCP(t, TCPConfig{})
	dst := Addr{Proto: ProtoTCP, Remote: srv.LocalAddr()}
	if err := cli.Send(context.Background(), dst, tmsg()); err != nil { // opens the flow
		t.Fatal(err)
	}
	res := make(chan bool, 2)
	waitFor(t, "connection", func() bool { return Ping(cli, dst, 300*time.Millisecond, func(ok bool) { res <- ok }) == nil })
	if !<-res {
		t.Fatal("answered ping failed")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0") // a peer that reads and never answers
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = c.Read(make([]byte, 4096))
			time.Sleep(time.Second)
			c.Close()
		}
	}()
	quiet := Addr{Proto: ProtoTCP, Remote: netip.MustParseAddrPort(ln.Addr().String())}
	_ = cli.Send(context.Background(), quiet, tmsg())
	waitFor(t, "connection", func() bool { return Ping(cli, quiet, 200*time.Millisecond, func(ok bool) { res <- ok }) == nil })
	if <-res {
		t.Fatal("silence passed")
	}
}

func tmsg() *syntax.Message {
	m, _ := syntax.ParseMessage([]byte(tcpMsg("ka", "")), syntax.Limits{})
	return m
}
