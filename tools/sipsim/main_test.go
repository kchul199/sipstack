package main

import (
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// uas is a tiny answerer for the tool's own test: 200 with an SDP naming a
// media socket that echoes RTP, 200 to BYE.
func uas(t *testing.T) (addr string, stop func()) {
	t.Helper()
	sig, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	med, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := med.ReadFromUDP(b)
			if err != nil {
				return
			}
			med.WriteToUDP(b[:n], a)
		}
	}()
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, err := sig.ReadFromUDP(b)
			if err != nil {
				return
			}
			m := string(b[:n])
			if strings.HasPrefix(m, "ACK") {
				continue
			}
			var hdr []string
			for _, ln := range strings.Split(m, "\r\n")[1:] {
				for _, h := range []string{"Via:", "From:", "To:", "Call-ID:", "CSeq:"} {
					if strings.HasPrefix(ln, h) {
						if h == "To:" && !strings.Contains(ln, "tag=") {
							ln += ";tag=u1"
						}
						hdr = append(hdr, ln)
					}
				}
			}
			body := ""
			if strings.HasPrefix(m, "INVITE") {
				body = fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\n", med.LocalAddr().(*net.UDPAddr).Port)
			}
			resp := "SIP/2.0 200 OK\r\n" + strings.Join(hdr, "\r\n") + fmt.Sprintf("\r\nContent-Length: %d\r\n\r\n", len(body)) + body
			sig.WriteToUDP([]byte(resp), a)
		}
	}()
	return sig.LocalAddr().String(), func() { sig.Close(); med.Close() }
}

// The tool keeps at most -calls calls up, starts calls at -cps when there
// is room, and with -rtp sends 20 ms packets and counts the echo (SOK-001).
// req: SOK-001
func TestCallsAndRTP(t *testing.T) {
	addr, stop := uas(t)
	defer stop()
	rep, err := run(config{target: addr, scenario: "call", bind: "127.0.0.1", cps: 100, dur: time.Second, hold: 300 * time.Millisecond,
		t1: 500 * time.Millisecond, socks: 2, calls: 1000, rtp: true}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	started := rep["started"].(uint64)
	if started < 95 || started > 105 || rep["ok"] != started || rep["rtp_silent"].(uint64) != 0 {
		t.Fatalf("rate: %v", rep)
	}
	if tx, rx := rep["rtp_tx"].(uint64), rep["rtp_rx"].(uint64); tx < started*10 || rx < tx*9/10 {
		t.Fatalf("rtp tx %d rx %d", tx, rx)
	}
	rep, _ = run(config{target: addr, scenario: "call", bind: "127.0.0.1", cps: 200, dur: time.Second, hold: 500 * time.Millisecond,
		t1: 500 * time.Millisecond, socks: 2, calls: 10}, io.Discard)
	if p := rep["peak_calls"].(int64); p > 10 || p < 8 {
		t.Fatalf("peak %d with -calls 10: %v", p, rep)
	}
}
