// Command sipsim is an independent SIP load generator for UDP. It imports
// nothing from this module on purpose: it writes and reads SIP as plain
// text, so a misreading of the RFC in the stack is not copied into the
// test tool. It is a stand-in for SIPp where SIPp is not available.
//
// Scenarios: call (INVITE, wait 200, ACK, hold, BYE, wait 200), options,
// storm (one INVITE sent -dup times with the same branch).
// Addresses and numbers are documentation values (RFC 5737, 555 numbers).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type result struct {
	invite, bye, opt []time.Duration
	mu               sync.Mutex
}

func (r *result) add(dst *[]time.Duration, d time.Duration) {
	r.mu.Lock()
	*dst = append(*dst, d)
	r.mu.Unlock()
}

func pct(v []time.Duration, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	i := int(float64(len(v)-1) * p)
	return float64(v[i].Microseconds()) / 1000
}

type sim struct {
	conns   []*net.UDPConn
	target  *net.UDPAddr
	waiters sync.Map // branch -> chan string
	t1      time.Duration
	sentBy  string

	started, ok, failed, timeouts, retrans, stray atomic.Uint64
	byeFail                                       atomic.Uint64
	res                                           result
}

const letters = "abcdefghijklmnopqrstuvwxyz0123456789"

func rid(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}

func (s *sim) recv(c *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			return
		}
		msg := string(buf[:n])
		br := topBranch(msg)
		if ch, ok := s.waiters.Load(br); ok {
			select {
			case ch.(chan string) <- msg:
			default:
			}
		} else {
			s.stray.Add(1)
		}
	}
}

func topBranch(msg string) string {
	i := strings.Index(msg, "branch=")
	if i < 0 {
		return ""
	}
	r := msg[i+7:]
	if j := strings.IndexAny(r, ";,\r\n "); j >= 0 {
		r = r[:j]
	}
	return r
}

func status(msg string) int {
	var c int
	fmt.Sscanf(msg, "SIP/2.0 %d", &c)
	return c
}

func (s *sim) request(method, uri, branch, callID, fromTag, toTag string, cseq int, extra, body string, c *net.UDPConn) []byte {
	to := "<sip:bob@example.net>"
	if toTag != "" {
		to += ";tag=" + toTag
	}
	m := fmt.Sprintf("%s %s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s;rport\r\nMax-Forwards: 70\r\nFrom: <sip:alice@example.com>;tag=%s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: %d %s\r\nContact: <sip:alice@%s>\r\n%sContent-Length: %d\r\n\r\n%s",
		method, uri, s.sentBy, branch, fromTag, to, callID, cseq, method, s.sentBy, extra, len(body), body)
	return []byte(m)
}

const sdp = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"

// txn sends pkt and retransmits (T1, doubling, capped at 4s) until a final
// answer arrives or 64*T1 passes. It returns the final response or "".
func (s *sim) txn(c *net.UDPConn, pkt []byte, branch string, invite bool) string {
	ch := make(chan string, 16)
	s.waiters.Store(branch, ch)
	defer s.waiters.Delete(branch)
	c.WriteToUDP(pkt, s.target)
	ival := s.t1
	next := time.NewTimer(ival)
	defer next.Stop()
	deadline := time.NewTimer(64 * s.t1)
	defer deadline.Stop()
	provisional := false
	for {
		select {
		case m := <-ch:
			code := status(m)
			if code >= 200 {
				return m
			}
			provisional = true
		case <-next.C:
			if invite && provisional {
				next.Reset(time.Hour) // INVITE: stop retransmitting after a provisional
				continue
			}
			s.retrans.Add(1)
			c.WriteToUDP(pkt, s.target)
			ival *= 2
			if ival > 4*time.Second {
				ival = 4 * time.Second
			}
			next.Reset(ival)
		case <-deadline.C:
			return ""
		}
	}
}

func toTagOf(msg string) string {
	for _, ln := range strings.Split(msg, "\r\n") {
		if strings.HasPrefix(strings.ToLower(ln), "to:") {
			if i := strings.Index(ln, "tag="); i >= 0 {
				t := ln[i+4:]
				if j := strings.IndexAny(t, ";> "); j >= 0 {
					t = t[:j]
				}
				return t
			}
		}
	}
	return ""
}

func (s *sim) call(c *net.UDPConn, hold time.Duration) {
	s.started.Add(1)
	callID := rid(16) + "@" + s.sentBy
	ftag := rid(8)
	br := "z9hG4bK" + rid(16)
	inv := s.request("INVITE", "sip:bob@example.net", br, callID, ftag, "", 1, "Content-Type: application/sdp\r\n", sdp, c)
	t0 := time.Now()
	resp := s.txn(c, inv, br, true)
	if resp == "" {
		s.timeouts.Add(1)
		return
	}
	if status(resp) != 200 {
		s.failed.Add(1)
		return
	}
	s.res.add(&s.res.invite, time.Since(t0))
	ttag := toTagOf(resp)
	ack := s.request("ACK", "sip:bob@example.net", "z9hG4bK"+rid(16), callID, ftag, ttag, 1, "", "", c)
	c.WriteToUDP(ack, s.target)
	time.Sleep(hold)
	bbr := "z9hG4bK" + rid(16)
	bye := s.request("BYE", "sip:bob@example.net", bbr, callID, ftag, ttag, 2, "", "", c)
	t1 := time.Now()
	r := s.txn(c, bye, bbr, false)
	if status(r) != 200 {
		s.byeFail.Add(1)
		return
	}
	s.res.add(&s.res.bye, time.Since(t1))
	s.ok.Add(1)
}

func (s *sim) options(c *net.UDPConn) {
	s.started.Add(1)
	br := "z9hG4bK" + rid(16)
	pkt := s.request("OPTIONS", "sip:bob@example.net", br, rid(16)+"@"+s.sentBy, rid(8), "", 1, "", "", c)
	t0 := time.Now()
	r := s.txn(c, pkt, br, false)
	switch {
	case r == "":
		s.timeouts.Add(1)
	case status(r) == 200:
		s.res.add(&s.res.opt, time.Since(t0))
		s.ok.Add(1)
	default:
		s.failed.Add(1)
	}
}

func (s *sim) storm(c *net.UDPConn, dup int) {
	s.started.Add(1)
	callID := rid(16) + "@" + s.sentBy
	br := "z9hG4bK" + rid(16)
	pkt := s.request("OPTIONS", "sip:bob@example.net", br, callID, rid(8), "", 1, "", "", c)
	ch := make(chan string, 4*dup)
	s.waiters.Store(br, ch)
	defer s.waiters.Delete(br)
	for i := 0; i < dup; i++ {
		c.WriteToUDP(pkt, s.target)
	}
	time.Sleep(300 * time.Millisecond)
	n := len(ch)
	if n >= 1 {
		s.ok.Add(1)
	} else {
		s.timeouts.Add(1)
	}
	s.res.add(&s.res.opt, time.Duration(n)*time.Millisecond) // answers seen, as ms, for the report
}

func main() {
	target := flag.String("target", "127.0.0.1:5090", "UDP address of the system under test")
	scen := flag.String("scenario", "call", "call | options | storm")
	cps := flag.Float64("cps", 100, "new transactions per second")
	dur := flag.Duration("duration", 10*time.Second, "how long to offer load")
	hold := flag.Duration("hold", time.Second, "call hold time")
	socks := flag.Int("socks", 4, "UDP sockets")
	t1 := flag.Duration("t1", 500*time.Millisecond, "retransmit base")
	dup := flag.Int("dup", 10, "copies per request in the storm scenario")
	bind := flag.String("bind", "127.0.0.1", "local IP")
	drain := flag.Duration("drain", 0, "extra wait after the load, default hold + 70s*0")
	flag.Parse()

	ta, err := net.ResolveUDPAddr("udp", *target)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	s := &sim{target: ta, t1: *t1}
	for i := 0; i < *socks; i++ {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(*bind)})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		c.SetReadBuffer(8 << 20)
		c.SetWriteBuffer(8 << 20)
		s.conns = append(s.conns, c)
		go s.recv(c)
	}
	s.sentBy = s.conns[0].LocalAddr().String()

	var wg sync.WaitGroup
	start := time.Now()
	var sent uint64
	for {
		el := time.Since(start)
		if el >= *dur {
			break
		}
		due := uint64(el.Seconds() * *cps)
		for sent < due {
			c := s.conns[int(sent)%len(s.conns)]
			sent++
			wg.Add(1)
			go func() {
				defer wg.Done()
				switch *scen {
				case "call":
					s.call(c, *hold)
				case "options":
					s.options(c)
				case "storm":
					s.storm(c, *dup)
				}
			}()
		}
		time.Sleep(time.Millisecond)
	}
	offered := time.Since(start)
	wg.Wait()
	_ = drain
	rep := map[string]any{
		"scenario": *scen, "target_cps": *cps, "offered_s": offered.Seconds(),
		"started": s.started.Load(), "ok": s.ok.Load(), "failed": s.failed.Load(),
		"timeouts": s.timeouts.Load(), "bye_fail": s.byeFail.Load(), "retransmits": s.retrans.Load(), "stray": s.stray.Load(),
		"invite_ms": map[string]float64{"p50": pct(s.res.invite, .5), "p95": pct(s.res.invite, .95), "p99": pct(s.res.invite, .99), "max": pct(s.res.invite, 1)},
		"bye_ms":    map[string]float64{"p50": pct(s.res.bye, .5), "p99": pct(s.res.bye, .99)},
		"opt_ms":    map[string]float64{"p50": pct(s.res.opt, .5), "p99": pct(s.res.opt, .99)},
	}
	b, _ := json.Marshal(rep)
	fmt.Println(string(b))
	if s.ok.Load() != s.started.Load() {
		os.Exit(1)
	}
}
