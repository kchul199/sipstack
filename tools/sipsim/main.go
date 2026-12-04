// Command sipsim is an independent SIP load generator for UDP. It imports
// nothing from this module on purpose: it writes and reads SIP as plain
// text, so a misreading of the RFC in the stack is not copied into the
// test tool. It is a stand-in for SIPp where SIPp is not available.
//
// Scenarios: call (INVITE, wait 200, ACK, hold, BYE, wait 200), options,
// storm (one INVITE sent -dup times with the same branch).
//
// For soak and sizing runs (SOK-001, PRF-001): -calls keeps at most that
// many calls up (a new call starts only when one ended, within -cps), -rtp
// gives each call its own media socket and sends 20 ms PCMU packets to the
// answer's address for the whole hold, counting what comes back, and
// -every prints a progress line while the load runs.
// Addresses and numbers are documentation values (RFC 5737, 555 numbers).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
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

	rtp                     bool
	bindIP                  string
	active, peak            atomic.Int64  // calls up now and at most
	rtpTx, rtpRx, rtpSilent atomic.Uint64 // media packets, calls that got none back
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
	defer s.active.Add(-1) // counted up by the generator, before the call starts
	callID := rid(16) + "@" + s.sentBy
	ftag := rid(8)
	br := "z9hG4bK" + rid(16)
	body := sdp
	var media *net.UDPConn
	if s.rtp {
		m, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(s.bindIP)})
		if err != nil {
			s.failed.Add(1)
			return
		}
		defer m.Close()
		media = m
		port := m.LocalAddr().(*net.UDPAddr).Port
		body = fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n", s.bindIP, s.bindIP, port)
	}
	inv := s.request("INVITE", "sip:bob@example.net", br, callID, ftag, "", 1, "Content-Type: application/sdp\r\n", body, c)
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
	if media != nil {
		s.stream(media, resp, hold)
	} else {
		time.Sleep(hold)
	}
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

// stream sends 20 ms PCMU packets to the answer's media address for d and
// counts the packets that come back.
func (s *sim) stream(m *net.UDPConn, answer string, d time.Duration) {
	dst := mediaAddr(answer)
	if dst == nil {
		time.Sleep(d)
		s.rtpSilent.Add(1)
		return
	}
	var rx atomic.Uint64
	done := make(chan struct{})
	go func() {
		buf := make([]byte, 2048)
		for {
			_ = m.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, _, err := m.ReadFromUDP(buf); err == nil {
				rx.Add(1)
			}
			select {
			case <-done:
				return
			default:
			}
		}
	}()
	pkt := make([]byte, 12+160)
	pkt[0], pkt[1] = 0x80, 0
	ssrc := rand.Uint32()
	pkt[8], pkt[9], pkt[10], pkt[11] = byte(ssrc>>24), byte(ssrc>>16), byte(ssrc>>8), byte(ssrc)
	for i := 12; i < len(pkt); i++ {
		pkt[i] = 0xff // PCMU silence
	}
	tick := time.NewTicker(20 * time.Millisecond)
	end := time.After(d)
	for seq, ts := uint16(rand.Intn(65536)), uint32(rand.Uint32()); dst != nil; seq, ts = seq+1, ts+160 {
		select {
		case <-end:
			dst = nil
			continue
		case <-tick.C:
		}
		pkt[2], pkt[3] = byte(seq>>8), byte(seq)
		pkt[4], pkt[5], pkt[6], pkt[7] = byte(ts>>24), byte(ts>>16), byte(ts>>8), byte(ts)
		if _, err := m.WriteToUDP(pkt, dst); err == nil {
			s.rtpTx.Add(1)
		}
	}
	tick.Stop()
	close(done)
	s.rtpRx.Add(rx.Load())
	if rx.Load() == 0 {
		s.rtpSilent.Add(1)
	}
}

// mediaAddr is the audio address of an SDP answer in msg, nil without one.
func mediaAddr(msg string) *net.UDPAddr {
	i := strings.Index(msg, "\r\n\r\n")
	if i < 0 {
		return nil
	}
	var ip string
	port := 0
	for _, ln := range strings.Split(msg[i+4:], "\r\n") {
		if strings.HasPrefix(ln, "c=IN IP4 ") && ip == "" {
			ip = strings.TrimSpace(ln[9:])
		}
		if strings.HasPrefix(ln, "m=audio ") {
			fmt.Sscanf(ln, "m=audio %d", &port)
		}
	}
	a := net.ParseIP(ip)
	if a == nil || port == 0 {
		return nil
	}
	return &net.UDPAddr{IP: a, Port: port}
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

// config is one run.
type config struct {
	target, scenario, bind string
	cps                    float64
	dur, hold, t1, every   time.Duration
	socks, dup, calls      int
	rtp                    bool
}

func main() {
	var c config
	flag.StringVar(&c.target, "target", "127.0.0.1:5090", "UDP address of the system under test")
	flag.StringVar(&c.scenario, "scenario", "call", "call | options | storm")
	flag.Float64Var(&c.cps, "cps", 100, "new transactions per second")
	flag.DurationVar(&c.dur, "duration", 10*time.Second, "how long to offer load")
	flag.DurationVar(&c.hold, "hold", time.Second, "call hold time")
	flag.IntVar(&c.socks, "socks", 4, "UDP sockets")
	flag.DurationVar(&c.t1, "t1", 500*time.Millisecond, "retransmit base")
	flag.IntVar(&c.dup, "dup", 10, "copies per request in the storm scenario")
	flag.StringVar(&c.bind, "bind", "127.0.0.1", "local IP")
	flag.IntVar(&c.calls, "calls", 0, "keep at most this many calls up (0: no limit); a new call waits for one to end (SOK-001)")
	flag.BoolVar(&c.rtp, "rtp", false, "send and count 20 ms PCMU RTP on every call (SOK-001)")
	flag.DurationVar(&c.every, "every", 0, "print a progress line this often while the load runs (0: none)")
	flag.Parse()
	rep, err := run(c, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	b, _ := json.Marshal(rep)
	fmt.Println(string(b))
	if rep["ok"] != rep["started"] {
		os.Exit(1)
	}
}

// run offers the load and gives the report; progress lines go to out.
func run(c config, out io.Writer) (map[string]any, error) {
	ta, err := net.ResolveUDPAddr("udp", c.target)
	if err != nil {
		return nil, err
	}
	s := &sim{target: ta, t1: c.t1, rtp: c.rtp, bindIP: c.bind}
	for i := 0; i < c.socks; i++ {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(c.bind)})
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		conn.SetReadBuffer(8 << 20)
		conn.SetWriteBuffer(8 << 20)
		s.conns = append(s.conns, conn)
		go s.recv(conn)
	}
	s.sentBy = s.conns[0].LocalAddr().String()

	var wg sync.WaitGroup
	start := time.Now()
	lastReport := start
	var sent uint64
	for {
		el := time.Since(start)
		if el >= c.dur {
			break
		}
		if c.every > 0 && time.Since(lastReport) >= c.every {
			lastReport = time.Now()
			fmt.Fprintf(out, "{\"progress_s\":%.0f,\"active\":%d,\"started\":%d,\"ok\":%d,\"failed\":%d,\"timeouts\":%d,\"rtp_silent\":%d}\n",
				el.Seconds(), s.active.Load(), s.started.Load(), s.ok.Load(), s.failed.Load(), s.timeouts.Load(), s.rtpSilent.Load())
		}
		due := uint64(el.Seconds() * c.cps)
		for sent < due && (c.calls <= 0 || c.scenario != "call" || s.active.Load() < int64(c.calls)) {
			conn := s.conns[int(sent)%len(s.conns)]
			sent++
			wg.Add(1)
			if c.scenario == "call" {
				if n := s.active.Add(1); n > s.peak.Load() {
					s.peak.Store(n)
				}
			}
			go func() {
				defer wg.Done()
				switch c.scenario {
				case "call":
					s.call(conn, c.hold)
				case "options":
					s.options(conn)
				case "storm":
					s.storm(conn, c.dup)
				}
			}()
		}
		if c.calls > 0 && c.scenario == "call" && sent < due {
			sent = due - uint64(min(float64(due-sent), c.cps)) // a backlog of at most one second: the rate is a ceiling, not a debt
		}
		time.Sleep(time.Millisecond)
	}
	offered := time.Since(start)
	wg.Wait()
	return map[string]any{
		"scenario": c.scenario, "target_cps": c.cps, "offered_s": offered.Seconds(),
		"started": s.started.Load(), "ok": s.ok.Load(), "failed": s.failed.Load(),
		"timeouts": s.timeouts.Load(), "bye_fail": s.byeFail.Load(), "retransmits": s.retrans.Load(), "stray": s.stray.Load(),
		"peak_calls": s.peak.Load(), "rtp_tx": s.rtpTx.Load(), "rtp_rx": s.rtpRx.Load(), "rtp_silent": s.rtpSilent.Load(),
		"invite_ms": map[string]float64{"p50": pct(s.res.invite, .5), "p95": pct(s.res.invite, .95), "p99": pct(s.res.invite, .99), "max": pct(s.res.invite, 1)},
		"bye_ms":    map[string]float64{"p50": pct(s.res.bye, .5), "p99": pct(s.res.bye, .99)},
		"opt_ms":    map[string]float64{"p50": pct(s.res.opt, .5), "p99": pct(s.res.opt, .99)},
	}, nil
}
