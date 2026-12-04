package vbg_test

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"sipstack/internal/certs/certtest"
	"sipstack/test/botengine"
	"sipstack/vbg"
)

func listen(t *testing.T, serve func(net.Listener) error) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = serve(l) }()
	t.Cleanup(func() { _ = l.Close() })
	return l.Addr().String()
}

type events struct {
	mu sync.Mutex
	ev []vbg.Event
}

func (e *events) add(x vbg.Event) { e.mu.Lock(); e.ev = append(e.ev, x); e.mu.Unlock() }
func (e *events) has(op string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, x := range e.ev {
		if x.Op == op {
			return true
		}
	}
	return false
}

func wait(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out: " + what)
}

// The same session over both transports against the test bot engine:
// start, beep, echo, DTMF, transfer request and result, hangup, end.
// req: VBG-001, VBG-006, VBG-007, VBG-008, VBG-020
func TestBothTransports(t *testing.T) {
	e := &botengine.Engine{Token: "s3cret", Transfer: "sip:1002@pbx", Mode: "bridge", BeepMs: 100}
	urls := map[string]string{
		"ws":   "ws://" + listen(t, e.ServeWS) + "/v0/session",
		"grpc": "grpc://" + listen(t, e.ServeGRPC),
	}
	for i, name := range []string{"ws", "grpc"} {
		ev := &events{}
		s, err := vbg.Open(context.Background(), vbg.Config{URL: urls[name], Token: "s3cret"},
			&vbg.Msg{SessionID: "c-1-1", To: "1588", From: "0101234", CallerIDSource: "pai"}, ev.add)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		frame := make([]int16, 160)
		for j := 0; j < 20; j++ {
			frame[0] = int16(j)
			s.FromCaller(frame)
			time.Sleep(5 * time.Millisecond)
		}
		played := 0
		dst := make([]int16, 160)
		wait(t, name+" playback (beep 5 + echo)", func() bool {
			for s.Pull(dst) {
				played++
			}
			return played >= 20
		})
		s.Digit('9', 100)
		wait(t, name+" transfer request", func() bool { return ev.has("bot_transfer") })
		s.TransferResult(false, 486, "busy")
		s.Digit('#', 100)
		wait(t, name+" hangup", func() bool { return ev.has("bot_hangup") })
		s.End("bot_hangup", 0)
		wait(t, name+" end at the bot", func() bool {
			r := e.Sessions()
			return len(r) == i+1 && r[i].End != nil
		})
		r := e.Sessions()[i]
		if r.Transport != name || r.Start == nil || r.Start.SessionID != "c-1-1" || r.Start.From != "0101234" || r.FramesIn < 20 ||
			r.Digits != "9#" || len(r.Results) != 1 || r.Results[0].SIPCode != 486 || r.End.Reason != "bot_hangup" {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	// a wrong token is refused on both (VBG-008)
	for name, u := range urls {
		if _, err := vbg.Open(context.Background(), vbg.Config{URL: u, Token: "nope"}, &vbg.Msg{}, func(vbg.Event) {}); err == nil || !vbg.IsAuth(err) {
			t.Errorf("%s: bad token: %v", name, err)
		}
	}
	if e.Stats.Unauthorized.Load() != 2 {
		t.Fatalf("unauthorized %d", e.Stats.Unauthorized.Load())
	}
}

// Several bot engines: in turn, a refused one is skipped for Hold and the
// next one takes the call within the same connect time (vbgw-protocol 1장).
// req: VBG-010
func TestTargetsFailover(t *testing.T) {
	e := &botengine.Engine{BeepMs: 100}
	good := "ws://" + listen(t, e.ServeWS) + "/v0/session"
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := "ws://" + l.Addr().String() + "/v0/session"
	_ = l.Close() // nothing listens: refused at once
	tg := vbg.NewTargets(dead + ", " + good)
	tg.Hold = 200 * time.Millisecond
	open := func() {
		t.Helper()
		s, err := vbg.Open(context.Background(), vbg.Config{Targets: tg}, &vbg.Msg{SessionID: "s"}, func(vbg.Event) {})
		if err != nil {
			t.Fatal(err)
		}
		s.End("caller_hangup", 0)
	}
	open() // dead first: fails over to good
	if tg.Stats.Failovers.Load() != 1 {
		t.Fatalf("failovers %d", tg.Stats.Failovers.Load())
	}
	open() // good now in turn
	open() // dead is on hold: skipped, good used, no new failover
	if tg.Stats.Failovers.Load() != 1 || tg.Stats.Skipped.Load() == 0 {
		t.Fatalf("hold: failovers %d skipped %d", tg.Stats.Failovers.Load(), tg.Stats.Skipped.Load())
	}
	time.Sleep(250 * time.Millisecond)
	open() // good's turn
	open() // dead's turn again and the hold is over: tried (and fails over again)
	if tg.Stats.Failovers.Load() != 2 {
		t.Fatalf("after hold: failovers %d", tg.Stats.Failovers.Load())
	}
	wait(t, "5 sessions at the good engine", func() bool { return len(e.Sessions()) == 5 })
	// all down: the call fails within the connect time
	all := vbg.NewTargets(dead + "," + dead)
	t0 := time.Now()
	if _, err := vbg.Open(context.Background(), vbg.Config{Targets: all}, &vbg.Msg{}, func(vbg.Event) {}); err == nil || time.Since(t0) > 4*time.Second {
		t.Fatal("all down")
	}
}

// The bot engine over TLS: wss and grpcs sessions run with the server's
// certificate checked for the host; another CA, a server without h2 by
// ALPN, and a missing client certificate fail as TLS failures; the token is
// still sent.
// req: BTL-001, BTL-002, BTL-003, BTL-004, BTL-005, BTL-006
func TestTLSTransports(t *testing.T) {
	ca := certtest.NewCA(t, "bot ca")
	srvPair := ca.Issue(t, certtest.Leaf{DNS: []string{"bot.local"}, IPs: []string{"127.0.0.1"}}, "")
	cliPair := ca.Issue(t, certtest.Leaf{CN: "vbgw-media"}, "")
	scfg := &tls.Config{Certificates: []tls.Certificate{srvPair.TLS}, ClientCAs: ca.Pool, ClientAuth: tls.RequireAndVerifyClientCert}
	e := &botengine.Engine{Token: "s3cret", BeepMs: 20}
	urls := []string{
		"wss://" + listen(t, func(l net.Listener) error { return e.ServeWSS(l, scfg) }) + "/v0/session",
		"grpcs://" + listen(t, func(l net.Listener) error { return e.ServeGRPCTLS(l, scfg) }),
	}
	mine := cliPair.TLS
	d := &vbg.Dialer{TLS: &tls.Config{RootCAs: ca.Pool, MinVersion: tls.VersionTLS12,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &mine, nil }}}
	for i, u := range urls {
		s, err := vbg.Open(context.Background(), vbg.Config{URL: u, Token: "s3cret", Dial: d.Dial}, &vbg.Msg{SessionID: "tls"}, func(vbg.Event) {})
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		s.End("bot_hangup", 0)
		wait(t, u+" session at the bot", func() bool { r := e.Sessions(); return len(r) == i+1 && r[i].End != nil })
	}
	before := vbg.Counters.TLSFailed.Load()
	// another CA
	other := &vbg.Dialer{TLS: &tls.Config{RootCAs: certtest.NewCA(t, "x").Pool, MinVersion: tls.VersionTLS12}}
	for _, u := range urls {
		if _, err := vbg.Open(context.Background(), vbg.Config{URL: u, Token: "s3cret", Dial: other.Dial}, &vbg.Msg{}, func(vbg.Event) {}); err == nil || !vbg.IsTLS(err) {
			t.Errorf("%s with another CA: %v", u, err)
		}
	}
	// no client certificate
	anon := &vbg.Dialer{TLS: &tls.Config{RootCAs: ca.Pool, MinVersion: tls.VersionTLS12}}
	for _, u := range urls {
		if _, err := vbg.Open(context.Background(), vbg.Config{URL: u, Token: "s3cret", Dial: anon.Dial}, &vbg.Msg{}, func(vbg.Event) {}); err == nil {
			t.Errorf("%s without client certificate accepted", u)
		}
	}
	// a TLS server that does not speak h2
	h1 := &tls.Config{Certificates: []tls.Certificate{srvPair.TLS}, NextProtos: []string{"http/1.1"}}
	plain := "grpcs://" + listen(t, func(l net.Listener) error {
		return (&http.Server{Handler: http.NotFoundHandler()}).Serve(tls.NewListener(l, h1))
	})
	if _, err := vbg.Open(context.Background(), vbg.Config{URL: plain, Token: "s3cret", Dial: anon.Dial}, &vbg.Msg{}, func(vbg.Event) {}); err == nil {
		t.Error("grpcs without h2 accepted")
	}
	if vbg.Counters.TLSFailed.Load() < before+2 {
		t.Fatalf("TLS failures counted %d", vbg.Counters.TLSFailed.Load()-before)
	}
	// the token still goes over TLS: a wrong one is refused
	if _, err := vbg.Open(context.Background(), vbg.Config{URL: urls[0], Token: "nope", Dial: d.Dial}, &vbg.Msg{}, func(vbg.Event) {}); err == nil || !vbg.IsAuth(err) {
		t.Fatalf("bad token over wss: %v", err)
	}
}

// The probe of a wss or grpcs target completes the TLS handshake: a target
// with a certificate we do not trust is put on hold, a good one is not.
// req: BTL-007
func TestProbeTLS(t *testing.T) {
	ca := certtest.NewCA(t, "bot ca")
	good := ca.Issue(t, certtest.Leaf{IPs: []string{"127.0.0.1"}}, "")
	bad := certtest.NewCA(t, "evil").Issue(t, certtest.Leaf{IPs: []string{"127.0.0.1"}}, "")
	e := &botengine.Engine{}
	g := "wss://" + listen(t, func(l net.Listener) error {
		return e.ServeWSS(l, &tls.Config{Certificates: []tls.Certificate{good.TLS}})
	}) + "/x"
	b := "grpcs://" + listen(t, func(l net.Listener) error {
		return e.ServeGRPCTLS(l, &tls.Config{Certificates: []tls.Certificate{bad.TLS}})
	})
	tg := &vbg.Targets{URLs: []string{g, b}, TLS: &tls.Config{RootCAs: ca.Pool}}
	tg.Probe(context.Background(), time.Second)
	if !tg.Healthy() {
		t.Fatal("good target on hold")
	}
	only := &vbg.Targets{URLs: []string{b}, TLS: &tls.Config{RootCAs: ca.Pool}}
	only.Probe(context.Background(), time.Second)
	if only.Healthy() {
		t.Fatal("target with an untrusted certificate is healthy")
	}
}

// Plain ws:// and grpc:// targets outside loopback and private networks are
// reported for a start-up warning.
// req: BTL-008
func TestPlainPublic(t *testing.T) {
	got := vbg.PlainPublic([]string{"ws://127.0.0.1:8080/x", "grpc://10.1.2.3:9090", "ws://203.0.113.5/x", "grpc://bot.example.com:9090", "wss://203.0.113.5/x"})
	if len(got) != 2 || got[0] != "ws://203.0.113.5/x" || got[1] != "grpc://bot.example.com:9090" {
		t.Fatalf("%v", got)
	}
}
