package dtls

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustCert(t testing.TB) *Certificate {
	t.Helper()
	c, err := NewCertificate(30 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// pair is a client and a server joined by a network that can lose,
// duplicate and reorder datagrams, on a virtual clock.
type pair struct {
	t          testing.TB
	c, s       *Conn
	now        time.Time
	toC, toS   [][]byte
	mangle     func(toServer bool, d []byte, n int) [][]byte // n counts datagrams sent that way
	nC, nS     int
	errC, errS error
}

func newPair(t testing.TB, cc, sc Config) *pair {
	if cc.Cert == nil {
		cc.Cert = mustCert(t)
	}
	if sc.Cert == nil {
		sc.Cert = mustCert(t)
	}
	if cc.PeerFingerprints == nil {
		cc.PeerFingerprints = []Fingerprint{sc.Cert.Fingerprint()}
	}
	if sc.PeerFingerprints == nil {
		sc.PeerFingerprints = []Fingerprint{cc.Cert.Fingerprint()}
	}
	cc.Role, sc.Role = Client, Server
	return &pair{t: t, c: New(cc), s: New(sc), now: time.Unix(1000, 0)}
}

func (p *pair) send(toServer bool, ds [][]byte) {
	for _, d := range ds {
		out := [][]byte{d}
		if p.mangle != nil {
			if toServer {
				p.nS++
				out = p.mangle(true, d, p.nS)
			} else {
				p.nC++
				out = p.mangle(false, d, p.nC)
			}
		}
		if toServer {
			p.toS = append(p.toS, out...)
		} else {
			p.toC = append(p.toC, out...)
		}
	}
}

// run drives both sides until both are done or one fails, for up to the
// given virtual time.
func (p *pair) run(limit time.Duration) {
	p.s.Start(p.now)
	p.send(true, p.c.Start(p.now))
	end := p.now.Add(limit)
	for p.now.Before(end) {
		if p.c.Done() && p.s.Done() || p.errC != nil || p.errS != nil {
			return
		}
		if len(p.toS) == 0 && len(p.toC) == 0 {
			p.now = p.now.Add(100 * time.Millisecond)
			p.send(true, p.c.Timeout(p.now))
			p.send(false, p.s.Timeout(p.now))
			continue
		}
		toS, toC := p.toS, p.toC
		p.toS, p.toC = nil, nil
		for _, d := range toS {
			out, err := p.s.Handle(d, "10.0.0.1:5000", p.now)
			p.send(false, out)
			if err != nil && p.errS == nil {
				p.errS = err
			}
		}
		for _, d := range toC {
			out, err := p.c.Handle(d, "10.0.0.2:6000", p.now)
			p.send(true, out)
			if err != nil && p.errC == nil {
				p.errC = err
			}
		}
	}
}

func (p *pair) checkKeys() {
	p.t.Helper()
	if !p.c.Done() || !p.s.Done() {
		p.t.Fatalf("not done: client %v (%v) server %v (%v)", p.c.st, p.errC, p.s.st, p.errS)
	}
	ck, _ := p.c.Keys()
	sk, _ := p.s.Keys()
	if len(ck.Local) != 30 || !bytes.Equal(ck.Local, sk.Remote) || !bytes.Equal(ck.Remote, sk.Local) || bytes.Equal(ck.Local, ck.Remote) {
		p.t.Fatalf("keys do not pair up")
	}
	if ck.Profile != ProfileAES128CMSHA180 || sk.Profile != ck.Profile {
		p.t.Fatalf("profile %v %v", ck.Profile, sk.Profile)
	}
}

// req: DTL-004
func TestHandshakeLoopback(t *testing.T) {
	p := newPair(t, Config{}, Config{})
	p.run(5 * time.Second)
	p.checkKeys()
	if !p.c.EMS() || !p.s.EMS() {
		t.Fatal("extended master secret not used")
	}
}

// req: DTL-004
func TestHandshakeLossReorderDuplicate(t *testing.T) {
	for seed := uint64(1); seed <= 40; seed++ {
		r := rand.New(rand.NewPCG(seed, 7))
		p := newPair(t, Config{MTU: 300}, Config{MTU: 300}) // small MTU: certificates are fragmented
		p.mangle = func(_ bool, d []byte, _ int) [][]byte {
			switch r.IntN(6) {
			case 0:
				return nil // lost
			case 1:
				return [][]byte{d, d} // duplicated
			}
			return [][]byte{d}
		}
		p.run(5 * time.Minute)
		if !p.c.Done() || !p.s.Done() {
			t.Fatalf("seed %d: client %v %v, server %v %v", seed, p.c.st, p.errC, p.s.st, p.errS)
		}
		p.checkKeys()
	}
}

// req: DTL-004
func TestHandshakeReordered(t *testing.T) {
	p := newPair(t, Config{MTU: 250}, Config{MTU: 250})
	p.mangle = func(_ bool, d []byte, _ int) [][]byte { return [][]byte{d} }
	p.s.Start(p.now)
	p.send(true, p.c.Start(p.now))
	for i := 0; i < 50 && !(p.c.Done() && p.s.Done()); i++ {
		toS, toC := p.toS, p.toC
		p.toS, p.toC = nil, nil
		for j := len(toS) - 1; j >= 0; j-- { // every flight backwards
			out, _ := p.s.Handle(toS[j], "a", p.now)
			p.send(false, out)
		}
		for j := len(toC) - 1; j >= 0; j-- {
			out, _ := p.c.Handle(toC[j], "b", p.now)
			p.send(true, out)
		}
		if len(p.toS)+len(p.toC) == 0 {
			p.now = p.now.Add(2 * time.Second)
			p.send(true, p.c.Timeout(p.now))
			p.send(false, p.s.Timeout(p.now))
		}
	}
	p.checkKeys()
}

// req: DTL-004
func TestRetransmitTimer(t *testing.T) {
	c := New(Config{Role: Client, Cert: mustCert(t)})
	now := time.Unix(0, 0)
	first := c.Start(now)
	if len(first) != 1 || c.NextTimeout() != now.Add(time.Second) {
		t.Fatalf("timer %v", c.NextTimeout())
	}
	want := []time.Duration{2, 4, 8, 16, 32, 60, 60}
	for _, w := range want {
		now = c.NextTimeout()
		if out := c.Timeout(now); len(out) != 1 {
			t.Fatal("no retransmission")
		}
		if got := c.NextTimeout().Sub(now); got != w*time.Second {
			t.Fatalf("interval %v, want %vs", got, w)
		}
	}
	if c.Timeout(now) != nil {
		t.Fatal("retransmitted before the timer")
	}
}

// req: DTL-002
func TestFingerprintMismatch(t *testing.T) {
	other := mustCert(t)
	p := newPair(t, Config{PeerFingerprints: []Fingerprint{other.Fingerprint()}}, Config{})
	p.run(5 * time.Second)
	for _, d := range p.toS { // the client's alert
		if _, err := p.s.Handle(d, "c", p.now); err != nil && p.errS == nil {
			p.errS = err
		}
	}
	if !errors.Is(p.errC, ErrFingerprint) || Result(p.errC) != "fingerprint" {
		t.Fatalf("client %v", p.errC)
	}
	var a *AlertError
	if !errors.As(p.errS, &a) || a.Desc != alertBadCert {
		t.Fatalf("server got %v, want bad_certificate", p.errS)
	}
	p = newPair(t, Config{}, Config{PeerFingerprints: []Fingerprint{other.Fingerprint()}})
	p.run(5 * time.Second)
	if !errors.Is(p.errS, ErrFingerprint) || p.c.Done() {
		t.Fatalf("server %v, client done %v", p.errS, p.c.Done())
	}
}

// req: DTL-002
func TestFingerprintParseMatch(t *testing.T) {
	c := mustCert(t)
	f := c.Fingerprint()
	g, err := ParseFingerprint(strings.ToLower(f.String()))
	if err != nil || g.Hash != "sha-256" || !bytes.Equal(g.Value, f.Value) {
		t.Fatalf("%v %v", g, err)
	}
	if !Match(c.DER, []Fingerprint{{Hash: "md5", Value: []byte{1}}, g}) {
		t.Fatal("no match")
	}
	if Match(c.DER, []Fingerprint{{Hash: "md5", Value: f.Value}}) {
		t.Fatal("matched with an unknown hash")
	}
	for _, bad := range []string{"sha-256", "sha-256 AB:C", "sha-256 ZZ:00"} {
		if _, err := ParseFingerprint(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

// req: DTL-005
func TestProfileNegotiation(t *testing.T) {
	p := newPair(t, Config{Profiles: []Profile{ProfileAES128CMSHA132, ProfileAES128CMSHA180}}, Config{})
	p.run(5 * time.Second)
	if k, _ := p.c.Keys(); k.Profile != ProfileAES128CMSHA180 { // the server's preference
		t.Fatalf("profile %v", k.Profile)
	}
	p = newPair(t, Config{Profiles: []Profile{ProfileAES128CMSHA132}}, Config{})
	p.run(5 * time.Second)
	if k, _ := p.s.Keys(); k.Profile != ProfileAES128CMSHA132 {
		t.Fatalf("profile %v", k.Profile)
	}
	p = newPair(t, Config{Profiles: []Profile{ProfileAES128CMSHA132}}, Config{Profiles: []Profile{ProfileAES128CMSHA180}})
	p.run(5 * time.Second)
	if !errors.Is(p.errS, ErrNoProfile) || Result(p.errS) != "no_profile" {
		t.Fatalf("server %v", p.errS)
	}
}

// req: DTL-006
func TestPRFVector(t *testing.T) {
	// TLS 1.2 PRF (SHA-256) vector; the same output from OpenSSL 3:
	// openssl kdf -keylen 100 -kdfopt digest:SHA256 -kdfopt hexsecret:9bbe… -kdfopt hexseed:<label||seed> TLS1-PRF
	secret, _ := hex.DecodeString("9bbe436ba940f017b17652849a71db35")
	seed, _ := hex.DecodeString("a0ba9f936cda311827a6f796ffd5198c")
	want := "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66"
	if got := hex.EncodeToString(prf(secret, "test label", seed, 100)); got != want {
		t.Fatalf("prf\n got %s\nwant %s", got, want)
	}
}

// req: DTL-006
func TestExporterSplit(t *testing.T) {
	master := bytes.Repeat([]byte{7}, 48)
	c := &Conn{cfg: Config{Role: Client}, st: stDone, master: append([]byte(nil), master...), transcript: []byte{1}}
	c.crand[0], c.srand[0] = 1, 2
	m := prf(master, "EXTRACTOR-dtls_srtp", append(c.crand[:], c.srand[:]...), 60)
	c.forget()
	ck, _ := c.Keys()
	if !bytes.Equal(ck.Local[:16], m[:16]) || !bytes.Equal(ck.Local[16:], m[32:46]) || !bytes.Equal(ck.Remote[:16], m[16:32]) || !bytes.Equal(ck.Remote[16:], m[46:60]) {
		t.Fatal("client key, server key, client salt, server salt order")
	}
	// the finished handshake keeps the keys, not the secrets (design review D3)
	p := newPair(t, Config{}, Config{})
	p.run(5 * time.Second)
	p.checkKeys()
	for _, x := range []*Conn{p.c, p.s} {
		if x.master != nil || x.transcript != nil || x.priv != nil {
			t.Fatalf("%v kept the master secret, transcript or ECDH key", x.cfg.Role)
		}
	}
}

// req: DTL-014
func TestCookieStateless(t *testing.T) {
	s := New(Config{Role: Server, Cert: mustCert(t)})
	now := time.Unix(0, 0)
	s.Start(now)
	c := New(Config{Role: Client, Cert: mustCert(t)})
	ch := c.Start(now)[0]
	out, err := s.Handle(ch, "1.2.3.4:5", now)
	if err != nil || len(out) != 1 || out[0][recHdr] != hsHelloVerifyRequest {
		t.Fatalf("want HelloVerifyRequest, got %d %v", len(out), err)
	}
	if s.st != sWaitHello || s.recvInit || len(s.frags) != 0 || s.flight != nil || !s.NextTimeout().IsZero() {
		t.Fatal("state kept for a ClientHello without cookie")
	}
	// record sequence copied from the ClientHello
	if !bytes.Equal(out[0][3:11], ch[3:11]) {
		t.Fatal("HelloVerifyRequest record sequence")
	}
	// the client answers with the cookie; from another address it is wrong
	ch2, _ := c.Handle(out[0], "x", now)
	if again, _ := s.Handle(ch2[0], "9.9.9.9:9", now); len(again) != 1 || again[0][recHdr] != hsHelloVerifyRequest || s.st != sWaitHello {
		t.Fatal("cookie from another address accepted")
	}
	if f4, _ := s.Handle(ch2[0], "1.2.3.4:5", now); len(f4) == 0 || s.st != sWaitCert {
		t.Fatalf("valid cookie: state %v", s.st)
	}
}

// req: DTL-013
func TestNoRenegotiation(t *testing.T) {
	p := newPair(t, Config{}, Config{})
	p.run(5 * time.Second)
	p.checkKeys()
	// a new ClientHello in epoch 1 after the handshake is ignored
	hello := fullMessage(hsHelloRequest, 7, nil)
	rec := p.s.wr.seal(nil, ctHandshake, 1, p.s.nextSeq(1), hello)
	if out, err := p.c.Handle(rec, "s", p.now); err != nil || len(out) != 0 || !p.c.Done() {
		t.Fatalf("renegotiation: %d %v", len(out), err)
	}
	// renegotiation_info with data in a first hello is refused
	m := &clientHello{ext: exts{reneg: true, renegData: []byte{1}, sigAlgs: []uint16{sigECDSAP256SHA256}, srtp: []uint16{1}, groups: []uint16{groupP256}}, suites: []uint16{suiteECDHEECDSAAES128GCM}, comps: []byte{0}}
	if err := New(Config{Role: Server, Cert: mustCert(t)}).acceptHello(m); err == nil {
		t.Fatal("renegotiation_info data accepted")
	}
}

// req: DTL-013
func TestHelloExtensions(t *testing.T) {
	e, err := parseExts(with16(nil, func(b []byte) []byte { return append(b, clientExts([]uint16{1, 2})...) }))
	if err != nil {
		t.Fatal(err)
	}
	if !e.ems || !e.reneg || len(e.renegData) != 0 || !has16(e.groups, groupX25519) || !has16(e.groups, groupP256) || !has16(e.sigAlgs, sigECDSAP256SHA256) || len(e.srtp) != 2 || len(e.srtpMKI) != 0 {
		t.Fatalf("%+v", e)
	}
	// a repeated extension is a decode error
	dup := with16(nil, func(b []byte) []byte {
		b = appendExt(b, extEMS, func(b []byte) []byte { return b })
		return appendExt(b, extEMS, func(b []byte) []byte { return b })
	})
	if _, err := parseExts(dup); err == nil {
		t.Fatal("repeated extension accepted")
	}
	// a peer without extended_master_secret still completes (D-57 ③)
	m := &clientHello{ext: exts{sigAlgs: []uint16{sigECDSAP256SHA256}, srtp: []uint16{1}, groups: []uint16{groupP256}}, suites: []uint16{suiteECDHEECDSAAES128GCM}, comps: []byte{0}}
	s := New(Config{Role: Server, Cert: mustCert(t)})
	if err := s.acceptHello(m); err != nil || s.ems {
		t.Fatalf("no EMS: %v %v", err, s.ems)
	}
}

// req: DTL-015
func TestCloseAndAlerts(t *testing.T) {
	p := newPair(t, Config{}, Config{})
	p.run(5 * time.Second)
	out := p.c.Close()
	if len(out) != 1 || !errors.Is(p.c.Err(), ErrClosedLocal) {
		t.Fatal("close_notify not sent")
	}
	if _, err := p.s.Handle(out[0], "c", p.now); !errors.Is(err, ErrClosed) || Result(err) != "alert" {
		t.Fatalf("server: %v", err)
	}
	// a fatal alert in epoch 0 during the handshake
	s := New(Config{Role: Server, Cert: mustCert(t)})
	s.Start(p.now)
	c := New(Config{Role: Client, Cert: mustCert(t)})
	c.Start(p.now)
	if _, err := c.Handle(appendPlain(nil, ctAlert, 0, []byte{2, alertHandshake}), "s", p.now); err == nil {
		t.Fatal("fatal alert ignored")
	}
	// a warning is ignored
	c = New(Config{Role: Client, Cert: mustCert(t)})
	c.Start(p.now)
	if _, err := c.Handle(appendPlain(nil, ctAlert, 0, []byte{1, 100}), "s", p.now); err != nil {
		t.Fatal(err)
	}
}

// req: DTL-021
func TestReplayWindow(t *testing.T) {
	var w window
	for _, s := range []uint64{5, 6, 10, 70} {
		if !w.ok(s) {
			t.Fatalf("%d refused", s)
		}
		w.mark(s)
	}
	for _, s := range []uint64{5, 6, 10, 70} {
		if w.ok(s) {
			t.Fatalf("replay %d accepted", s)
		}
	}
	if !w.ok(69) || w.ok(6) || !w.ok(7) {
		t.Fatal("window edge")
	}
	// a forged epoch-1 record does not move the window or end the association
	p := newPair(t, Config{}, Config{})
	p.run(5 * time.Second)
	forged := p.c.wr.seal(nil, ctAlert, 1, 1000, []byte{2, 40})
	forged[len(forged)-1] ^= 1
	if _, err := p.s.Handle(forged, "c", p.now); err != nil || p.s.win.top == 1000 {
		t.Fatal("forged record changed state")
	}
}

// req: DTL-021
func TestReassemblyLimit(t *testing.T) {
	c := New(Config{Role: Client, Cert: mustCert(t), MaxReassembly: 1000})
	c.Start(time.Unix(0, 0))
	msg := func(seq uint16, total int) []byte {
		f := []byte{hsCertificate}
		f = put24(f, total)
		f = put16(f, seq)
		f = put24(f, 0)
		f = put24(f, 10)
		return appendPlain(nil, ctHandshake, uint64(seq), append(f, make([]byte, 10)...))
	}
	if _, err := c.Handle(msg(0, 900), "s", time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Handle(msg(1, 900), "s", time.Unix(0, 0)); !errors.Is(err, ErrLimit) || Result(err) != "limit" {
		t.Fatalf("limit: %v", err)
	}
	c = New(Config{Role: Client, Cert: mustCert(t)})
	c.Start(time.Unix(0, 0))
	if _, err := c.Handle(msg(0, maxMessage+1), "s", time.Unix(0, 0)); err == nil {
		t.Fatal("message over 16 KB accepted")
	}
}

// req: DTL-007
func TestClassify(t *testing.T) {
	cases := map[byte]Kind{0: KindSTUN, 1: KindSTUN, 3: KindSTUN, 4: KindOther, 19: KindOther, 20: KindDTLS, 22: KindDTLS, 63: KindDTLS, 64: KindOther, 127: KindOther, 128: KindRTP, 150: KindRTP, 191: KindRTP, 192: KindOther, 255: KindOther}
	for b, want := range cases {
		if got := Classify([]byte{b, 0}); got != want {
			t.Errorf("%d: %v want %v", b, got, want)
		}
	}
	if Classify(nil) != KindOther {
		t.Error("empty")
	}
}

// req: DTL-008
func TestCertificate(t *testing.T) {
	c := mustCert(t)
	if strings.Contains(c.String(), "PRIVATE") || !strings.HasPrefix(c.String(), "dtls-cert(sha-256 ") {
		t.Fatal(c.String())
	}
	if c.Key.Curve.Params().Name != "P-256" {
		t.Fatal("curve")
	}
	k := SRTPKeys{Local: []byte("secret")}
	if strings.Contains(k.String(), "secret") {
		t.Fatal("keys in String")
	}
}

// 100 handshakes at once finish within a second (DTL-022: on 2 cores;
// this host may have more, the race detector makes it slower).
// req: DTL-022
func TestConcurrentHandshakes(t *testing.T) {
	cc, sc := mustCert(t), mustCert(t)
	start := time.Now()
	var wg sync.WaitGroup
	fail := make(chan string, 100)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := newPair(t, Config{Cert: cc}, Config{Cert: sc})
			p.run(5 * time.Second)
			if !p.c.Done() || !p.s.Done() {
				fail <- "not done"
			}
		}()
	}
	wg.Wait()
	close(fail)
	if msg, bad := <-fail; bad {
		t.Fatal(msg)
	}
	limit := time.Second
	if raceOn {
		limit = 10 * time.Second
	}
	if d := time.Since(start); d > limit {
		t.Fatalf("100 handshakes took %v", d)
	}
}

func BenchmarkHandshake(b *testing.B) {
	cc, sc := mustCert(b), mustCert(b)
	b.ReportAllocs()
	for b.Loop() {
		p := newPair(b, Config{Cert: cc}, Config{Cert: sc})
		p.run(5 * time.Second)
		if !p.c.Done() || !p.s.Done() {
			b.Fatal("not done")
		}
	}
}

// After the handshake, plaintext (epoch 0) alerts, close_notify and
// handshake messages are dropped: only the keyed peer can end the
// association (RFC 6347 §4.1.2.7, review P1-1).
// req: DTL-015, DTL-021
func TestPlaintextAfterDone(t *testing.T) {
	p := newPair(t, Config{}, Config{})
	p.run(5 * time.Second)
	p.checkKeys()
	forged := [][]byte{
		appendPlain(nil, ctAlert, 99, []byte{2, alertHandshake}),
		appendPlain(nil, ctAlert, 100, []byte{1, alertClose}),
		appendPlain(nil, ctHandshake, 101, fullMessage(hsClientHello, p.s.recvSeq, []byte{1, 2, 3})),
		appendPlain(nil, ctHandshake, 102, []byte{hsCertificate, 0, 0, 9, 0, 9, 0, 0, 0, 0, 0, 9}), // broken length
	}
	for i, d := range forged {
		for _, side := range []*Conn{p.c, p.s} {
			if out, err := side.Handle(d, "10.9.9.9:1", p.now); err != nil || len(out) != 0 || !side.Done() {
				t.Fatalf("record %d: %d out, err %v, done %v", i, len(out), err, side.Done())
			}
		}
	}
	// the keyed close_notify still ends it
	if _, err := p.s.Handle(p.c.Close()[0], "c", p.now); !errors.Is(err, ErrClosed) {
		t.Fatalf("close_notify: %v", err)
	}
}

// A server that sends no HelloVerifyRequest (BoringSSL, Chrome) starts
// flight 4 at message_seq 0; when its first datagram is lost the client
// keeps the later ones and completes after the resend (RFC 6347 §4.2.2,
// review P1-2).
// req: DTL-004, DTL-021
func TestNoHelloVerifyFirstDatagramLost(t *testing.T) {
	p := newPair(t, Config{MTU: 300}, Config{MTU: 300})
	p.s.noCookie = true
	lost := false
	p.mangle = func(toServer bool, d []byte, _ int) [][]byte {
		if !toServer && !lost && d[0] == ctHandshake && d[recHdr] == hsServerHello {
			lost = true
			return nil
		}
		return [][]byte{d}
	}
	p.run(time.Minute)
	if !lost {
		t.Fatal("ServerHello datagram not seen")
	}
	p.checkKeys()
}

// A ClientHello in fragments (a small MTU, or a large hello) is collected
// by the server, also with fragments lost, duplicated or out of order
// (RFC 6347 §4.2.3, review P1-3). Rubbish before it changes nothing
// (DTL-014, review S2).
// req: DTL-004, DTL-014
func TestFragmentedClientHello(t *testing.T) {
	for seed := uint64(1); seed <= 20; seed++ {
		r := rand.New(rand.NewPCG(seed, 9))
		p := newPair(t, Config{MTU: 100}, Config{MTU: 100})
		p.mangle = func(toServer bool, d []byte, _ int) [][]byte {
			switch r.IntN(6) {
			case 0:
				return nil
			case 1:
				return [][]byte{d, d}
			}
			return [][]byte{d}
		}
		p.s.Start(p.now)
		junk := [][]byte{
			appendPlain(nil, ctHandshake, 0, []byte{hsCertificate, 0, 0, 9, 0, 9, 0, 0, 0, 0, 0, 9}),
			appendPlain(nil, ctHandshake, 1, fullMessage(hsClientHello, 0, []byte{0xfe})),
			appendPlain(nil, ctHandshake, 2, fullMessage(hsFinished, 3, make([]byte, 12))),
		}
		for _, d := range junk {
			if out, err := p.s.Handle(d, "10.0.0.1:5000", p.now); err != nil || len(out) != 0 || p.s.st != sWaitHello {
				t.Fatalf("junk: %d %v %v", len(out), err, p.s.st)
			}
		}
		p.run(5 * time.Minute)
		if !p.c.Done() || !p.s.Done() {
			t.Fatalf("seed %d: client %v %v, server %v %v", seed, p.c.st, p.errC, p.s.st, p.errS)
		}
		p.checkKeys()
	}
}

// Hello details (rfc review R4-R8): an offered MKI is answered with an
// empty one, a renegotiating ClientHello after the handshake gets a
// no_renegotiation warning, our ClientHello sends the renegotiation_info
// extension without the SCSV, the ServerHello echoes only extensions the
// client sent, and HelloVerifyRequest carries DTLS 1.0.
// req: DTL-013, DTL-005, DTL-014
func TestHelloDetails(t *testing.T) {
	base := func() *clientHello {
		return &clientHello{ext: exts{sigAlgs: []uint16{sigECDSAP256SHA256}, srtp: []uint16{1}, groups: []uint16{groupP256}}, suites: []uint16{suiteECDHEECDSAAES128GCM}, comps: []byte{0}}
	}
	m := base()
	m.ext.srtpMKI = []byte{1, 2}
	s := New(Config{Role: Server, Cert: mustCert(t)})
	if err := s.acceptHello(m); err != nil {
		t.Fatalf("MKI refused: %v", err)
	}
	sh, err := parseServerHello(marshalServerHello(make([]byte, 32), 1, s.answer))
	if err != nil || sh.ext.reneg || sh.ext.hasPoints || sh.ext.ems || len(sh.ext.srtpMKI) != 0 {
		t.Fatalf("ServerHello to a bare hello: %+v %v", sh.ext, err)
	}
	m = base()
	m.suites = append(m.suites, scsvRenegotiation)
	m.ext.hasPoints, m.ext.ems = true, true
	if err := s.acceptHello(m); err != nil {
		t.Fatal(err)
	}
	if sh, _ = parseServerHello(marshalServerHello(make([]byte, 32), 1, s.answer)); !sh.ext.reneg || !sh.ext.hasPoints || !sh.ext.ems {
		t.Fatalf("ServerHello to SCSV, points, EMS: %+v", sh.ext)
	}
	c := New(Config{Role: Client, Cert: mustCert(t)})
	ch, err := parseClientHello(c.Start(time.Unix(0, 0))[0][recHdr+hsHdr:])
	if err != nil || has16(ch.suites, scsvRenegotiation) || !ch.ext.reneg {
		t.Fatalf("our ClientHello: suites %v reneg %v %v", ch.suites, ch.ext.reneg, err)
	}
	if hv := marshalHelloVerify([]byte{1}); hv[0] != 0xfe || hv[1] != 0xff {
		t.Fatalf("HelloVerifyRequest version %x", hv[:2])
	}
	p := newPair(t, Config{}, Config{})
	p.run(5 * time.Second)
	p.checkKeys()
	rec := p.c.wr.seal(nil, ctHandshake, 1, p.c.nextSeq(1), fullMessage(hsClientHello, 9, []byte{1}))
	out, err := p.s.Handle(rec, "c", p.now)
	if err != nil || len(out) != 1 || !p.s.Done() {
		t.Fatalf("renegotiation: %d %v", len(out), err)
	}
	if a, err := p.c.Handle(out[0], "s", p.now); err != nil || len(a) != 0 || !p.c.Done() {
		t.Fatalf("client on the warning: %v", err)
	}
}

// The certificate knows when it expires, for the expiry metric (ops review V4).
// req: DTL-008
func TestCertificateNotAfter(t *testing.T) {
	c, err := NewCertificate(30 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(c.NotAfter); d < 29*24*time.Hour || d > 30*24*time.Hour {
		t.Fatalf("NotAfter in %v", d)
	}
}

// With fingerprints in several hashes only the strongest set counts (RFC
// 8122 §5.1): a right SHA-256 does not save a wrong SHA-512.
// req: DTL-002
func TestFingerprintStrongest(t *testing.T) {
	cert := mustCert(t)
	good := cert.Fingerprint()
	wrong512 := Fingerprint{Hash: "sha-512", Value: make([]byte, 64)}
	if Match(cert.DER, []Fingerprint{good, wrong512}) {
		t.Fatal("weaker hash matched while the strongest did not")
	}
	if !Match(cert.DER, []Fingerprint{good, {Hash: "md5", Value: []byte{1}}}) {
		t.Fatal("unknown hash spoiled the match")
	}
}
