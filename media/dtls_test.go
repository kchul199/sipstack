package media

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"sipstack/dtls"
)

type dtlsResult struct {
	mu   sync.Mutex
	errs []error
	done chan struct{}
}

func newResult() *dtlsResult { return &dtlsResult{done: make(chan struct{}, 4)} }

func (r *dtlsResult) on(err error) {
	r.mu.Lock()
	r.errs = append(r.errs, err)
	r.mu.Unlock()
	r.done <- struct{}{}
}

func (r *dtlsResult) wait(t *testing.T) error {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("no DTLS result")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.errs[len(r.errs)-1]
}

func dtlsCert(t *testing.T) *dtls.Certificate {
	t.Helper()
	c, err := dtls.NewCertificate(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// dtlsPair is two sessions on one pool pointed at each other.
func dtlsPair(t *testing.T) (a, b *Session, ca, cb *dtls.Certificate) {
	t.Helper()
	pl := pool(t, 2)
	a = newSess(t, pl, netip.AddrPort{}, nil)
	b = newSess(t, pl, a.LocalAddr(), nil)
	a.SetRemote(b.LocalAddr())
	return a, b, dtlsCert(t), dtlsCert(t)
}

func runTicks(stop <-chan struct{}, ss ...*Session) {
	go func() {
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-t.C:
				for _, s := range ss {
					s.Tick(now)
				}
			}
		}
	}()
}

// req: DTL-012
// req: DTL-018
func TestSessionDTLS(t *testing.T) {
	a, b, ca, cb := dtlsPair(t)
	ra, rb := newResult(), newResult()
	var got sync.WaitGroup
	got.Add(1)
	var once sync.Once
	b.cfg.OnFrame = func([]int16) { once.Do(got.Done) }
	// before the keys: nothing goes out in the clear (DTL-012)
	b.SetDTLS(&DTLSConfig{Role: dtls.Server, Cert: cb, Fingerprints: []dtls.Fingerprint{ca.Fingerprint()}, OnDone: rb.on})
	sniff, sa := peer(t)
	a.SetRemote(sa) // a plain RTP sender in the meantime is refused
	a.SetDTLS(&DTLSConfig{Role: dtls.Client, Cert: ca, Fingerprints: []dtls.Fingerprint{cb.Fingerprint()}, OnDone: ra.on})
	a.Tick(time.Now())
	if n := len(readAll(sniff, 50*time.Millisecond)); n != 0 {
		t.Fatalf("%d RTP packets before the handshake", n)
	}
	if a.Stats.TxDTLSWait.Load() == 0 {
		t.Fatal("held-back media not counted")
	}
	// now to the real peer
	a.SetRemote(b.LocalAddr())
	a.SetDTLS(&DTLSConfig{Role: dtls.Client, Cert: ca, Fingerprints: []dtls.Fingerprint{cb.Fingerprint()}, OnDone: ra.on})
	stop := make(chan struct{})
	defer close(stop)
	runTicks(stop, a, b)
	if err := ra.wait(t); err != nil {
		t.Fatalf("client: %v", err)
	}
	if err := rb.wait(t); err != nil {
		t.Fatalf("server: %v", err)
	}
	if !a.SRTP() || !b.SRTP() || !a.DTLSDone() || a.DTLSTook() <= 0 {
		t.Fatal("keys not in place")
	}
	a.Send(make([]int16, FrameSamples))
	w := make(chan struct{})
	go func() { got.Wait(); close(w) }()
	select {
	case <-w:
	case <-time.After(2 * time.Second):
		t.Fatalf("no audio over SRTP: auth fail %d", b.Stats.SRTPAuthFail.Load())
	}
	// close_notify ends the peer's association (DTL-015)
	a.Close()
	if err := rb.wait(t); !errors.Is(err, dtls.ErrClosed) {
		t.Fatalf("server after close: %v", err)
	}
	if b.SRTP() {
		t.Fatal("SRTP still on after close_notify")
	}
}

// req: DTL-009
func TestSessionDTLSTimeout(t *testing.T) {
	_, pa := peer(t) // nobody answers
	s := newSess(t, pool(t, 1), pa, nil)
	r := newResult()
	limit := &HandshakeLimit{Max: 1}
	s.SetDTLS(&DTLSConfig{Role: dtls.Client, Cert: dtlsCert(t), Fingerprints: nil, Timeout: 200 * time.Millisecond, Limit: limit, OnDone: r.on})
	if limit.InProgress() != 1 {
		t.Fatal("slot not taken")
	}
	s.Tick(time.Now().Add(300 * time.Millisecond))
	if err := r.wait(t); !errors.Is(err, ErrDTLSTimeout) {
		t.Fatalf("%v", err)
	}
	if limit.InProgress() != 0 || s.Stats.DTLSFailed.Load() != 1 {
		t.Fatal("slot not given back")
	}
}

// req: DTL-002
func TestSessionDTLSFingerprint(t *testing.T) {
	a, b, ca, cb := dtlsPair(t)
	ra, rb := newResult(), newResult()
	b.SetDTLS(&DTLSConfig{Role: dtls.Server, Cert: cb, Fingerprints: []dtls.Fingerprint{dtlsCert(t).Fingerprint()}, OnDone: rb.on})
	a.SetDTLS(&DTLSConfig{Role: dtls.Client, Cert: ca, Fingerprints: []dtls.Fingerprint{cb.Fingerprint()}, OnDone: ra.on})
	stop := make(chan struct{})
	defer close(stop)
	runTicks(stop, a, b)
	if err := rb.wait(t); dtls.Result(err) != "fingerprint" {
		t.Fatalf("server: %v", err)
	}
	if err := ra.wait(t); err == nil || a.SRTP() {
		t.Fatalf("client: %v", err)
	}
}

// req: DTL-021
func TestSessionDTLSLimit(t *testing.T) {
	limit := &HandshakeLimit{Max: 1}
	_, pa := peer(t)
	s1 := newSess(t, pool(t, 2), pa, nil)
	s1.SetDTLS(&DTLSConfig{Role: dtls.Client, Cert: dtlsCert(t), Limit: limit})
	_, pb := peer(t)
	s2 := newSess(t, pool(t, 2), pb, nil)
	s2.SetDTLS(&DTLSConfig{Role: dtls.Client, Cert: dtlsCert(t), Limit: limit})
	if limit.InProgress() != 1 || limit.Refused.Load() == 0 {
		t.Fatalf("in progress %d, refused %d", limit.InProgress(), limit.Refused.Load())
	}
	s1.SetDTLS(nil)
	s2.Tick(time.Now())
	if limit.InProgress() != 1 {
		t.Fatal("the waiting handshake did not take the freed slot")
	}
}

// req: DTL-007
// req: DTL-012
func TestSessionDTLSOtherPath(t *testing.T) {
	a, b, ca, cb := dtlsPair(t)
	rb := newResult()
	b.SetDTLS(&DTLSConfig{Role: dtls.Server, Cert: cb, Fingerprints: []dtls.Fingerprint{ca.Fingerprint()}, OnDone: rb.on})
	// a ClientHello from an address that is not the peer's is not answered
	stranger, _ := peer(t)
	c := dtls.New(dtls.Config{Role: dtls.Client, Cert: ca})
	hello := c.Start(time.Now())[0]
	if _, err := stranger.WriteToUDPAddrPort(hello, b.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	stranger.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, _, err := stranger.ReadFrom(make([]byte, 1500)); err == nil {
		t.Fatal("answered a stranger")
	}
	if b.Stats.DTLSDropped.Load() == 0 {
		t.Fatal("not counted")
	}
	// a packet outside every RFC 7983 range is dropped and counted
	b.handle(time.Now(), a.LocalAddr(), []byte{100, 1, 2, 3})
	if b.Stats.RxNotRTP.Load() != 1 {
		t.Fatal("other first byte")
	}
}

// A key warning asks signalling to re-key an SDES leg, not a DTLS one
// (SRT-026: DTLS keys outlive no call).
// req: SRT-026
func TestKeyWarnAsksForRekey(t *testing.T) {
	n := 0
	_, pa := peer(t)
	s := newSess(t, pool(t, 1), pa, func(c *Config) { c.OnKeyWarn = func() { n++ } })
	s.keyWarn()
	if n != 1 || s.Stats.SRTPKeyWarn.Load() != 1 {
		t.Fatal("SDES leg not re-keyed")
	}
	s.SetDTLS(&DTLSConfig{Role: dtls.Server, Cert: dtlsCert(t)})
	s.keyWarn()
	if n != 1 || s.Stats.SRTPKeyWarn.Load() != 2 {
		t.Fatal("DTLS leg asked for a re-key")
	}
}
