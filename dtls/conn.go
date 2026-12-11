package dtls

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"time"
)

// Role is our side of the handshake (DTL-003: a=setup active is the client).
type Role uint8

const (
	Client Role = iota
	Server
)

// Profile is a use_srtp protection profile (RFC 5764 §4.1.2).
type Profile uint16

const (
	ProfileAES128CMSHA180 Profile = 0x0001
	ProfileAES128CMSHA132 Profile = 0x0002
)

// Config is one handshake's setup.
type Config struct {
	Role             Role
	Cert             *Certificate
	PeerFingerprints []Fingerprint // from the peer's SDP (DTL-002)
	Profiles         []Profile     // ours, preferred first; default AES_CM_80 then _32 (DTL-005)
	CookieSecret     []byte        // server: HMAC key of HelloVerifyRequest cookies; default random
	MTU              int           // bytes of one datagram; default 1200
	MaxReassembly    int           // bytes of handshake fragments buffered; default 64 KB (DTL-021)
	Rand             io.Reader     // default crypto/rand
}

// Errors of a failed handshake. Result names them for metrics (DTL-020).
var (
	ErrFingerprint = errors.New("dtls: peer certificate does not match the SDP fingerprint")
	ErrNoProfile   = errors.New("dtls: no common SRTP protection profile")
	ErrClosed      = errors.New("dtls: peer sent close_notify")
	ErrLimit       = errors.New("dtls: handshake buffer limit")
	ErrClosedLocal = errors.New("dtls: closed")
	errHandshake   = errors.New("dtls: handshake failure")
	errVerify      = errors.New("dtls: signature or Finished verification failed")
)

// AlertError is a fatal alert from the peer.
type AlertError struct{ Desc byte }

func (e *AlertError) Error() string { return fmt.Sprintf("dtls: peer alert %d", e.Desc) }

// Result is the metric label of a handshake outcome (DTL-020).
func Result(err error) string {
	var a *AlertError
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrFingerprint):
		return "fingerprint"
	case errors.Is(err, ErrNoProfile):
		return "no_profile"
	case errors.As(err, &a), errors.Is(err, ErrClosed):
		return "alert"
	case errors.Is(err, ErrLimit):
		return "limit"
	}
	return "proto"
}

// Alert descriptions (RFC 5246 §7.2).
const (
	alertClose           = 0
	alertNoRenegotiation = 100
	alertHandshake       = 40
	alertBadCert         = 42
	alertIllegalParam    = 47
	alertDecode          = 50
	alertDecrypt         = 51
	alertProtoVersion    = 70
	alertInternal        = 80
)

type state uint8

const (
	stIdle state = iota
	cWaitHello
	cWaitCert
	cWaitKeyExchange
	cWaitHelloDone
	cWaitFinished
	sWaitHello
	sWaitCert
	sWaitKeyExchange
	sWaitVerify
	sWaitFinished
	stDone
	stFailed
)

const (
	maxMessage   = 16 << 10 // one handshake message (DTL-021)
	maxAhead     = 8        // messages buffered past the next expected one
	firstTimeout = time.Second
	maxTimeout   = 60 * time.Second // RFC 6347 §4.2.4.1
)

// item is one message of our current flight, re-encoded on each
// retransmission with new record sequence numbers (RFC 6347 §4.2.4).
type item struct {
	ccs    bool
	typ    byte
	msgSeq uint16
	body   []byte
	epoch  uint16
}

type assembly struct {
	typ   byte
	epoch uint16
	buf   []byte
	have  []bool
	left  int
}

// Conn is one DTLS association.
type Conn struct {
	cfg   Config
	st    state
	err   error
	rand  io.Reader
	crand [32]byte
	srand [32]byte

	cookie     []byte
	transcript []byte
	sendSeq    uint16 // next message_seq we send
	recvSeq    uint16 // next message_seq we expect
	recvInit   bool
	peerEnd    int // message_seq that ended the peer's last flight, -1 none
	frags      map[uint16]*assembly
	buffered   int
	hello      *assembly // a fragmented ClientHello being collected (server)
	helloSeq   uint16
	noCookie   bool        // tests: a server that sends no HelloVerifyRequest, like BoringSSL's
	answer     helloAnswer // what our ServerHello answers (server)
	srtpKeys   SRTPKeys    // exported when the handshake is done; master and transcript are then cleared
	reqCert    bool
	msgEpoch   uint16 // epoch of the message being processed

	priv     *ecdh.PrivateKey
	pms      []byte
	peerDER  []byte
	peerKey  *ecdsa.PublicKey
	ems      bool
	profile  Profile
	master   []byte
	wr, rd   *gcmState
	win      window
	recSeq   [2]uint64 // next record sequence per epoch
	epoch    uint16    // epoch we write
	flight   []item
	timer    time.Time
	interval time.Duration
}

// New makes a Conn; a client sends its first flight from Start.
func New(cfg Config) *Conn {
	if len(cfg.Profiles) == 0 {
		cfg.Profiles = []Profile{ProfileAES128CMSHA180, ProfileAES128CMSHA132}
	}
	if cfg.MTU <= 0 {
		cfg.MTU = 1200
	}
	if cfg.MaxReassembly <= 0 {
		cfg.MaxReassembly = 64 << 10
	}
	c := &Conn{cfg: cfg, rand: cfg.Rand, peerEnd: -1, frags: map[uint16]*assembly{}}
	if c.rand == nil {
		c.rand = rand.Reader
	}
	if cfg.Role == Server && len(c.cfg.CookieSecret) == 0 {
		c.cfg.CookieSecret = make([]byte, 32)
		_, _ = io.ReadFull(c.rand, c.cfg.CookieSecret)
	}
	return c
}

// Done reports a finished handshake; Err a failed one.
func (c *Conn) Done() bool { return c.st == stDone }

// Err is why the handshake or association ended, nil while it is alive.
func (c *Conn) Err() error { return c.err }

// EMS reports whether the extended master secret was used (DTL-013).
func (c *Conn) EMS() bool { return c.ems }

// Profile is the negotiated SRTP profile.
func (c *Conn) Profile() Profile { return c.profile }

// NextTimeout is when Timeout should next be called; zero: no timer.
func (c *Conn) NextTimeout() time.Time { return c.timer }

// Start begins the handshake: a client's first flight, nothing for a server.
func (c *Conn) Start(now time.Time) [][]byte {
	if c.st != stIdle {
		return nil
	}
	if c.cfg.Role == Server {
		c.st = sWaitHello
		return nil
	}
	if _, err := io.ReadFull(c.rand, c.crand[:]); err != nil {
		return c.fail(err, alertInternal)
	}
	c.st = cWaitHello
	// the server's first message is 0: a HelloVerifyRequest, or ServerHello
	// from a server that sends none (RFC 6347 §4.2.2). Taking the first
	// fragment we see as the start would lose flight 4 when its first
	// datagram is lost (review P1-2).
	c.recvSeq, c.recvInit = 0, true
	c.sendClientHello()
	return c.sendFlight(now)
}

func (c *Conn) sendClientHello() {
	ch := clientHello{random: c.crand, cookie: c.cookie}
	body := ch.marshal(clientExts(profilesU16(c.cfg.Profiles)))
	c.flight = nil
	c.queue(hsClientHello, body)
}

func profilesU16(p []Profile) []uint16 {
	out := make([]uint16, len(p))
	for i, v := range p {
		out[i] = uint16(v)
	}
	return out
}

// queue adds a handshake message to the flight and the transcript.
func (c *Conn) queue(typ byte, body []byte) {
	it := item{typ: typ, msgSeq: c.sendSeq, body: body, epoch: c.epoch}
	c.sendSeq++
	c.flight = append(c.flight, it)
	c.transcript = append(c.transcript, fullMessage(typ, it.msgSeq, body)...)
}

func (c *Conn) queueCCS() {
	c.flight = append(c.flight, item{ccs: true})
	c.epoch = 1
}

func fullMessage(typ byte, seq uint16, body []byte) []byte {
	b := make([]byte, 0, hsHdr+len(body))
	b = append(b, typ)
	b = put24(b, len(body))
	b = put16(b, seq)
	b = put24(b, 0)
	b = put24(b, len(body))
	return append(b, body...)
}

// sendFlight encodes the flight and arms the retransmission timer.
func (c *Conn) sendFlight(now time.Time) [][]byte {
	c.interval = firstTimeout
	c.timer = now.Add(c.interval)
	return c.encodeFlight()
}

func (c *Conn) encodeFlight() [][]byte {
	var out [][]byte
	var cur []byte
	add := func(rec []byte) {
		if len(cur) > 0 && len(cur)+len(rec) > c.cfg.MTU {
			out = append(out, cur)
			cur = nil
		}
		cur = append(cur, rec...)
	}
	for _, it := range c.flight {
		if it.ccs {
			add(appendPlain(nil, ctChangeCipherSpec, c.nextSeq(0), []byte{1}))
			continue
		}
		for _, frag := range c.fragments(it) {
			add(c.protect(it.epoch, ctHandshake, frag))
		}
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// fragments splits a handshake message to fit the MTU (RFC 6347 §4.2.3).
func (c *Conn) fragments(it item) [][]byte {
	room := c.cfg.MTU - recHdr - hsHdr
	if it.epoch == 1 {
		room -= gcmExplicit + gcmTag
	}
	var out [][]byte
	for off := 0; off == 0 || off < len(it.body); off += room {
		end := min(off+room, len(it.body))
		f := make([]byte, 0, hsHdr+end-off)
		f = append(f, it.typ)
		f = put24(f, len(it.body))
		f = put16(f, it.msgSeq)
		f = put24(f, off)
		f = put24(f, end-off)
		out = append(out, append(f, it.body[off:end]...))
		if end == len(it.body) {
			break
		}
	}
	return out
}

func (c *Conn) nextSeq(epoch uint16) uint64 {
	s := c.recSeq[epoch]
	c.recSeq[epoch]++
	return s
}

func (c *Conn) protect(epoch uint16, typ byte, body []byte) []byte {
	if epoch == 0 {
		return appendPlain(nil, typ, c.nextSeq(0), body)
	}
	return c.wr.seal(nil, typ, 1, c.nextSeq(1), body)
}

// Timeout retransmits the flight when the timer has passed (DTL-004).
func (c *Conn) Timeout(now time.Time) [][]byte {
	if c.timer.IsZero() || now.Before(c.timer) || c.flight == nil {
		return nil
	}
	c.interval = min(2*c.interval, maxTimeout)
	c.timer = now.Add(c.interval)
	return c.encodeFlight()
}

// Close ends the association with close_notify (DTL-015).
func (c *Conn) Close() [][]byte {
	if c.st == stFailed {
		return nil
	}
	c.st, c.timer, c.flight = stFailed, time.Time{}, nil
	if c.err == nil {
		c.err = ErrClosedLocal
	}
	return [][]byte{c.alert(alertClose, 1)}
}
