package media

import (
	"bytes"
	"sync"

	"sipstack/srtp"
)

// SRTP keys of a session (RFC 3711 with SDES keys, RFC 4568). Tx is our own
// master key and salt (the one in our a=crypto), Rx the peer's: each side
// sends with the key it announced (RFC 4568 §6.1).
type SRTPKeys struct {
	Suite  srtp.Suite
	Tx, Rx []byte // 30 bytes each
}

// srtpState is the SRTP state of a session. rxRTP has one user, the receive
// goroutine; rxRTCP is taken under rxc (the RTCP goroutine, and the receive
// goroutine with rtcp-mux); txRTP the writer (under Session.mu); txRTCP the
// reporter (under txc). The locks are pointers: a state made for new keys of
// one direction shares the other direction's contexts and their lock.
type srtpState struct {
	keys          SRTPKeys
	rxRTP, rxRTCP *srtp.Context
	rxc           *sync.Mutex
	txRTP         *srtp.Context
	txc           *sync.Mutex
	txRTCP        *srtp.Context
	rbuf          []byte // decrypted RTP (the receive goroutine's)
	wbuf, wcbuf   []byte // encrypted packets
}

func newSec(k SRTPKeys, warn func()) (*srtpState, error) {
	x := &srtpState{keys: k, rxc: &sync.Mutex{}, txc: &sync.Mutex{}, rbuf: make([]byte, 0, 1500), wbuf: make([]byte, 0, 1500), wcbuf: make([]byte, 0, 1500)}
	var err error
	mk := func(key []byte) *srtp.Context {
		if err != nil {
			return nil
		}
		var c *srtp.Context
		c, err = srtp.New(k.Suite, key)
		if c != nil {
			c.OnWarn = warn
		}
		return c
	}
	x.rxRTP, x.rxRTCP, x.txRTP, x.txRTCP = mk(k.Rx), mk(k.Rx), mk(k.Tx), mk(k.Tx)
	if err != nil {
		return nil, err
	}
	return x, nil
}

func (k SRTPKeys) equal(o SRTPKeys) bool {
	return k.Suite == o.Suite && bytes.Equal(k.Tx, o.Tx) && bytes.Equal(k.Rx, o.Rx)
}

// SetSRTP turns SRTP on with keys, or off with nil. The same keys again keep
// the contexts (their rollover counters and replay windows); new keys start
// new ones (SRT-016, a re-INVITE with a new a=crypto). Each direction is
// judged on its own: when only the peer's key changed, our sending contexts
// go on with their indexes, since restarting them under the same key would
// send the same keystream twice (RFC 3711 §9.1).
func (s *Session) SetSRTP(k *SRTPKeys) error {
	if k == nil {
		s.sec.Store(nil)
		return nil
	}
	old := s.sec.Load()
	if old != nil && old.keys.equal(*k) {
		return nil
	}
	x, err := newSec(*k, s.keyWarn)
	if err != nil {
		return err
	}
	if old != nil && old.keys.Suite == k.Suite {
		if bytes.Equal(old.keys.Tx, k.Tx) {
			x.txRTP, x.txRTCP, x.txc = old.txRTP, old.txRTCP, old.txc
		}
		if bytes.Equal(old.keys.Rx, k.Rx) {
			x.rxRTP, x.rxRTCP, x.rxc = old.rxRTP, old.rxRTCP, old.rxc
		}
	}
	s.sec.Store(x)
	return nil
}

// keyWarn counts a key reaching 90 % of its limit and, on an SDES leg,
// asks for new keys (SRT-026).
func (s *Session) keyWarn() {
	s.Stats.SRTPKeyWarn.Add(1)
	if s.dt.Load() == nil && s.cfg.OnKeyWarn != nil {
		s.cfg.OnKeyWarn()
	}
}

// SRTP reports whether the session encrypts.
func (s *Session) SRTP() bool { return s.sec.Load() != nil }

// unprotect decrypts a received RTP packet; ok false: drop it (counted).
func (s *Session) unprotect(b []byte) ([]byte, bool) {
	x := s.sec.Load()
	if x == nil {
		if s.dtlsWaiting() {
			s.Stats.RxDTLSWait.Add(1)
			return nil, false
		}
		return b, true
	}
	out, err := x.rxRTP.UnprotectRTP(x.rbuf[:0], b)
	return out, s.srtpErr(err)
}

func (s *Session) unprotectRTCP(b []byte) ([]byte, bool) {
	x := s.sec.Load()
	if x == nil {
		if s.dtlsWaiting() {
			s.Stats.RxDTLSWait.Add(1)
			return nil, false
		}
		return b, true
	}
	x.rxc.Lock() // the RTCP goroutine, and with rtcp-mux the receive goroutine
	out, err := x.rxRTCP.UnprotectRTCP(nil, b)
	x.rxc.Unlock()
	return out, s.srtpErr(err)
}

func (s *Session) srtpErr(err error) bool {
	switch err {
	case nil:
		return true
	case srtp.ErrReplay:
		s.Stats.SRTPReplay.Add(1)
	case srtp.ErrKeyLimit:
		s.Stats.SRTPKeyLimit.Add(1)
	default:
		s.Stats.SRTPAuthFail.Add(1)
	}
	return false
}

// protect encrypts an RTP packet to send. Called with s.mu held.
func (s *Session) protect(b []byte) ([]byte, bool) {
	x := s.sec.Load()
	if x == nil {
		if s.dtlsWaiting() {
			s.Stats.TxDTLSWait.Add(1)
			return nil, false
		}
		return b, true
	}
	out, err := x.txRTP.ProtectRTP(x.wbuf[:0], b)
	if err != nil {
		s.srtpErr(err)
		return nil, false
	}
	return out, true
}

// protectRTCP encrypts an RTCP packet to send; the result is valid until the
// next call.
func (s *Session) protectRTCP(b []byte, send func([]byte)) {
	x := s.sec.Load()
	if x == nil {
		if s.dtlsWaiting() {
			s.Stats.TxDTLSWait.Add(1)
			return
		}
		send(b)
		return
	}
	x.txc.Lock()
	defer x.txc.Unlock()
	out, err := x.txRTCP.ProtectRTCP(x.wcbuf[:0], b)
	if err != nil {
		s.srtpErr(err)
		return
	}
	send(out)
}
