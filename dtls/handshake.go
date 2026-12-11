package dtls

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"time"
)

// Handle takes one datagram from the peer at from (its address, for the
// cookie) and returns what to send. A non-nil error ends the association;
// the returned datagrams then carry our fatal alert.
func (c *Conn) Handle(b []byte, from string, now time.Time) ([][]byte, error) {
	if c.st == stFailed || c.st == stIdle {
		return nil, c.err
	}
	recs, _ := parseRecords(b) // a broken tail is dropped; the records before it count
	var out [][]byte
	resend := false
	for _, r := range recs {
		o, again := c.record(r, from, now)
		out = append(out, o...)
		resend = resend || again
		if c.st == stFailed {
			return out, c.err
		}
	}
	if resend && c.flight != nil && len(out) == 0 {
		out = c.encodeFlight() // the peer repeated its last flight: ours was lost
	}
	return out, nil
}

// record handles one record; again reports a repeated peer flight.
func (c *Conn) record(r record, from string, now time.Time) (out [][]byte, again bool) {
	body := r.body
	switch r.epoch {
	case 0:
		if c.st == stDone {
			// plaintext after the handshake cannot come from the peer we
			// keyed: a forged alert or handshake would end the call (RFC
			// 6347 §4.1.2.7, review P1-1). A lost final flight is resent on
			// the peer's repeated Finished, which is in epoch 1.
			return nil, false
		}
	case 1:
		if c.rd == nil || !c.win.ok(r.seq) {
			return nil, false
		}
		p, err := c.rd.open(r)
		if err != nil {
			return nil, false // forged or damaged: dropped without changing state (RFC 6347 §4.1.2.7)
		}
		c.win.mark(r.seq)
		body = p
	default:
		return nil, false
	}
	switch r.typ {
	case ctHandshake:
		return c.handshakeRecord(r, body, from, now)
	case ctAlert:
		return c.alertRecord(body), false
	}
	return nil, false // change_cipher_spec: the epoch tells; application data: none on DTLS-SRTP
}

func (c *Conn) alertRecord(b []byte) [][]byte {
	if len(b) != 2 {
		return nil
	}
	switch {
	case b[1] == alertClose:
		c.st, c.err, c.timer, c.flight = stFailed, ErrClosed, time.Time{}, nil
	case b[0] == 2:
		c.st, c.err, c.timer, c.flight = stFailed, &AlertError{Desc: b[1]}, time.Time{}, nil
	}
	return nil // warnings (no_renegotiation and the like) are ignored
}

func (c *Conn) handshakeRecord(r record, b []byte, from string, now time.Time) ([][]byte, bool) {
	if c.st == stDone && r.epoch == 1 {
		if c.cfg.Role == Client {
			return nil, false // HelloRequest or a new handshake: no renegotiation (DTL-013)
		}
		if len(b) > 0 && b[0] == hsClientHello { // a client asks to renegotiate: refused with a warning (RFC 5746 §4.4, rfc review R5)
			return [][]byte{c.alert(alertNoRenegotiation, 1)}, false
		}
	}
	again := false
	for len(b) > 0 {
		if len(b) < hsHdr {
			return nil, again
		}
		typ := b[0]
		total := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
		seq := uint16(b[4])<<8 | uint16(b[5])
		off := int(b[6])<<16 | int(b[7])<<8 | int(b[8])
		n := int(b[9])<<16 | int(b[10])<<8 | int(b[11])
		bad := len(b) < hsHdr+n || total > maxMessage || off+n > total
		if c.st == sWaitHello {
			// before a valid cookie nothing may change our state: what is
			// not a ClientHello is dropped (DTL-014, review S2)
			if bad || typ != hsClientHello {
				return nil, again
			}
			frag := b[hsHdr : hsHdr+n]
			b = b[hsHdr+n:]
			hello, ok := c.helloFragment(seq, total, off, frag)
			if !ok {
				continue
			}
			if out := c.clientHello(r, seq, hello, from, now); out != nil || c.st != sWaitHello {
				return out, again
			}
			continue
		}
		if bad {
			return c.fail(errDecode, alertDecode), again
		}
		frag := b[hsHdr : hsHdr+n]
		b = b[hsHdr+n:]
		dup, err := c.fragment(typ, total, seq, off, frag, r.epoch)
		if err != nil {
			return c.fail(err, alertInternal), again
		}
		again = again || dup
	}
	return c.drain(now), again
}

// helloFragment collects a ClientHello sent in fragments (RFC 6347 §4.2.3,
// review P1-3) and returns it when whole. One ClientHello is collected at a
// time, within MaxReassembly; a fragment of another one starts over.
func (c *Conn) helloFragment(seq uint16, total, off int, frag []byte) ([]byte, bool) {
	if off == 0 && len(frag) == total {
		c.hello = nil
		return frag, true
	}
	if total > c.cfg.MaxReassembly {
		return nil, false
	}
	a := c.hello
	if a == nil || c.helloSeq != seq || len(a.buf) != total {
		a = &assembly{typ: hsClientHello, buf: make([]byte, total), have: make([]bool, total), left: total}
		c.hello, c.helloSeq = a, seq
	}
	for i, v := range frag {
		if !a.have[off+i] {
			a.have[off+i], a.buf[off+i] = true, v
			a.left--
		}
	}
	if a.left > 0 {
		return nil, false
	}
	c.hello = nil
	return a.buf, true
}

// fragment stores a handshake fragment; dup reports a repeat of the end of
// the peer's previous flight.
func (c *Conn) fragment(typ byte, total int, seq uint16, off int, frag []byte, epoch uint16) (bool, error) {
	if !c.recvInit {
		c.recvSeq, c.recvInit = seq, true
	}
	if seq < c.recvSeq {
		return int(seq) == c.peerEnd, nil
	}
	if seq >= c.recvSeq+maxAhead {
		return false, nil
	}
	a := c.frags[seq]
	if a == nil {
		if c.buffered+total > c.cfg.MaxReassembly {
			return false, ErrLimit
		}
		c.buffered += total
		a = &assembly{typ: typ, epoch: epoch, buf: make([]byte, total), have: make([]bool, total), left: total}
		c.frags[seq] = a
	}
	if a.typ != typ || len(a.buf) != total || a.epoch != epoch {
		return false, errDecode
	}
	for i, v := range frag {
		if !a.have[off+i] {
			a.have[off+i], a.buf[off+i] = true, v
			a.left--
		}
	}
	return false, nil
}

// drain processes the complete messages in order.
func (c *Conn) drain(now time.Time) [][]byte {
	var out [][]byte
	for c.st != stFailed {
		a := c.frags[c.recvSeq]
		if a == nil || a.left > 0 {
			break
		}
		delete(c.frags, c.recvSeq)
		c.buffered -= len(a.buf)
		seq := c.recvSeq
		c.recvSeq++
		c.msgEpoch = a.epoch
		o, err := c.message(a.typ, seq, a.buf, now)
		if err != nil {
			return c.fail(err, alertFor(err))
		}
		out = append(out, o...)
	}
	return out
}

func alertFor(err error) byte {
	switch err {
	case ErrFingerprint:
		return alertBadCert
	case ErrNoProfile, errHandshake, errNoCommon:
		return alertHandshake
	case errVerify:
		return alertDecrypt
	case errDecode:
		return alertDecode
	case errVersion:
		return alertProtoVersion
	}
	return alertIllegalParam
}

// message runs one complete handshake message through the state machine.
func (c *Conn) message(typ byte, seq uint16, body []byte, now time.Time) ([][]byte, error) {
	full := fullMessage(typ, seq, body)
	if c.cfg.Role == Client {
		return c.clientMessage(typ, seq, body, full, now)
	}
	return c.serverMessage(typ, seq, body, full, now)
}

func (c *Conn) fail(err error, desc byte) [][]byte {
	if c.st == stFailed {
		return nil
	}
	c.err = err
	a := c.alert(desc, 2)
	c.st, c.timer, c.flight = stFailed, time.Time{}, nil
	return [][]byte{a}
}

func (c *Conn) alert(desc, level byte) []byte {
	if c.wr != nil && c.epoch == 1 {
		return c.wr.seal(nil, ctAlert, 1, c.nextSeq(1), []byte{level, desc})
	}
	return appendPlain(nil, ctAlert, c.nextSeq(0), []byte{level, desc})
}

// --- client ---

func (c *Conn) clientMessage(typ byte, seq uint16, body, full []byte, now time.Time) ([][]byte, error) {
	switch {
	case c.st == cWaitHello && typ == hsHelloVerifyRequest:
		return c.helloVerify(seq, body, now)
	case c.st == cWaitHello && typ == hsServerHello:
		return nil, c.serverHello(body, full)
	case c.st == cWaitCert && typ == hsCertificate:
		c.transcript = append(c.transcript, full...)
		c.st = cWaitKeyExchange
		return nil, c.peerCertificate(body)
	case c.st == cWaitKeyExchange && typ == hsServerKeyExchange:
		c.transcript = append(c.transcript, full...)
		c.st = cWaitHelloDone
		return nil, c.serverKeyExchange(body)
	case c.st == cWaitHelloDone && typ == hsCertificateRequest:
		c.transcript = append(c.transcript, full...)
		c.reqCert = true
		return nil, parseCertificateRequest(body)
	case c.st == cWaitHelloDone && typ == hsServerHelloDone:
		c.transcript = append(c.transcript, full...)
		c.peerEnd = int(seq)
		return c.clientFinish(now)
	case c.st == cWaitFinished && typ == hsFinished:
		return nil, c.peerFinished(body, "server finished")
	}
	return nil, errHandshake
}

func (c *Conn) helloVerify(seq uint16, body []byte, now time.Time) ([][]byte, error) {
	r := rd{b: body}
	r.u16()
	cookie := r.vec8()
	if r.bad || len(r.b) != 0 || len(cookie) == 0 {
		return nil, errDecode
	}
	c.cookie = append([]byte(nil), cookie...)
	c.transcript = nil // the first ClientHello and HelloVerifyRequest are not in the Finished hash (RFC 6347 §4.2.1)
	c.peerEnd = int(seq)
	c.sendClientHello()
	return c.sendFlight(now), nil
}

func (c *Conn) serverHello(body, full []byte) error {
	m, err := parseServerHello(body)
	if err != nil {
		return err
	}
	if m.suite != suiteECDHEECDSAAES128GCM || m.comp != 0 || len(m.ext.srtpMKI) != 0 {
		return errHandshake
	}
	if len(m.ext.srtp) != 1 || !has16(profilesU16(c.cfg.Profiles), m.ext.srtp[0]) {
		return ErrNoProfile
	}
	if m.ext.reneg && len(m.ext.renegData) != 0 {
		return errHandshake
	}
	c.srand, c.profile, c.ems = m.random, Profile(m.ext.srtp[0]), m.ext.ems
	c.transcript = append(c.transcript, full...)
	c.flight = nil // the server got our hello: stop resending it
	c.timer = time.Time{}
	c.st = cWaitCert
	return nil
}

// peerCertificate checks the peer's certificate against the SDP (DTL-002).
func (c *Conn) peerCertificate(body []byte) error {
	der, err := parseCertificate(body)
	if err != nil {
		return err
	}
	if !Match(der, c.cfg.PeerFingerprints) {
		return ErrFingerprint
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return ErrFingerprint
	}
	k, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() {
		return errNoCommon // only ecdsa_secp256r1_sha256 (DTL-004)
	}
	c.peerDER, c.peerKey = der, k
	return nil
}

func curveOf(group uint16) ecdh.Curve {
	switch group {
	case groupX25519:
		return ecdh.X25519()
	case groupP256:
		return ecdh.P256()
	}
	return nil
}

func (c *Conn) serverKeyExchange(body []byte) error {
	m, err := parseServerKeyExchange(body)
	if err != nil {
		return err
	}
	curve := curveOf(m.group)
	if curve == nil || m.alg != sigECDSAP256SHA256 {
		return errNoCommon
	}
	signed := append(append(append([]byte(nil), c.crand[:]...), c.srand[:]...), m.params...)
	h := sha256.Sum256(signed)
	if !ecdsa.VerifyASN1(c.peerKey, h[:], m.sig) {
		return errVerify
	}
	peer, err := curve.NewPublicKey(m.pub)
	if err != nil {
		return errDecode
	}
	if c.priv, err = curve.GenerateKey(c.rand); err != nil {
		return err
	}
	c.pms, err = c.priv.ECDH(peer)
	return err
}

// clientFinish sends flight 5: Certificate, ClientKeyExchange,
// CertificateVerify, ChangeCipherSpec, Finished.
func (c *Conn) clientFinish(now time.Time) ([][]byte, error) {
	if c.priv == nil {
		return nil, errHandshake
	}
	c.flight = nil
	if c.reqCert {
		c.queue(hsCertificate, marshalCertificate(c.cfg.Cert.DER))
	}
	c.queue(hsClientKeyExchange, with8(nil, func(b []byte) []byte { return append(b, c.priv.PublicKey().Bytes()...) }))
	if err := c.keys(); err != nil {
		return nil, err
	}
	if c.reqCert {
		h := sha256.Sum256(c.transcript)
		sig, err := ecdsa.SignASN1(c.rand, c.cfg.Cert.Key, h[:])
		if err != nil {
			return nil, err
		}
		c.queue(hsCertificateVerify, marshalSigned(nil, sig))
	}
	c.queueCCS()
	c.queue(hsFinished, c.verifyData("client finished"))
	c.st = cWaitFinished
	return c.sendFlight(now), nil
}

// peerFinished checks the peer's Finished (it must come in epoch 1: the
// keys are in place only after the peer's ChangeCipherSpec).
func (c *Conn) peerFinished(body []byte, label string) error {
	if c.rd == nil || c.msgEpoch != 1 {
		return errHandshake
	}
	if !hmac.Equal(body, c.verifyData(label)) {
		return errVerify
	}
	c.transcript = append(c.transcript, fullMessage(hsFinished, c.recvSeq-1, body)...)
	c.st = stDone
	if c.cfg.Role == Client {
		c.flight, c.timer = nil, time.Time{}
		c.forget()
	}
	return nil
}

// --- key schedule ---

// keys computes the master secret after ClientKeyExchange is in the
// transcript, and the epoch-1 record keys.
func (c *Conn) keys() error {
	if c.ems {
		h := sha256.Sum256(c.transcript) // session_hash up to ClientKeyExchange (RFC 7627 §3)
		c.master = prf(c.pms, "extended master secret", h[:], 48)
	} else {
		c.master = prf(c.pms, "master secret", append(append([]byte(nil), c.crand[:]...), c.srand[:]...), 48)
	}
	clear(c.pms)
	kb := prf(c.master, "key expansion", append(append([]byte(nil), c.srand[:]...), c.crand[:]...), 40)
	ck, sk, civ, siv := kb[0:16], kb[16:32], kb[32:36], kb[36:40]
	var err error
	if c.cfg.Role == Server {
		ck, sk, civ, siv = sk, ck, siv, civ
	}
	if c.wr, err = newGCM(ck, civ); err != nil {
		return err
	}
	c.rd, err = newGCM(sk, siv)
	return err
}

func (c *Conn) verifyData(label string) []byte {
	h := sha256.Sum256(c.transcript)
	return prf(c.master, label, h[:], 12)
}

// SRTPKeys are the keys of a finished handshake (DTL-006): Local is our
// master key and salt (we protect with it), Remote the peer's.
type SRTPKeys struct {
	Profile       Profile
	Local, Remote []byte // 30 bytes each: 16 key, 14 salt
}

// String leaves the keys out.
func (k SRTPKeys) String() string { return "dtls-srtp-keys" }

// Keys returns the SRTP keys of the finished handshake (RFC 5764 §4.2).
func (c *Conn) Keys() (SRTPKeys, bool) {
	if c.st != stDone || c.srtpKeys.Local == nil {
		return SRTPKeys{}, false
	}
	k := c.srtpKeys
	k.Local, k.Remote = append([]byte(nil), k.Local...), append([]byte(nil), k.Remote...)
	return k, true
}

// forget exports the SRTP keys and clears what the finished handshake no
// longer needs: the master secret, the transcript and our ECDH key (design
// review D3).
func (c *Conn) forget() {
	m := prf(c.master, "EXTRACTOR-dtls_srtp", append(append([]byte(nil), c.crand[:]...), c.srand[:]...), 60)
	client := append(append([]byte(nil), m[0:16]...), m[32:46]...)
	server := append(append([]byte(nil), m[16:32]...), m[46:60]...)
	clear(m)
	c.srtpKeys = SRTPKeys{Profile: c.profile, Local: client, Remote: server}
	if c.cfg.Role == Server {
		c.srtpKeys.Local, c.srtpKeys.Remote = server, client
	}
	clear(c.master)
	c.master, c.transcript, c.priv = nil, nil, nil
}
