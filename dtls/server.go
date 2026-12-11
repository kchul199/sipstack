package dtls

import (
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"io"
	"time"
)

// cookieFor binds a cookie to the client's address and random (RFC 6347
// §4.2.1, DTL-014): checking it needs no state.
func (c *Conn) cookieFor(from string, random []byte) []byte {
	m := hmac.New(sha256.New, c.cfg.CookieSecret)
	m.Write([]byte(from))
	m.Write([]byte{0})
	m.Write(random)
	return m.Sum(nil)
}

// clientHello handles a whole ClientHello while we wait for one. Without a
// valid cookie it answers HelloVerifyRequest and keeps no state (DTL-014).
func (c *Conn) clientHello(r record, seq uint16, body []byte, from string, now time.Time) [][]byte {
	m, err := parseClientHello(body)
	if err != nil {
		return nil // before the cookie: dropped, no state (DTL-014, review S2)
	}
	want := c.cookieFor(from, m.random[:])
	if !c.noCookie && !hmac.Equal(m.cookie, want) {
		hv := marshalHelloVerify(want)
		f := fullMessage(hsHelloVerifyRequest, 0, hv)
		return [][]byte{appendPlain(nil, ctHandshake, r.seq, f)} // the ClientHello's record sequence (RFC 6347 §4.2.1)
	}
	if err := c.acceptHello(m); err != nil {
		return c.fail(err, alertFor(err))
	}
	c.recvSeq, c.recvInit, c.peerEnd = seq+1, true, int(seq)
	c.recSeq[0] = max(c.recSeq[0], r.seq+1)
	c.sendSeq = 1 // our HelloVerifyRequest was 0
	if c.noCookie {
		c.sendSeq = 0
	}
	c.transcript = fullMessage(hsClientHello, seq, body)
	out, err := c.serverFlight(now)
	if err != nil {
		return c.fail(err, alertInternal)
	}
	return out
}

// acceptHello picks the parameters (DTL-004, DTL-005, DTL-013).
func (c *Conn) acceptHello(m *clientHello) error {
	if !has16(m.suites, suiteECDHEECDSAAES128GCM) || !hasByte(m.comps, 0) {
		return errNoCommon
	}
	if !has16(m.ext.sigAlgs, sigECDSAP256SHA256) {
		return errNoCommon
	}
	if m.ext.reneg && len(m.ext.renegData) != 0 {
		return errHandshake
	}
	// an MKI the client offers is answered with an empty one: we use none
	// (RFC 5764 §4.1.3, rfc review R4); marshalServerHello sends it empty
	c.profile = 0
	for _, p := range c.cfg.Profiles {
		if has16(m.ext.srtp, uint16(p)) {
			c.profile = p
			break
		}
	}
	if c.profile == 0 {
		return ErrNoProfile
	}
	var group uint16
	switch {
	case has16(m.ext.groups, groupX25519):
		group = groupX25519
	case has16(m.ext.groups, groupP256):
		group = groupP256
	default:
		return errNoCommon
	}
	c.crand, c.ems = m.random, m.ext.ems
	c.answer = helloAnswer{ems: m.ext.ems, reneg: m.ext.reneg || has16(m.suites, scsvRenegotiation), points: m.ext.hasPoints}
	if _, err := io.ReadFull(c.rand, c.srand[:]); err != nil {
		return err
	}
	var err error
	c.priv, err = curveOf(group).GenerateKey(c.rand)
	return err
}

// serverFlight sends flight 4: ServerHello, Certificate, ServerKeyExchange,
// CertificateRequest, ServerHelloDone.
func (c *Conn) serverFlight(now time.Time) ([][]byte, error) {
	group := uint16(groupP256)
	if c.priv.Curve() == curveOf(groupX25519) {
		group = groupX25519
	}
	params := ecParams(group, c.priv.PublicKey().Bytes())
	signed := append(append(append([]byte(nil), c.crand[:]...), c.srand[:]...), params...)
	h := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(c.rand, c.cfg.Cert.Key, h[:])
	if err != nil {
		return nil, err
	}
	c.flight = nil
	c.queue(hsServerHello, marshalServerHello(c.srand[:], uint16(c.profile), c.answer))
	c.queue(hsCertificate, marshalCertificate(c.cfg.Cert.DER))
	c.queue(hsServerKeyExchange, marshalSigned(params, sig))
	c.queue(hsCertificateRequest, marshalCertificateRequest())
	c.queue(hsServerHelloDone, nil)
	c.st = sWaitCert
	return c.sendFlight(now), nil
}

func (c *Conn) serverMessage(typ byte, seq uint16, body, full []byte, now time.Time) ([][]byte, error) {
	switch {
	case c.st == sWaitCert && typ == hsCertificate:
		c.flight, c.timer = nil, time.Time{} // the client has flight 4; it resends its own on loss
		c.transcript = append(c.transcript, full...)
		c.st = sWaitKeyExchange
		return nil, c.peerCertificate(body)
	case c.st == sWaitKeyExchange && typ == hsClientKeyExchange:
		return nil, c.clientKeyExchange(body, full)
	case c.st == sWaitVerify && typ == hsCertificateVerify:
		return nil, c.certificateVerify(body, full)
	case c.st == sWaitFinished && typ == hsFinished:
		if err := c.peerFinished(body, "client finished"); err != nil {
			return nil, err
		}
		c.peerEnd = int(seq)
		c.flight = nil
		c.queueCCS()
		c.queue(hsFinished, c.verifyData("server finished"))
		out := c.encodeFlight() // kept, not timed: resent when the client repeats flight 5
		c.forget()
		return out, nil
	}
	return nil, errHandshake
}

func (c *Conn) clientKeyExchange(body, full []byte) error {
	r := rd{b: body}
	pub := r.vec8()
	if r.bad || len(r.b) != 0 {
		return errDecode
	}
	peer, err := c.priv.Curve().NewPublicKey(pub)
	if err != nil {
		return errDecode
	}
	if c.pms, err = c.priv.ECDH(peer); err != nil {
		return errDecode
	}
	c.transcript = append(c.transcript, full...)
	c.st = sWaitVerify
	return c.keys()
}

func (c *Conn) certificateVerify(body, full []byte) error {
	alg, sig, err := parseSigned(body)
	if err != nil {
		return err
	}
	h := sha256.Sum256(c.transcript)
	if alg != sigECDSAP256SHA256 || !ecdsa.VerifyASN1(c.peerKey, h[:], sig) {
		return errVerify
	}
	c.transcript = append(c.transcript, full...)
	c.st = sWaitFinished
	return nil
}
