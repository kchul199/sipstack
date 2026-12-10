package sdp

import (
	"errors"
	"strconv"
	"strings"
)

// Offer/Answer (RFC 3264, RFC 6337) for one audio stream: building offers and
// answers, the one-offer-at-a-time rule, version numbers and hold.

// Errors of the offer/answer engine.
var (
	// ErrNoCommonCodec: the offer has no audio stream we can accept. A UAS
	// answers such an INVITE with 488 (OAN-003).
	ErrNoCommonCodec = errors.New("sdp: no codec in common")
	// ErrOfferPending: an offer or answer is outstanding (OAN-010).
	ErrOfferPending = errors.New("sdp: an offer is already pending")
	// ErrNoOffer: an answer without a matching offer.
	ErrNoOffer = errors.New("sdp: no offer to answer")
)

// Caps is what we are willing to do in a call.
type Caps struct {
	User  string  // o= user name; default "-"
	Addr  string  // our media address (IP literal)
	Port  int     // our RTP port
	Codec []Codec // audio codecs in our order of preference; default PCMU, PCMA
	// TelephoneEvent is the payload type we offer for RFC 4733 (0 = none).
	TelephoneEvent int
	Ptime          int       // default 20
	Dir            Direction // our wish; the zero value is sendrecv
	SessionName    string    // s= line; default "-"
	// SRTP is the leg's SRTP policy, SRTPKey our master key and salt (30
	// bytes, made per leg by the caller with crypto/rand, SRT-015). With
	// SRTPRequired we offer RTP/SAVP with that key for every suite.
	SRTP    SRTPPolicy
	SRTPKey []byte
	// ICE, when set, makes us an ICE-lite agent on this leg (F9): a=ice-lite,
	// our credentials, one host candidate and a=rtcp-mux in an offer; in an
	// answer only when the offer does ICE (and rtcp-mux when it asked).
	ICE *ICECreds
	// DTLS, when set, lets us answer UDP/TLS/RTP/SAVPF offers (DTL-001,
	// dtls.go); nil: such offers are refused like before (488).
	DTLS *DTLSCaps
}

// PCMU and PCMA are the static G.711 payload types.
var (
	PCMU = Codec{PT: 0, Name: "PCMU", Clock: 8000, Channels: 1}
	PCMA = Codec{PT: 8, Name: "PCMA", Clock: 8000, Channels: 1}
	// G722 is offered only when asked for (COD-009); its RTP clock is 8000
	// although it samples at 16 kHz (RFC 3551 §4.5.2).
	G722 = Codec{PT: 9, Name: "G722", Clock: 8000, Channels: 1}
)

func (c *Caps) codecs() []Codec {
	if len(c.Codec) == 0 {
		return []Codec{PCMU, PCMA}
	}
	return c.Codec
}

func (c *Caps) ptime() int {
	if c.Ptime <= 0 {
		return 20
	}
	return c.Ptime
}

func (c *Caps) origin(id, ver uint64) Origin {
	u := c.User
	if u == "" {
		u = "-"
	}
	return Origin{User: u, ID: id, Version: ver, NetType: "IN", AddrType: addrType(c.Addr), Addr: c.Addr}
}

func addrType(a string) string {
	if strings.Contains(a, ":") {
		return "IP6"
	}
	return "IP4"
}

func (c *Caps) base(id, ver uint64) *Session {
	name := c.SessionName
	if name == "" {
		name = "-"
	}
	return &Session{
		Origin: c.origin(id, ver),
		Name:   name,
		Conn:   &Conn{NetType: "IN", AddrType: addrType(c.Addr), Addr: c.Addr},
		Times:  []string{"0 0"},
	}
}

func rtpmap(c Codec) Attr {
	v := strconv.Itoa(c.PT) + " " + c.Name + "/" + strconv.Itoa(c.Clock)
	if c.Channels > 1 {
		v += "/" + strconv.Itoa(c.Channels)
	}
	return Attr{Name: "rtpmap", Value: v, HasValue: true}
}

func dirAttr(d Direction) Attr { return Attr{Name: d.String()} }

// audioMedia builds our audio section from the chosen codecs. crypto, when
// not empty, makes it RTP/SAVP with those a=crypto lines.
func (c *Caps) audioMedia(codecs []Codec, dtmfPT int, dir Direction, crypto ...Crypto) Media {
	m := Media{Type: "audio", Port: c.Port, Proto: "RTP/AVP"}
	if len(crypto) > 0 {
		m.Proto = "RTP/SAVP"
	}
	for _, cd := range codecs {
		m.Formats = append(m.Formats, strconv.Itoa(cd.PT))
		m.Attrs = append(m.Attrs, rtpmap(cd))
	}
	if dtmfPT > 0 {
		pt := strconv.Itoa(dtmfPT)
		m.Formats = append(m.Formats, pt)
		m.Attrs = append(m.Attrs,
			Attr{Name: "rtpmap", Value: pt + " telephone-event/8000", HasValue: true},
			Attr{Name: "fmtp", Value: pt + " 0-15", HasValue: true})
	}
	m.Attrs = append(m.Attrs, Attr{Name: "ptime", Value: strconv.Itoa(c.ptime()), HasValue: true}, dirAttr(dir))
	for _, cr := range crypto {
		m.Attrs = append(m.Attrs, cr.attr())
	}
	return m
}

// offerCrypto are the a=crypto lines of our offer: one per suite, our key
// in each (SRT-011). Only with SRTPRequired: an optional leg offers RTP/AVP.
func (c *Caps) offerCrypto() []Crypto {
	if c.SRTP != SRTPRequired || len(c.SRTPKey) != SRTPKeyLen {
		return nil
	}
	out := make([]Crypto, len(SRTPSuites))
	for i, s := range SRTPSuites {
		out[i] = Crypto{Tag: i + 1, Suite: s, Key: c.SRTPKey}
	}
	return out
}

// NewOffer builds our offer: our codecs in preference order, then
// telephone-event (OAN-001). id and version go into the o= line.
func NewOffer(c Caps, id, version uint64) *Session {
	s := c.base(id, version)
	m := c.audioMedia(c.codecs(), c.TelephoneEvent, c.Dir, c.offerCrypto()...)
	if c.ICE != nil {
		liteAttr(s)
		c.iceAttrs(&m, true)
	}
	s.Media = []Media{m}
	return s
}

// answerCrypto decides the SRTP side of answering om (SRT-012..014): the
// crypto to answer with (none for RTP/AVP), or ok false when we cannot take
// the stream.
func (c *Caps) answerCrypto(om *Media) ([]Crypto, bool) {
	switch om.Proto {
	case "RTP/AVP":
		return nil, c.SRTP != SRTPRequired
	case "RTP/SAVP":
		if c.SRTP == SRTPOff || len(c.SRTPKey) != SRTPKeyLen {
			return nil, false
		}
		theirs, ok := pickCrypto(om)
		if !ok {
			return nil, false
		}
		return []Crypto{{Tag: theirs.Tag, Suite: strings.ToUpper(theirs.Suite), Key: c.SRTPKey}}, true
	}
	return nil, false
}

func sameCodec(a, b Codec) bool {
	return strings.EqualFold(a.Name, b.Name) && a.Clock == b.Clock && a.Channels == b.Channels
}

// flows turns a direction into "can send, can receive" from the owner's side.
func flows(d Direction) (send, recv bool) {
	return d == SendRecv || d == SendOnly, d == SendRecv || d == RecvOnly
}

func fromFlows(send, recv bool) Direction {
	switch {
	case send && recv:
		return SendRecv
	case send:
		return SendOnly
	case recv:
		return RecvOnly
	}
	return Inactive
}

// AnswerDirection is the direction of our answer: we send only if we want to
// and the offerer can receive, and the same for receiving (OAN-004).
func AnswerDirection(offer, ours Direction) Direction {
	oSend, oRecv := flows(offer)
	aSend, aRecv := flows(ours)
	return fromFlows(aSend && oRecv, aRecv && oSend)
}

// Answer builds our answer to offer (RFC 3264 §6). It has as many m= lines as
// the offer, in the same order (OAN-002); a stream we cannot take is answered
// with port 0. Codecs are the common ones in our order of preference, with the
// payload numbers of the offer (OAN-003); telephone-event keeps the offer's
// number and clock (OAN-005). It returns ErrNoCommonCodec when no stream is
// accepted.
func Answer(offer *Session, c Caps, id, version uint64) (*Session, error) {
	ans := c.base(id, version)
	accepted := 0
	var refused []string // protocols of audio streams answerCrypto refused
	why := ""            // why the first DTLS-SRTP stream was refused
	for i := range offer.Media {
		om := &offer.Media[i]
		rej := Media{Type: om.Type, Port: 0, Proto: om.Proto, Formats: append([]string(nil), om.Formats...)}
		if om.Type != "audio" || om.Rejected() || accepted > 0 {
			ans.Media = append(ans.Media, rej) // one audio stream is all we do
			continue
		}
		var crypto []Crypto
		ok, setup := false, ""
		if IsDTLSProto(om.Proto) {
			var w string
			if setup, w = c.answerDTLS(offer, om); w != "" && why == "" {
				why = w
			}
			ok = setup != ""
		} else {
			crypto, ok = c.answerCrypto(om)
		}
		if !ok {
			refused = append(refused, om.Proto)
			ans.Media = append(ans.Media, rej)
			continue
		}
		offered := om.Codecs()
		var common []Codec
		for _, mine := range c.codecs() {
			for _, theirs := range offered {
				if sameCodec(mine, theirs) {
					common = append(common, theirs) // their payload number
					break
				}
			}
		}
		if len(common) == 0 {
			ans.Media = append(ans.Media, rej)
			continue
		}
		dtmf, dtmfClock := 0, 0
		if c.TelephoneEvent > 0 {
			for _, theirs := range offered {
				if strings.EqualFold(theirs.Name, "telephone-event") && theirs.Clock == 8000 {
					dtmf, dtmfClock = theirs.PT, theirs.Clock
					break
				}
			}
		}
		_ = dtmfClock
		m := c.audioMedia(common, dtmf, AnswerDirection(offer.Direction(om), c.Dir), crypto...)
		if _, ice := offer.RemoteICE(om); ice && c.ICE != nil {
			c.iceAttrs(&m, om.RTCPMux())
			if len(ans.Attrs) == 0 {
				liteAttr(ans)
			}
		}
		if setup != "" {
			c.dtlsAttrs(ans, offer, om, &m, setup)
		}
		ans.Media = append(ans.Media, m)
		accepted++
	}
	if accepted == 0 {
		return nil, noAnswer(refused, why)
	}
	return ans, nil
}

// ProtoError says no audio stream was taken because the offer's audio is in
// a media protocol we do not speak, such as a browser's UDP/TLS/RTP/SAVPF
// (DTLS-SRTP) while only RTP/AVP and RTP/SAVP are supported. It is a kind of
// ErrNoCommonCodec, so callers still answer 488 (OAN-003); only the reason
// in the log names the real cause.
type ProtoError struct {
	Proto string
	Why   string // for DTLS-SRTP: what was missing ("dtls off", "no a=rtcp-mux", ...)
}

func (e *ProtoError) Error() string {
	if e.Why != "" {
		return "sdp: media protocol " + e.Proto + " not accepted: " + e.Why
	}
	return "sdp: media protocol " + e.Proto + " not supported (RTP/AVP, RTP/SAVP and UDP/TLS/RTP/SAVPF only)"
}

// Is makes errors.Is(err, ErrNoCommonCodec) true.
func (e *ProtoError) Is(target error) bool { return target == ErrNoCommonCodec }

// noAnswer is the error of an offer with no audio stream taken: ErrNoCrypto
// when an RTP/AVP or RTP/SAVP stream failed the SRTP policy, a ProtoError when
// every refused stream was in another protocol, else ErrNoCommonCodec.
func noAnswer(refused []string, why string) error {
	other := ""
	for _, p := range refused {
		if p == "RTP/AVP" || p == "RTP/SAVP" {
			return ErrNoCrypto
		}
		if other == "" {
			other = p
		}
	}
	if other != "" {
		if !IsDTLSProto(other) {
			why = ""
		}
		return &ProtoError{Proto: other, Why: why}
	}
	return ErrNoCommonCodec
}

// Clone returns a deep copy.
func (s *Session) Clone() *Session {
	o := *s
	if s.Conn != nil {
		c := *s.Conn
		o.Conn = &c
	}
	o.Extra = append([]Extra(nil), s.Extra...)
	o.Bandwidth = append([]string(nil), s.Bandwidth...)
	o.Times = append([]string(nil), s.Times...)
	o.Repeat = append([]Extra(nil), s.Repeat...)
	o.Attrs = append([]Attr(nil), s.Attrs...)
	o.Media = make([]Media, len(s.Media))
	for i, m := range s.Media {
		o.Media[i] = m
		o.Media[i].Formats = append([]string(nil), m.Formats...)
		o.Media[i].Bandwidth = append([]string(nil), m.Bandwidth...)
		o.Media[i].Attrs = append([]Attr(nil), m.Attrs...)
		if m.Conn != nil {
			c := *m.Conn
			o.Media[i].Conn = &c
		}
	}
	return &o
}

// SetDirection replaces the direction attribute of every live stream and drops
// the session-level one, so the result states its direction explicitly.
func (s *Session) SetDirection(d Direction) {
	strip := func(as []Attr) []Attr {
		out := as[:0:0]
		for _, a := range as {
			switch a.Name {
			case "sendrecv", "sendonly", "recvonly", "inactive":
			default:
				out = append(out, a)
			}
		}
		return out
	}
	s.Attrs = strip(s.Attrs)
	for i := range s.Media {
		if s.Media[i].Rejected() {
			continue
		}
		s.Media[i].Attrs = append(strip(s.Media[i].Attrs), dirAttr(d))
	}
}

// Hold returns a copy of s that holds the call: all live streams sendonly
// (OAN-009). Resume returns one that is sendrecv again. Version numbers are the
// Negotiator's business.
func Hold(s *Session) *Session   { c := s.Clone(); c.SetDirection(SendOnly); return c }
func Resume(s *Session) *Session { c := s.Clone(); c.SetDirection(SendRecv); return c }

// Sending reports whether we may send media on the first live stream, given our
// current description and the peer's: we must be allowed to send and the peer
// must be able to receive, and neither side may be held by a zero address
// (OAN-009).
func Sending(local, remote *Session) bool {
	lm, rm := firstLive(local), firstLive(remote)
	if lm == nil || rm == nil {
		return false
	}
	if c := remote.ConnOf(rm); c == nil || c.Addr == "0.0.0.0" || c.Addr == "::" {
		return false
	}
	ls, _ := flows(local.Direction(lm))
	_, rr := flows(remote.Direction(rm))
	return ls && rr
}

// Receiving reports whether the peer is expected to send us media: it sends,
// we receive, and its address is not the hold address. Silence beyond that is a
// dead call, not a hold (service review V1).
func Receiving(local, remote *Session) bool {
	lm, rm := firstLive(local), firstLive(remote)
	if lm == nil || rm == nil {
		return false
	}
	if c := remote.ConnOf(rm); c == nil || c.Addr == "0.0.0.0" || c.Addr == "::" {
		return false
	}
	_, lr := flows(local.Direction(lm))
	rs, _ := flows(remote.Direction(rm))
	return lr && rs
}

func firstLive(s *Session) *Media {
	for i := range s.Media {
		if !s.Media[i].Rejected() {
			return &s.Media[i]
		}
	}
	return nil
}

type negState uint8

const (
	negStable      negState = iota // nothing pending
	negLocalOffer                  // we sent an offer, the answer is due
	negRemoteOffer                 // we got an offer, our answer is due
)

// Negotiator is the offer/answer state of one dialog (OAN-010, OAN-008). It
// allows one offer in flight in either direction, numbers our descriptions and
// keeps the last agreed pair.
type Negotiator struct {
	id, ver uint64
	state   negState
	local   *Session // our last agreed description
	remote  *Session // theirs
	pending *Session // the offer or answer in flight
	started bool
}

// NewNegotiator starts with our session id; the first description gets version 1.
func NewNegotiator(id uint64) *Negotiator { return &Negotiator{id: id} }

// Local and Remote are the last agreed descriptions (nil before the first exchange).
func (n *Negotiator) Local() *Session  { return n.local }
func (n *Negotiator) Remote() *Session { return n.remote }

// Pending reports whether an offer is in flight.
func (n *Negotiator) Pending() bool { return n.state != negStable }

// stamp gives d our session id and its version: unchanged content keeps the
// last version, changed content gets the next one (OAN-008).
func (n *Negotiator) stamp(d *Session) {
	d.Origin.ID = n.id
	if !n.started {
		d.Origin.Version = 1
		return
	}
	if n.local != nil && sameContent(n.local, d) {
		d.Origin.Version = n.local.Origin.Version
		return
	}
	d.Origin.Version = n.ver + 1
}

func sameContent(a, b *Session) bool {
	x, y := a.Clone(), b.Clone()
	x.Origin.Version, y.Origin.Version = 0, 0
	return string(x.Bytes()) == string(y.Bytes())
}

func (n *Negotiator) adopt(d *Session) {
	n.started = true
	n.ver = d.Origin.Version
	n.local = d
}

// SendOffer numbers d as our next offer and records it as in flight.
func (n *Negotiator) SendOffer(d *Session) error {
	if n.state != negStable {
		return ErrOfferPending
	}
	n.stamp(d)
	n.pending, n.state = d, negLocalOffer
	return nil
}

// ReceiveAnswer accepts the answer to our offer: both descriptions become the agreed pair.
func (n *Negotiator) ReceiveAnswer(ans *Session) error {
	if n.state != negLocalOffer {
		return ErrNoOffer
	}
	n.adopt(n.pending)
	n.remote, n.pending, n.state = ans, nil, negStable
	return nil
}

// ReceiveOffer takes an offer from the peer. While our own offer or their
// earlier one is in flight it returns ErrOfferPending; see ConflictStatus.
func (n *Negotiator) ReceiveOffer(off *Session) error {
	if n.state != negStable {
		return ErrOfferPending
	}
	n.pending, n.state = off, negRemoteOffer
	return nil
}

// SendAnswer sends our answer to the offer received last.
func (n *Negotiator) SendAnswer(ans *Session) error {
	if n.state != negRemoteOffer {
		return ErrNoOffer
	}
	n.stamp(ans)
	n.adopt(ans)
	n.remote, n.pending, n.state = n.pending, nil, negStable
	return nil
}

// Rollback drops the offer in flight (a failed re-INVITE, a refused offer); the
// agreed pair stays as it was.
func (n *Negotiator) Rollback() { n.pending, n.state = nil, negStable }

// ConflictStatus is the status for an INVITE whose offer arrives while one is
// pending: 491 if our own re-INVITE is in flight, 500 (with Retry-After) if the
// peer's earlier offer is still unanswered (RFC 3261 §14.2, RFC 6337 §4).
func (n *Negotiator) ConflictStatus() int {
	if n.state == negLocalOffer {
		return 491
	}
	return 500
}
