package b2b

import (
	"crypto/rand"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"sipstack/cdr"
	"sipstack/internal/shard"
	"sipstack/mctl"
	"sipstack/sbc"

	"sipstack/sdp"
	"sipstack/syntax"
	"sipstack/ua"
)

// Config sets the B2BUA of one shard.
type Config struct {
	Server *ua.Server
	Dialer *ua.Dialer // set after the stack exists, before calls arrive
	Media  Media
	Mids   *MidSource
	// Post runs fn on the shard of callID (Stack.Post).
	Post func(callID string, fn func()) error
	// PostShard runs fn on shard i (Stack.PostShard), for the shard's own
	// work: sweep, drain, shutdown (design review D10). Nil: Post with a
	// Call-ID that lands on the shard.
	PostShard func(i int, fn func()) error
	// Target picks the B leg for an incoming call (policy, D-20). ok false:
	// no B leg; the call is answered by the bot (Bot) or, without one, by the
	// media process in echo mode.
	Target func(c *ua.Call) (target, from string, ok bool)
	// Bot answers calls without a B leg with the bot engine of the media
	// process (VBG, D-28: 200 once the bot has the start).
	Bot bool
	// From is the B leg From for a bot's bridge transfer (default sip:vbgw@Host).
	From func(c *ua.Call) string
	// Pass lists the headers copied from A to B (B2B-004); default Privacy,
	// Diversion, History-Info, User-to-User. P-Asserted-Identity is copied too
	// and then kept or stripped by the UAC's trust list (PAI-006).
	Pass           []string
	Shard, Shards  int
	Host           string // for B leg Call-IDs
	TelephoneEvent int    // our telephone-event payload type (default 101)
	// SRTP is the SDES policy of both legs (SRT-013, SRT-014): off (the
	// default), optional or required. Each leg gets its own random key.
	SRTP sdp.SRTPPolicy
	// ICE makes the caller's leg an ICE-lite agent when its offer does ICE
	// (WebRTC clients over WebSocket, F9): our credentials and one host
	// candidate in the answer, checks answered on the RTP port.
	ICE bool
	// DTLS lets the caller's leg answer a UDP/TLS/RTP/SAVPF offer when the
	// media process has a DTLS certificate (vbgw -dtls accept, DTL-001,
	// D-57 ①). Trunk B legs never get DTLS.
	DTLS bool
	// SBC is the trust-boundary policy (M5 F4): admission, header and number
	// rules, and per-trunk codecs and SRTP. Nil or without rules: none.
	SBC *sbc.Engine
	// CDR receives one record per call (M5 F5); nil: none.
	CDR *cdr.Writer
	// ContactFor, when set, gives the Contact of a B leg's INVITE to target
	// (SIP Outbound: ;ob through a registrar that keeps our flow, OUT-003).
	// Empty: the UAC's own.
	ContactFor func(target string) string
	// BotEngine names the bot engine in records (the -bot address's kind).
	BotEngine   string
	Log         *slog.Logger
	Renew       time.Duration // media lease renewal while A rings (default 10 s, <0 off)
	RingTimeout time.Duration // B leg attempt at most this long (default 60 s, B2B-015)
	OrphanAfter time.Duration // a pair with one live leg is ended after this (default 32 s, B2B-018)
	MaxLegs     int           // legs (A and B) on this shard at most (0: 20000); over it 503 (B2B-016)
	Record      bool          // record every bridge (two-channel WAV at the media process, ANC-013)
	// TransferHosts are the hosts a bot may transfer to, besides the caller's
	// side (the host of A's remote target). A target elsewhere, or with URI
	// headers, is refused: the bot link is not a way to place calls anywhere
	// (security review S2).
	TransferHosts []string
	// BotLostTarget, when set, is where a call goes (bridged, like a bot's
	// bridge transfer) when its bot engine is lost mid-call; empty: the call
	// ends with BYE (VBG-010 policy, function review F4).
	BotLostTarget string
	// BotHangupTarget, when set, is where a call goes (bridged) when its bot
	// ends the session; empty: the call ends with BYE (VBG-007, D-38).
	BotHangupTarget string
}

// B2B joins incoming calls to outgoing ones. It is the ua.Handler of one shard.
type B2B struct {
	cfg    Config
	Table  *Table
	st     map[*Pair]*state
	remote map[string]*remoteA // replacing A legs answered on this shard, by their Call-ID
	peers  []*B2B
	Stats  LegStats
	// draining: Drain ran on this shard (only touched on the shard)
	draining bool
}

// LegStats are the B2BUA's leg counters (B2B-019). Calls in progress are
// Table.Len.
type LegStats struct {
	BAttempts, BAnswered                   atomic.Uint64
	BFailed4xx, BFailed5xx, BFailed6xx     atomic.Uint64
	BNoAnswer, RingTimeouts                atomic.Uint64 // 408: no response, or rang too long
	Orphans, Replaced, MediaLost, BotCalls atomic.Uint64
	Rekeys, RekeyFailed                    atomic.Uint64 // SDES re-keying re-INVITEs sent and refused (SRT-026)
	DTLSFailed                             atomic.Uint64 // calls ended for a failed or closed DTLS association (DTL-009)
	InfoDigits, InfoDigitsSent             atomic.Uint64 // DTMF in INFO (CMP-004)
	// graceful stop (drain.go)
	DrainRejected, BotNotified, HandedOff, HandoffFailed, Farewells atomic.Uint64
	TransfersRefused                                                atomic.Uint64
	ReplacesRefused                                                 atomic.Uint64 // Replaces from another device than the dialog's peer (security review S8) // bot targets outside TransferHosts (security review S2)
}

// state is what one pair needs beyond the leg table.
type state struct {
	p          *Pair
	a          *ua.Call
	aDlg       *ua.Dialog
	b          *ua.OutCall
	bDlg       *ua.Dialog
	q850       int // Q.850 cause of the B leg's failure (RSN-002)
	midA, midB string
	negA, negB *sdp.Negotiator
	capsA      sdp.Caps
	capsB      sdp.Caps
	offerA     *sdp.Session
	rekeying   bool // a re-keying re-INVITE is out (SRT-026)
	rekeyTries int  // retries of the re-keying after 491 (review F4)
	rang       bool
	echo       bool
	bot        bool     // the bot answers A
	xfer       xferKind // a B leg placed for a transfer the bot asked for (design review D5: one value, not two flags)
	referred   bool     // that REFER was accepted (202)
	endReason  string   // for the bot's end (vbgw-protocol.md 7장)
	ended      bool
	// the call's trunk under the SBC rules at admission (kept for the whole
	// call, SBC-025), its slot's release, and the numbers it translated
	trunk       *sbc.Trunk
	release     func()
	numbers     []sbc.Change
	aRemote     string     // A was replaced (RFC 3891): the new A leg lives on the shard of this Call-ID
	moving      bool       // a Replaces INVITE is taking A over
	ringOut     bool       // the B leg rang too long: we cancelled it (B2B-015)
	orphanSince time.Time  // first seen with one live leg (B2B-018)
	handoff     int        // drain: 1 the agent call is being handed to the caller's side, 2 that failed
	botLost     bool       // the bot engine is gone; a bridge to BotLostTarget is the call's last chance
	farewell    bool       // drain: the farewell is playing, BYE follows
	callFacts              // for the call's record (M5 F5)
	bTrunk      *sbc.Trunk // the B leg's trunk (its profile, F10)
}

// xferKind is the transfer a B leg was placed for.
type xferKind uint8

const (
	xferNone     xferKind = iota
	xferBridge            // the bot's bridge transfer: the legs are bridged when B answers
	xferAttended          // attended: B is a consultation call, handed to the caller with REFER and Replaces
)

// bridging says whether the B leg was placed for a bot's transfer.
func (st *state) bridging() bool { return st.xfer != xferNone }

// answered says whether the caller's side is connected: our A dialog, or a
// new one that replaced it on another shard.
func (st *state) answered() bool { return st.aDlg != nil || st.aRemote != "" }

// peerQ850 is the Q.850 cause a peer gave for the end (RFC 3326, RSN-002):
// the caller's BYE, the callee's BYE, or the B leg's failure.
func (st *state) peerQ850() int {
	for _, d := range []*ua.Dialog{st.aDlg, st.bDlg} {
		if d != nil && d.PeerQ850 != 0 {
			return d.PeerQ850
		}
	}
	return st.q850
}

// New builds the B2BUA of one shard.
func New(cfg Config) *B2B {
	if len(cfg.Pass) == 0 {
		cfg.Pass = []string{"P-Asserted-Identity", "Privacy", "Diversion", "History-Info", "User-to-User"}
	}
	if cfg.TelephoneEvent == 0 {
		cfg.TelephoneEvent = 101
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &B2B{cfg: cfg, Table: NewTable(cfg.MaxLegs), st: map[*Pair]*state{}, remote: map[string]*remoteA{}}
}

// SetPeers gives every shard's B2BUA the list of all, in shard order, so a
// Replaces INVITE on one shard can take over a pair on another.
func (b *B2B) SetPeers(all []*B2B) { b.peers = all }

// peer is the B2BUA of the shard of callID, with post running work there.
type peer struct {
	b   *B2B
	own *B2B
}

func (b *B2B) peerOf(callID string) peer {
	if len(b.peers) == 0 {
		return peer{b, b}
	}
	return peer{b.peers[shard.Index(callID, len(b.peers))], b}
}

func (p peer) post(callID string, fn func(*B2B)) { p.own.post(callID, func() { fn(p.b) }) }

// SetDialer gives the B2BUA its UAC front (after the stack is built).
func (b *B2B) SetDialer(d *ua.Dialer) { b.cfg.Dialer = d }

// SetServer gives the B2BUA the Server it is the handler of.
func (b *B2B) SetServer(s *ua.Server) { b.cfg.Server = s }

// stream is the first live audio stream of a description.
type stream struct {
	remote netip.AddrPort
	pt     uint8
	dtmf   uint8
	dir    sdp.Direction
	srtp   *mctl.SRTPArgs // the SDES keys, when the stream is SRTP
	ice    *mctl.ICEArgs  // ICE-lite credentials, when both SDPs do ICE (F9)
	dtls   *mctl.DTLSArgs // our DTLS role and the peer's fingerprints (DTL-011)
}

// caps are a leg's offer and answer capabilities on its media port: our
// telephone-event and, unless SRTP is off, a fresh key for this leg
// (SRT-015).
func (b *B2B) caps(t *sbc.Trunk, addr netip.Addr, port int) sdp.Caps {
	c := sdp.Caps{Addr: addr.String(), Port: port, TelephoneEvent: b.cfg.TelephoneEvent, SRTP: b.cfg.SRTP}
	if t != nil { // the trunk's media policy (SBC-021, SBC-022)
		if p, ok := sdp.ParseSRTPPolicy(t.SRTP); ok && t.SRTP != "" {
			c.SRTP = p
		}
		c.Codec = trunkCodecs(t)
		if sbc.ProfileOf(t).DTMF == "info" { // digits come and go as INFO: not twice (review F13)
			c.TelephoneEvent = 0
		}
	}
	if c.SRTP != sdp.SRTPOff {
		c.SRTPKey = make([]byte, sdp.SRTPKeyLen)
		_, _ = rand.Read(c.SRTPKey) // crypto/rand does not fail (Go 1.24)
	}
	return c
}

// params are the media parameters of s for Media.Start and Update.
func (s stream) params() Params {
	return Params{Remote: s.remote, PT: s.pt, DTMF: s.dtmf, SRTP: s.srtp, ICE: s.ice, DTLS: s.dtls}
}

// legOf is the stream of remote with the SDES keys local and remote agree
// on (SRT-011, SRT-012). ok is false when remote has no usable audio, or
// one side is RTP/SAVP and the keys do not match (an answer that dropped
// SRTP we required).
func legOf(local, remote *sdp.Session) (stream, bool) {
	s, ok := streamOf(remote)
	if !ok || local == nil {
		return s, ok
	}
	k, on, err := sdp.SRTPOf(local, remote)
	if err != nil {
		return s, false
	}
	if on {
		s.srtp = &mctl.SRTPArgs{Suite: k.Suite, Tx: k.Tx, Rx: k.Rx}
	}
	if d, ok := sdp.DTLSOf(local, remote); ok {
		s.dtls = &mctl.DTLSArgs{Setup: d.Setup, Fingerprints: d.Fingerprints}
	}
	s.ice = iceOf(local, remote)
	return s, true
}

func streamOf(s *sdp.Session) (stream, bool) {
	var out stream
	if s == nil {
		return out, false
	}
	for i := range s.Media {
		m := &s.Media[i]
		if m.Type != "audio" || m.Port == 0 {
			continue
		}
		c := s.ConnOf(m)
		if c == nil {
			return out, false
		}
		a, err := netip.ParseAddr(c.Addr)
		if err != nil {
			return out, false
		}
		out.remote, out.dir, out.pt = netip.AddrPortFrom(a, uint16(m.Port)), s.Direction(m), 255
		for _, cd := range m.Codecs() {
			switch {
			case strings.EqualFold(cd.Name, "telephone-event"):
				if out.dtmf == 0 {
					out.dtmf = uint8(cd.PT)
				}
			case out.pt == 255 && (strings.EqualFold(cd.Name, "PCMU") || strings.EqualFold(cd.Name, "PCMA") || strings.EqualFold(cd.Name, "G722")):
				out.pt = uint8(cd.PT)
			}
		}
		return out, out.pt != 255
	}
	return out, false
}

func holding(d sdp.Direction) bool { return d == sdp.SendOnly || d == sdp.Inactive }

func (b *B2B) post(callID string, fn func()) {
	if err := b.cfg.Post(callID, fn); err != nil {
		b.cfg.Log.Warn("b2b: shard queue full, event lost", "err", err.Error())
	}
}

// lg is the logger for one pair: the A leg's Call-ID and the media call ID
// on every line, so a call can be followed through an incident (service
// review V5, LOG-006).
func (b *B2B) lg(st *state) *slog.Logger {
	cid, _ := st.a.Req.CallID()
	// the field names of obs.For (b2b does not import obs, design chapter 3)
	return b.cfg.Log.With("module", "b2b", "call_id", cid, "branch", "-", "shard", b.cfg.Shard, "mid", st.midA)
}

// trunkCodecs are our codecs the trunk allows, in our order (SBC-021); nil
// when it has no list (the default set).
func trunkCodecs(t *sbc.Trunk) []sdp.Codec {
	if t == nil || (len(t.Codecs) == 0 && len(sbc.ProfileOf(t).CodecOrder) == 0) {
		return nil
	}
	have := map[string]sdp.Codec{}
	var names []string
	for _, c := range []sdp.Codec{sdp.PCMU, sdp.PCMA, sdp.G722} {
		if c.Name == sdp.G722.Name && !t.CodecListed(c.Name) {
			continue // G.722 only where the trunk names it (COD-009): 8 kHz stays the default
		}
		if t.CodecAllowed(c.Name) {
			have[c.Name] = c
			names = append(names, c.Name)
		}
	}
	out := []sdp.Codec{}
	for _, n := range sbc.ProfileOf(t).OrderCodecs(names) { // the profile's order (CMP-007)
		out = append(out, have[n])
	}
	return out
}

// outTrunk is the trunk of the B leg's target: the trunk whose sources hold
// the target host, else the call's own trunk.
func (b *B2B) outTrunk(st *state, target string) *sbc.Trunk {
	if r := b.cfg.SBC.Rules(); r != nil {
		if u, err := syntax.ParseURI(target); err == nil {
			if a, err := netip.ParseAddr(u.Host); err == nil {
				for _, t := range r.Trunks {
					for _, p := range t.Sources {
						if p.Contains(a) {
							return t
						}
					}
				}
			}
		}
	}
	return st.trunk
}

// admit runs the SBC on a new INVITE (SBC-001..006, SBC-010, SBC-013): a
// refusal answers the call and returns false; otherwise the call's trunk,
// slot and translated numbers are kept in st.
func (b *B2B) admit(c *ua.Call, st *state) bool {
	e := b.cfg.SBC
	if !e.Enabled() {
		return true
	}
	from, _ := c.Req.From()
	d := e.Admit(c.Source(), c.PeerDomain(), from.URI.User, time.Now())
	if d.Code != 0 {
		if e.LogOK(c.Source(), time.Now()) {
			b.cfg.Log.Info("b2b: refused by policy", "src", c.Source().String(), "code", d.Code, "reason", d.Reason)
		}
		if d.Code == 503 {
			_ = c.RejectWith(503, [2]string{"Retry-After", strconv.Itoa(d.RetryAfter)})
		} else {
			_ = c.Reject(d.Code)
		}
		b.emitRefused(c, d.Code, cdr.Refused, "policy: "+d.Reason, d.Trunk, nil)
		return false
	}
	st.trunk, st.release = d.Trunk, d.Release
	if len(d.Trunk.Codecs) > 0 && len(trunkCodecs(d.Trunk)) == 0 {
		e.Refused(d.Trunk.Name, sbc.ReasonCodecs)
		d.Release()
		_ = c.Reject(488) // the trunk allows none of our codecs
		b.emitRefused(c, 488, cdr.Refused, "policy: "+sbc.ReasonCodecs, d.Trunk, nil)
		return false
	}
	c.Rewrite(func(m *syntax.Message) { // the caller's own dialog keeps what it sent (review F2)
		e.NormalizeIn(d.Trunk, m)
		st.numbers = e.Translate(d.Trunk, sbc.In, m)
	})
	return true
}
