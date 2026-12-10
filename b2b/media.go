package b2b

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sipstack/mctl"
)

// Media is what the B2BUA needs from a media process. Every callback may run
// on any goroutine; the B2BUA posts its work back to the call's shard. mid is
// the mctl call ID, callID the SIP Call-ID of the leg's pair (for posting).
type Media interface {
	Alloc(mid, callID string, fn func(addr netip.Addr, port int, err error))
	// Start starts the leg's media: mode "echo", "bridge_only" or "bot" (bot
	// holds the start fields for the bot engine, VBG-001). With "bot", fn runs
	// once the bot engine has the start (D-28) or could not be reached.
	Start(mid string, p Params, mode string, bot *mctl.BotArgs, fn func(error))
	Send(mid string, on bool)
	Update(mid string, p Params, hold bool)
	Bridge(a, b string, fn func(error))
	// TransferResult answers the bot's transfer request (VBG-006).
	TransferResult(mid string, ok bool, code int, reason string)
	// Release frees the leg; reason is the bot's end reason (vbgw-protocol.md 7장).
	Release(mid, reason string)
	// Shutdown tells the leg's bot the gateway is stopping (drain, 0.3).
	Shutdown(mid string, deadline time.Duration)
	// Farewell ends the leg's bot and bridge and plays the farewell; fn gets
	// how long it plays.
	Farewell(mid string, fn func(time.Duration, error))
	// Record turns the recording of the leg's bridge on or off (ANC-012).
	Record(mid string, on bool)
	// Fingerprint is the DTLS fingerprint of the media process holding mid,
	// from its alloc answer (DTL-011); "" when it does no DTLS.
	Fingerprint(mid string) string
}

// Params are a leg's negotiated media: where to send, the payload types, and
// the SDES keys when the leg is SRTP.
type Params struct {
	Remote   netip.AddrPort
	PT, DTMF uint8
	SRTP     *mctl.SRTPArgs
	ICE      *mctl.ICEArgs
	DTLS     *mctl.DTLSArgs // DTLS-SRTP: the keys come from the handshake (DTL-011)
}

// MidSource makes mctl call IDs "c-<epoch>-<n>" (media-process.md 2장).
type MidSource struct {
	Epoch uint64
	n     atomic.Uint64
}

// Next is a new call ID.
func (m *MidSource) Next() string {
	return "c-" + strconv.FormatUint(m.Epoch, 10) + "-" + strconv.FormatUint(m.n.Add(1), 10)
}

// MctlMedia is Media over one mctl connection (the signalling side adapter,
// S3-04). Events from the media process go to OnEvent with the SIP Call-ID
// given at Alloc.
type MctlMedia struct {
	conn    atomic.Pointer[mctl.Conn] // replaced on a reconnect (SetConn)
	Timeout time.Duration             // per command (default 500 ms; start waits longer)
	OnEvent func(callID, mid, op string, args json.RawMessage)
	ids     sync.Map               // mid -> SIP Call-ID
	fp      atomic.Pointer[string] // the media process's DTLS fingerprint, from alloc
}

// Fingerprint is the process's DTLS fingerprint (one per process, D-57 ④).
func (m *MctlMedia) Fingerprint(string) string {
	if p := m.fp.Load(); p != nil {
		return *p
	}
	return ""
}

// SetConn gives the adapter its (new) connection.
func (m *MctlMedia) SetConn(c *mctl.Conn) { m.conn.Store(c) }

// Conn is the current connection.
func (m *MctlMedia) Conn() *mctl.Conn { return m.conn.Load() }

// HandleEvent is the mctl OnEvt for the connection.
func (m *MctlMedia) HandleEvent(_ *mctl.Conn, e *mctl.Msg) {
	if v, ok := m.ids.Load(e.Call); ok && m.OnEvent != nil {
		m.OnEvent(v.(string), e.Call, e.Op, e.A)
	}
}

func (m *MctlMedia) timeout() time.Duration {
	if m.Timeout > 0 {
		return m.Timeout
	}
	return 500 * time.Millisecond
}

// Alloc leases a port pair.
func (m *MctlMedia) Alloc(mid, callID string, fn func(netip.Addr, int, error)) {
	m.ids.Store(mid, callID)
	m.Conn().DoAsync(mctl.OpAlloc, mid, nil, m.timeout(), func(raw json.RawMessage, err error) {
		if err != nil {
			fn(netip.Addr{}, 0, err)
			return
		}
		var r mctl.AllocResult
		if err := json.Unmarshal(raw, &r); err != nil {
			fn(netip.Addr{}, 0, err)
			return
		}
		if r.Fingerprint != "" {
			m.fp.Store(&r.Fingerprint)
		}
		a, err := netip.ParseAddr(r.Addr)
		fn(a, r.RTP, err)
	})
}

// Start applies the negotiated media and starts the session.
func (m *MctlMedia) Start(mid string, p Params, mode string, bot *mctl.BotArgs, fn func(error)) {
	args := mctl.StartArgs{Remote: p.Remote.String(), PT: p.PT, DTMFPT: p.DTMF, Mode: mode, RxTimeout: 30, Bot: bot, SRTP: p.SRTP, ICE: p.ICE, DTLS: p.DTLS}
	m.Conn().DoAsync(mctl.OpStart, mid, args, 3500*time.Millisecond, func(_ json.RawMessage, err error) { fn(err) })
}

// Send turns our sending on or off.
func (m *MctlMedia) Send(mid string, on bool) {
	m.Conn().DoAsync(mctl.OpSend, mid, mctl.OnArgs{On: on}, m.timeout(), func(json.RawMessage, error) {})
}

// DTMF plays digits out of the leg as RFC 4733 events.
func (m *MctlMedia) DTMF(mid, digits string) {
	m.Conn().DoAsync(mctl.OpDTMF, mid, mctl.DTMFArgs{Digits: digits}, m.timeout(), func(json.RawMessage, error) {})
}

// DigitIn hands digits that came as SIP INFO to the leg's bot (CMP-004).
func (m *MctlMedia) DigitIn(mid, digits string) {
	m.Conn().DoAsync(mctl.OpDigitIn, mid, mctl.DTMFArgs{Digits: digits}, m.timeout(), func(json.RawMessage, error) {})
}

// Update applies a re-negotiation (hold, new address).
func (m *MctlMedia) Update(mid string, p Params, hold bool) {
	dir := "sendrecv"
	if hold {
		dir = "recvonly"
	}
	args := mctl.StartArgs{Remote: p.Remote.String(), PT: p.PT, DTMFPT: p.DTMF, Direction: dir, SRTP: p.SRTP, ICE: p.ICE, DTLS: p.DTLS}
	m.Conn().DoAsync(mctl.OpUpdate, mid, args, m.timeout(), func(json.RawMessage, error) {})
	m.Send(mid, !hold)
}

// Bridge anchors the two legs.
func (m *MctlMedia) Bridge(a, b string, fn func(error)) {
	m.Conn().DoAsync(mctl.OpBridge, a, mctl.BridgeArgs{Peer: b}, m.timeout(), func(_ json.RawMessage, err error) { fn(err) })
}

// TransferResult passes the transfer result to the bot.
func (m *MctlMedia) TransferResult(mid string, ok bool, code int, reason string) {
	m.Conn().DoAsync(mctl.OpTransferResult, mid, mctl.TransferResultArgs{OK: ok, SIPCode: code, Reason: reason}, m.timeout(), func(json.RawMessage, error) {})
}

// Shutdown passes the drain notice to the leg's bot.
func (m *MctlMedia) Shutdown(mid string, deadline time.Duration) {
	m.Conn().DoAsync(mctl.OpShutdown, mid, mctl.ShutdownArgs{DeadlineMs: deadline.Milliseconds()}, m.timeout(), func(json.RawMessage, error) {})
}

// Farewell plays the farewell on the leg.
func (m *MctlMedia) Farewell(mid string, fn func(time.Duration, error)) {
	m.Conn().DoAsync(mctl.OpFarewell, mid, nil, m.timeout(), func(raw json.RawMessage, err error) {
		var r mctl.FarewellResult
		if err == nil {
			_ = json.Unmarshal(raw, &r)
		}
		fn(time.Duration(r.DurationMs)*time.Millisecond, err)
	})
}

// Record turns the recording of the leg's bridge on or off.
func (m *MctlMedia) Record(mid string, on bool) {
	m.Conn().DoAsync(mctl.OpRecord, mid, mctl.OnArgs{On: on}, m.timeout(), func(json.RawMessage, error) {})
}

// Release frees the leg's port and session.
func (m *MctlMedia) Release(mid, reason string) {
	m.ids.Delete(mid)
	var args any
	if reason != "" {
		args = endArgs(reason)
	}
	m.Conn().DoAsync(mctl.OpRelease, mid, args, m.timeout(), func(json.RawMessage, error) {})
}

// endArgs splits a release reason "why;q850=N" (releaseA) into its fields.
func endArgs(reason string) mctl.EndArgs {
	why, q, ok := strings.Cut(reason, ";q850=")
	if !ok {
		return mctl.EndArgs{Reason: reason}
	}
	n, _ := strconv.Atoi(q)
	return mctl.EndArgs{Reason: why, Q850: n}
}
