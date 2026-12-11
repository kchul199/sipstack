// Package mediasrv is the media process side of mctl (D-24, docs/media-process.md):
// it owns RTP ports and media sessions, answers the signalling process's
// commands, reports media events, bridges legs, and cleans up when the
// signalling process goes away (MCT-005..012). cmd/vbgw-media runs it.
package mediasrv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sipstack/dtls"
	"sipstack/mctl"
	"sipstack/media"
	"sipstack/srtp"
	"sipstack/vbg"
)

// Config sets the media process.
type Config struct {
	Pool     *media.PortPool
	Node     string
	Epoch    uint64
	Token    string
	MaxCalls int           // default 1000
	Lease    time.Duration // alloc without start is released after this (default 32 s, MCT-006)
	Tone     int           // echo mode: frames of 440 Hz tone before the echo (smoke tests, lab)
	// Heartbeat and Dead override the mctl defaults (tests).
	Heartbeat, Dead time.Duration
	// Bot is the bot engine for start mode "bot" (VBG, D-24); URL empty: no bot.
	Bot vbg.Config
	// RecordDir is where the record command writes two-channel WAV files
	// (<call ID>.wav, ANC-013); empty: recording is off.
	RecordDir string
	// RecordMax bounds one recording (default 4 h).
	RecordMax time.Duration
	// RecordMinFree: below this many free bytes in RecordDir no recording
	// starts (default 1 GiB, <0: no check; D-38, security review S10).
	// Deleting old recordings is the operator's job (operations-vbgw.md).
	RecordMinFree int64
	// Farewell is played by the farewell command before a drained call ends
	// (8 kHz samples; nil: DefaultFarewell).
	Farewell []int16
	// BotRate is the bot's audio rate: 8000 (default) or 16000, which runs
	// the call's media session at 16 kHz (VBG-030, D-54).
	BotRate int
	// DTLSCert is the process's DTLS certificate (DTL-008); nil: legs
	// cannot use DTLS-SRTP. DTLSTimeout bounds one handshake (default 10 s,
	// DTL-009) and DTLSMaxHandshakes the handshakes in progress (default
	// 200, DTL-021).
	DTLSCert          *dtls.Certificate
	DTLSTimeout       time.Duration
	DTLSMaxHandshakes int
}

// Stats count what the server did (MCT-014).
type Stats struct {
	Allocs, Starts, Releases, LeaseExpired, Renewed, Orphans, Refused atomic.Uint64
	Recordings                                                        atomic.Uint64
	// recordings that could not start or whose file could not be finished
	// (disk full, permissions; service review V6)
	RecordFailed atomic.Uint64
	// RecordNoSpace counts recordings refused for want of disk space.
	RecordNoSpace atomic.Uint64
	// of released calls (lab diagnosis): RTP in, in but not played (another
	// payload type, comfort noise), silence frames for gaps, RTP out, farewell frames
	RxPackets, RxBadPT, RxCN, RxFilled, TxPackets, FarewellFrames atomic.Uint64
	// SRTP of released calls (SRT-022): legs that used SRTP, packets refused
	// for the tag, replayed, past the key limit, and key limit warnings
	SRTPCalls, SRTPAuthFail, SRTPReplay, SRTPKeyLimit, SRTPKeyWarn atomic.Uint64
	// DTLS handshakes by result (DTL-020) and their total time in ms (with
	// DTLSOK, the mean); packets of released legs dropped while waiting for
	// the keys or for not being on the handshake's path
	DTLSOK, DTLSTimeout, DTLSFingerprint, DTLSAlert, DTLSNoProfile, DTLSLimit, DTLSProto atomic.Uint64
	DTLSMillis, DTLSWaitDropped, DTLSDropped                                             atomic.Uint64
}

type call struct {
	id      string
	epoch   uint64
	conn    atomic.Pointer[mctl.Conn]
	s       *media.Session
	started bool
	echo    atomic.Bool // echo mode (read on the media goroutine)
	relay   *media.Relay
	peer    *call
	frames  atomic.Int64
	lease   *time.Timer
	bot     atomic.Pointer[vbg.Session]
	fare    atomic.Pointer[player] // the farewell is playing (drain)
	record  bool                   // recording asked for (under Server.bmu): starts with the bridge
	rec     *media.WAVRecorder     // the recording of this call's bridge (under Server.bmu)
	digits  chan string            // send_dtmf from the bot, sent one digit at a time
	dtls    *mctl.DTLSArgs         // the DTLS association in place (under Server.mu via apply)
	quit    chan struct{}
	// released: release ran (under Server.mu). alloc and openBot check it
	// when they finish, so what they made is closed even when a release
	// (orphan, sync) came in between (design review D4).
	released bool
}

// Server is the media process.
type Server struct {
	cfg   Config
	Stats Stats

	mu       sync.Mutex
	bmu      sync.Mutex // relay and peer of every call (bridges span two calls)
	calls    map[string]*call
	draining bool
	limit    *media.HandshakeLimit
}

// New makes a server.
func New(cfg Config) *Server {
	if cfg.MaxCalls <= 0 {
		cfg.MaxCalls = 1000
	}
	if cfg.Lease <= 0 {
		cfg.Lease = 32 * time.Second
	}
	if cfg.DTLSTimeout <= 0 {
		cfg.DTLSTimeout = 10 * time.Second
	}
	if cfg.DTLSMaxHandshakes <= 0 {
		cfg.DTLSMaxHandshakes = 200
	}
	return &Server{cfg: cfg, calls: map[string]*call{}, limit: &media.HandshakeLimit{Max: int64(cfg.DTLSMaxHandshakes)}}
}

// Calls is the number of calls held.
// DTLSCertNotAfter is when the process's DTLS certificate expires; zero
// without one (ops review V4).
func (s *Server) DTLSCertNotAfter() time.Time {
	if s.cfg.DTLSCert == nil {
		return time.Time{}
	}
	return s.cfg.DTLSCert.NotAfter
}

func (s *Server) Calls() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.calls) }

// PortsInUse is the number of RTP ports leased from the pool.
func (s *Server) PortsInUse() int {
	if s.cfg.Pool == nil {
		return 0
	}
	return s.cfg.Pool.InUse()
}

// SetDraining refuses new calls (alloc answers draining, so the signalling
// process puts them on another media process, MCT-012) or takes them again.
func (s *Server) SetDraining(on bool) { s.mu.Lock(); s.draining = on; s.mu.Unlock() }

// Draining reports whether new calls are refused (/readyz).
func (s *Server) Draining() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.draining }

// Serve accepts signalling connections on l until it is closed.
func (s *Server) Serve(l net.Listener) error {
	for {
		nc, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			_, _ = mctl.Accept(nc, mctl.Config{Role: mctl.RoleMedia, Node: s.cfg.Node, Epoch: s.cfg.Epoch, Token: s.cfg.Token,
				Heartbeat: s.cfg.Heartbeat, Dead: s.cfg.Dead, OnCmd: s.cmd, OnClose: s.lost, Hello: s.hello})
		}()
	}
}

func (s *Server) hello(m *mctl.Msg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m.Calls, m.Draining = len(s.calls), s.draining
	if p := s.cfg.Pool; p != nil {
		m.Addr, m.Ports = p.IP.String(), []int{p.Min, p.Max}
	}
}

// lost releases every call of a signalling connection that ended, after the
// dead interval: a signalling process that reconnects in time takes its calls
// back with sync (MCT-009, MCT-010).
func (s *Server) lost(c *mctl.Conn, _ error) {
	wait := s.cfg.Dead
	if wait <= 0 {
		wait = 3 * time.Second
	}
	time.AfterFunc(wait, func() { s.orphan(c) })
}

func (s *Server) orphan(c *mctl.Conn) {
	s.mu.Lock()
	var gone []*call
	for _, x := range s.calls {
		if x.conn.Load() == c {
			gone = append(gone, x)
		}
	}
	s.mu.Unlock()
	for _, x := range gone {
		s.Stats.Orphans.Add(1)
		s.release(x, "gateway_shutdown", 0)
	}
}

// epochOf reads the epoch out of a call ID "c-<epoch>-<n>".
func epochOf(id string) (uint64, bool) {
	parts := strings.Split(id, "-")
	if len(parts) != 3 || parts[0] != "c" {
		return 0, false
	}
	e, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return 0, false
	}
	// the call ID names the recording file: only digits after the epoch
	// (security review S6: "c-1-../../x" wrote outside RecordDir)
	if _, err := strconv.ParseUint(parts[2], 10, 64); err != nil {
		return 0, false
	}
	return e, true
}

func bad(msg string) *mctl.Error { return &mctl.Error{Code: mctl.ErrBadArgs, Msg: msg} }

func (s *Server) cmd(c *mctl.Conn, m *mctl.Msg) (any, *mctl.Error) {
	switch m.Op {
	case mctl.OpStats:
		s.mu.Lock()
		defer s.mu.Unlock()
		return mctl.StatsResult{Calls: len(s.calls), MaxCalls: s.cfg.MaxCalls, Draining: s.draining, PortsUsed: s.cfg.Pool.InUse(), Bot: s.botHealth()}, nil
	case mctl.OpDrain:
		var a mctl.OnArgs
		if e := decode(m, &a); e != nil {
			return nil, e
		}
		s.SetDraining(a.On)
		return nil, nil
	case mctl.OpSync:
		return s.sync(c, m)
	}
	ep, ok := epochOf(m.Call)
	if !ok {
		return nil, bad("call id")
	}
	if ep != c.Peer.Epoch { // a command from an older signalling process (MCT-010)
		return nil, &mctl.Error{Code: mctl.ErrStaleEpoch}
	}
	if m.Op == mctl.OpAlloc {
		return s.alloc(c, m.Call, ep)
	}
	s.mu.Lock()
	x := s.calls[m.Call]
	s.mu.Unlock()
	if x == nil {
		if m.Op == mctl.OpRelease { // already gone: still ok (MCT-005)
			return nil, nil
		}
		return nil, &mctl.Error{Code: mctl.ErrUnknownCall}
	}
	h := callOps[m.Op]
	if h == nil {
		return nil, &mctl.Error{Code: mctl.ErrUnknownOp, Msg: m.Op}
	}
	return h(s, x, m)
}

// decode reads a command's arguments; a bad argument object is bad_args
// (design review D6: decode errors used to be ignored). No arguments is fine.
func decode(m *mctl.Msg, v any) *mctl.Error {
	if len(m.A) == 0 {
		return nil
	}
	if err := json.Unmarshal(m.A, v); err != nil {
		return bad(err.Error())
	}
	return nil
}

// callOps are the commands for one call, by name (mctl-protocol.md 5장).
var callOps = map[string]func(s *Server, x *call, m *mctl.Msg) (any, *mctl.Error){
	mctl.OpStart: func(s *Server, x *call, m *mctl.Msg) (any, *mctl.Error) {
		var a mctl.StartArgs
		if e := decode(m, &a); e != nil {
			return nil, e
		}
		return nil, s.start(x, a)
	},
	mctl.OpSend: func(s *Server, x *call, m *mctl.Msg) (any, *mctl.Error) {
		var a mctl.OnArgs
		if e := decode(m, &a); e != nil {
			return nil, e
		}
		x.s.SetHold(!a.On)
		return nil, nil
	},
	mctl.OpUpdate: func(s *Server, x *call, m *mctl.Msg) (any, *mctl.Error) {
		var a mctl.StartArgs
		if e := decode(m, &a); e != nil {
			return nil, e
		}
		return nil, s.apply(x, a)
	},
	mctl.OpDTMF: func(s *Server, x *call, m *mctl.Msg) (any, *mctl.Error) {
		var a mctl.DTMFArgs
		if e := decode(m, &a); e != nil {
			return nil, e
		}
		if len(a.Digits) > 32 {
			return nil, bad("too many digits")
		}
		for i := 0; i < len(a.Digits); i++ {
			if err := x.s.SendDigit(a.Digits[i]); err != nil {
				return nil, bad(err.Error())
			}
		}
		return nil, nil
	},
	mctl.OpDigitIn: func(s *Server, x *call, m *mctl.Msg) (any, *mctl.Error) { // digits that came as INFO (CMP-004)
		var a mctl.DTMFArgs
		if e := decode(m, &a); e != nil {
			return nil, e
		}
		if len(a.Digits) > 32 {
			return nil, bad("too many digits")
		}
		bot := x.bot.Load()
		for i := 0; i < len(a.Digits); i++ {
			if !strings.ContainsRune("0123456789*#ABCD", rune(a.Digits[i])) {
				return nil, bad("not a DTMF digit")
			}
			if bot != nil {
				bot.Digit(a.Digits[i], 100)
			}
		}
		return nil, nil
	},
	mctl.OpBridge: func(s *Server, x *call, m *mctl.Msg) (any, *mctl.Error) {
		var a mctl.BridgeArgs
		if e := decode(m, &a); e != nil {
			return nil, e
		}
		return nil, s.bridge(x, a.Peer)
	},
	mctl.OpUnbridge: func(s *Server, x *call, _ *mctl.Msg) (any, *mctl.Error) {
		s.unbridge(x)
		return nil, nil
	},
	mctl.OpRelease: func(s *Server, x *call, m *mctl.Msg) (any, *mctl.Error) {
		var a mctl.EndArgs
		if e := decode(m, &a); e != nil {
			return nil, e
		}
		if a.Reason == "" {
			a.Reason = "caller_hangup"
		}
		st := x.s.RxStats()
		s.bmu.Lock()
		rec := x.record || x.rec != nil
		s.bmu.Unlock()
		res := mctl.ReleaseResult{Rx: st.Received, Lost: st.Lost, JitterMs: st.Jitter.J / 8, SRTP: x.s.SRTP()} // 8 kHz clock
		if rec {
			res.Record = x.id + ".wav"
		}
		s.releaseQ(x, a.Reason, a.SIPCode, a.Q850)
		return res, nil // the CDR's media quality (CDR-010)
	},
	mctl.OpShutdown: func(s *Server, x *call, m *mctl.Msg) (any, *mctl.Error) { // drain: the bot hears it should finish (vbgw-protocol.md 0.3)
		var a mctl.ShutdownArgs
		if e := decode(m, &a); e != nil {
			return nil, e
		}
		b := x.bot.Load()
		if b != nil {
			b.Shutdown(time.Duration(a.DeadlineMs)*time.Millisecond, "gateway_shutdown")
		}
		return map[string]any{"bot": b != nil}, nil
	},
	mctl.OpRecord: func(s *Server, x *call, m *mctl.Msg) (any, *mctl.Error) { // ANC-012: on and off during the call; it records the bridge
		var a mctl.OnArgs
		if e := decode(m, &a); e != nil {
			return nil, e
		}
		return s.setRecord(x, a.On)
	},
	mctl.OpFarewell: func(s *Server, x *call, _ *mctl.Msg) (any, *mctl.Error) { // drain time over: end the bot and the bridge, play the farewell
		if b := x.bot.Swap(nil); b != nil {
			b.End("gateway_shutdown", 0)
		}
		s.unbridge(x)
		x.echo.Store(false)
		pcm := s.cfg.Farewell
		if pcm == nil {
			pcm = DefaultFarewell()
		}
		x.fare.Store(&player{pcm: s.atRate(pcm)})
		return mctl.FarewellResult{DurationMs: len(pcm) / 8}, nil
	},
	mctl.OpTransferResult: func(s *Server, x *call, m *mctl.Msg) (any, *mctl.Error) { // the result of the bot's transfer (VBG-006)
		var a mctl.TransferResultArgs
		if e := decode(m, &a); e != nil {
			return nil, e
		}
		if b := x.bot.Load(); b != nil {
			b.TransferResult(a.OK, a.SIPCode, a.Reason)
		}
		return nil, nil
	},
}

// alloc leases a port pair; the same call ID gets the same port (MCT-005, MCT-006).
func (s *Server) alloc(c *mctl.Conn, id string, ep uint64) (any, *mctl.Error) {
	s.mu.Lock()
	if x := s.calls[id]; x != nil {
		if !x.started && x.lease != nil {
			x.lease.Reset(s.cfg.Lease) // alloc again renews the lease while the call rings (MCT-006)
			s.Stats.Renewed.Add(1)
		}
		s.mu.Unlock()
		return s.where(x), nil
	}
	if s.draining {
		s.mu.Unlock()
		s.Stats.Refused.Add(1)
		return nil, &mctl.Error{Code: mctl.ErrDraining}
	}
	if len(s.calls) >= s.cfg.MaxCalls {
		s.mu.Unlock()
		s.Stats.Refused.Add(1)
		return nil, &mctl.Error{Code: mctl.ErrLimit}
	}
	x := &call{id: id, epoch: ep, digits: make(chan string, 4), quit: make(chan struct{})}
	x.conn.Store(c)
	s.calls[id] = x
	s.mu.Unlock()
	sess, err := media.New(media.Config{Pool: s.cfg.Pool, PT: 0, DTMFPT: 101, FillGaps: true, Wide: s.wide(),
		OnFrame: func(pcm []int16) { s.onFrame(x, pcm) },
		OnDigit: func(d byte) {
			if b := x.bot.Load(); b != nil {
				b.Digit(d, 100)
			}
			_ = x.conn.Load().Event(mctl.EvDTMF, x.id, map[string]any{"digit": string(d)})
		},
		Pull: func(dst []int16) bool {
			if p := x.fare.Load(); p != nil {
				return p.pull(dst)
			}
			b := x.bot.Load()
			return b != nil && b.Pull(dst)
		},
		OnRxTimeout: func() {
			_ = x.conn.Load().Event(mctl.EvRxSilence, x.id, nil)
		},
		OnKeyWarn: func() {
			_ = x.conn.Load().Event(mctl.EvKeyWarn, x.id, nil)
		}})
	if err != nil {
		s.mu.Lock()
		delete(s.calls, id)
		s.mu.Unlock()
		s.Stats.Refused.Add(1)
		return nil, &mctl.Error{Code: mctl.ErrNoPorts, Msg: err.Error()}
	}
	sess.SetHold(true) // nothing goes out before "send" (after the ACK)
	s.mu.Lock()
	if x.released { // a release came while the ports opened
		s.mu.Unlock()
		_ = sess.Close()
		return nil, &mctl.Error{Code: mctl.ErrNoPorts, Msg: "released while allocating"}
	}
	x.s = sess
	s.mu.Unlock()
	lease := time.AfterFunc(s.cfg.Lease, func() {
		s.mu.Lock()
		started := x.started
		s.mu.Unlock()
		if !started {
			s.Stats.LeaseExpired.Add(1)
			s.release(x, "media_error", 0)
			_ = x.conn.Load().Event(mctl.EvReleased, x.id, map[string]any{"reason": "lease"})
		}
	})
	s.mu.Lock()
	x.lease = lease
	s.mu.Unlock()
	s.Stats.Allocs.Add(1)
	return s.where(x), nil
}

func (s *Server) where(x *call) mctl.AllocResult {
	r := mctl.AllocResult{Addr: s.cfg.Pool.IP.String(), RTP: x.s.Port(), RTCP: x.s.Port() + 1}
	if s.cfg.DTLSCert != nil {
		r.Fingerprint = s.cfg.DTLSCert.Fingerprint().String()
	}
	return r
}

func (s *Server) apply(x *call, a mctl.StartArgs) *mctl.Error {
	rem, err := netip.ParseAddrPort(a.Remote)
	if err != nil {
		return bad("remote")
	}
	applyICE(x, a.ICE)
	if a.DTLS != nil {
		if e := s.applyDTLS(x, a.DTLS); e != nil {
			return e
		}
	} else {
		x.s.SetDTLS(nil)
		x.dtls = nil
		if e := applySRTP(x, a.SRTP); e != nil {
			return e
		}
	}
	x.s.SetCodec(a.PT, a.DTMFPT)
	if len(a.Accept) > 0 {
		x.s.AcceptCodecs(a.Accept...)
	}
	x.s.SetRemote(rem)
	if a.Direction == "recvonly" || a.Direction == "inactive" {
		x.s.SetHold(true)
	}
	return nil
}

// start applies the negotiated media and starts the session (MCT-005: a
// second start is a no-op).
func (s *Server) start(x *call, a mctl.StartArgs) *mctl.Error {
	s.mu.Lock()
	if x.started {
		s.mu.Unlock()
		return nil
	}
	x.started = true
	x.echo.Store(a.Mode == "echo")
	s.mu.Unlock()
	if e := s.apply(x, a); e != nil {
		return e
	}
	if a.Mode == "bot" {
		if e := s.openBot(x, a.Bot); e != nil {
			s.mu.Lock()
			x.started = false // the lease runs on; signalling releases the call
			s.mu.Unlock()
			return e
		}
	}
	x.lease.Stop()
	if a.RxTimeout > 0 {
		// the session was made at alloc, before the timeout was known (design review D1)
		x.s.SetRxTimeout(time.Duration(a.RxTimeout) * time.Second)
		x.s.SetWatch(true)
	}
	x.s.Run()
	s.Stats.Starts.Add(1)
	return nil
}

// openBot connects the call to the bot engine before signalling answers
// (D-28): start returns only when the bot's start is sent (VBG-010: 3 s).
func (s *Server) openBot(x *call, a *mctl.BotArgs) *mctl.Error {
	if s.cfg.Bot.URL == "" {
		return &mctl.Error{Code: mctl.ErrBotUnavailable, Msg: "no bot engine configured"}
	}
	if a == nil {
		a = &mctl.BotArgs{}
	}
	if a.Direction == "" {
		a.Direction = "inbound"
	}
	st := &vbg.Msg{SessionID: x.id, Direction: a.Direction, From: a.From, To: a.To, CallerIDSource: a.CallerIDSource,
		Privacy: a.Privacy, Headers: a.Headers, DivertedFrom: a.DivertedFrom, DiversionWhy: a.DiversionWhy, Audio: s.botAudio()}
	b, err := vbg.Open(context.Background(), s.cfg.Bot, st, func(e vbg.Event) { s.botEvent(x, e) })
	if err != nil {
		code := mctl.ErrBotUnavailable
		if vbg.IsAuth(err) {
			code = mctl.ErrAuth
		}
		return &mctl.Error{Code: code, Msg: "bot engine: " + errText(err)}
	}
	x.bot.Store(b)
	s.mu.Lock()
	gone := x.released
	s.mu.Unlock()
	if gone { // released while the bot connected: release did not see it
		if b := x.bot.Swap(nil); b != nil {
			b.End("caller_hangup", 0)
		}
		return &mctl.Error{Code: mctl.ErrBotUnavailable, Msg: "released while connecting"}
	}
	go s.digitSender(x)
	return nil
}

// errText keeps an error short and free of the token.
func errText(err error) string {
	t := err.Error()
	if len(t) > 120 {
		t = t[:120]
	}
	return t
}

// botEvent passes the bot's requests to signalling (MCT-007, VBG-006).
func (s *Server) botEvent(x *call, e vbg.Event) {
	switch e.Op {
	case "bot_transfer":
		_ = x.conn.Load().Event(mctl.EvBotTransfer, x.id, map[string]any{"target": e.Target, "mode": e.Mode, "headers": e.Headers})
	case "bot_hangup":
		_ = x.conn.Load().Event(mctl.EvBotHangup, x.id, map[string]any{"reason": e.Reason})
	case "bot_lost":
		_ = x.conn.Load().Event(mctl.EvBotLost, x.id, map[string]any{"cause": e.Reason})
	case "send_dtmf":
		select {
		case x.digits <- e.Digits:
		case <-x.quit:
		default: // the bot asks faster than digits can go out
		}
	}
}

// digitSender plays the bot's DTMF digits one after another (RFC 4733).
func (s *Server) digitSender(x *call) {
	for {
		var ds string
		select {
		case ds = <-x.digits:
		case <-x.quit:
			return
		}
		for i := 0; i < len(ds); i++ {
			for try := 0; try < 50; try++ {
				if err := x.s.SendDigit(ds[i]); err == nil {
					break
				}
				select { // the previous digit is still going out
				case <-x.quit:
					return
				case <-time.After(20 * time.Millisecond):
				}
			}
		}
	}
}

// onFrame passes what was heard to the bot, or runs the echo mode: tone
// first, then what was heard.
func (s *Server) onFrame(x *call, pcm []int16) {
	if b := x.bot.Load(); b != nil {
		b.FromCaller(pcm)
		return
	}
	if !x.echo.Load() {
		return
	}
	n := int(x.frames.Add(1))
	if n <= s.cfg.Tone {
		fs, rate := s.frame(), float64(s.frame()*50)
		f := make([]int16, fs)
		for i := range f {
			f[i] = int16(8000 * math.Sin(2*math.Pi*440*float64((n-1)*fs+i)/rate))
		}
		_ = x.s.Send(f)
		return
	}
	_ = x.s.Send(pcm)
}

func (s *Server) bridge(x *call, peer string) *mctl.Error {
	s.mu.Lock()
	y := s.calls[peer]
	s.mu.Unlock()
	if y == nil || y == x {
		return &mctl.Error{Code: mctl.ErrUnknownCall, Msg: peer}
	}
	for _, z := range []*call{x, y} { // the bot session ends at the bridge (vbgw-protocol.md 4장):
		if b := z.bot.Swap(nil); b != nil { // the bot hears its transfer worked, then end
			b.TransferResult(true, 200, "bridged")
			b.End("bridged", 0)
		}
	}
	// both legs' fields: their commands run in their own queues (per call),
	// so a bridge and the other leg's release may run at the same time
	s.bmu.Lock()
	defer s.bmu.Unlock()
	if x.relay != nil && x.peer == y { // MCT-005
		return nil
	}
	s.unbridgeLocked(x)
	s.unbridgeLocked(y)
	r, err := media.Bridge(x.s, y.s)
	if err != nil {
		return &mctl.Error{Code: mctl.ErrCodec, Msg: err.Error()}
	}
	x.relay, y.relay, x.peer, y.peer = r, r, y, x
	for _, z := range []*call{x, y} {
		if z.record {
			_ = s.startRec(z) // a recording that cannot start does not stop the bridge (the file error is in the stats)
		}
	}
	return nil
}

// setRecord turns the recording of x's bridge on or off (ANC-012).
func (s *Server) setRecord(x *call, on bool) (any, *mctl.Error) {
	if s.cfg.RecordDir == "" {
		return nil, bad("recording is off (vbgw-media -record-dir)")
	}
	s.bmu.Lock()
	defer s.bmu.Unlock()
	x.record = on
	if !on {
		name, secs := s.stopRec(x)
		return map[string]any{"file": name, "seconds": secs}, nil
	}
	if x.relay != nil && x.rec == nil && (x.peer == nil || x.peer.rec == nil) {
		if e := s.startRec(x); e != nil {
			return nil, e
		}
	}
	return map[string]any{"file": x.id + ".wav"}, nil
}

// startRec records the bridge of x into RecordDir/<x.id>.wav; channel 1 is
// what x's caller says (x to its peer), channel 2 the peer. Under bmu.
func (s *Server) startRec(x *call) *mctl.Error {
	if x.rec != nil {
		return nil
	}
	if min := s.cfg.RecordMinFree; min >= 0 {
		if min == 0 {
			min = 1 << 30
		}
		if free, ok := freeBytes(s.cfg.RecordDir); ok && free < min {
			s.Stats.RecordFailed.Add(1)
			s.Stats.RecordNoSpace.Add(1)
			return &mctl.Error{Code: mctl.ErrBadArgs, Msg: "record: disk almost full"}
		}
	}
	rec, err := media.NewWAVRecorder(filepath.Join(s.cfg.RecordDir, x.id+".wav"), s.cfg.RecordMax)
	if err != nil {
		s.Stats.RecordFailed.Add(1)
		return &mctl.Error{Code: mctl.ErrBadArgs, Msg: "record: " + err.Error()}
	}
	x.rec = rec
	if x.relay.A() == x.s {
		x.relay.SetTap(rec.Add)
	} else { // x is the relay's b: swap the directions so channel 1 stays x's
		x.relay.SetTap(func(f media.TapFrame) { f.Dir = 1 - f.Dir; rec.Add(f) })
	}
	s.Stats.Recordings.Add(1)
	return nil
}

// stopRec ends x's recording. Under bmu.
func (s *Server) stopRec(x *call) (string, float64) {
	if x.rec == nil {
		return "", 0
	}
	if x.relay != nil {
		x.relay.SetTap(nil)
	}
	secs := x.rec.Seconds()
	if err := x.rec.Close(); err != nil {
		s.Stats.RecordFailed.Add(1)
	}
	x.rec = nil
	return x.id + ".wav", secs
}

func (s *Server) unbridge(x *call) {
	s.bmu.Lock()
	defer s.bmu.Unlock()
	s.unbridgeLocked(x)
}

func (s *Server) unbridgeLocked(x *call) {
	if x.relay == nil {
		return
	}
	s.stopRec(x)
	if x.peer != nil {
		s.stopRec(x.peer)
	}
	x.relay.Close()
	if x.peer != nil {
		x.peer.relay, x.peer.peer = nil, nil
	}
	x.relay, x.peer = nil, nil
}

func (s *Server) release(x *call, reason string, code int) { s.releaseQ(x, reason, code, 0) }

// releaseQ is release with the peer's Q.850 cause for the bot's end (RSN-003).
func (s *Server) releaseQ(x *call, reason string, code, q850 int) {
	s.mu.Lock()
	if s.calls[x.id] != x {
		s.mu.Unlock()
		return
	}
	delete(s.calls, x.id)
	x.released = true
	sess, lease := x.s, x.lease
	s.mu.Unlock()
	if b := x.bot.Swap(nil); b != nil {
		b.EndQ(reason, code, q850) // the bot hears why (VBG-007, RSN-003)
	}
	close(x.quit)
	if lease != nil {
		lease.Stop()
	}
	s.unbridge(x)
	if sess != nil {
		st := &sess.Stats
		s.Stats.RxPackets.Add(st.RxPackets.Load())
		s.Stats.RxBadPT.Add(st.RxBadPT.Load())
		s.Stats.RxCN.Add(st.RxCN.Load())
		s.Stats.RxFilled.Add(st.RxFilled.Load())
		s.Stats.TxPackets.Add(st.TxPackets.Load())
		if sess.SRTP() {
			s.Stats.SRTPCalls.Add(1)
		}
		s.Stats.SRTPAuthFail.Add(st.SRTPAuthFail.Load())
		s.Stats.SRTPReplay.Add(st.SRTPReplay.Load())
		s.Stats.SRTPKeyLimit.Add(st.SRTPKeyLimit.Load())
		s.Stats.SRTPKeyWarn.Add(st.SRTPKeyWarn.Load())
		s.Stats.DTLSWaitDropped.Add(st.RxDTLSWait.Load() + st.TxDTLSWait.Load())
		s.Stats.DTLSDropped.Add(st.DTLSDropped.Load())
		if p := x.fare.Load(); p != nil {
			s.Stats.FarewellFrames.Add(uint64(p.played() / s.frame()))
		}
		_ = sess.Close()
	}
	s.Stats.Releases.Add(1)
}

// sync keeps the calls the signalling process still knows and releases the
// rest of that process's calls; it answers with what is left (MCT-010).
func (s *Server) sync(c *mctl.Conn, m *mctl.Msg) (any, *mctl.Error) {
	var a struct {
		Calls []string `json:"calls"`
	}
	if err := json.Unmarshal(m.A, &a); err != nil {
		return nil, bad(err.Error())
	}
	keep := map[string]bool{}
	for _, id := range a.Calls {
		keep[id] = true
	}
	s.mu.Lock()
	var drop []*call
	var left []string
	for id, x := range s.calls {
		ep, _ := epochOf(id)
		switch {
		case ep != c.Peer.Epoch || !keep[id]:
			drop = append(drop, x)
		default:
			x.conn.Store(c) // a reconnect takes the calls over
			left = append(left, id)
		}
	}
	s.mu.Unlock()
	for _, x := range drop {
		s.Stats.Orphans.Add(1)
		s.release(x, "gateway_shutdown", 0)
	}
	return map[string]any{"calls": left}, nil
}

// String describes the server for logs.
func (s *Server) String() string { return fmt.Sprintf("mediasrv(%s, %d calls)", s.cfg.Node, s.Calls()) }

// botHealth is "none" without a bot engine, else "ok" or "down" from the
// probes and the last connects (vbgw readiness, HAA-002).
func (s *Server) botHealth() string {
	b := s.cfg.Bot
	switch {
	case b.Targets != nil && len(b.Targets.URLs) > 0:
		if b.Targets.Healthy() {
			return "ok"
		}
		return "down"
	case b.URL != "":
		return "ok"
	}
	return "none"
}

// applySRTP turns the leg's SRTP on with the keys of start or update, or off
// when they are absent (SRT-018). Keys never go into an error text.
func applySRTP(x *call, a *mctl.SRTPArgs) *mctl.Error {
	if a == nil {
		_ = x.s.SetSRTP(nil)
		return nil
	}
	suite, ok := srtp.ParseSuite(a.Suite)
	if !ok {
		return bad("srtp suite")
	}
	if err := x.s.SetSRTP(&media.SRTPKeys{Suite: suite, Tx: a.Tx, Rx: a.Rx}); err != nil {
		return bad("srtp keys")
	}
	return nil
}

// applyDTLS sets the leg's DTLS association from start or update
// (DTL-011). The same role and fingerprints keep the association in place,
// an ICE restart included; a change starts a new handshake while the old
// keys go on (DTL-016, RFC 8842 §5.5).
func (s *Server) applyDTLS(x *call, a *mctl.DTLSArgs) *mctl.Error {
	if s.cfg.DTLSCert == nil {
		return bad("dtls: no certificate in this media process")
	}
	var role dtls.Role
	switch a.Setup {
	case "active":
		role = dtls.Client
	case "passive":
		role = dtls.Server
	default:
		return bad("dtls setup")
	}
	fps := make([]dtls.Fingerprint, 0, len(a.Fingerprints))
	for _, f := range a.Fingerprints {
		fp, err := dtls.ParseFingerprint(f)
		if err != nil {
			return bad("dtls fingerprint")
		}
		fps = append(fps, fp)
	}
	if len(fps) == 0 {
		return bad("dtls fingerprint")
	}
	if same(x.dtls, a) {
		return nil
	}
	x.dtls = &mctl.DTLSArgs{Setup: a.Setup, Fingerprints: append([]string(nil), a.Fingerprints...)}
	x.s.SetDTLS(&media.DTLSConfig{Role: role, Cert: s.cfg.DTLSCert, Fingerprints: fps, Timeout: s.cfg.DTLSTimeout, Limit: s.limit,
		OnDone: func(err error) { s.dtlsDone(x, err) }})
	return nil
}

func same(a, b *mctl.DTLSArgs) bool {
	if a == nil || b == nil || a.Setup != b.Setup || len(a.Fingerprints) != len(b.Fingerprints) {
		return false
	}
	for i := range a.Fingerprints {
		if !strings.EqualFold(a.Fingerprints[i], b.Fingerprints[i]) {
			return false
		}
	}
	return true
}

// dtlsDone counts a handshake result (DTL-020) and tells signalling when
// the association ended (DTL-009, DTL-015).
func (s *Server) dtlsDone(x *call, err error) {
	if err == nil {
		s.Stats.DTLSOK.Add(1)
		s.Stats.DTLSMillis.Add(uint64(x.s.DTLSTook().Milliseconds()))
		return
	}
	res := dtls.Result(err)
	if errors.Is(err, media.ErrDTLSTimeout) {
		res = "timeout"
	}
	switch res {
	case "timeout":
		s.Stats.DTLSTimeout.Add(1)
	case "fingerprint":
		s.Stats.DTLSFingerprint.Add(1)
	case "alert":
		s.Stats.DTLSAlert.Add(1)
	case "no_profile":
		s.Stats.DTLSNoProfile.Add(1)
	case "limit":
		s.Stats.DTLSLimit.Add(1)
	default:
		s.Stats.DTLSProto.Add(1)
	}
	if c := x.conn.Load(); c != nil {
		_ = c.Event(mctl.EvDTLSFailed, x.id, map[string]any{"reason": res})
	}
}

// HandshakesInProgress is the number of DTLS handshakes holding a slot.
func (s *Server) HandshakesInProgress() int64 { return s.limit.InProgress() }

// HandshakesWaited counts associations that waited for a slot (DTL-021).
func (s *Server) HandshakesWaited() uint64 { return s.limit.Refused.Load() }

// applyICE makes the leg an ICE-lite agent with the credentials of start or
// update, restarts it when they changed (ICE-014), or turns it off.
func applyICE(x *call, a *mctl.ICEArgs) {
	if a == nil {
		x.s.SetICE(nil)
		x.s.SetRTCPMux(false)
		return
	}
	if cur := x.s.ICE(); cur != nil {
		cur.Restart(a.LocalUfrag, a.LocalPwd, a.RemoteUfrag, a.RemotePwd) // a no-op unless they changed
	} else {
		x.s.SetICE(media.NewICE(a.LocalUfrag, a.LocalPwd, a.RemoteUfrag, a.RemotePwd))
	}
	x.s.SetRTCPMux(a.RTCPMux)
}

func (s *Server) wide() bool { return s.cfg.BotRate == 16000 }

// frame is the session's frame: 20 ms at the bot's rate.
func (s *Server) frame() int {
	if s.wide() {
		return media.WideSamples
	}
	return media.FrameSamples
}

func (s *Server) botAudio() *vbg.AudioFormat {
	a := vbg.DefaultAudio
	if s.wide() {
		a = vbg.WideAudio
	}
	return &a
}

// atRate brings an 8 kHz prompt to the session's rate.
func (s *Server) atRate(pcm []int16) []int16 {
	if !s.wide() {
		return pcm
	}
	var u media.Up2
	out := make([]int16, 2*len(pcm))
	u.Process(out, pcm)
	return out
}
