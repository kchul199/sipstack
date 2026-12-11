// Command echobot answers calls with SDP and plays the caller's audio back
// (and a short tone first), so a PBX or SBC can be tested with a real call.
// It echoes DTMF digits too. It is the first end-to-end user of the SIP stack,
// the SDP negotiation and the media session.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"sipstack/internal/buildinfo"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"sipstack/bot"
	"sipstack/dtls"
	"sipstack/internal/clock"
	"sipstack/internal/shard"
	"sipstack/internal/tlsflag"
	"sipstack/media"
	"sipstack/obs"
	"sipstack/sdp"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
	"sipstack/ua"
)

var thePool *media.PortPool        // for the stats line
var mediaTotals media.SessionStats // counters of ended calls, for /metrics
var theStack *transaction.Stack    // the media timeout is posted to the call's shard

// call is the media of one dialog.
type call struct {
	audio  *bot.Audio
	neg    *sdp.Negotiator
	caps   sdp.Caps
	start  bool
	acked  bool                    // the ACK of the 200 came: we may send RTP
	id     atomic.Value            // Call-ID, set once the dialog exists: where a media timeout is posted
	star   atomic.Bool             // the last digit was '*': "*9" asks for a transfer
	owner  atomic.Pointer[echoApp] // the shard app holding the dialog, when not the one that made the media (-call)
	dtlsAt string                  // setup and fingerprints of the DTLS association in place (DTL-016)
	iceAt  string                  // the peer's ICE credentials in place
	app    *echoApp
}

// echoApp is the ua.Handler of one shard. Its maps are touched on the shard goroutine only.
type echoApp struct {
	pool      *media.PortPool
	mediaIP   string
	tone      int // frames of tone before the echo
	suppress  bool
	jitter    *media.JitterConfig
	rtcp      time.Duration
	nextID    uint64
	srv       *ua.Server
	transfer  string // -transfer target, "" off
	log       *slog.Logger
	rxTimeout time.Duration // silent peer: 0 = bot default (30 s), negative = off
	rxEnded   atomic.Uint64 // calls ended for a silent peer
	dtlsEnded atomic.Uint64 // calls ended for a failed or closed DTLS association (design review D2)
	live      map[*ua.Dialog]*call
	out       map[*ua.Dialog]*ua.OutCall // dialogs of -call calls: ended with OutCall.Hangup
	ok, bye   atomic.Uint64
	cancelled atomic.Uint64
	rejected  atomic.Uint64
	callerPAI atomic.Uint64 // caller taken from a trusted P-Asserted-Identity (PAI-007)
	callerFrm atomic.Uint64 // caller taken from From
	noPorts   atomic.Uint64
	dtlsCert  *dtls.Certificate // -dtls accept: answer browsers' DTLS-SRTP offers (DTL-001); nil: off
}

func (t *echoApp) newCall() (*call, error) {
	c := &call{}
	var frames atomic.Int64
	var ap atomic.Pointer[bot.Audio] // set after Open returns; a packet may beat it
	au, err := bot.Open(t.pool, bot.Handlers{
		OnFrame: func(pcm []int16) {
			a := ap.Load()
			if a == nil {
				return
			}
			if n := frames.Add(1); int(n) <= t.tone {
				_ = a.Play(toneFrame(int(n - 1)))
				return
			}
			_ = a.Play(pcm)
		},
		OnDigit: func(d byte) {
			if a := ap.Load(); a != nil {
				_ = a.Digit(d)
			}
			if c.star.Swap(d == '*') && d == '9' && t.transfer != "" {
				t.onTransfer(c)
			}
		},
	}, bot.Options{SuppressSilence: t.suppress, Jitter: t.jitter, RTCPInterval: t.rtcp,
		RxTimeout: t.rxTimeout, OnRxTimeout: func() { t.onSilent(c) }})
	if err != nil {
		return nil, err
	}
	ap.Store(au)
	c.audio = au
	t.nextID++
	c.neg = sdp.NewNegotiator(uint64(time.Now().UnixNano()) + t.nextID)
	c.caps = sdp.Caps{Addr: t.mediaIP, Port: au.Port(), TelephoneEvent: 101}
	c.app = t
	if t.dtlsCert != nil { // a browser offers ICE and DTLS-SRTP together (D-56)
		if cr, err := sdp.NewICECreds(); err == nil {
			c.caps.ICE = &cr
		}
		c.caps.DTLS = &sdp.DTLSCaps{Fingerprint: t.dtlsCert.Fingerprint().String()}
	}
	return c, nil
}

// onSilent runs on the media goroutine: the peer has sent nothing for too long,
// so the call is ended with a BYE from the call's own shard (service review V1).
func (t *echoApp) onSilent(c *call) { t.hangup(c, false) }

// hangup ends c with a BYE from the call's own shard and counts why: a
// silent peer, or a failed DTLS association.
func (t *echoApp) hangup(c *call, dtlsFailed bool) {
	if o := c.owner.Load(); o != nil && o != t {
		o.hangup(c, dtlsFailed)
		return
	}
	id, _ := c.id.Load().(string)
	if id == "" || theStack == nil {
		return
	}
	_ = theStack.Post(id, func() {
		for d, m := range t.live {
			if m == c {
				if dtlsFailed {
					t.dtlsEnded.Add(1)
				} else {
					t.rxEnded.Add(1)
				}
				if oc := t.out[d]; oc != nil { // our own call: BYE through the UAC
					_ = oc.Hangup()
					return
				}
				_ = t.srv.Hangup(d) // reports OnTerminated, which frees the media
				return
			}
		}
	})
}

// onTransfer sends a REFER for the call to -transfer after the caller keyed
// *9 (M4 S2-06, lab test of RFR-022). The digits come on the media goroutine;
// the REFER is sent from the call's shard.
func (t *echoApp) onTransfer(c *call) {
	if o := c.owner.Load(); o != nil && o != t {
		o.onTransfer(c)
		return
	}
	id, _ := c.id.Load().(string)
	if id == "" || theStack == nil {
		return
	}
	_ = theStack.Post(id, func() {
		for d, m := range t.live {
			if m != c {
				continue
			}
			err := t.srv.Refer(d, ua.ReferOpts{Target: t.transfer}, func(ev ua.ReferEvent) {
				t.log.Info("transfer", "stage", int(ev.State), "code", ev.Code)
			})
			if err != nil {
				t.log.Warn("transfer not sent", "err", err.Error())
			}
			return
		}
	})
}

// toneFrame is 20 ms of a 440 Hz tone, frame n of the sequence.
func toneFrame(n int) []int16 {
	f := make([]int16, media.FrameSamples)
	for i := range f {
		f[i] = int16(8000 * math.Sin(2*math.Pi*440*float64(n*media.FrameSamples+i)/8000))
	}
	return f
}

// apply installs what the agreed descriptions say; answer is whichever of the two is the answer.
func (c *call) apply(answer *sdp.Session) {
	p, err := bot.ParamsOf(c.neg.Local(), c.neg.Remote(), answer)
	if err != nil {
		return
	}
	if !c.acked { // no RTP out before the ACK: a forged INVITE must not start a stream (security review S2)
		p.Hold = true
	}
	c.audio.Apply(p)
	c.applySecure()
	if !c.start {
		c.start = true
		c.audio.Start()
	}
}

// applySecure sets ICE-lite and the DTLS association the pair agreed on
// (F9, DTL-011). The same credentials, role and fingerprints keep what is in
// place (DTL-016); a failed association ends the call like a silent peer
// (DTL-009).
func (c *call) applySecure() {
	local, remote := c.neg.Local(), c.neg.Remote()
	if remote == nil || c.caps.ICE == nil {
		return
	}
	for i := range remote.Media {
		rm := &remote.Media[i]
		if rm.Type != "audio" || rm.Port == 0 && !sdp.IsDTLSProto(rm.Proto) {
			continue
		}
		if cr, ok := remote.RemoteICE(rm); ok && cr.Ufrag+":"+cr.Pwd != c.iceAt {
			c.iceAt = cr.Ufrag + ":" + cr.Pwd
			if a := c.audio.S.ICE(); a != nil {
				a.Restart(c.caps.ICE.Ufrag, c.caps.ICE.Pwd, cr.Ufrag, cr.Pwd)
			} else {
				c.audio.S.SetICE(media.NewICE(c.caps.ICE.Ufrag, c.caps.ICE.Pwd, cr.Ufrag, cr.Pwd))
			}
			c.audio.S.SetRTCPMux(rm.RTCPMux())
		}
		break
	}
	d, ok := sdp.DTLSOf(local, remote)
	if !ok {
		return
	}
	key := d.Setup + " " + strings.Join(d.Fingerprints, ",")
	if key == c.dtlsAt {
		return
	}
	var fps []dtls.Fingerprint
	for _, f := range d.Fingerprints {
		if fp, err := dtls.ParseFingerprint(f); err == nil {
			fps = append(fps, fp)
		}
	}
	role := dtls.Client
	if d.Setup == "passive" {
		role = dtls.Server
	}
	c.dtlsAt = key
	t := c.app
	c.audio.S.SetDTLS(&media.DTLSConfig{Role: role, Cert: t.dtlsCert, Fingerprints: fps, OnDone: func(err error) {
		if err != nil {
			t.log.Info("dtls ended", "result", dtls.Result(err))
			t.hangup(c, true)
		}
	}})
}

// dtlsCertFor is the process's DTLS certificate for -dtls accept, nil for
// off (DTL-001, DTL-008: one per process, the key stays here). Another value
// exits with code 2.
func dtlsCertFor(mode string) *dtls.Certificate {
	switch mode {
	case "off":
		return nil
	case "accept":
		c, err := dtls.NewCertificate(30 * 24 * time.Hour)
		if err != nil {
			fmt.Fprintln(os.Stderr, "dtls certificate:", err)
			os.Exit(1)
		}
		return c
	}
	fmt.Fprintln(os.Stderr, "-dtls: accept or off")
	os.Exit(2)
	return nil
}

func (t *echoApp) OnInvite(c *ua.Call) {
	if off, err := c.Offer(); err == nil && off != nil && bot.CheckOffer(off) != nil {
		t.rejected.Add(1)
		_ = c.Reject(488) // media address we will not send to
		return
	}
	switch c.CallerID().Source { // the number itself is never logged (PAI-004)
	case ua.IDPAITel, ua.IDPAISIP:
		t.callerPAI.Add(1)
	case ua.IDFrom:
		t.callerFrm.Add(1)
	}
	m, err := t.newCall()
	if err != nil {
		t.noPorts.Add(1)
		_ = c.RejectWith(503, [2]string{"Retry-After", "5"})
		return
	}
	_ = c.Ringing()
	d, err := c.AcceptSDP(m.neg, m.caps)
	if err != nil {
		t.rejected.Add(1)
		_ = m.audio.Close()
		return
	}
	t.live[d] = m
	m.id.Store(d.ID.CallID)
	t.ok.Add(1)
	if m.neg.Remote() != nil { // early offer: the 200 held our answer; we receive now, send after the ACK
		m.apply(m.neg.Local())
	} // delayed offer: the answer comes with the ACK (onACK)
}

// onACK finishes a delayed offer: the ACK body is the answer.
func (t *echoApp) onACK(d *ua.Dialog, ack *syntax.Message) {
	m := t.live[d]
	if m == nil {
		return
	}
	m.acked = true
	if !m.neg.Pending() { // early offer: the ACK lets us start sending
		if m.neg.Remote() != nil {
			m.apply(m.neg.Local())
		}
		return
	}
	if ans, err := ua.TakeAnswer(m.neg, ack); err == nil {
		m.apply(ans)
	}
}

func (t *echoApp) OnReinvite(r *ua.Reinvite) {
	m := t.live[r.Dialog]
	if m == nil {
		_ = r.Reject(481)
		return
	}
	if err := r.AcceptSDP(m.neg, m.caps); err == nil && !m.neg.Pending() {
		m.apply(m.neg.Local())
	}
}

// onReinviteACK finishes a re-INVITE that had no SDP: our 200 held the offer and
// the ACK body is the answer.
func (t *echoApp) onReinviteACK(d *ua.Dialog, ack *syntax.Message) {
	m := t.live[d]
	if m == nil || !m.neg.Pending() {
		return
	}
	if ans, err := ua.TakeAnswer(m.neg, ack); err == nil {
		m.apply(ans)
	}
}

// OnUpdate answers an UPDATE like a re-INVITE: an offer gets our answer, no offer
// only refreshes the target and the session timer (UPD-001..003).
func (t *echoApp) OnUpdate(u *ua.Update) {
	m := t.live[u.Dialog]
	if m == nil {
		_ = u.Reject(481)
		return
	}
	if err := u.AcceptSDP(m.neg, m.caps); err == nil && !m.neg.Pending() && m.neg.Remote() != nil {
		m.apply(m.neg.Local())
	}
}

func (t *echoApp) OnCancelled(*ua.Call) { t.cancelled.Add(1) }

func (t *echoApp) OnTerminated(d *ua.Dialog, _ string) {
	t.bye.Add(1)
	if m := t.live[d]; m != nil {
		_ = m.audio.Close()
		m.audio.S.Stats.AddTo(&mediaTotals)
		delete(t.live, d)
	}
}

// tu is the shard's transaction user: the ua.Server (2xx retransmission, ACK
// matching, CANCEL, BYE, OPTIONS, 481/501) plus the app counters.
type tu struct {
	*ua.Server
	app *echoApp
}

// lateStack lets the UAS use the stack before it exists (the stack is built
// with the UASes). It sends requests and the ACKs for 2xx to our re-INVITEs.
type lateStack struct{ st **transaction.Stack }

func (l lateStack) Send(r *syntax.Message, d netip.AddrPort, tu transaction.TU) error {
	return (*l.st).Send(r, d, tu)
}

func (l lateStack) SendACK(r *syntax.Message, d netip.AddrPort) error { return (*l.st).SendACK(r, d) }

// SendHop and SendACKTo let dialogs on TLS keep their transport (TLS-006).
func (l lateStack) SendHop(r *syntax.Message, h transaction.Hop, tu transaction.TU) (transaction.Ref, error) {
	return (*l.st).SendHop(r, h, tu)
}
func (l lateStack) SendACKTo(r *syntax.Message, d transport.Addr) error {
	return (*l.st).SendACKTo(r, d)
}

func main() {
	callURI := flag.String("call", "", "place one call to this SIP URI after start, resolved with -dns (RFC 3263), e.g. sip:1001@pbx.lab")
	callFrom := flag.String("call-from", "", "From URI of the -call call (default sip:echobot@<advertise>)")
	callDelay := flag.Duration("call-delay", 3*time.Second, "wait before the -call call")
	dnsServers := flag.String("dns", "", "DNS servers for -call, comma-separated ip[:port]")
	dnsLoopback := flag.Bool("dns-allow-loopback", false, "accept loopback addresses from DNS (smoke tests only)")
	transfer := flag.String("transfer", "", "SIP URI the caller is transferred to with REFER after keying *9 (empty: off)")
	rxTimeout := flag.Duration("rx-timeout", 30*time.Second, "end a call whose peer sends no media for this long (negative: off)")
	trusted := flag.String("trusted-peers", "", "IP trunk: comma-separated CIDRs allowed to send INVITEs (empty: anyone; use only on a closed network)")
	advertise := flag.String("advertise", "", "host:port put into Via and Contact (default: -listen, or -media-ip with the listen port when -listen is a wildcard)")
	listen := flag.String("listen", "127.0.0.1:5090", "UDP address")
	mediaIP := flag.String("media-ip", "", "IP address for RTP, put into the SDP (required)")
	rtpMin := flag.Int("rtp-min", 40000, "first RTP port")
	rtpMax := flag.Int("rtp-max", 40999, "last RTP port")
	toneN := flag.Int("tone", 50, "frames (20 ms) of 440 Hz tone before the echo starts, 0 = none")
	jitterN := flag.Int("jitter", 3, "jitter buffer depth in 20 ms frames, 0 = off")
	rtcpIv := flag.Duration("rtcp", 5*time.Second, "mean RTCP report interval, 0 = off")
	sessExp := flag.Duration("session-expires", 0, "session timer interval offered to callers (RFC 4028), 0 = off; at least 90s")
	suppress := flag.Bool("suppress-silence", false, "send no packets when there is nothing to play")
	shards := flag.Int("shards", runtime.NumCPU(), "shards")
	queue := flag.Int("queue", 4096, "queue length per shard")
	readers := flag.Int("readers", 1, "UDP reader goroutines")
	stats := flag.Duration("stats", 5*time.Second, "stats interval, 0 = off")
	logLevel := flag.String("log", "info", "log level: off, info, debug (debug also writes masked message dumps)")
	adminAddr := flag.String("admin", "", "address of the /healthz /readyz /metrics server, empty = off (bind to loopback)")
	srcRate := flag.Float64("src-rate", 0, "max messages per second per source address, 0 = off")
	srcBurst := flag.Int("src-burst", 0, "burst size of that limit (default 2*rate)")
	srcExempt := flag.String("src-exempt", "", "comma-separated prefixes never limited (trusted PBX/SBC)")
	dtlsMode := flag.String("dtls", "accept", "DTLS-SRTP from browsers: accept (answer UDP/TLS/RTP/SAVPF offers, as an ICE-lite agent) or off (488, DTL-001)")
	grace := flag.Duration("grace", 32*time.Second, "on SIGTERM: how long to let transactions finish before stopping")
	var tlsF tlsflag.Flags
	tlsF.Register(flag.CommandLine)
	var wsF tlsflag.WSFlags
	wsF.RegisterWS(flag.CommandLine)
	showVersion := buildinfo.Flag(flag.CommandLine) // PKG-001
	flag.Parse()
	buildinfo.Exit(*showVersion, "echobot", os.Stdout)
	fmt.Fprintln(os.Stderr, buildinfo.Line("echobot")) // PKG-002

	var lg *slog.Logger
	var dumper *obs.Dumper
	switch *logLevel {
	case "off":
	case "info", "debug":
		lvl := slog.LevelInfo
		if *logLevel == "debug" {
			lvl = slog.LevelDebug
		}
		lg = obs.NewLogger(os.Stderr, lvl)
		if lvl == slog.LevelDebug {
			var err error
			if dumper, err = obs.NewDumper(obs.DumpConfig{}, clock.Real{}, lg); err != nil { // masked dumps only
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown -log value:", *logLevel)
		os.Exit(2)
	}
	mip, err := netip.ParseAddr(*mediaIP)
	if err != nil {
		fmt.Fprintln(os.Stderr, "-media-ip must be an IP address")
		os.Exit(2)
	}
	lap, err := netip.ParseAddrPort(*listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "-listen must be ip:port")
		os.Exit(2)
	}
	adv := *advertise
	if adv == "" {
		adv = *listen
		if lap.Addr().IsUnspecified() { // 0.0.0.0 is not an address a peer can answer to
			adv = netip.AddrPortFrom(mip, lap.Port()).String()
		}
	}
	if *rtpMin < 1024 || *rtpMax <= *rtpMin || *rtpMax > 65535 {
		fmt.Fprintln(os.Stderr, "need 1024 <= -rtp-min < -rtp-max <= 65535")
		os.Exit(2)
	}
	dtlsCert := dtlsCertFor(*dtlsMode)
	checkFDs(*rtpMax - *rtpMin + 1)
	pool := &media.PortPool{Min: *rtpMin, Max: *rtpMax, IP: mip}
	thePool = pool
	tp := transport.NewUDP(transport.UDPConfig{Listen: netip.MustParseAddrPort(*listen), Readers: *readers, Clock: clock.Real{}, Log: lg})
	stp, tlsTP, tlsCols := setupTLS(&tlsF, &wsF, tp, lg)
	tus := make([]*tu, *shards)
	var st *transaction.Stack
	st = transaction.NewStack(transaction.StackConfig{Shards: *shards, QueueLen: *queue, Tick: 10 * time.Millisecond,
		SourceLimit: transaction.SourceLimit{Rate: *srcRate, Burst: *srcBurst, Exempt: parsePrefixes(*srcExempt)},
		Timers:      transaction.Config{}, SentBy: adv, TLSSentBy: tlsF.SentBy(), Log: lg, Dump: dumper,
		NewTU: func(i int, sched shard.Scheduler) transaction.TU {
			req := lateStack{&st}
			t := &tu{app: &echoApp{pool: pool, mediaIP: *mediaIP, tone: *toneN, suppress: *suppress, jitter: jitterCfg(*jitterN), rtcp: *rtcpIv,
				live: map[*ua.Dialog]*call{}, out: map[*ua.Dialog]*ua.OutCall{}, dtlsCert: dtlsCert}}
			uas := ua.NewUAS(ua.Config{Log: lg, Shard: i, OnACK: t.app.onACK}, stp, req, sched)
			t.app.rxTimeout = *rxTimeout
			t.app.transfer, t.app.log = *transfer, lg
			if t.app.log == nil {
				t.app.log = obs.Discard()
			}
			t.Server = ua.NewServer(ua.ServerConfig{Contact: "sip:echo@" + adv, ContactTLS: tlsContact(tlsF, "echo"), Known: []string{"REGISTER", "SUBSCRIBE"}, Session: ua.SessionConfig{Expires: *sessExp}, TrustedPeers: parsePrefixes(*trusted), OnReinviteACK: t.app.onReinviteACK}, uas, t.app)
			t.app.srv = t.Server
			tus[i] = t
			return t
		}}, stp, clock.Real{}, nil)
	theStack = st
	if *callURI != "" {
		setupOutbound(tus, "sip:echo@"+adv, *dnsServers, parsePrefixes(*trusted), *dnsLoopback)
	}
	if err := st.Start(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "echobot listening on", tp.LocalAddr())
	if tlsTP != nil {
		fmt.Fprintln(os.Stderr, "echobot listening on TLS", tlsTP.LocalAddr())
	}
	if *callURI != "" {
		from := *callFrom
		if from == "" {
			from = "sip:echobot@" + adv
		}
		go placeCall(st, tus, *callURI, from, *callDelay)
	}
	if *adminAddr != "" {
		cols := []obs.Collector{st.Collect, tp.Collect, mediaTotals.Collect}
		cols = append(cols, tlsCols...)
		for _, x := range tus {
			cols = append(cols, x.UAS.Collect, x.Server.Collect)
		}
		adm := obs.NewAdmin(cols...)
		adm.Draining = st.Draining
		adm.SetReady(true)
		go func() {
			if err := adm.Server(*adminAddr).ListenAndServe(); err != nil {
				fmt.Fprintln(os.Stderr, "admin:", err)
			}
		}()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	var tick <-chan time.Time
	if *stats > 0 {
		tick = time.NewTicker(*stats).C
	}
	for {
		select {
		case <-tick:
			emit(tp, st, tus)
		case sg := <-sig:
			if sg == syscall.SIGTERM && *grace > 0 { // graceful: refuse new work, let the rest finish
				ctx, cancel := context.WithTimeout(context.Background(), *grace)
				n, _ := st.Drain(ctx)
				cancel()
				fmt.Fprintln(os.Stderr, "drained, transactions left:", n)
				fmt.Fprintln(os.Stderr, "calls ended with BYE:", hangupAll(st, tus, 200*time.Millisecond))
			}
			emit(tp, st, tus)
			_ = st.Stop(context.Background())
			return
		}
	}
}

// hangupAll sends BYE for every call still up, on each call's own shard, and
// returns how many it ended (review R11: a stop must not leave the peer talking
// into a dead socket).
func hangupAll(st *transaction.Stack, tus []*tu, wait time.Duration) int {
	var n atomic.Int64
	var wg sync.WaitGroup
	for i, l := range st.Loops() {
		t := tus[i]
		wg.Add(1)
		if !l.Post(func() {
			defer wg.Done()
			for d := range t.app.live {
				if t.app.srv.Hangup(d) == nil {
					n.Add(1)
				}
				t.app.OnTerminated(d, "shutdown")
			}
		}) {
			wg.Done()
		}
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
		time.Sleep(wait) // let the BYEs leave the socket
	case <-time.After(2 * time.Second):
	}
	return int(n.Load())
}

func emit(tp *transport.UDP, st *transaction.Stack, tus []*tu) {
	var rtx, ackn, unm, atmo, dlg, okc, rej, nop, cpai, cfrm, rxe, dte uint64
	for _, x := range tus {
		cpai += x.app.callerPAI.Load()
		cfrm += x.app.callerFrm.Load()
		okc += x.app.ok.Load()
		rej += x.app.rejected.Load()
		nop += x.app.noPorts.Load()
		rxe += x.app.rxEnded.Load()
		dte += x.app.dtlsEnded.Load()
		rtx += x.UAS.Retransmits.Load()
		ackn += x.UAS.Confirmed.Load()
		unm += x.UAS.Unmatched.Load()
		atmo += x.UAS.AckTimeouts.Load()
		dlg += uint64(x.UAS.Live())
	}
	runtime.GC() // heap after collection, so growth shows leaks and not garbage
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	line := map[string]any{
		"t": time.Now().Unix(), "rx": tp.Stats.RxPackets.Load(), "tx": tp.Stats.TxPackets.Load(),
		"parse_err": tp.Stats.ParseErrors.Load(), "unrouted": st.Unrouted.Load(), "unidentified": st.Unidentified.Load(),
		"limited": st.Limited(), "panics": st.Panics.Load(), "queues": st.QueueLens(),
		"answered": okc, "rejected": rej, "no_ports": nop, "ports_used": thePool.InUse(), "rtx": rtx, "acks": ackn, "ack_unmatched": unm, "ack_timeouts": atmo, "dialogs": dlg, "strays": st.Strays(), "rate_limited": st.RateLimited.Load(), "absorbed": st.Absorbed(), "heap_mb": ms.HeapAlloc >> 20, "goroutines": runtime.NumGoroutine(),
		"caller_pai": cpai, "caller_from": cfrm, "rx_ended": rxe, "dtls_ended": dte, "pai_ignored": ua.PAIIgnored.Load(),
		"tx_dropped": mediaTotals.TxDropped.Load(), // frames our send queue refused (ended calls)
	}
	if theResolver != nil {
		for k, v := range outStats() {
			line[k] = v
		}
	}
	b, _ := json.Marshal(line)
	fmt.Println(string(b))
}

// checkFDs warns when the RTP range could use more sockets than the process
// may open: each call holds two (RTP and RTCP) (review V6).
func checkFDs(ports int) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return
	}
	if need := uint64(ports) + 256; rl.Cur < need {
		fmt.Fprintf(os.Stderr, "warning: open-file limit %d is below the %d the RTP range may need; raise it (ulimit -n)\n", rl.Cur, need)
	}
}

func parsePrefixes(s string) []netip.Prefix {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad prefix:", f)
			os.Exit(2)
		}
		out = append(out, p)
	}
	return out
}

func jitterCfg(n int) *media.JitterConfig {
	if n <= 0 {
		return nil
	}
	return &media.JitterConfig{Depth: n, Min: n}
}

// tlsContact is our Contact on TLS, "" without TLS.
func tlsContact(f tlsflag.Flags, user string) string {
	return f.Contact(user)
}

// setupTLS adds SIP over TLS (-tls-listen, F1) and over WebSocket
// (-ws-listen, -wss-listen, F7) next to UDP. It returns the transport for
// the stack, the TLS transport (nil without TLS) and the metrics.
func setupTLS(f *tlsflag.Flags, w *tlsflag.WSFlags, udp *transport.UDP, lg *slog.Logger) (transport.Transport, *transport.TCP, []obs.Collector) {
	b, err := tlsflag.Transports(udp, f, w, transport.TCPConfig{Clock: clock.Real{}, Log: lg}, func(m string) { fmt.Fprintln(os.Stderr, m) })
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	return b.T, b.TLS, b.Cols
}
