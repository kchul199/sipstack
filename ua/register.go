package ua

// Registration with a registrar (RFC 3261 §10.2, M5 F11: REG-001..005,
// REG-018..020) and SIP Outbound (RFC 5626, OUT-001..008): a trunk that
// wants us registered gets a REGISTER that is refreshed before it runs
// out, answers to challenges, 423 and failures with growing waits; with
// Outbound the flow to the registrar is kept alive and a failed flow
// registers again. One Registration lives on one shard; every method but
// State, Outbound and DialogContact runs on that shard's goroutine.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	mrand "math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"sipstack/auth"
	"sipstack/internal/shard"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// RegConfig is one registration.
type RegConfig struct {
	Name      string         // the trunk, for logs and metrics
	Registrar string         // Request-URI, e.g. sip:pbx.example.com (REG-001)
	AOR       string         // address of record for To and From, e.g. sip:1000@pbx.example.com
	Contact   string         // our Contact URI
	NextHop   transport.Addr // where REGISTER goes
	Expires   time.Duration  // asked for (default 3600 s)
	// Refresh is the share of the granted time at which we register again
	// (default 0.8, REG-002).
	Refresh     float64
	AuthUser    string // default the AOR's user part
	Credentials auth.CredentialProvider
	// MinWait and MaxWait bound the wait after a failure (defaults 30 s and
	// 30 min, REG-018).
	MinWait, MaxWait time.Duration

	// Outbound turns on RFC 5626: +sip.instance and reg-id on the Contact,
	// Supported: outbound, path, and flow keepalives (OUT-001..007).
	Outbound   bool
	InstanceID string // "urn:uuid:..." (LoadInstanceID)
	RegID      int    // default 1
	// KeepAlive is the keepalive interval when the registrar sends no
	// Flow-Timer (default 25 s on UDP, 120 s on connections).
	KeepAlive time.Duration
	// Ping tests the flow (transport.Ping on the stack's transport).
	Ping func(dst transport.Addr, timeout time.Duration, fn func(ok bool)) error

	Shard, Shards int          // the Call-ID is made to land on Shard
	Log           *slog.Logger // state changes (nil: none; review V7)
	Rand          func() float64
	Now           func() time.Time
}

// RegState is where a registration is.
type RegState int32

// Registration states.
const (
	RegIdle RegState = iota
	RegRegistering
	RegRegistered
	RegFailed
	RegStopped
)

func (s RegState) String() string {
	return [...]string{"idle", "registering", "registered", "failed", "stopped"}[s]
}

// Registration is one registered contact.
type Registration struct {
	cfg   RegConfig
	cl    Client
	sched shard.Scheduler
	post  func(func())

	callID, fromTag string
	cseq            uint32
	expires         time.Duration
	sess            map[string]*auth.Session
	authTry         int
	fails           int
	timer, kaTimer  shard.Timer
	flowTimer       time.Duration // from Flow-Timer
	stopDone        func()
	ref             transaction.Ref
	pending         bool // a REGISTER of ref is in flight: one at a time (RFC 3261 §10.2; review F4)
	bound           bool // a 2xx since the last removal: Stop must send Expires 0 (review F5)
	unreg           bool // the REGISTER in flight is the removal

	state    atomic.Int32
	outbound atomic.Bool // the registrar supports outbound (OUT-002)
	once     atomic.Bool // a 2xx came at least once
	Stats    RegStats
}

// RegStats count what a registration did.
type RegStats struct {
	Sent, OK, Failed, AuthRetry, TooBrief, FlowFailed, Pings atomic.Uint64
}

// NewRegistration makes a registration; post runs a function on its
// shard's goroutine (timers and keepalive answers come back that way).
func NewRegistration(cfg RegConfig, cl Client, sched shard.Scheduler, post func(func())) *Registration {
	if cfg.Expires <= 0 {
		cfg.Expires = time.Hour
	}
	if cfg.Refresh <= 0 || cfg.Refresh >= 1 {
		cfg.Refresh = 0.8
	}
	if cfg.MinWait <= 0 {
		cfg.MinWait = 30 * time.Second
	}
	if cfg.MaxWait <= 0 {
		cfg.MaxWait = 30 * time.Minute
	}
	if cfg.RegID <= 0 {
		cfg.RegID = 1
	}
	if cfg.KeepAlive <= 0 {
		cfg.KeepAlive = 25 * time.Second
		if cfg.NextHop.Proto != 0 && cfg.NextHop.Proto != transport.ProtoUDP {
			cfg.KeepAlive = 120 * time.Second
		}
	}
	if cfg.Rand == nil {
		cfg.Rand = mrand.Float64 //nolint:gosec // timing jitter, not a secret
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	r := &Registration{cfg: cfg, cl: cl, sched: sched, post: post, expires: cfg.Expires, fromTag: randHex(6)}
	r.callID = regCallID(cfg.Shard, cfg.Shards)
	return r
}

func regCallID(idx, n int) string {
	for {
		id := "reg-" + randHex(10)
		if n <= 1 || shard.Index(id, n) == idx {
			return id
		}
	}
}

// State is the registration's state (safe from any goroutine).
func (r *Registration) State() RegState { return RegState(r.state.Load()) }

// Registered reports whether a 2xx ever came (safe from any goroutine):
// readiness waits for the first one only (REG-019).
func (r *Registration) Registered() bool { return r.once.Load() }

// Outbound reports whether the registrar took our flow (safe from any goroutine).
func (r *Registration) Outbound() bool { return r.outbound.Load() }

// DialogContact is the Contact for requests that make a dialog through the
// registrar: with ;ob when the flow is ours (OUT-003).
func (r *Registration) DialogContact() string {
	if r.cfg.Outbound && r.outbound.Load() {
		return r.cfg.Contact + ";ob"
	}
	return r.cfg.Contact
}

// Serves reports whether a request to host goes through this
// registration's registrar (its domain, the AOR's, or the next hop).
func (r *Registration) Serves(host string) bool {
	for _, s := range []string{r.cfg.Registrar, r.cfg.AOR} {
		if u, err := syntax.ParseURI(s); err == nil && strings.EqualFold(u.Host, host) {
			return true
		}
	}
	return r.cfg.NextHop.Remote.Addr().String() == host
}

// Name is the registration's trunk.
func (r *Registration) Name() string { return r.cfg.Name }

// Start sends the first REGISTER.
func (r *Registration) Start() { r.send() }

// Stop removes the binding (Expires 0, REG-005, REG-020); done runs when
// the registrar answered or the transaction ended. A binding the registrar
// may hold (a 2xx came, or a REGISTER is still in flight) is removed in
// every state; an in-flight REGISTER is let finish first (review F5).
func (r *Registration) Stop(done func()) {
	r.stopTimers()
	if r.State() == RegStopped {
		if done != nil {
			done()
		}
		return
	}
	r.state.Store(int32(RegStopped))
	r.stopDone = done
	switch {
	case r.pending: // OnResponse or txLost goes on
	case r.bound:
		r.unregister()
	default:
		r.finishStop()
	}
}

// unregister sends Expires 0 for the binding.
func (r *Registration) unregister() {
	r.unreg, r.authTry = true, 0
	if err := r.sendExpires(0); err != nil {
		r.finishStop()
	}
}

// stopped goes on with a Stop once the REGISTER in flight ended: removal
// if a binding may be there, else done.
func (r *Registration) stopped() {
	if r.bound && !r.unreg {
		r.unregister()
		return
	}
	r.finishStop()
}

func (r *Registration) stopTimers() {
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	if r.kaTimer != nil {
		r.kaTimer.Stop()
		r.kaTimer = nil
	}
}

func (r *Registration) send() {
	if r.State() == RegStopped || r.pending {
		return
	}
	if r.State() != RegRegistered {
		r.state.Store(int32(RegRegistering))
	}
	if err := r.sendExpires(r.expires); err != nil {
		r.failed(0, 0)
	}
}

// sendExpires builds and sends a REGISTER (REG-001).
func (r *Registration) sendExpires(exp time.Duration) error {
	ruri, err := syntax.ParseURI(r.cfg.Registrar)
	if err != nil {
		return err
	}
	r.cseq++
	m := &syntax.Message{IsRequest: true, Method: "REGISTER", RequestURI: ruri}
	m.Headers.Add("Max-Forwards", "70")
	m.Headers.Add("From", "<"+r.cfg.AOR+">;tag="+r.fromTag)
	m.Headers.Add("To", "<"+r.cfg.AOR+">")
	m.Headers.Add("Call-ID", r.callID)
	m.Headers.Add("CSeq", strconv.FormatUint(uint64(r.cseq), 10)+" REGISTER")
	contact := "<" + r.cfg.Contact + ">"
	if r.cfg.Outbound { // OUT-001
		contact += ";+sip.instance=\"<" + r.cfg.InstanceID + ">\";reg-id=" + strconv.Itoa(r.cfg.RegID)
	}
	m.Headers.Add("Contact", contact)
	m.Headers.Add("Expires", strconv.Itoa(int(exp/time.Second)))
	if r.cfg.Outbound {
		m.Headers.Add("Supported", "outbound, path") // OUT-002
	}
	for hdr, s := range r.sess { // REG-003
		v, err := s.Authorization("REGISTER", ruri.String())
		if err != nil {
			return err
		}
		m.Headers.Add(responseHeader(hdr), v)
	}
	ref, err := sendRef(r.cl, m, r.cfg.NextHop, r)
	if err != nil {
		return err
	}
	r.ref, r.pending = ref, true
	r.Stats.Sent.Add(1)
	return nil
}

// ours reports whether tx is the REGISTER in flight; answers and ends of
// older ones are ignored (review F4, F6).
func (r *Registration) ours(tx transaction.Tx) bool {
	return r.pending && tx != nil && tx.Key().Branch == r.ref.Branch
}

// OnResponse implements transaction.TU.
func (r *Registration) OnResponse(tx transaction.ClientTx, resp *syntax.Message) {
	code := resp.StatusCode
	if code < 200 || !r.ours(tx) {
		return
	}
	r.pending = false
	if r.State() == RegStopped {
		r.onStopped(resp)
		return
	}
	switch {
	case code < 300:
		r.registered(resp)
	case (code == 401 || code == 407) && r.retryAuth(resp, r.expires):
	case code == 423 && r.tooBrief(resp):
	default:
		r.failed(code, retryAfter(resp))
	}
}

// onStopped takes the final answer to a REGISTER after Stop.
func (r *Registration) onStopped(resp *syntax.Message) {
	code := resp.StatusCode
	switch {
	case r.unreg && (code == 401 || code == 407) && r.retryAuth(resp, 0):
	case r.unreg:
		if code < 300 {
			r.bound = false
		}
		r.finishStop()
	default: // the REGISTER Stop let finish
		if code < 300 {
			r.bound = true
		}
		r.stopped()
	}
}

func (r *Registration) finishStop() {
	r.outbound.Store(false)
	if d := r.stopDone; d != nil {
		r.stopDone = nil
		d()
	}
}

// registered takes a 2xx: the time granted, outbound support, the
// refresh and keepalive timers (REG-002, OUT-002, OUT-006).
func (r *Registration) registered(resp *syntax.Message) {
	r.fails, r.authTry, r.bound = 0, 0, true
	r.once.Store(true)
	r.Stats.OK.Add(1)
	was := r.State()
	r.state.Store(int32(RegRegistered))
	granted := r.granted(resp)
	if was != RegRegistered {
		r.log("registration: registered", "expires", granted.String())
	}
	r.outbound.Store(r.cfg.Outbound && optionTag(resp, "outbound"))
	r.flowTimer = 0
	if v, ok := resp.Headers.Get("Flow-Timer"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			r.flowTimer = time.Duration(n) * time.Second
		}
	}
	r.stopTimers()
	r.timer = r.sched.AfterFunc(time.Duration(float64(granted)*r.cfg.Refresh), r.send)
	if r.outbound.Load() && r.cfg.Ping != nil {
		r.scheduleKeepalive()
	}
}

// granted is the expiry the registrar gave our Contact: its expires
// parameter, else Expires, else what we asked.
func (r *Registration) granted(resp *syntax.Message) time.Duration {
	for _, v := range resp.Headers.Values("Contact") {
		na, err := syntax.ParseNameAddr(v)
		if err != nil || !sameContact(na.URI.String(), r.cfg.Contact) {
			continue
		}
		if n, ok := na.Expires(); ok && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	if v, ok := resp.Headers.Get("Expires"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return r.expires
}

func sameContact(a, b string) bool {
	ua, err1 := syntax.ParseURI(a)
	ub, err2 := syntax.ParseURI(b)
	return err1 == nil && err2 == nil && strings.EqualFold(ua.Host, ub.Host) && ua.Port == ub.Port && ua.User == ub.User
}

// retryAuth answers a challenge once per realm (REG-003, AUT-007).
func (r *Registration) retryAuth(resp *syntax.Message, exp time.Duration) bool {
	if r.cfg.Credentials == nil || r.authTry >= 2 {
		return false
	}
	hdr := challengeHeader(resp.StatusCode)
	ch, ok := pickChallenge(resp, hdr)
	if !ok {
		return false
	}
	old := r.sess[hdr]
	if old != nil && old.Challenge.Realm == ch.Realm && !ch.Stale {
		return false // our credentials were refused
	}
	user := r.cfg.AuthUser
	if user == "" {
		if u, err := syntax.ParseURI(r.cfg.AOR); err == nil {
			user = u.User
		}
	}
	secret, ok := r.cfg.Credentials.Lookup(ch.Realm, user)
	if !ok {
		return false
	}
	if r.sess == nil {
		r.sess = map[string]*auth.Session{}
	}
	if old != nil && old.Challenge.Realm == ch.Realm {
		old.Update(ch)
	} else {
		r.sess[hdr] = auth.NewSession(user, secret, ch)
	}
	r.authTry++
	r.Stats.AuthRetry.Add(1)
	if err := r.sendExpires(exp); err != nil {
		return false
	}
	return true
}

// tooBrief takes a 423: ask again for at least Min-Expires (REG-004).
func (r *Registration) tooBrief(resp *syntax.Message) bool {
	v, ok := resp.Headers.Get("Min-Expires")
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if !ok || err != nil || n <= 0 || time.Duration(n)*time.Second <= r.expires || n > 86400 {
		return false
	}
	r.expires = time.Duration(n) * time.Second
	r.Stats.TooBrief.Add(1)
	return r.sendExpires(r.expires) == nil
}

// failed waits and tries again after growing waits with jitter (RFC 5626
// §4.5, REG-018). The UA must wait at least that long; a 503's Retry-After
// can only make the wait longer, so a short one (our own 503s say 5 to 7 s)
// does not turn the backoff into a fast fixed retry.
func (r *Registration) failed(code int, after time.Duration) {
	r.Stats.Failed.Add(1)
	r.fails++
	r.outbound.Store(false)
	if r.State() == RegStopped {
		return
	}
	r.state.Store(int32(RegFailed))
	r.stopTimers()
	wait := Backoff(r.cfg.MinWait, r.cfg.MaxWait, r.fails, r.cfg.Rand())
	if after > wait {
		wait = after
	}
	r.log("registration: failed", "code", code, "fails", r.fails, "retry_in", wait.String())
	r.timer = r.sched.AfterFunc(wait, r.send)
}

// log writes a state change with the trunk's name (code 0: no answer).
func (r *Registration) log(msg string, args ...any) {
	if r.cfg.Log != nil {
		r.cfg.Log.Info(msg, append([]any{"trunk", r.cfg.Name}, args...)...)
	}
}

// Backoff is the wait after the n-th failure in a row: min * 2^n, at most
// max, times a factor from [0.5, 1) (RFC 5626 §4.5: base-time *
// 2^consecutive-failures; the first wait is 30-60 s, D-59).
func Backoff(min, max time.Duration, n int, rnd float64) time.Duration {
	w := float64(min) * math.Pow(2, float64(n))
	if w > float64(max) || math.IsInf(w, 0) {
		w = float64(max)
	}
	return time.Duration(w * (0.5 + rnd/2))
}

// maxRetryAfter caps a 503's Retry-After in seconds: a longer one is cut to
// a day, not ignored (ignoring it would retry sooner than the server asked).
const maxRetryAfter = 86400

// retryAfter is a 503's Retry-After (RFC 3261 §20.33: delta-seconds, then an
// optional comment and parameters, as in "120 (maintenance);duration=60").
// Only the leading seconds count; 0 or a missing or broken value gives 0.
func retryAfter(resp *syntax.Message) time.Duration {
	if resp.StatusCode != 503 {
		return 0
	}
	v, ok := resp.Headers.Get("Retry-After")
	if !ok {
		return 0
	}
	v = strings.TrimSpace(v)
	end := 0
	for end < len(v) && v[end] >= '0' && v[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0
	}
	n, err := strconv.Atoi(v[:end])
	if err != nil || n > maxRetryAfter { // only digits, so err means too large
		n = maxRetryAfter
	}
	return time.Duration(n) * time.Second
}

// scheduleKeepalive pings the flow at 80..100 % of the interval (OUT-006).
func (r *Registration) scheduleKeepalive() {
	iv := r.cfg.KeepAlive
	if r.flowTimer > 0 {
		iv = r.flowTimer
	}
	d := time.Duration(float64(iv) * (0.8 + 0.2*r.cfg.Rand()))
	r.kaTimer = r.sched.AfterFunc(d, r.keepalive)
}

// keepalive tests the flow; a failure registers again (OUT-004, OUT-005,
// OUT-007).
func (r *Registration) keepalive() {
	if r.State() != RegRegistered {
		return
	}
	r.Stats.Pings.Add(1)
	err := r.cfg.Ping(r.cfg.NextHop, 10*time.Second, func(ok bool) {
		r.post(func() {
			if r.State() != RegRegistered {
				return
			}
			if ok {
				r.scheduleKeepalive()
				return
			}
			r.flowFailed()
		})
	})
	if err != nil {
		r.flowFailed()
	}
}

func (r *Registration) flowFailed() {
	r.Stats.FlowFailed.Add(1)
	r.log("registration: flow failed")
	r.outbound.Store(false)
	if r.pending { // a REGISTER is on its way already; its answer decides (review F4)
		return
	}
	r.stopTimers()
	r.state.Store(int32(RegRegistering))
	if r.fails > 0 { // the registrar was failing too: wait as after any failure
		r.timer = r.sched.AfterFunc(Backoff(r.cfg.MinWait, r.cfg.MaxWait, r.fails, r.cfg.Rand()), r.send)
		return
	}
	r.send()
}

// OnTimeout implements transaction.TU.
func (r *Registration) OnTimeout(tx transaction.Tx) { r.txLost(tx) }

// OnTransportError implements transaction.TU.
func (r *Registration) OnTransportError(tx transaction.Tx, _ error) { r.txLost(tx) }

func (r *Registration) txLost(tx transaction.Tx) {
	if !r.ours(tx) {
		return
	}
	r.pending = false
	if r.State() == RegStopped {
		if r.unreg {
			r.finishStop()
			return
		}
		r.stopped()
		return
	}
	r.failed(0, 0)
}

// OnTerminated, OnRequest and OnStray implement transaction.TU.
func (r *Registration) OnTerminated(transaction.Tx)                     {}
func (r *Registration) OnRequest(transaction.ServerTx, *syntax.Message) {}
func (r *Registration) OnStray(transport.Inbound)                       {}

// optionTag reports whether resp names tag in Require or Supported.
func optionTag(resp *syntax.Message, tag string) bool {
	for _, h := range []string{"Require", "Supported"} {
		for _, v := range resp.Headers.Values(h) {
			for _, t := range strings.Split(v, ",") {
				if strings.EqualFold(strings.TrimSpace(t), tag) {
					return true
				}
			}
		}
	}
	return false
}

// LoadInstanceID reads our +sip.instance from path, or makes one (a random
// UUID URN) and keeps it there so a restart presents the same instance
// (OUT-001).
func LoadInstanceID(path string) (string, error) {
	if b, err := os.ReadFile(path); err == nil { //nolint:gosec // G304: the operator names the file
		id := strings.TrimSpace(string(b))
		if strings.HasPrefix(id, "urn:uuid:") && len(id) == 45 {
			return id, nil
		}
		return "", fmt.Errorf("ua: %s does not hold a urn:uuid instance", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		return "", err
	}
	u[6] = u[6]&0x0f | 0x40 // version 4
	u[8] = u[8]&0x3f | 0x80 // RFC 4122 variant
	h := hex.EncodeToString(u[:])
	id := "urn:uuid:" + h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	if err := os.WriteFile(path, []byte(id+"\n"), 0o600); err != nil {
		return "", err
	}
	return id, nil
}
