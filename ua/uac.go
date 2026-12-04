package ua

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"sipstack/auth"
	"sipstack/internal/shard"
	"sipstack/obs"
	"sipstack/resolve"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// Client is what the UAC needs from the stack: start client transactions,
// cancel one, and send an ACK for a 2xx. *transaction.Stack satisfies it.
type Client interface {
	Requester
	SendRef(req *syntax.Message, dst netip.AddrPort, tu transaction.TU) (transaction.Ref, error)
	Cancel(ref transaction.Ref, tu transaction.TU, errFn func(error)) error
	SendACK(req *syntax.Message, dst netip.AddrPort) error
}

// CallHandler receives the events of an outgoing call. Every method runs on
// the shard goroutine and must not block.
type CallHandler interface {
	// OnRinging: a 180 or 183 arrived (UAC-002). early is true for 183, which
	// may carry early media.
	OnRinging(c *OutCall, code int, early bool)
	// OnAnswered: the call is answered and the ACK is sent (UAC-003).
	OnAnswered(c *OutCall, d *Dialog, resp *syntax.Message)
	// OnFailed: the call did not get answered. code is the final status
	// (3xx-6xx), or 0 for a timeout or transport error (UAC-004, UAC-012).
	OnFailed(c *OutCall, code int, reason string)
	// OnEnded: an answered call ended, by our BYE, theirs, or an error (UAC-008).
	OnEnded(c *OutCall, reason string)
}

// UACConfig configures the UAC of one shard.
type UACConfig struct {
	Contact string // our Contact URI, put into INVITEs
	// MaxCalls bounds the calls in progress and confirmed dialogs of this shard (default 50000).
	MaxCalls int
	// KeepForks, when true, keeps the answers of other forks too instead of
	// sending BYE to them (DLG-017 default is to BYE them).
	KeepForks bool
	Shard     int
	Log       *slog.Logger
	// Credentials answers 401/407 challenges (UAC-009, AUT-008). Nil: no retry.
	Credentials auth.CredentialProvider
	// AuthMaxRetries bounds the authenticated resends of one request (AUT-009;
	// default 2, proposal for open question 5).
	AuthMaxRetries int
	// Session holds the timer limits for refreshes the peer sends (MinSE).
	Session SessionConfig
	// ReinviteMaxRetries bounds the resends after 491 (default 3).
	ReinviteMaxRetries int
	// RingTimeout is how long an INVITE may stay without a final answer before
	// we CANCEL it (default 180 s; negative turns it off). Transaction timers do
	// not end a call that got a 1xx (review R2).
	RingTimeout time.Duration
	// CancelTimeout is how long we wait for the 487 after a CANCEL before the
	// call is reported failed (default 32 s = 64*T1; negative turns it off).
	CancelTimeout time.Duration
	// Rand returns a number in [0,1) for the glare delay; nil uses math/rand/v2.
	Rand func() float64
	// TrustedPeers is the trust domain for P-Asserted-Identity: INVITEs to
	// other next hops go without it (RFC 3325 §5, PAI-006). Empty trusts none.
	TrustedPeers []netip.Prefix
	// Locator resolves the Request-URI when InviteOpts.NextHop is unset
	// (RFC 3263, RSV-018). Transport is the one the stack sends on (default udp);
	// targets of other transports are skipped.
	Locator   Locator
	Transport string
	// TLS says the stack can send on TLS: sips targets go there, and sip
	// targets whose DNS answer puts TLS first when PreferTLS is set (TLS-017,
	// TLS-020). ContactTLS is our Contact for calls on TLS (our TLS address).
	TLS        bool
	PreferTLS  bool
	ContactTLS string
}

// InviteOpts describes an outgoing INVITE.
type InviteOpts struct {
	Target      string         // Request-URI, e.g. sip:bob@example.com
	From, To    string         // URIs for the From and To headers
	Contact     string         // overrides UACConfig.Contact
	NextHop     netip.AddrPort // where the INVITE and all in-dialog requests go; unset: resolve Target with UACConfig.Locator
	ContentType string
	Body        []byte
	// Reliable adds Supported: 100rel, so the peer may send reliable provisional
	// responses; the UAC then answers them with PRACK (PRK-009).
	Reliable bool
	// SessionExpires asks for a session timer of this length (RFC 4028); MinSE
	// is sent with it. 0: none requested, the peer may still ask for one.
	SessionExpires, MinSE time.Duration
	// Refresher asks the peer to let "uac" or "uas" refresh (RFC 4028 §7.1);
	// empty: the peer chooses.
	Refresher string
	Headers   [][2]string // extra headers
	// Identity sets P-Asserted-Identity and Privacy (PAI-005). A PAI, from
	// here or from Headers, reaches only next hops in UACConfig.TrustedPeers.
	Identity Identity
	// CallID overrides the generated Call-ID, e.g. a B2BUA leg that must land
	// on the shard of its A leg (b2b.CallIDFor, B2B-002).
	CallID string
	// AuthUser is the Digest user name; default is the user part of From.
	AuthUser string
	// MaxForwards is the INVITE's Max-Forwards (0: 70). A B2BUA passes its
	// incoming leg's value less one so a routing loop ends (RFC 7332 §3).
	MaxForwards int
	// Edit, when set, changes the built INVITE (and every resend after a
	// challenge) before it goes: a policy hook, e.g. the SBC's outbound
	// number rules and header strip list. It must keep the message valid.
	Edit func(*syntax.Message)
	// NoRedirect fails the call on a 3xx instead of following its Contact
	// (UAC-018).
	NoRedirect bool
}

// ErrNoCapacity is returned when the UAC holds MaxCalls already.
var ErrNoCapacity = errors.New("ua: call limit reached")

// CallState is the state of an OutCall.
type CallState int

const (
	CallCalling CallState = iota + 1
	CallRinging
	CallAnswered
	CallFailed
	CallEnded
)

func (s CallState) String() string {
	return [...]string{"?", "Calling", "Ringing", "Answered", "Failed", "Ended"}[s]
}

// OutCall is one outgoing call. Its fields are owned by the shard goroutine;
// use the methods from any goroutine.
type OutCall struct {
	CallID string
	Req    *syntax.Message
	d      *Dialer
	uac    *UAC
	h      CallHandler
	opts   InviteOpts
	state  CallState
	ref    transaction.Ref
	early  map[string]*Dialog // remote tag -> early or confirmed dialog of this INVITE
	dlg    *Dialog            // the dialog that answered
	cancel bool               // CANCEL requested
	done   bool               // OnFailed or OnEnded already reported

	cseq      uint32                   // CSeq of the INVITE being sent (1, then +1 per authenticated resend)
	fromTag   string                   // kept across resends
	sess      map[string]*auth.Session // challenge header name -> session (UAC-009)
	authTry   int
	sdpSeen   bool             // a provisional response carried SDP (OAN-006)
	sessTry   int              // 422 resends so far (SST-008)
	byeOut    bool             // a BYE was sent
	reason    string           // overrides the reason of OnEnded when set (session timer, update failed)
	ringT     timer            // no final answer in time: CANCEL
	cancelT   timer            // no 487 after CANCEL: give up
	targets   []resolve.Target // resolved next hops (RSV-010), or nil when NextHop was given
	redirects int              // 3xx followed (UAC-019)
	q850      int              // Q.850 cause of the final failure (RSN-001)
	tried     map[string]bool  // URIs tried, against redirect loops
	tgt       int              // the one in use
	hop       transport.Addr   // where the INVITE goes: address, transport, TLS name
}

func (c *OutCall) stopTimers() {
	stopT(&c.ringT)
	stopT(&c.cancelT)
}

// State returns the call state. Call it on the shard goroutine (in a handler).
func (c *OutCall) State() CallState { return c.state }

// Dialog returns the answered dialog, or nil. Call it on the shard goroutine.
func (c *OutCall) Dialog() *Dialog { return c.dlg }

// Cancel cancels a call that is not answered yet (UAC-005, UAC-006). If the
// call is already answered it hangs up instead. Safe from any goroutine.
func (c *OutCall) Cancel() error {
	return c.d.post(c.CallID, func() { c.uac.cancelCall(c) })
}

// Hangup ends the call: CANCEL while it rings, BYE once answered (UAC-008).
func (c *OutCall) Hangup() error { return c.Cancel() }

// UAC is the UAC core of one shard. It is also the transaction.TU of the
// client transactions it starts.
type UAC struct {
	cfg     UACConfig
	sched   shard.Scheduler
	cl      Client
	log     *slog.Logger
	calls   map[string]*OutCall // INVITE branch -> call
	byeTx   map[string]*OutCall // BYE branch -> call
	byeInfo map[string]*byeInfo // BYE branch -> dialog and authenticated resends so far (UAC-017)
	dlgs    map[string]*Dialog  // callID|local|remote -> dialog
	gone    recent              // dialogs ended a short while ago (Replaces)
	Stats   uacStats
	nlive   atomic.Int64
}

type uacStats struct {
	Invites, Answered, Failed, Cancelled, ReACK, ForkBye, Late2xx, BadAnswer atomic.Uint64
	AuthRetry, AuthFailed, Reinvite, ReinviteOK, Glare                       atomic.Uint64
	PrackTx, RelDup, RelOutOfOrder                                           atomic.Uint64
	UpdateOut, SessRefresh, SessBye, RingTimeouts, CancelTimeouts            atomic.Uint64
	Failover, LocateFailed, LocateLost                                       atomic.Uint64
	Redirected                                                               atomic.Uint64 // 3xx followed (UAC-018)
}

// NewUAC builds the UAC of one shard. Call SetClient before the stack starts.
func NewUAC(cfg UACConfig, sched shard.Scheduler) *UAC {
	if cfg.MaxCalls <= 0 {
		cfg.MaxCalls = 50000
	}
	if cfg.Log == nil {
		cfg.Log = obs.Discard()
	}
	if cfg.AuthMaxRetries <= 0 {
		cfg.AuthMaxRetries = 2
	}
	if cfg.ReinviteMaxRetries <= 0 {
		cfg.ReinviteMaxRetries = 3
	}
	return &UAC{cfg: cfg, sched: sched, log: cfg.Log, calls: map[string]*OutCall{}, byeTx: map[string]*OutCall{}, byeInfo: map[string]*byeInfo{}, dlgs: map[string]*Dialog{}}
}

// SetClient gives the UAC its stack. Call it before the stack starts.
func (u *UAC) SetClient(c Client) { u.cl = c }

// Live is the number of calls in progress plus stored dialogs, readable from any goroutine.
func (u *UAC) Live() int64 { return u.nlive.Load() }

func (u *UAC) refresh() { u.nlive.Store(int64(len(u.calls) + len(u.dlgs))) }

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "0"
	}
	return hex.EncodeToString(b)
}

func uriHost(contact string) string {
	u, err := syntax.ParseURI(contact)
	if err != nil || u.Host == "" {
		return "localhost"
	}
	return u.Host
}

// buildInvite makes the INVITE (UAC-001). Via is added by the stack.
func (u *UAC) buildInvite(c *OutCall) (*syntax.Message, error) {
	o := c.opts
	target, err := syntax.ParseURI(o.Target)
	if err != nil {
		return nil, err
	}
	contact := o.Contact
	if contact == "" {
		contact = u.cfg.Contact
		if c.hop.Proto == transport.ProtoTLS && u.cfg.ContactTLS != "" {
			contact = u.cfg.ContactTLS
		}
	}
	if contact == "" {
		return nil, errors.New("ua: INVITE needs a Contact")
	}
	if target.Scheme == "sips" {
		contact = sipsContact(contact) // TLS-018
	}
	if c.cseq == 0 {
		c.cseq = 1
	}
	if c.fromTag == "" {
		c.fromTag = randHex(6)
	}
	r := &syntax.Message{IsRequest: true, Method: "INVITE", RequestURI: target}
	mf := o.MaxForwards
	if mf <= 0 {
		mf = 70
	}
	r.Headers.Add("Max-Forwards", strconv.Itoa(mf))
	if o.Identity.Hide { // RFC 3323 §4.1.1.3, PAI-005
		r.Headers.Add("From", "\"Anonymous\" <"+AnonymousFrom+">;tag="+c.fromTag)
	} else {
		r.Headers.Add("From", "<"+o.From+">;tag="+c.fromTag)
	}
	r.Headers.Add("To", "<"+o.To+">")
	r.Headers.Add("Call-ID", c.CallID)
	r.Headers.Add("CSeq", strconv.FormatUint(uint64(c.cseq), 10)+" INVITE")
	r.Headers.Add("Contact", "<"+contact+">")
	for _, h := range o.Headers {
		r.Headers.Add(h[0], h[1])
	}
	if o.Identity.PAI != "" {
		r.Headers.Add("P-Asserted-Identity", "<"+o.Identity.PAI+">")
	}
	if o.Identity.Hide {
		r.Headers.Add("Privacy", "id")
	}
	if o.Edit != nil {
		o.Edit(r) // the B2BUA's outbound policy: number rules, header strip (SBC-007, SBC-013)
	}
	StripPAI(r, o.NextHop, u.cfg.TrustedPeers)
	o.sessionHeaders(r)
	if _, has := r.Headers.Get("Allow"); !has { // tells the peer it may UPDATE us, which it needs to choose a refresher (RFC 4028)
		r.Headers.Add("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, PRACK, UPDATE")
	}
	if o.Reliable {
		r.Headers.Add("Supported", "100rel")
	}
	for hdr, s := range c.sess { // answers to earlier challenges (UAC-009)
		v, err := s.Authorization("INVITE", r.RequestURI.String())
		if err != nil {
			return nil, err
		}
		r.Headers.Add(responseHeader(hdr), v)
	}
	if len(o.Body) > 0 {
		r.Headers.Add("Content-Type", o.ContentType)
		r.Body = o.Body
	}
	return r, nil
}

// start runs on the shard goroutine.
func (u *UAC) start(c *OutCall) {
	if u.cl == nil {
		u.fail(c, 0, "no client")
		return
	}
	if len(u.calls)+len(u.dlgs) >= u.cfg.MaxCalls {
		u.fail(c, 0, ErrNoCapacity.Error())
		return
	}
	req, err := u.buildInvite(c)
	if err != nil {
		u.fail(c, 0, err.Error())
		return
	}
	c.Req = req
	ref, err := sendRef(u.cl, req, c.hop, u)
	if err != nil {
		u.fail(c, 0, err.Error())
		return
	}
	c.ref = ref
	c.state = CallCalling
	if d := u.ringTimeout(); d > 0 && u.sched != nil {
		c.ringT = u.sched.AfterFunc(d, func() {
			c.ringT = nil
			if c.state == CallCalling || c.state == CallRinging {
				u.Stats.RingTimeouts.Add(1)
				u.cancelCall(c)
			}
		})
	}
	u.calls[ref.Branch] = c
	u.Stats.Invites.Add(1)
	u.refresh()
}

func (u *UAC) ringTimeout() time.Duration {
	switch d := u.cfg.RingTimeout; {
	case d < 0:
		return 0
	case d == 0:
		return 180 * time.Second
	default:
		return d
	}
}

func (u *UAC) cancelTimeout() time.Duration {
	switch d := u.cfg.CancelTimeout; {
	case d < 0:
		return 0
	case d == 0:
		return 32 * time.Second
	default:
		return d
	}
}

func (u *UAC) fail(c *OutCall, code int, reason string) {
	if c.done {
		return
	}
	c.stopTimers()
	c.done, c.state = true, CallFailed
	u.Stats.Failed.Add(1)
	u.endEarly(c)
	if c.h != nil {
		c.h.OnFailed(c, code, reason)
	}
}

// endEarly removes the dialogs of c that never got confirmed (DLG-013).
func (u *UAC) endEarly(c *OutCall) {
	for tag, d := range c.early {
		if d.State == Early {
			d.State = Terminated
			delete(u.dlgs, dlgKey(d.ID))
			u.gone.add(dlgKey(d.ID))
		}
		delete(c.early, tag)
	}
	u.refresh()
}

// reversedRecordRoutes is the UAC route set of a response (DLG-005).
func reversedRecordRoutes(resp *syntax.Message) []string {
	rr := recordRoutes(resp)
	for i, j := 0, len(rr)-1; i < j; i, j = i+1, j-1 {
		rr[i], rr[j] = rr[j], rr[i]
	}
	return rr
}

func dlgKey(id ID) string { return id.CallID + "\x00" + id.LocalTag + "\x00" + id.RemoteTag }

// reqKey is the store key for a request from the remote side: its From tag is
// the remote tag, its To tag ours. It matches dlgKey.
func reqKey(callID, from, to string) string { return callID + "\x00" + to + "\x00" + from }

// Lookup finds the UAC dialog an in-dialog request from the remote side belongs to.
func (u *UAC) Lookup(req *syntax.Message) *Dialog {
	callID, from, to, ok := ids(req)
	if !ok {
		return nil
	}
	return u.dlgs[reqKey(callID, from, to)]
}

func branchOf(m *syntax.Message) string {
	vias, err := m.Via()
	if err != nil || len(vias) == 0 {
		return ""
	}
	return vias[0].Branch()
}

// newDialog builds the UAC side of a dialog from the INVITE and a response
// with a To tag (DLG-001, DLG-002, DLG-005, DLG-007).
func (u *UAC) newDialog(c *OutCall, resp *syntax.Message, state DialogState) (*Dialog, error) {
	to, err := resp.To()
	if err != nil || to.Tag() == "" {
		return nil, errors.New("ua: response has no To tag")
	}
	from, err := c.Req.From()
	if err != nil {
		return nil, err
	}
	cs, err := c.Req.CSeq()
	if err != nil {
		return nil, err
	}
	cts, err := resp.Contact()
	if err != nil || len(cts) == 0 {
		return nil, errors.New("ua: response has no Contact")
	}
	rr := reversedRecordRoutes(resp)
	d := &Dialog{
		ID:           ID{CallID: c.CallID, LocalTag: from.Tag(), RemoteTag: to.Tag()},
		State:        state,
		RemoteTarget: cts[0].URI.Clone(),
		RouteSet:     rr,
		Peer:         c.hop,
		inviteCSeq:   cs.Num,
		localCSeq:    cs.Num,
		uac:          true,
		uacSide:      uacSide{call: c},
	}
	d.LocalURI, _ = c.Req.Headers.Get("From")
	d.RemoteURI, _ = resp.Headers.Get("To")
	return d, nil
}

// Collect reports UAC counters (obs.Collector).
func (u *UAC) Collect(emit func(name, kind, help string, value float64, labels ...string)) {
	sh := strconv.Itoa(u.cfg.Shard)
	emit("sip_uac_invites_total", "counter", "Outgoing INVITEs started.", float64(u.Stats.Invites.Load()), "shard", sh)
	emit("sip_uac_answered_total", "counter", "Outgoing calls answered.", float64(u.Stats.Answered.Load()), "shard", sh)
	emit("sip_uac_failed_total", "counter", "Outgoing calls that failed.", float64(u.Stats.Failed.Load()), "shard", sh)
	emit("sip_uac_reack_total", "counter", "ACKs resent for a repeated 2xx.", float64(u.Stats.ReACK.Load()), "shard", sh)
	emit("sip_uac_fork_bye_total", "counter", "BYEs sent to other forks that answered.", float64(u.Stats.ForkBye.Load()), "shard", sh)
	emit("sip_uac_bad_answer_total", "counter", "Calls ended because the 2xx had no usable SDP answer.", float64(u.Stats.BadAnswer.Load()), "shard", sh)
	emit("sip_uac_late_2xx_total", "counter", "2xx that won the race against our CANCEL.", float64(u.Stats.Late2xx.Load()), "shard", sh)
	emit("sip_uac_auth_retry_total", "counter", "INVITEs resent with credentials after 401/407.", float64(u.Stats.AuthRetry.Load()), "shard", sh)
	emit("sip_uac_auth_failed_total", "counter", "Calls that failed because authentication did not succeed.", float64(u.Stats.AuthFailed.Load()), "shard", sh)
	emit("sip_uac_reinvite_total", "counter", "re-INVITEs sent (including resends after 491).", float64(u.Stats.Reinvite.Load()), "shard", sh)
	emit("sip_uac_reinvite_glare_total", "counter", "re-INVITEs that got 491.", float64(u.Stats.Glare.Load()), "shard", sh)
	emitEvents(emit, "sip_uac_events_total", "UAC events by kind (all counters).", &u.Stats, u.cfg.Shard)
	emit("sip_uac_live", "gauge", "UAC calls in progress plus stored dialogs.", float64(u.nlive.Load()), "shard", sh)
}

var _ = strings.TrimSpace

// Dialer is the front of all UAC shards: it picks the shard of a Call-ID and
// runs the call there. Build it after the stack.
type Dialer struct {
	poster interface {
		Post(callID string, fn func()) error
	}
	n    int
	uacs []*UAC
	idx  func(callID string, n int) int
}

// NewDialer builds a Dialer over the per-shard UACs (in shard order). st is
// the stack (it implements Client and Post). The UACs get their client here.
func NewDialer(st interface {
	Client
	Post(callID string, fn func()) error
}, uacs []*UAC) *Dialer {
	for _, u := range uacs {
		u.SetClient(st)
	}
	return &Dialer{poster: st, n: len(uacs), uacs: uacs, idx: shard.Index}
}

func (d *Dialer) post(callID string, fn func()) error { return d.poster.Post(callID, fn) }

// Invite starts an outgoing call and returns at once; the events arrive at h
// on the shard goroutine (UAC-001..004, UAC-012).
func (d *Dialer) Invite(o InviteOpts, h CallHandler) (*OutCall, error) {
	host := o.Contact
	if host == "" && len(d.uacs) > 0 {
		host = d.uacs[0].cfg.Contact
	}
	callID := o.CallID
	if callID == "" {
		callID = randHex(10) + "@" + uriHost(host)
	}
	u := d.uacs[d.idx(callID, d.n)]
	c := &OutCall{CallID: callID, d: d, uac: u, h: h, opts: o, state: CallCalling}
	if !o.NextHop.IsValid() {
		if err := d.locate(u, c); err != nil {
			return nil, err
		}
		return c, nil
	}
	target, err := syntax.ParseURI(o.Target)
	if err != nil {
		return nil, err
	}
	c.hop = transport.Addr{Remote: o.NextHop, Proto: ProtoOfURI(target), Name: domainOf(target)}
	if c.hop.Proto == transport.ProtoTLS && !u.cfg.TLS {
		return nil, ErrNoTLS // a sips target never goes on a plain transport (TLS-017)
	}
	if err := d.poster.Post(callID, func() { u.start(c) }); err != nil {
		return nil, err
	}
	return c, nil
}

// ErrNoTLS is returned for a sips (or transport=tls) target when the stack
// has no TLS transport.
var ErrNoTLS = errors.New("ua: the target needs TLS and the stack has none")
