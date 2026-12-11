package ua

import (
	"errors"
	"net/netip"
	"sipstack/auth"
	"sipstack/sdp"
	"strconv"
	"strings"
	"sync/atomic"

	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// Handler is the application above the UAS: it decides what to do with a call.
// Every method runs on the shard goroutine and must not block.
type Handler interface {
	// OnInvite delivers a new INVITE. The app answers through c: Ringing,
	// Accept or Reject (UAS-001, UAS-002, UAS-003, UAS-005).
	OnInvite(c *Call)
	// OnCancelled says the caller cancelled c before a final answer; the 487
	// is already sent (UAS-006).
	OnCancelled(c *Call)
	// OnTerminated says the dialog ended: BYE from the caller, or no ACK for
	// the 2xx (UAS-008, DLG-015).
	OnTerminated(d *Dialog, reason string)
}

// ServerConfig configures a Server.
type ServerConfig struct {
	// Contact is the URI put into our 2xx and used as our remote target.
	Contact string
	// ContactTLS is our Contact for INVITEs that came on TLS (our TLS
	// address). A sips Request-URI gets a sips Contact (TLS-018).
	ContactTLS string
	// Allow is the method list in Allow headers; default INVITE, ACK, CANCEL, BYE, OPTIONS.
	Allow []string
	// Supported lists the option tags we support. A Require tag outside it is
	// answered 420 (UAS-011). 100rel, and timer when Session.Expires is set, are added
	// automatically.
	Supported []string
	// TrustedPeers is the IP-trunk access list: when not empty, an initial INVITE
	// from an address outside it is answered 403 before anything else is done.
	// Registration-based peers (REG, later) are checked by Auth instead; both can
	// be set, and a call must pass each that is on (decision 1, 2026-11-19).
	TrustedPeers []netip.Prefix
	// Auth, when set, challenges every initial INVITE with Digest (AUT-010).
	Auth *auth.Verifier
	// Session turns on session timers (RFC 4028) for calls we answer (Expires > 0)
	// and sets the smallest interval we accept from refreshes (MinSE).
	Session SessionConfig
	// MaxRecordRoute bounds the Record-Route entries of an initial INVITE; one
	// with more is refused with 513 (LIM-005, proposal in docs/decisions.md).
	// Default 20; negative turns the check off.
	MaxRecordRoute int
	// Known lists methods we recognise but do not handle: they get 405 with
	// Allow. Everything else unknown gets 501 (UAS-012, proposal in docs/uas-core.md).
	Known []string
	// OnReinviteACK runs for the ACK that confirms a re-INVITE we answered with
	// 200. When our 200 carried the offer (a re-INVITE without SDP), the ACK
	// holds the answer: pass it to Negotiator.ReceiveAnswer or TakeAnswer
	// (RFC 3261 §14.2, RFC 3264; review F2).
	OnReinviteACK func(d *Dialog, ack *syntax.Message)
	// OnPRACK runs after a matching PRACK was answered 200, with the PRACK
	// itself (its body may carry an answer, PRK-012).
	OnPRACK func(c *Call, prack *syntax.Message)
}

// Counters of requests the Server refused itself.
type serverStats struct {
	NoDialog, LowCSeq, Merged, BadRequire, NotAllowed, NotImplemented, Cancelled, Glare                                     atomic.Uint64
	ReinviteIn, ReinviteRetx, ReinviteAcked, ReinviteAckTimeout, ReinviteBusy                                               atomic.Uint64
	AuthRejected, RouteLimit, NotTrusted                                                                                    atomic.Uint64
	UpdateIn, UpdateBusy, EarlyUpdateIn, Sess422, SessRefresh, SessBye, UpdateOut, ReinviteOut, ReinviteOK, ReACK, GlareOut atomic.Uint64
	RelSent, RelRetx, PrackOK, PrackNoMatch, RelTimeout                                                                     atomic.Uint64
}

// Server is the UAS request processor of one shard: the transaction.TU (and
// CancelHandler) that routes requests to the Handler and answers the ones the
// RFC says the UA core answers by itself.
type Server struct {
	cfg       ServerConfig
	UAS       *UAS
	UAC       *UAC // optional: dialogs of outgoing calls
	app       Handler
	calls     map[transaction.ServerTx]*Call
	seen      map[string]*Call                 // call-id|from tag|cseq of INVITEs in progress, for merged requests
	open      map[transaction.ServerTx]*Dialog // re-INVITE and UPDATE transactions the app has not answered
	openEarly map[transaction.ServerTx]*Call   // early UPDATE transactions the app has not answered
	early     map[string]*Call                 // call-id|from tag|our tag of calls with a reliable provisional response (PRK)
	xs        *Shards                          // cross-shard dialogs (XSH, Replaces), set by Shards.Set
	allow     string
	Stats     serverStats
}

// NewServer builds the server around a UAS and an application.
func NewServer(cfg ServerConfig, uas *UAS, app Handler) *Server {
	if cfg.MaxRecordRoute == 0 {
		cfg.MaxRecordRoute = 20
	}
	if len(cfg.Allow) == 0 {
		cfg.Allow = []string{"INVITE", "ACK", "CANCEL", "BYE", "OPTIONS", "PRACK"}
		_, upd := app.(UpdateHandler)
		_, early := app.(EarlyUpdateHandler)
		if upd || early || cfg.Session.Expires > 0 { // UPD-007; session refreshes are answered by the stack
			cfg.Allow = append(cfg.Allow, "UPDATE")
		}
		if _, ref := app.(ReferHandler); ref {
			cfg.Allow = append(cfg.Allow, "REFER")
		}
		if _, info := app.(InfoHandler); info { // RFC 6086 (CMP-004)
			cfg.Allow = append(cfg.Allow, "INFO")
		}
	}
	// Option tags follow from what is built in, so Supported cannot contradict
	// the behaviour (RFC review F4): PRACK is always handled, timers when on.
	addTag := func(tag string) {
		for _, t := range cfg.Supported {
			if strings.EqualFold(t, tag) {
				return
			}
		}
		cfg.Supported = append(append([]string(nil), cfg.Supported...), tag)
	}
	addTag("100rel")
	if _, ok := app.(ReplacesHandler); ok { // RFR-021
		addTag("replaces")
	}
	if cfg.Session.Expires > 0 {
		addTag("timer")
	}
	s := &Server{cfg: cfg, UAS: uas, app: app, calls: map[transaction.ServerTx]*Call{}, seen: map[string]*Call{}, open: map[transaction.ServerTx]*Dialog{}, openEarly: map[transaction.ServerTx]*Call{}, early: map[string]*Call{},
		allow: strings.Join(cfg.Allow, ", ")}
	prevA := uas.cfg.OnAckTimeout
	uas.cfg.OnAckTimeout = func(d *Dialog) { // no ACK for the 2xx: the UAS sends BYE, the app learns it (DLG-015)
		if prevA != nil {
			prevA(d)
		}
		s.report(d, "ack timeout")
	}
	return s
}

// SetUAC lets the server answer in-dialog requests and stray 2xx of outgoing calls too.
func (s *Server) SetUAC(u *UAC) { s.UAC = u }

// lookup finds the dialog of an in-dialog request, in either store.
func (s *Server) lookup(req *syntax.Message) *Dialog {
	if d := s.UAS.Lookup(req); d != nil {
		return d
	}
	if s.UAC != nil {
		return s.UAC.Lookup(req)
	}
	return nil
}

// Call is one incoming INVITE in progress.
type Call struct {
	Req    *syntax.Message // the INVITE as the application sees it (Rewrite may change it)
	orig   *syntax.Message // the INVITE as it came, once Rewrite ran: our answers and the dialog use it
	Dialog *Dialog         // set by Accept
	// CancelQ850 is the Q.850 cause in the caller's CANCEL (RFC 3326,
	// RSN-001), 0 without one; set before OnCancelled
	CancelQ850 int
	srv        *Server
	tx         transaction.ServerTx
	tag        string
	final      bool
	key        string
	rel        *relState    // reliable provisional responses (PRK)
	early      *sdp.Session // answer sent in a 183 (OAN-006)
	// UPDATE in the early dialog (RFC 3311 §5.1)
	inUp     *Update
	upCSeq   uint32
	upTarget *syntax.URI // Contact of an accepted early UPDATE: the target once answered
	upCT     string
	upBody   []byte     // last body we sent in a 200 to an early UPDATE
	repl     *replState // the dialog this call replaces (RFC 3891)
	lookup   bool       // the Replaces target is being looked up: the app has not seen the call
}

// Source is the transport address the INVITE came from (zero if unknown).
func (c *Call) Source() netip.Addr {
	if p, ok := c.tx.(interface{ Peer() transport.Addr }); ok {
		return p.Peer().Remote.Addr().Unmap()
	}
	return netip.Addr{}
}

// PeerDomain is the domain the caller's TLS client certificate was verified
// for (TLS-016), or "" (not TLS, or no client certificate).
func (c *Call) PeerDomain() string {
	if p, ok := c.tx.(interface{ Peer() transport.Addr }); ok && p.Peer().Proto == transport.ProtoTLS {
		return p.Peer().Name
	}
	return ""
}

// Final reports whether a final response has gone out.
func (c *Call) Final() bool { return c.final }

// Rewrite lets the application change the INVITE it works from (number
// translation, header rules) while our answers and the caller's dialog keep
// the From, To and Request-URI the caller sent (RFC 3261 §8.2.6.2, §12.1.1;
// function review F2).
func (c *Call) Rewrite(fn func(m *syntax.Message)) {
	if c.orig == nil {
		c.orig = c.Req
		c.Req = c.Req.Clone()
	}
	fn(c.Req)
}

// sent is the INVITE as the caller sent it.
func (c *Call) sent() *syntax.Message {
	if c.orig != nil {
		return c.orig
	}
	return c.Req
}

func (c *Call) response(code int) *syntax.Message {
	req := c.sent()
	r := syntax.NewResponse(req, code, "")
	if code != 100 {
		if c.tag == "" {
			c.tag = transport.RandomTag()
		}
		r.EnsureToTag(c.tag)
		if code < 300 { // RFC 3261 §12.1.1: the UAS copies Record-Route into 1xx and 2xx
			for _, rr := range req.Headers.Values("Record-Route") {
				r.Headers.Add("Record-Route", rr)
			}
		}
	}
	return r
}

// contact is our Contact for this call: the TLS one when the INVITE came on
// TLS, in sips form for a sips Request-URI (RFC 5630 §3.1.3, TLS-018).
func (c *Call) contact() string {
	ct := c.srv.cfg.Contact
	if p, ok := c.tx.(interface{ Peer() transport.Addr }); ok && p.Peer().Proto == transport.ProtoTLS && c.srv.cfg.ContactTLS != "" {
		ct = c.srv.cfg.ContactTLS
	}
	if c.sent().RequestURI.Scheme == "sips" {
		ct = sipsContact(ct)
	}
	return ct
}

// Ringing sends 180 with our To tag (UAS-002).
func (c *Call) Ringing() error {
	if c.final {
		return errors.New("ua: call already answered")
	}
	if hasTag(c.Req, "100rel", "Require") { // the caller requires reliable provisionals (RFC 3262 §4, RFC review F5)
		return c.Reliable(180, "", nil)
	}
	return c.tx.Respond(c.response(180))
}

// Accept answers 200 with Contact (and an optional body) and starts the 2xx
// retransmission (UAS-003). Use this, never ServerTx.Respond, for a 2xx.
func (c *Call) Accept(contentType string, body []byte) (*Dialog, error) {
	if c.final {
		return nil, errors.New("ua: call already answered")
	}
	if c.relBlocksFinal() { // PRK-007
		return nil, ErrPRACKPending
	}
	r := c.response(200)
	r.Headers.Add("Contact", "<"+c.contact()+">")
	r.Headers.Add("Allow", c.srv.allow)
	plan := c.srv.sessPlanFor(c.sent())
	if plan != nil {
		plan.apply(r)
	}
	if len(body) > 0 {
		r.Headers.Add("Content-Type", contentType)
		r.Body = body
	}
	d, err := c.srv.UAS.Accept(c.tx, r)
	if err != nil {
		return nil, err
	}
	c.final, c.Dialog = true, d
	c.relDone()
	d.peerUpdate = allowsMethod(c.sent(), "UPDATE")
	d.lastCT, d.lastBody = contentType, body
	if c.upTarget != nil { // an early UPDATE refreshed the target (RFC 3311 §5.2)
		d.RemoteTarget = *c.upTarget
	}
	if plan != nil {
		c.srv.startSess(d, plan)
	}
	c.srv.endReplaced(c) // the old dialog goes (RFR-019)
	return d, nil
}

// Reject answers with a 3xx-6xx final response (UAS-005).
func (c *Call) Reject(code int) error { return c.RejectWith(code) }

// RejectWith is Reject with extra headers, such as WWW-Authenticate for a 401,
// Contact for a 3xx or Retry-After for a 503. hdrs are name, value pairs.
func (c *Call) RejectWith(code int, hdrs ...[2]string) error {
	if code < 300 || code > 699 {
		return errors.New("ua: Reject needs a 3xx-6xx code")
	}
	if c.final {
		return errors.New("ua: call already answered")
	}
	r := c.response(code)
	for _, h := range hdrs {
		r.Headers.Add(h[0], h[1])
	}
	addAccept(r, code)
	if err := c.tx.Respond(r); err != nil {
		return err
	}
	c.final = true
	c.relDone()
	return nil
}

func (s *Server) reply(tx transaction.ServerTx, req *syntax.Message, code int, hdrs ...string) {
	r := syntax.NewResponse(req, code, "")
	if code != 100 {
		if to, err := req.To(); err == nil && to.Tag() == "" {
			r.EnsureToTag(transport.RandomTag())
		}
	}
	for i := 0; i+1 < len(hdrs); i += 2 {
		r.Headers.Add(hdrs[i], hdrs[i+1])
	}
	_ = tx.Respond(r)
}

// OnRequest implements transaction.TU.
func (s *Server) OnRequest(tx transaction.ServerTx, req *syntax.Message) {
	switch req.Method {
	case "INVITE", "BYE", "PRACK", "UPDATE", "OPTIONS", "REFER", "NOTIFY", "INFO":
		// Require applies to every request but ACK and CANCEL, in or out of a
		// dialog (RFC 3261 §8.2.2.3, UAS-011, UAS-020). Methods we do not
		// handle get 405/501 from onOther first (§8.2.1).
		if !s.requireOK(tx, req) {
			return
		}
	}
	switch req.Method {
	case "ACK":
		s.handleACK(req)
	case "INVITE":
		s.onInvite(tx, req)
	case "BYE":
		s.onBye(tx, req)
	case "PRACK":
		s.onPrack(tx, req)
	case "UPDATE":
		s.onUpdate(tx, req)
	case "OPTIONS":
		s.onOptions(tx, req)
	case "REFER":
		s.onRefer(tx, req)
	case "NOTIFY":
		s.onNotify(tx, req)
	case "INFO":
		s.onInfo(tx, req)
	case "CANCEL": // reaches here only if the stack was built without CancelHandler support
		s.OnCancel(tx, nil)
	default:
		s.onOther(tx, req)
	}
}

func (s *Server) requireOK(tx transaction.ServerTx, req *syntax.Message) bool {
	var bad []string
	for _, v := range req.Headers.Values("Require") {
		tag := strings.ToLower(strings.TrimSpace(v))
		if tag == "" {
			continue
		}
		ok := false
		for _, sup := range s.cfg.Supported {
			if strings.EqualFold(sup, tag) {
				ok = true
			}
		}
		if !ok {
			bad = append(bad, tag)
		}
	}
	if len(bad) == 0 {
		return true
	}
	s.Stats.BadRequire.Add(1)
	s.reply(tx, req, 420, "Unsupported", strings.Join(bad, ", "))
	return false
}

func (s *Server) onInvite(tx transaction.ServerTx, req *syntax.Message) {
	callID, from, _, ok := ids(req)
	cs, err := req.CSeq()
	if !ok || err != nil {
		s.reply(tx, req, 400)
		return
	}
	if to, err := req.To(); err == nil && to.Tag() != "" { // re-INVITE: needs a dialog (UAS-009)
		d := s.lookup(req)
		if d == nil {
			s.Stats.NoDialog.Add(1)
			s.reply(tx, req, 481)
			return
		}
		if !d.acceptCSeq(cs.Num) {
			s.Stats.LowCSeq.Add(1)
			s.reply(tx, req, 500)
			return
		}
		if d.reinvInProgress() { // our own re-INVITE is outstanding (UAS-014)
			s.Stats.Glare.Add(1)
			s.reply(tx, req, 491)
			return
		}
		s.onReinviteIn(d, tx, req) // UAS-018
		return
	}
	if len(s.cfg.TrustedPeers) > 0 && !s.trusted(tx) {
		s.Stats.NotTrusted.Add(1)
		s.reply(tx, req, 403)
		return
	}
	if s.cfg.Auth != nil && !s.authorised(tx, req) {
		return
	}
	if !s.sessCheckInvite(tx, req) {
		return
	}
	if s.cfg.MaxRecordRoute > 0 && len(recordRoutes(req)) > s.cfg.MaxRecordRoute { // LIM-005
		s.Stats.RouteLimit.Add(1)
		s.reply(tx, req, 513)
		return
	}
	key := callID + "\x00" + from + "\x00" + strconv.FormatUint(uint64(cs.Num), 10)
	if _, dup := s.seen[key]; dup { // same Call-ID, From tag and CSeq, new branch (UAS-015)
		s.Stats.Merged.Add(1)
		s.reply(tx, req, 482)
		return
	}
	c := &Call{Req: req, srv: s, tx: tx, key: key}
	s.calls[tx] = c
	s.seen[key] = c
	if s.onReplaces(tx, req, c) { // RFR-017..020
		return
	}
	s.app.OnInvite(c)
}

// trusted reports whether the source of tx is on the trunk access list.
func (s *Server) trusted(tx transaction.ServerTx) bool {
	p, ok := tx.(interface{ Peer() transport.Addr })
	if !ok {
		return false
	}
	ip := p.Peer().Remote.Addr().Unmap()
	for _, pre := range s.cfg.TrustedPeers {
		if pre.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) onBye(tx transaction.ServerTx, req *syntax.Message) {
	d := s.lookup(req)
	if d == nil { // UAS-009
		s.Stats.NoDialog.Add(1)
		s.reply(tx, req, 481)
		return
	}
	if cs, err := req.CSeq(); err != nil || !d.acceptCSeq(cs.Num) { // DLG-009
		s.Stats.LowCSeq.Add(1)
		s.reply(tx, req, 500)
		return
	}
	s.reply(tx, req, 200)
	d.PeerQ850 = syntax.Q850Cause(req)
	if d.uac { // BYE inside a dialog of an outgoing call (UAC-008)
		s.UAC.remoteBye(d)
		return
	}
	s.UAS.End(d)
	s.report(d, "bye")
}

func (s *Server) onOptions(tx transaction.ServerTx, req *syntax.Message) {
	// Accept, Accept-Encoding and Accept-Language as in RFC 3261 §11.2 (UAS-021).
	h := []string{"Allow", s.allow, "Accept", "application/sdp", "Accept-Encoding", "identity", "Accept-Language", "en"}
	if len(s.cfg.Supported) > 0 {
		h = append(h, "Supported", strings.Join(s.cfg.Supported, ", "))
	}
	s.reply(tx, req, 200, h...)
}

// onOther answers requests the UAS does not handle. A request inside an
// unknown dialog is 481 whatever the method (UAS-009).
func (s *Server) onOther(tx transaction.ServerTx, req *syntax.Message) {
	if to, err := req.To(); err == nil && to.Tag() != "" && s.lookup(req) == nil {
		s.Stats.NoDialog.Add(1)
		s.reply(tx, req, 481)
		return
	}
	for _, k := range s.cfg.Known {
		if strings.EqualFold(k, string(req.Method)) {
			s.Stats.NotAllowed.Add(1)
			s.reply(tx, req, 405, "Allow", s.allow)
			return
		}
	}
	s.Stats.NotImplemented.Add(1)
	s.reply(tx, req, 501, "Allow", s.allow)
}

// OnCancel implements transaction.CancelHandler (UAS-006, UAS-007).
func (s *Server) OnCancel(cancel transaction.ServerTx, target transaction.ServerTx) {
	creq := cancel.Request()
	if target == nil {
		s.Stats.NoDialog.Add(1)
		s.reply(cancel, creq, 481)
		return
	}
	s.reply(cancel, creq, 200)
	c := s.calls[target]
	if c == nil || c.final {
		return // a final answer already went out: the CANCEL has no effect (UAS-007)
	}
	r := c.response(487)
	if err := target.Respond(r); err == nil {
		c.final = true
		c.CancelQ850 = syntax.Q850Cause(creq)
		s.Stats.Cancelled.Add(1)
		if !c.lookup {
			s.app.OnCancelled(c)
		}
	}
}

// OnStray gets the ACK for a 2xx (UAS-016).
func (s *Server) OnStray(in transport.Inbound) {
	if in.Msg == nil {
		return
	}
	if !in.Msg.IsRequest { // a repeated 2xx for an outgoing INVITE (DLG-016)
		if s.UAC != nil && s.UAC.HandleStray(in.Msg) {
			return
		}
		s.strayReinvite2xx(in.Msg)
		return
	}
	s.handleACK(in.Msg)
}

// strayReinvite2xx ACKs a 2xx to a re-INVITE of ours inside a dialog of an
// incoming call that arrives after its transaction ended (RFC 3261 §13.2.2.4).
func (s *Server) strayReinvite2xx(resp *syntax.Message) {
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return
	}
	cs, err := resp.CSeq()
	if err != nil || cs.Method != "INVITE" {
		return
	}
	callID, local, remote, ok := ids(resp) // our request: From is ours, To is theirs
	if !ok {
		return
	}
	d := s.UAS.byKey[sameDialogKey(callID, remote, local)]
	if d == nil || d.State != Confirmed {
		return
	}
	s.ownerACK(d, cs.Num)
	s.Stats.ReACK.Add(1)
}

// OnTerminated forgets the call when its INVITE transaction ends. The
// dialog, if there is one, lives on in the UAS store.
func (s *Server) OnTerminated(tx transaction.Tx) {
	st, ok := tx.(transaction.ServerTx)
	if !ok {
		return
	}
	if d := s.open[st]; d != nil { // the transaction ended without an answer from the app (it answered 500 itself): free the slot
		if d.inReOpen != nil && d.inReOpen.tx == st {
			d.inReOpen = nil
		}
		if d.inUp != nil && d.inUp.tx == st {
			d.inUp = nil
		}
		delete(s.open, st)
	}
	if c := s.openEarly[st]; c != nil {
		if c.inUp != nil && c.inUp.tx == st {
			c.inUp = nil
		}
		delete(s.openEarly, st)
	}
	if c := s.calls[st]; c != nil {
		c.relDone()
		delete(s.calls, st)
		delete(s.seen, c.key)
	}
}

// OnTimeout, OnTransportError and OnResponse need nothing here: the
// transaction answers 500 itself when the app never answers, and it ends.
func (s *Server) OnTimeout(transaction.Tx)                         {}
func (s *Server) OnTransportError(transaction.Tx, error)           {}
func (s *Server) OnResponse(transaction.ClientTx, *syntax.Message) {}

// Hangup ends a confirmed dialog from our side with a BYE (DLG-013).
func (s *Server) Hangup(d *Dialog) error {
	if d == nil || d.State == Terminated { // already over: no second BYE (review R10)
		return nil
	}
	if s.UAS.req == nil {
		return errors.New("ua: no requester")
	}
	bye, err := d.NewRequest("BYE")
	if err != nil {
		return err
	}
	if err := sendReq(s.UAS.req, bye, d.Hop(), byeTU{}); err != nil {
		return err
	}
	s.UAS.End(d)
	return nil
}

// Live is the number of INVITEs in progress (bounded by the transaction limit).
func (s *Server) Live() int { return len(s.calls) }

// authorised checks the credentials of an initial INVITE; it answers 401/407
// (or 403 in a backoff) itself and returns false when the call must not go on.
func (s *Server) authorised(tx transaction.ServerTx, req *syntax.Message) bool {
	hdr := "Authorization"
	if s.cfg.Auth.Proxy {
		hdr = "Proxy-Authorization"
	}
	h, _ := req.Headers.Get(hdr)
	client := ""
	if p, ok := tx.(interface{ Peer() transport.Addr }); ok {
		client = p.Peer().Remote.Addr().String()
	}
	r := s.cfg.Auth.CheckURI(string(req.Method), h, client, func(u string) bool {
		got, err := syntax.ParseURI(u)
		return err == nil && got.Equal(req.RequestURI)
	})
	if r.OK {
		return true
	}
	s.Stats.AuthRejected.Add(1)
	if r.Header != "" {
		s.reply(tx, req, r.Code, r.Header, r.Value)
	} else {
		s.reply(tx, req, r.Code)
	}
	return false
}

// report tells the app a dialog is over, once: BYE, timers and failed refreshes
// can race to end the same dialog (review R3).
func (s *Server) report(d *Dialog, reason string) {
	if d.reported {
		return
	}
	d.reported = true
	s.app.OnTerminated(d, reason)
}
