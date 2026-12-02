package ua

import (
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// Call transfer with REFER (RFC 3515, 4488, 3892, 6665; S2-06, RFR-001..015).
// Sending: REFER inside a dialog, the implicit subscription's NOTIFYs with a
// message/sipfrag status line, then BYE on success (D-20). Receiving: a
// policy hook; without it REFER is refused with 403.

// ReferOpts describes a transfer of ours.
type ReferOpts struct {
	Target     string // Refer-To URI, e.g. sip:1002@pbx.example
	ReferredBy string // Referred-By URI (RFC 3892); default our Contact
	// NoSub asks for no implicit subscription (Refer-Sub: false, RFC 4488):
	// the 2xx alone is the result.
	NoSub bool
	// Replaces makes it an attended transfer (RFR-016): the Refer-To gets a
	// Replaces header so the transferee's INVITE takes over that dialog of the
	// target (ReplacesFor of our dialog with the target).
	Replaces *Replaces
	// KeepCall keeps our dialog after a successful transfer; by default we
	// send BYE (RFR-009).
	KeepCall bool
	// Timeout bounds the wait for the final NOTIFY after the 2xx (default 60 s, RFR-010).
	Timeout time.Duration
}

// ReferState is the stage of a transfer.
type ReferState int

// Stages reported to the ReferOpts callback.
const (
	ReferAccepted ReferState = iota + 1 // 2xx to the REFER
	ReferProgress                       // a 1xx in a NOTIFY
	ReferDone                           // final: Code says how it ended
)

// ReferEvent is one report about a transfer. In ReferDone, Code is the final
// status of the new call (from the sipfrag), the REFER's own failure code, or
// 0 when nothing final came (timeout, dialog gone, subscription ended).
// Success is Code 200..299; with NoSub and no NOTIFY, Code is the REFER's 2xx.
type ReferEvent struct {
	State ReferState
	Code  int
}

// ErrReferBusy is returned when a transfer of ours is already in progress (RFR-011).
var ErrReferBusy = errors.New("ua: a transfer is already in progress")

// ReferStats counts REFER traffic.
var ReferStats struct {
	Out, Accepted, Succeeded, Failed, TimedOut, NotifyIn, NotifyBad, In, InRefused atomic.Uint64
}

// referState is our REFER and its implicit subscription.
type referState struct {
	own   dialogOwner
	d     *Dialog
	o     ReferOpts
	fn    func(ReferEvent)
	cseq  uint32
	sub   bool // the subscription is on (2xx without Refer-Sub: false)
	done  bool
	timer timer
}

func (r *referState) report(ev ReferEvent) {
	if r.done {
		return
	}
	if ev.State == ReferDone {
		r.done = true
		if r.timer != nil {
			r.timer.Stop()
			r.timer = nil
		}
		if r.d.refer == r {
			r.d.refer = nil
		}
		switch {
		case ev.Code >= 200 && ev.Code < 300:
			ReferStats.Succeeded.Add(1)
		case ev.Code == 0:
			ReferStats.TimedOut.Add(1)
		default:
			ReferStats.Failed.Add(1)
		}
	}
	if r.fn != nil {
		r.fn(ev)
	}
	if ev.State == ReferDone && ev.Code >= 200 && ev.Code < 300 && !r.o.KeepCall && r.d.State != Terminated {
		r.own.ownerHangup(r.d, "transferred") // RFR-009
	}
}

// startRefer sends a REFER inside d (RFR-001..004). fn gets the stages on the shard.
func startRefer(own dialogOwner, d *Dialog, o ReferOpts, fn func(ReferEvent)) error {
	if d == nil || d.State != Confirmed || !own.ownerReady(d) {
		return ErrDialogEnded
	}
	if d.refer != nil {
		return ErrReferBusy
	}
	ts := o.Target
	if o.Replaces != nil {
		ts = WithReplaces(ts, *o.Replaces)
	}
	target, err := syntax.ParseURI(ts)
	if err != nil {
		return err
	}
	req, err := d.NewRequest("REFER")
	if err != nil {
		return err
	}
	contact := own.ownerContact(d)
	if contact != "" {
		req.Headers.Add("Contact", "<"+contact+">")
	}
	req.Headers.Add("Refer-To", "<"+target.String()+">")
	by := o.ReferredBy
	if by == "" {
		by = contact
	}
	if by != "" {
		req.Headers.Add("Referred-By", "<"+by+">")
	}
	req.Headers.Add("Supported", "norefersub")
	if o.NoSub {
		req.Headers.Add("Refer-Sub", "false")
	}
	req.Headers.Add("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, PRACK, UPDATE, REFER, NOTIFY")
	if o.Timeout <= 0 {
		o.Timeout = 60 * time.Second
	}
	r := &referState{own: own, d: d, o: o, fn: fn, cseq: d.localCSeq}
	d.refer = r
	if err := own.ownerSend(d, req, r); err != nil {
		d.refer = nil
		return err
	}
	ReferStats.Out.Add(1)
	return nil
}

// abortRefer ends a transfer of ours when the dialog ends.
func abortRefer(d *Dialog) {
	if d.refer != nil {
		d.refer.report(ReferEvent{State: ReferDone})
	}
}

// OnResponse implements transaction.TU for the REFER.
func (r *referState) OnResponse(_ transaction.ClientTx, resp *syntax.Message) {
	code := resp.StatusCode
	switch {
	case code < 200 || r.done:
	case code < 300:
		ReferStats.Accepted.Add(1)
		noSub := strings.EqualFold(strings.TrimSpace(hdr1(resp, "Refer-Sub")), "false")
		if noSub && r.o.NoSub { // RFC 4488: no NOTIFY will come; the 2xx is the result (RFR-005)
			r.report(ReferEvent{State: ReferAccepted, Code: code})
			r.report(ReferEvent{State: ReferDone, Code: code})
			return
		}
		r.sub = true
		r.report(ReferEvent{State: ReferAccepted, Code: code})
		if s := r.own.ownerSched(); s != nil {
			r.timer = s.AfterFunc(r.o.Timeout, func() { r.timer = nil; r.report(ReferEvent{State: ReferDone}) })
		}
	default:
		r.report(ReferEvent{State: ReferDone, Code: code}) // refused: the call stays (RFR-004)
	}
}

// OnTimeout implements transaction.TU.
func (r *referState) OnTimeout(transaction.Tx) { r.report(ReferEvent{State: ReferDone, Code: 408}) }

// OnTransportError implements transaction.TU.
func (r *referState) OnTransportError(transaction.Tx, error) {
	r.report(ReferEvent{State: ReferDone, Code: 503})
}

// OnRequest, OnTerminated and OnStray implement transaction.TU.
func (r *referState) OnRequest(transaction.ServerTx, *syntax.Message) {}
func (r *referState) OnTerminated(transaction.Tx)                     {}
func (r *referState) OnStray(transport.Inbound)                       {}

func hdr1(m *syntax.Message, name string) string { v, _ := m.Headers.Get(name); return v }

// eventID splits "refer;id=12" into the package and the id ("" if none).
func eventID(v string) (pkg, id string) {
	parts := strings.Split(v, ";")
	pkg = strings.ToLower(strings.TrimSpace(parts[0]))
	for _, p := range parts[1:] {
		if k, val, ok := strings.Cut(strings.TrimSpace(p), "="); ok && strings.EqualFold(k, "id") {
			id = strings.TrimSpace(val)
		}
	}
	return pkg, id
}

// SipfragStatus reads the status line of a message/sipfrag body (RFC 3420,
// RFR-007): "SIP/2.0 200 OK" gives 200. ok is false when it is not one.
func SipfragStatus(body []byte) (int, bool) {
	line, _, _ := strings.Cut(string(body), "\n")
	f := strings.Fields(strings.TrimRight(line, "\r"))
	if len(f) < 2 || !strings.EqualFold(f[0], "SIP/2.0") {
		return 0, false
	}
	code, err := strconv.Atoi(f[1])
	if err != nil || code < 100 || code > 699 {
		return 0, false
	}
	return code, true
}

// onNotify takes a NOTIFY of the refer subscription of a transfer of ours (RFR-006..008).
func (s *Server) onNotify(tx transaction.ServerTx, req *syntax.Message) {
	ReferStats.NotifyIn.Add(1)
	d := s.lookup(req)
	if d == nil {
		s.Stats.NoDialog.Add(1)
		s.reply(tx, req, 481)
		return
	}
	if cs, err := req.CSeq(); err != nil || !d.acceptCSeq(cs.Num) {
		s.Stats.LowCSeq.Add(1)
		s.reply(tx, req, 500)
		return
	}
	pkg, id := eventID(hdr1(req, "Event"))
	r := d.refer
	if pkg != "refer" || r == nil || r.done || (id != "" && id != strconv.FormatUint(uint64(r.cseq), 10)) {
		s.reply(tx, req, 481) // no such subscription (RFC 6665 §4.1.3)
		return
	}
	// a NOTIFY may overtake the 2xx of the REFER; it makes the subscription
	// (RFC 6665 §4.1.2.4). It used to get 481, which ends the subscription
	// at the notifier and lost the result (rfc review R4).
	r.sub = true
	s.reply(tx, req, 200)
	state := strings.ToLower(strings.TrimSpace(strings.SplitN(hdr1(req, "Subscription-State"), ";", 2)[0]))
	code, ok := SipfragStatus(req.Body)
	switch {
	case !ok:
		ReferStats.NotifyBad.Add(1) // answered 200, not used as a result (RFR-007)
	case code < 200:
		r.report(ReferEvent{State: ReferProgress, Code: code})
	default:
		r.report(ReferEvent{State: ReferDone, Code: code})
		return
	}
	if state == "terminated" { // the subscription ended without a final status (RFR-008)
		r.report(ReferEvent{State: ReferDone})
	}
}

// Refer transfers the dialog of an incoming call (RFR-001..011). Call it on
// the shard goroutine; fn gets the stages there.
func (s *Server) Refer(d *Dialog, o ReferOpts, fn func(ReferEvent)) error {
	return startRefer(s.ownerOf(d), d, o, fn)
}

// Refer transfers the answered outgoing call. fn gets the stages on the shard
// goroutine. Safe from any goroutine; an error found later reaches fn as ReferDone.
func (c *OutCall) Refer(o ReferOpts, fn func(ReferEvent)) error {
	return c.d.post(c.CallID, func() {
		if err := startRefer(c.uac, c.dlg, o, fn); err != nil && fn != nil {
			fn(ReferEvent{State: ReferDone})
		}
	})
}

// ownerOf is the side that owns d.
func (s *Server) ownerOf(d *Dialog) dialogOwner {
	if d != nil && d.uac && s.UAC != nil {
		return s.UAC
	}
	return s
}

// ReferHandler is implemented by an application that takes transfers
// (RFR-012). Without it every REFER gets 403.
type ReferHandler interface {
	OnRefer(r *InRefer)
}

// InRefer is a REFER from the peer. Call Accept or Reject once, on the
// shard goroutine; after Accept report the new call with Notify (RFR-014).
type InRefer struct {
	Req    *syntax.Message
	Dialog *Dialog
	Target syntax.URI // the Refer-To URI
	srv    *Server
	tx     transaction.ServerTx
	cseq   uint32
	noSub  bool
	done   bool
	ended  bool
}

// Accept answers 202. Unless the peer asked for no subscription (Refer-Sub:
// false), a first NOTIFY "100 Trying" follows at once (RFC 3515 §2.4.4).
func (r *InRefer) Accept() error {
	if r.done {
		return errors.New("ua: REFER already answered")
	}
	r.done = true
	if r.noSub {
		r.srv.reply(r.tx, r.Req, 202, "Refer-Sub", "false")
		r.ended = true
		return nil
	}
	r.srv.reply(r.tx, r.Req, 202)
	return r.Notify(100)
}

// Reject answers with code (403 by default policy, RFR-012).
func (r *InRefer) Reject(code int) error {
	if r.done {
		return errors.New("ua: REFER already answered")
	}
	r.done = true
	ReferStats.InRefused.Add(1)
	r.srv.reply(r.tx, r.Req, code)
	return nil
}

// Notify reports the state of the new call: a 1xx keeps the subscription,
// a final code ends it (Subscription-State: terminated;reason=noresource).
func (r *InRefer) Notify(code int) error {
	if r.ended {
		return nil
	}
	d := r.Dialog
	if d.State == Terminated {
		r.ended = true
		return ErrDialogEnded
	}
	req, err := d.NewRequest("NOTIFY")
	if err != nil {
		return err
	}
	own := r.srv.ownerOf(d)
	if c := own.ownerContact(d); c != "" {
		req.Headers.Add("Contact", "<"+c+">")
	}
	req.Headers.Add("Event", "refer;id="+strconv.FormatUint(uint64(r.cseq), 10))
	if code >= 200 {
		req.Headers.Add("Subscription-State", "terminated;reason=noresource")
		r.ended = true
	} else {
		req.Headers.Add("Subscription-State", "active;expires=60")
	}
	req.Headers.Add("Content-Type", "message/sipfrag;version=2.0")
	req.Body = []byte("SIP/2.0 " + strconv.Itoa(code) + " " + syntax.ReasonPhrase(code) + "\r\n")
	return own.ownerSend(d, req, notifyTU{})
}

type notifyTU struct{}

func (notifyTU) OnRequest(transaction.ServerTx, *syntax.Message)  {}
func (notifyTU) OnResponse(transaction.ClientTx, *syntax.Message) {}
func (notifyTU) OnTimeout(transaction.Tx)                         {}
func (notifyTU) OnTransportError(transaction.Tx, error)           {}
func (notifyTU) OnTerminated(transaction.Tx)                      {}
func (notifyTU) OnStray(transport.Inbound)                        {}

// onRefer takes a REFER from the peer (RFR-012, RFR-013, RFR-015).
func (s *Server) onRefer(tx transaction.ServerTx, req *syntax.Message) {
	ReferStats.In.Add(1)
	to, _ := req.To()
	if to.Tag() == "" { // outside a dialog: we make no subscriptions there (RFR-015)
		ReferStats.InRefused.Add(1)
		s.reply(tx, req, 403)
		return
	}
	d := s.lookup(req)
	if d == nil {
		s.Stats.NoDialog.Add(1)
		s.reply(tx, req, 481)
		return
	}
	cs, err := req.CSeq()
	if err != nil || !d.acceptCSeq(cs.Num) {
		s.Stats.LowCSeq.Add(1)
		s.reply(tx, req, 500)
		return
	}
	vals := req.Headers.Values("Refer-To")
	if len(vals) != 1 {
		s.reply(tx, req, 400)
		return
	}
	n, err := syntax.ParseNameAddr(vals[0])
	if err != nil {
		s.reply(tx, req, 400)
		return
	}
	if sc := n.URI.Scheme; sc != "sip" && sc != "sips" && sc != "tel" {
		ReferStats.InRefused.Add(1)
		s.reply(tx, req, 403)
		return
	}
	h, ok := s.app.(ReferHandler)
	if !ok { // no policy: refuse (RFR-012)
		ReferStats.InRefused.Add(1)
		s.reply(tx, req, 403)
		return
	}
	noSub := strings.EqualFold(strings.TrimSpace(hdr1(req, "Refer-Sub")), "false")
	h.OnRefer(&InRefer{Req: req, Dialog: d, Target: n.URI, srv: s, tx: tx, cseq: cs.Num, noSub: noSub})
}
