package ua

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"sipstack/internal/shard"
	"sipstack/obs"
	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// Sender is what the UAS needs from below: the transport, to retransmit the
// 2xx, and the stack, to send the BYE as a client transaction.
// *transaction.Stack satisfies Requester; transport.Transport satisfies Sender.
type Sender interface {
	Send(ctx context.Context, dst transport.Addr, m *syntax.Message) error
}

// Requester starts client transactions (the BYE after an ACK timeout).
// A Requester that also has SendACK(req, dst) error lets the Server ACK the
// 2xx to its own re-INVITEs (Server.Reinvite); transaction.Stack has both.
type Requester interface {
	Send(req *syntax.Message, dst netip.AddrPort, tu transaction.TU) error
}

// Config configures one UAS (one per shard).
type Config struct {
	T1, T2 time.Duration // defaults 500ms and 4s; must match the transaction timers
	// MaxDialogs bounds the dialogs of this shard (default 50000). Accept
	// fails with ErrTooMany beyond it.
	MaxDialogs int
	Shard      int // for metric labels
	Log        *slog.Logger
	// OnConfirmed, OnAckTimeout and OnTerminated are optional hooks, run on the shard.
	OnConfirmed  func(d *Dialog)
	OnAckTimeout func(d *Dialog) // after 64*T1 without ACK, before the BYE
	OnTerminated func(d *Dialog)
	// OnACK runs for the first ACK that confirms a dialog, with the ACK itself,
	// so a delayed-offer answer in its body can be read (OAN-007).
	OnACK func(d *Dialog, ack *syntax.Message)
}

var (
	// ErrTooMany is returned by Accept when the dialog store is full.
	ErrTooMany = errors.New("ua: dialog limit reached")
	// ErrNotAccept is returned for a response that is not a 2xx to an INVITE.
	ErrNotAccept = errors.New("ua: Accept needs a 2xx response to an INVITE")
	// ErrNoPeer is returned when the server transaction does not tell its peer.
	ErrNoPeer = errors.New("ua: transaction does not expose its peer address")
)

// UAS is the UAS core of one shard.
type UAS struct {
	cfg   Config
	tp    Sender
	req   Requester
	sched shard.Scheduler
	log   *slog.Logger
	byKey map[string]*Dialog
	gone  recent // dialogs ended a short while ago (Replaces, RFC 3891 §3)

	Retransmits atomic.Uint64 // 2xx retransmissions sent (DLG-014)
	Confirmed   atomic.Uint64 // ACKs matched (UAS-004)
	AckTimeouts atomic.Uint64 // dialogs given up after 64*T1 (DLG-015)
	Unmatched   atomic.Uint64 // ACKs that matched no dialog
	Duplicates  atomic.Uint64 // ACK repeats for a confirmed dialog
	Refused     atomic.Uint64 // Accept calls refused for the limit
	live        atomic.Int64
}

// NewUAS builds the UAS of one shard. sched is that shard's scheduler, so
// timers fire on the shard goroutine.
func NewUAS(cfg Config, tp Sender, req Requester, sched shard.Scheduler) *UAS {
	if cfg.T1 <= 0 {
		cfg.T1 = 500 * time.Millisecond
	}
	if cfg.T2 <= 0 {
		cfg.T2 = 4 * time.Second
	}
	if cfg.MaxDialogs <= 0 {
		cfg.MaxDialogs = 50000
	}
	if cfg.Log == nil {
		cfg.Log = obs.Discard()
	}
	return &UAS{cfg: cfg, tp: tp, req: req, sched: sched, log: cfg.Log, byKey: map[string]*Dialog{}}
}

// Len is the number of dialogs in the store.
func (u *UAS) Len() int { return len(u.byKey) }

// Live is Len readable from other goroutines (metrics).
func (u *UAS) Live() int64 { return u.live.Load() }

// Lookup finds the dialog for an in-dialog request from the remote side.
func (u *UAS) Lookup(req *syntax.Message) *Dialog {
	callID, from, to, ok := ids(req)
	if !ok {
		return nil
	}
	return u.byKey[sameDialogKey(callID, from, to)]
}

func ids(m *syntax.Message) (callID, fromTag, toTag string, ok bool) {
	c, err := m.CallID()
	if err != nil {
		return
	}
	f, err := m.From()
	if err != nil {
		return
	}
	t, err := m.To()
	if err != nil {
		return
	}
	return c, f.Tag(), t.Tag(), true
}

// Accept answers an INVITE with a 2xx, creates the dialog and starts
// retransmitting the 2xx until the ACK arrives (UAS-003, DLG-003, DLG-014).
// resp must be a 2xx built for tx's INVITE; the To tag is added if missing and
// a Contact is required (§12.1.1).
func (u *UAS) Accept(tx transaction.ServerTx, resp *syntax.Message) (*Dialog, error) {
	if resp == nil || resp.IsRequest || resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, ErrNotAccept
	}
	inv := tx.Request()
	if inv == nil || inv.Method != "INVITE" {
		return nil, ErrNotAccept
	}
	peerer, ok := tx.(interface{ Peer() transport.Addr })
	if !ok {
		return nil, ErrNoPeer
	}
	if len(u.byKey) >= u.cfg.MaxDialogs {
		u.Refused.Add(1)
		return nil, ErrTooMany
	}
	resp.EnsureToTag(transport.RandomTag())
	if _, ok := resp.Headers.Get("Contact"); !ok {
		return nil, errors.New("ua: 2xx to INVITE needs a Contact")
	}
	callID, fromTag, toTag, ok := ids(resp)
	if !ok || toTag == "" {
		return nil, errors.New("ua: response lacks Call-ID, From or To")
	}
	cs, err := inv.CSeq()
	if err != nil {
		return nil, err
	}
	d := &Dialog{
		ID:         ID{CallID: callID, LocalTag: toTag, RemoteTag: fromTag},
		State:      Accepted,
		Peer:       peerer.Peer(),
		RouteSet:   recordRoutes(inv),
		inviteCSeq: cs.Num,
		remoteCSeq: cs.Num,
		localCSeq:  0,
		uasSide:    uasSide{resp: resp, ival: int64(u.cfg.T1)},
	}
	d.LocalURI, _ = resp.Headers.Get("To")
	d.RemoteURI, _ = resp.Headers.Get("From")
	if cts, err := inv.Contact(); err == nil && len(cts) > 0 {
		d.RemoteTarget = cts[0].URI.Clone()
	}
	if old := u.byKey[sameDialogKey(callID, fromTag, toTag)]; old != nil {
		return nil, errors.New("ua: dialog already exists")
	}
	if err := tx.Respond(resp); err != nil {
		return nil, err
	}
	u.byKey[sameDialogKey(callID, fromTag, toTag)] = d
	u.live.Store(int64(len(u.byKey)))
	d.rt = u.sched.AfterFunc(time.Duration(d.ival), func() { u.retransmit(d) })
	d.giveUp = u.sched.AfterFunc(64*u.cfg.T1, func() { u.ackTimeout(d) })
	return d, nil
}

// retransmit resends the 2xx and doubles the interval up to T2 (DLG-014).
func (u *UAS) retransmit(d *Dialog) {
	d.rt = nil
	if d.State != Accepted {
		return
	}
	d.retx++
	u.Retransmits.Add(1)
	if err := u.tp.Send(context.Background(), d.Peer, d.resp); err != nil {
		u.log.Warn("2xx retransmit failed", "call_id", d.ID.CallID, "err", err.Error())
	}
	d.ival *= 2
	if d.ival > int64(u.cfg.T2) {
		d.ival = int64(u.cfg.T2)
	}
	d.rt = u.sched.AfterFunc(time.Duration(d.ival), func() { u.retransmit(d) })
}

// ackTimeout runs 64*T1 after the 2xx: no ACK, so the dialog is cleaned up
// with a BYE (DLG-015).
func (u *UAS) ackTimeout(d *Dialog) {
	d.giveUp = nil
	if d.State != Accepted {
		return
	}
	u.AckTimeouts.Add(1)
	u.log.Warn("no ACK for 2xx; sending BYE", "call_id", d.ID.CallID, "retransmits", d.retx)
	if u.cfg.OnAckTimeout != nil {
		u.cfg.OnAckTimeout(d)
	}
	if u.req != nil {
		if bye, err := d.NewRequest("BYE"); err == nil {
			if err := sendReq(u.req, bye, d.Hop(), byeTU{}); err != nil {
				u.log.Warn("BYE after ACK timeout failed", "call_id", d.ID.CallID, "err", err.Error())
			}
		}
	}
	u.End(d)
}

// HandleACK matches an ACK to a dialog. Call it from OnRequest (an ACK that
// came through the INVITE transaction in Accepted state, IST-13) and from
// OnStray (the usual case, UAS-016). It returns true when the ACK was
// consumed: matched, or a repeat for a confirmed dialog.
func (u *UAS) HandleACK(ack *syntax.Message) bool {
	if ack == nil || !ack.IsRequest || ack.Method != "ACK" {
		return false
	}
	d := u.Lookup(ack)
	if d == nil {
		u.Unmatched.Add(1)
		return false
	}
	if cs, err := ack.CSeq(); err != nil || cs.Num != d.inviteCSeq {
		u.Unmatched.Add(1)
		return false
	}
	if d.State == Confirmed {
		u.Duplicates.Add(1)
		return true
	}
	d.State = Confirmed
	u.Confirmed.Add(1)
	stopT(&d.rt)
	stopT(&d.giveUp)
	d.resp = nil
	if u.cfg.OnConfirmed != nil {
		u.cfg.OnConfirmed(d)
	}
	if u.cfg.OnACK != nil {
		u.cfg.OnACK(d, ack)
	}
	return true
}

// End removes a dialog (BYE received or sent, DLG-013) and stops its timers.
func (u *UAS) End(d *Dialog) {
	if d == nil || d.State == Terminated {
		return
	}
	stopT(&d.rt)
	stopT(&d.giveUp)
	d.stopInRe()
	d.stopSess()
	d.inReOpen, d.inUp = nil, nil
	d.State = Terminated
	d.resp = nil
	abortUpdate(d) // requests of ours in flight end with the dialog (S1-06)
	abortReinvite(d)
	abortRefer(d)
	delete(u.byKey, sameDialogKey(d.ID.CallID, d.ID.RemoteTag, d.ID.LocalTag))
	u.gone.add(dlgKey(d.ID))
	u.live.Store(int64(len(u.byKey)))
	if u.cfg.OnTerminated != nil {
		u.cfg.OnTerminated(d)
	}
}

// Collect reports the UAS counters (obs.Collector), labelled with the shard.
func (u *UAS) Collect(emit func(name, kind, help string, value float64, labels ...string)) {
	sh := strconv.Itoa(u.cfg.Shard)
	emit("sip_uas_2xx_retransmits_total", "counter", "2xx responses retransmitted while waiting for the ACK.", float64(u.Retransmits.Load()), "shard", sh)
	emit("sip_uas_ack_matched_total", "counter", "ACKs matched to a dialog.", float64(u.Confirmed.Load()), "shard", sh)
	emit("sip_uas_ack_timeouts_total", "counter", "Dialogs given up after 64*T1 without ACK.", float64(u.AckTimeouts.Load()), "shard", sh)
	emit("sip_uas_ack_unmatched_total", "counter", "ACKs that matched no dialog.", float64(u.Unmatched.Load()), "shard", sh)
	emit("sip_uas_dialogs", "gauge", "Dialogs in the UAS store.", float64(u.live.Load()), "shard", sh)
}

func stopT(t *timer) {
	if *t != nil {
		(*t).Stop()
		*t = nil
	}
}

// byeTU swallows the answers of the cleanup BYE: nothing waits for them.
type byeTU struct{}

func (byeTU) OnRequest(transaction.ServerTx, *syntax.Message)  {}
func (byeTU) OnResponse(transaction.ClientTx, *syntax.Message) {}
func (byeTU) OnTimeout(transaction.Tx)                         {}
func (byeTU) OnTransportError(transaction.Tx, error)           {}
func (byeTU) OnTerminated(transaction.Tx)                      {}
func (byeTU) OnStray(transport.Inbound)                        {}
