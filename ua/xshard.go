package ua

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"sipstack/internal/shard"
)

// DialogInfo is a copy of what a shard knows about one dialog (XSH-002): it
// is made on the dialog's shard and handed to the asking shard by value.
type DialogInfo struct {
	Found     bool
	Ended     bool // gone, but ended recently (RFC 3891: 603)
	State     DialogState
	UAC       bool   // we sent the INVITE
	RemoteURI string // the remote party, for policy checks (RFR-020)
	LocalURI  string
	// PeerAddr is where the dialog's requests come from (its transport peer):
	// a Replaces should come from there too (RFC 3891 §7).
	PeerAddr netip.Addr
}

// Shards lets one shard look at, and act on, dialogs that live on another
// one (XSH): a lookup is an event posted to the dialog's shard, the answer
// an event posted back. No shard reads another's state.
type Shards struct {
	// Post runs fn on the shard of callID (Stack.Post).
	Post    func(callID string, fn func()) error
	Timeout time.Duration // default 1 s (XSH-003)
	Max     int           // lookups in flight at most (default 1000, XSH-004)
	srv     []*Server
	busy    atomic.Int64
	Stats   struct{ Lookups, Timeouts, Refused, Acts atomic.Uint64 }
}

// ErrBusy says too many lookups are in flight (XSH-004).
var ErrBusy = errors.New("ua: too many cross-shard lookups")

// NewShards makes the table for n shards; give each shard's Server with Set.
func NewShards(n int, post func(callID string, fn func()) error) *Shards {
	return &Shards{Post: post, srv: make([]*Server, n)}
}

// Set registers the Server of shard i and lets it use the table.
func (x *Shards) Set(i int, s *Server) {
	x.srv[i] = s
	s.xs = x
}

func (x *Shards) of(callID string) *Server {
	if len(x.srv) == 0 {
		return nil
	}
	return x.srv[shard.Index(callID, len(x.srv))]
}

// Lookup finds the dialog (callID, our tag local, their tag remote) on its
// shard and calls done on the shard of origin with a copy. Without an
// answer within Timeout, done gets a zero DialogInfo: not found (XSH-003).
func (x *Shards) Lookup(origin, callID, local, remote string, done func(DialogInfo)) error {
	if x.Max <= 0 {
		x.Max = 1000
	}
	if x.busy.Add(1) > int64(x.Max) {
		x.busy.Add(-1)
		x.Stats.Refused.Add(1)
		return ErrBusy
	}
	x.Stats.Lookups.Add(1)
	timeout := x.Timeout
	if timeout <= 0 {
		timeout = time.Second
	}
	var fired atomic.Bool
	reply := func(info DialogInfo) {
		if fired.CompareAndSwap(false, true) {
			x.busy.Add(-1)
			_ = x.Post(origin, func() { done(info) })
		}
	}
	t := time.AfterFunc(timeout, func() {
		x.Stats.Timeouts.Add(1)
		reply(DialogInfo{})
	})
	err := x.Post(callID, func() {
		var info DialogInfo
		if s := x.of(callID); s != nil {
			info = s.dialogInfo(callID, local, remote)
		}
		t.Stop()
		reply(info)
	})
	if err != nil {
		t.Stop()
		reply(DialogInfo{})
	}
	return nil
}

// End ends the dialog on its own shard (XSH-004): CANCEL when it is an
// early dialog of ours, BYE otherwise (RFR-019).
func (x *Shards) End(callID, local, remote string) error {
	x.Stats.Acts.Add(1)
	return x.Post(callID, func() {
		if s := x.of(callID); s != nil {
			s.endDialog(callID, local, remote)
		}
	})
}

// recent remembers dialogs that ended a short while ago (RFC 3891 603).
type recent struct {
	keys map[string]time.Time
	ring []string
	next int
}

func (r *recent) add(key string) {
	if r.keys == nil {
		r.keys, r.ring = map[string]time.Time{}, make([]string, 1024)
	}
	if old := r.ring[r.next]; old != "" {
		delete(r.keys, old)
	}
	r.ring[r.next], r.keys[key] = key, time.Now()
	r.next = (r.next + 1) % len(r.ring)
}

func (r *recent) has(key string) bool {
	t, ok := r.keys[key]
	return ok && time.Since(t) < 64*time.Second
}

func dialogKey(callID, local, remote string) string { return callID + "\x00" + local + "\x00" + remote }

// dialogInfo runs on the dialog's shard.
func (s *Server) dialogInfo(callID, local, remote string) DialogInfo {
	key := dialogKey(callID, local, remote)
	var d *Dialog
	if d = s.UAS.byKey[key]; d == nil && s.UAC != nil {
		d = s.UAC.dlgs[key]
	}
	if d == nil {
		if c := s.ringingCall(callID, local, remote); c != nil {
			// an early dialog we received (we rang, not answered): RFC 3891 §3
			// says 481 for it; it is reported so the caller can tell (RFR-018)
			from, _ := c.sent().Headers.Get("From")
			return DialogInfo{Found: true, State: Early, RemoteURI: from, PeerAddr: c.Source()}
		}
		gone := s.UAS.gone.has(key) || (s.UAC != nil && s.UAC.gone.has(key))
		return DialogInfo{Ended: gone}
	}
	return DialogInfo{Found: true, State: d.State, UAC: d.uac, RemoteURI: d.RemoteURI, LocalURI: d.LocalURI, PeerAddr: d.Peer.Remote.Addr().Unmap()}
}

// endDialog runs on the dialog's shard.
func (s *Server) endDialog(callID, local, remote string) {
	key := dialogKey(callID, local, remote)
	if d := s.UAS.byKey[key]; d != nil {
		if err := s.Hangup(d); err != nil {
			s.UAS.End(d)
		}
		s.report(d, "replaced")
		return
	}
	if s.UAC == nil {
		return
	}
	d := s.UAC.dlgs[key]
	if d == nil {
		return
	}
	for _, c := range s.UAC.calls {
		if c.dlg == d || c.early[d.ID.RemoteTag] == d {
			s.UAC.cancelCall(c) // CANCEL while early, BYE once answered
			return
		}
	}
	_ = s.Hangup(d)
}

// ringingCall finds an incoming INVITE we answered with a tagged 1xx but no
// final response yet: an early dialog of ours as UAS.
func (s *Server) ringingCall(callID, local, remote string) *Call {
	for _, c := range s.calls {
		if c.final || c.tag == "" || c.tag != local {
			continue
		}
		if id, err := c.Req.CallID(); err != nil || id != callID {
			continue
		}
		if f, err := c.Req.From(); err == nil && f.Tag() == remote {
			return c
		}
	}
	return nil
}
