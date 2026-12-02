package b2b

// Shard-wide upkeep of the pairs: the orphan sweep and the shutdown.

import (
	"context"
	"sipstack/internal/shard"
	"time"
)

// Sweep ends pairs left with one live leg for OrphanAfter (B2B-018). It runs
// on the shard; StartSweeper calls it every second.
func (b *B2B) Sweep(now time.Time) {
	after := b.cfg.OrphanAfter
	if after <= 0 {
		after = 32 * time.Second
	}
	for _, st := range b.st {
		if !orphaned(st) {
			st.orphanSince = time.Time{}
			continue
		}
		if st.orphanSince.IsZero() {
			st.orphanSince = now
			continue
		}
		if now.Sub(st.orphanSince) >= after {
			b.Stats.Orphans.Add(1)
			b.lg(st).Info("b2b: orphan pair cleaned")
			b.hangupBoth(st, "orphan")
		}
	}
}

// orphaned: a pair whose caller's leg is gone with nothing left, or a bridged
// call whose agent leg is gone while the caller's stays (a hangup that did not
// reach the other side).
func orphaned(st *state) bool {
	if st.ended || st.moving {
		return false
	}
	if !st.answered() {
		return st.a.Final() && st.b == nil
	}
	return !st.bot && !st.echo && st.xfer != xferAttended && st.b == nil && st.bDlg == nil
}

// onShard runs fn on this B2BUA's shard: work that belongs to no call.
func (b *B2B) onShard(fn func()) {
	if b.cfg.PostShard != nil {
		if err := b.cfg.PostShard(b.cfg.Shard, fn); err != nil {
			b.cfg.Log.Warn("b2b: shard queue full, shard work lost", "err", err.Error())
		}
		return
	}
	id := "sweep" // no PostShard (tests): a Call-ID that lands on this shard
	for b.cfg.Shards > 1 && shard.Index(id, b.cfg.Shards) != b.cfg.Shard {
		id += "+"
	}
	b.post(id, fn)
}

// Shutdown ends every call on this shard with BYE (the drain time is over,
// HAA-004) and reports how many it ended, on the shard.
func (b *B2B) Shutdown(done func(n int)) {
	b.onShard(func() {
		n := 0
		for _, st := range b.st {
			if !st.ended {
				st.endReason = "gateway_shutdown"
				if st.aDlg != nil {
					st.aDlg.ByeReason = ReasonShutdown
				}
				if st.bDlg != nil {
					st.bDlg.ByeReason = ReasonShutdown
				}
				b.hangupBoth(st, "shutdown")
				n++
			}
		}
		for id := range b.remote {
			b.dropRemote(id)
		}
		done(n)
	})
}

// StartSweeper runs Sweep on this B2BUA's shard every second until ctx ends.
func (b *B2B) StartSweeper(ctx context.Context) {
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				b.onShard(func() { b.Sweep(now) })
			}
		}
	}()
}
