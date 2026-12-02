package ua

import (
	"testing"
	"time"
)

// req: UAC-005
// Review R2: an INVITE with a 180 but no final answer is CANCELled after
// RingTimeout, and a CANCEL with no 487 ends the call as failed.
func TestUACRingAndCancelTimeout(t *testing.T) {
	r := newUACRig(t, nil, UACConfig{RingTimeout: 30 * time.Second, CancelTimeout: 10 * time.Second})
	r.reply(r.sent("INVITE")[0], 180)
	r.e.run(29 * time.Second)
	if len(r.cl.cancels) != 0 {
		t.Fatal("CANCEL before the ring timeout")
	}
	r.e.run(2 * time.Second)
	if len(r.cl.cancels) != 1 || r.u.Stats.RingTimeouts.Load() != 1 {
		t.Fatalf("cancels %d ring timeouts %d", len(r.cl.cancels), r.u.Stats.RingTimeouts.Load())
	}
	if len(r.app.failed) != 0 {
		t.Fatal("failed before the cancel timeout")
	}
	r.e.run(10 * time.Second)
	if len(r.app.failed) != 1 || r.app.failed[0] != 408 || r.u.Stats.CancelTimeouts.Load() != 1 {
		t.Fatalf("failed %v", r.app.failed)
	}
}

// req: UAC-005
// An answer stops the ring timer: no CANCEL later.
func TestUACAnswerStopsRingTimer(t *testing.T) {
	r := newUACRig(t, nil, UACConfig{RingTimeout: 30 * time.Second})
	r.answer()
	r.e.run(60 * time.Second)
	if len(r.cl.cancels) != 0 || r.u.Stats.RingTimeouts.Load() != 0 {
		t.Fatalf("cancels %d", len(r.cl.cancels))
	}
}

// Review R8: a 2xx repeated after we ended the dialog is ACKed, not revived.
func TestUACRepeated2xxAfterEndStaysTerminated(t *testing.T) {
	r := newUACRig(t, nil, UACConfig{})
	r.answer()
	d := r.c.Dialog()
	r.u.dropDialog(d)
	r.answer()
	if d.State != Terminated {
		t.Fatalf("dialog revived: %v", d.State)
	}
}
