package clock

import (
	"testing"
	"time"
)

// req: TMR-005
func TestFakeMovesOnlyWhenAdvanced(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	f := NewFake(t0)
	time.Sleep(5 * time.Millisecond)
	if !f.Now().Equal(t0) {
		t.Fatal("fake clock moved by itself")
	}
	if got := f.Advance(1500 * time.Millisecond); !got.Equal(t0.Add(1500*time.Millisecond)) || !f.Now().Equal(got) {
		t.Fatalf("Advance gave %v", got)
	}
	f.Advance(-time.Second) // never goes back
	if !f.Now().Equal(t0.Add(1500 * time.Millisecond)) {
		t.Fatal("clock went backwards")
	}
	var c Clock = Real{}
	if time.Since(c.Now()) > time.Second {
		t.Fatal("Real clock is off")
	}
}
