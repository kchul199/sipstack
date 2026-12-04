package main

import (
	"fmt"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"sipstack/b2b"
)

// req: HAA-001, HAA-002
func TestNotReady(t *testing.T) {
	for _, c := range []struct {
		up, bot, calls, max int
		want                string
	}{
		{1, -1, 0, 100, ""},
		{0, -1, 0, 100, "no media process"},
		{2, 0, 0, 100, "no bot engine"},
		{2, 1, 89, 100, ""},
		{2, 1, 90, 100, "overloaded"},
		{1, -1, 5000, 0, ""},
	} {
		if got := notReady(c.up, c.bot, c.calls, c.max); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
	if perShardLegs(100, 2) != 112 || perShardLegs(0, 2) != 0 {
		t.Fatal(perShardLegs(100, 2))
	}
}

// Listening beyond loopback needs an access list, or -open (security review
// S3, service review V8).
// req: HAA-005
func TestCheckPeers(t *testing.T) {
	for _, c := range []struct {
		listen, trusted string
		open, ok        bool
	}{
		{"127.0.0.1:5060", "", false, true},
		{"0.0.0.0:5060", "", false, false},
		{"10.0.0.5:5060", "", false, false},
		{"10.0.0.5:5060", "10.0.0.0/24", false, true},
		{"0.0.0.0:5060", "", true, true},
	} {
		if err := checkPeers(c.listen, c.trusted, c.open); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// The drain times are ordered soft <= hard <= agent (HAA-004).
// req: HAA-004
func TestStagesOrdered(t *testing.T) {
	if d := stages(90*time.Second, 60*time.Second, 30*time.Second); d.soft != 60*time.Second || d.hard != 60*time.Second || d.agent != 60*time.Second {
		t.Fatalf("%+v", d)
	}
	if d := stages(time.Minute, 2*time.Minute, 5*time.Minute); d != (drainStages{time.Minute, 2 * time.Minute, 5 * time.Minute}) {
		t.Fatalf("%+v", d)
	}
}

// The drain winds the stages in order while calls stay up, stops as soon as
// none is left, and a second signal goes to the last stage at once (D-36;
// function review F12).
// req: HAA-004
func TestWindStages(t *testing.T) {
	d := drainStages{30 * time.Millisecond, 60 * time.Millisecond, 90 * time.Millisecond}
	never := make(chan struct{})
	var n atomic.Int64
	n.Store(3)
	calls := func() int { return int(n.Load()) }
	wind := func(int) int { return calls() }
	t0 := time.Now()
	if got := windStages(t0, d, calls, wind, never); fmt.Sprint(got) != fmt.Sprint([]int{b2b.WindBot, b2b.WindHard, b2b.WindAgent}) {
		t.Fatalf("all stages: %v", got)
	}
	if time.Since(t0) < d.agent {
		t.Fatal("agent stage before its time")
	}
	// the calls end after the soft stage: nothing more is wound
	n.Store(3)
	wind = func(stage int) int {
		if stage == b2b.WindBot {
			n.Store(0)
		}
		return 1
	}
	if got := windStages(time.Now(), d, calls, wind, never); fmt.Sprint(got) != fmt.Sprint([]int{b2b.WindBot}) {
		t.Fatalf("calls ended: %v", got)
	}
	// a second signal: straight to the agent stage
	n.Store(3)
	hurry := make(chan struct{})
	close(hurry)
	if got := windStages(time.Now(), drainStages{time.Hour, time.Hour, time.Hour}, calls, func(int) int { return 0 }, hurry); fmt.Sprint(got) != fmt.Sprint([]int{b2b.WindAgent}) {
		t.Fatalf("hurry: %v", got)
	}
}

// The configured targets are checked at start and their hosts become allowed
// transfer targets (security review S2); a name without -dns is refused
// (service review V4).
// req: VBG-007, VBG-010
func TestTransferHostsFor(t *testing.T) {
	h, err := transferHostsFor("sip:{user}@10.0.0.9", "", "pbx.example, 10.0.0.7", "sip:lost@10.0.0.8", "sip:bye@10.0.0.6")
	if err != nil || fmt.Sprint(h) != "[10.0.0.9 pbx.example 10.0.0.7 10.0.0.8 10.0.0.6]" {
		t.Fatal(h, err)
	}
	if _, err := transferHostsFor("sip:a@agents.example", "", "", "", ""); err == nil {
		t.Fatal("agent name without -dns accepted")
	}
	if _, err := transferHostsFor("sip:a@agents.example", "10.0.0.53", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := transferHostsFor("", "", "", "not a uri", ""); err == nil {
		t.Fatal("bad -bot-lost accepted")
	}
}

// -dns entries get port 53 unless they name one.
func TestDNSServers(t *testing.T) {
	if got := fmt.Sprint(dnsServers(" 10.0.0.53, 10.0.0.54:5353,")); got != "[10.0.0.53:53 10.0.0.54:5353]" {
		t.Fatal(got)
	}
}

// /readyz waits for every registration's first success (reason
// "registration <trunk>"); the
// registration file is checked at start.
// req: REG-019
func TestRegistrationReadiness(t *testing.T) {
	mm := &b2b.MediaPool{}
	ready := readiness(mm, false, func() int { return 0 }, 100, func() string { return "registration" })
	if got := ready(); got != "registration" {
		t.Fatalf("%q", got)
	}
	if (&regSet{}).notReady() != "" {
		t.Fatal("no registrations: ready")
	}
	if _, err := regConfig(regEntry{Registrar: "sip:pbx", AOR: "sip:1@pbx", NextHop: "127.0.0.1:5060", Transport: "sctp"}, 0, "sip:x@1.2.3.4"); err == nil {
		t.Fatal("bad transport accepted")
	}
	if _, err := regConfig(regEntry{Registrar: "sip:pbx", AOR: "sip:1@pbx", NextHop: "127.0.0.1:5060", PasswordEnv: "NO_SUCH_VAR_X"}, 0, "sip:x@1.2.3.4"); err == nil {
		t.Fatal("empty password accepted")
	}
	c, err := regConfig(regEntry{Registrar: "sip:pbx", AOR: "sip:1@pbx", NextHop: "127.0.0.1:5060", Transport: "tcp"}, 1, "sip:x@1.2.3.4")
	if err != nil || c.RegID != 2 || c.Name != "reg2" || c.NextHop.Remote.String() != "127.0.0.1:5060" {
		t.Fatal(c, err)
	}
}

// Registration names are unique (REG-021, service review V11).
// req: REG-021
func TestUniqueRegName(t *testing.T) {
	seen := map[string]bool{}
	if uniqueName(seen, "pbx") != nil || uniqueName(seen, "pbx2") != nil || uniqueName(seen, "pbx") == nil {
		t.Fatal("duplicate name not refused")
	}
}

// SIGTERM with a drain removes the bindings before the drain; SIGINT and
// -drain 0 end the calls without either (REG-022, F9).
// req: REG-022
func TestStopCallsOrder(t *testing.T) {
	var got []string
	unreg := func() { got = append(got, "unregister") }
	drain := func() { got = append(got, "drain") }
	end := func() int { got = append(got, "end"); return 0 }
	stopCalls(syscall.SIGTERM, time.Minute, unreg, drain, end)
	stopCalls(os.Interrupt, time.Minute, unreg, drain, end)
	stopCalls(syscall.SIGTERM, 0, unreg, drain, end)
	if fmt.Sprint(got) != "[unregister drain end end]" {
		t.Fatal(got)
	}
}
