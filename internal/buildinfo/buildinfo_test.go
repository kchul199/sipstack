package buildinfo

import (
	"bytes"
	"flag"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
)

func stamp(t *testing.T, settings ...debug.BuildSetting) {
	t.Helper()
	old := read
	read = func() (*debug.BuildInfo, bool) { return &debug.BuildInfo{Settings: settings}, true }
	t.Cleanup(func() { read = old })
}

func set(t *testing.T, v, c, d string) {
	t.Helper()
	ov, oc, od := Version, Commit, Date
	Version, Commit, Date = v, c, d
	cached = sync.OnceValue(Get)
	t.Cleanup(func() { Version, Commit, Date = ov, oc, od; cached = sync.OnceValue(Get) })
}

// req: PKG-001
func TestVersionLine(t *testing.T) {
	stamp(t, debug.BuildSetting{Key: "vcs.revision", Value: "0123456789abcdef0123"}, debug.BuildSetting{Key: "vcs.time", Value: "2026-12-10T06:00:00Z"})
	set(t, "v0.6.0", "", "")
	re := regexp.MustCompile(`^vbgw v0\.6\.0 commit 0123456789ab built 2026-12-10T06:00:00Z go[0-9.]+`)
	if l := Line("vbgw"); !re.MatchString(l) {
		t.Fatalf("%q", l)
	}
	// no -X version: devel+<commit>, and -dirty for a changed tree
	set(t, "", "", "")
	stamp(t, debug.BuildSetting{Key: "vcs.revision", Value: "abcdef123456789"}, debug.BuildSetting{Key: "vcs.modified", Value: "true"})
	if v := Get().Version; v != "devel+abcdef123456-dirty" {
		t.Fatalf("%q", v)
	}
	// nothing known at all
	stamp(t)
	if i := Get(); i.Version != "devel" || i.Commit != "unknown" || i.Date != "unknown" {
		t.Fatalf("%+v", i)
	}
	// -X values win over the stamp
	set(t, "v1.2.3", "feedface", "2026-01-01T00:00:00Z")
	stamp(t, debug.BuildSetting{Key: "vcs.revision", Value: "other"})
	if i := Get(); i.Commit != "feedface" || i.Date != "2026-01-01T00:00:00Z" {
		t.Fatalf("%+v", i)
	}
}

// req: PKG-001
func TestVersionFlag(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	v := Flag(fs)
	if err := fs.Parse([]string{"-version"}); err != nil || !*v {
		t.Fatal(err)
	}
	code := -1
	old := exit
	exit = func(c int) { code = c }
	defer func() { exit = old }()
	var b bytes.Buffer
	Exit(false, "vbgw", &b)
	if code != -1 || b.Len() != 0 {
		t.Fatal("exited without -version")
	}
	Exit(true, "vbgw", &b)
	if code != 0 || !strings.HasPrefix(b.String(), "vbgw ") || strings.Count(b.String(), "\n") != 1 {
		t.Fatalf("%d %q", code, b.String())
	}
}

// req: PKG-002
func TestBuildInfoMetric(t *testing.T) {
	set(t, "v0.6.0", "abc", "")
	var name string
	var labels []string
	var val float64
	Collect(func(n, _, _ string, v float64, l ...string) { name, labels, val = n, l, v })
	if name != "sipstack_build_info" || val != 1 || len(labels) != 6 || labels[0] != "version" || labels[1] != "v0.6.0" || labels[3] != "abc" || labels[4] != "go" {
		t.Fatalf("%s %v %v", name, labels, val)
	}
	// read once: a later change is not seen by the next scrape (design review D5)
	Version = "v9.9.9"
	Collect(func(n, _, _ string, v float64, l ...string) { labels = l })
	if labels[1] != "v0.6.0" {
		t.Fatalf("read again: %v", labels)
	}
}
