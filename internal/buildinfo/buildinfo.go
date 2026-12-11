// Package buildinfo is the version of a sipstack executable (PKG-001,
// PKG-002). Version, Commit and Date are set at build time:
//
//	go build -ldflags "-X sipstack/internal/buildinfo.Version=v0.6.0" ./cmd/vbgw
//
// Without them the VCS stamp of the Go toolchain is used (devel+<commit>).
package buildinfo

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
)

// Set with -ldflags -X; empty: from the module's build information.
var (
	Version string
	Commit  string
	Date    string // RFC 3339, the commit time for a reproducible build (PKG-010)
)

// Info is the version of this executable.
type Info struct {
	Version, Commit, Date, Go string
	Modified                  bool // built from a work tree with changes
}

// read is debug.ReadBuildInfo; tests replace it.
var read = debug.ReadBuildInfo

// Get is the version: the -X values, else the VCS stamp.
func Get() Info {
	i := Info{Version: Version, Commit: Commit, Date: Date, Go: runtime.Version()}
	if bi, ok := read(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				if i.Commit == "" {
					i.Commit = s.Value
				}
			case "vcs.time":
				if i.Date == "" {
					i.Date = s.Value
				}
			case "vcs.modified":
				i.Modified = s.Value == "true"
			}
		}
	}
	if len(i.Commit) > 12 {
		i.Commit = i.Commit[:12]
	}
	if i.Version == "" {
		i.Version = "devel"
		if i.Commit != "" {
			i.Version += "+" + i.Commit
		}
		if i.Modified {
			i.Version += "-dirty"
		}
	}
	if i.Commit == "" {
		i.Commit = "unknown"
	}
	if i.Date == "" {
		i.Date = "unknown"
	}
	return i
}

// Line is the -version line: "<name> <version> commit <c> built <date> <go>".
func Line(name string) string {
	i := Get()
	return fmt.Sprintf("%s %s commit %s built %s %s", name, i.Version, i.Commit, i.Date, i.Go)
}

// Flag registers -version on fs and returns it; call Exit after Parse.
func Flag(fs *flag.FlagSet) *bool {
	return fs.Bool("version", false, "print the version, commit, build time and Go version, then exit")
}

// exit is os.Exit; tests replace it.
var exit = os.Exit

// Exit prints the version line to w and exits 0 when asked (PKG-001).
func Exit(asked bool, name string, w io.Writer) {
	if asked {
		_, _ = fmt.Fprintln(w, Line(name)) // stdout of a process about to exit
		exit(0)
	}
}

// cached is Get, read once: the values do not change while the process
// runs, and /metrics asks on every scrape (design review D5).
var cached = sync.OnceValue(Get)

// Collect emits sipstack_build_info 1 with the version labels (PKG-002);
// it has the obs.Collector shape.
func Collect(emit func(name, kind, help string, value float64, labels ...string)) {
	i := cached()
	emit("sipstack_build_info", "gauge", "1, labelled with the version of this executable", 1,
		"version", i.Version, "commit", i.Commit, "go", i.Go)
}
