// Package depcheck enforces the package dependency table of design chapter 3
// for the packages that exist so far.
package depcheck

import (
	"os/exec"
	"strings"
	"testing"
)

// allowed lists, per package, the module packages it may import. Anything
// outside the module must come from the standard library: there are no
// external dependencies (go.mod has no require).
var allowed = map[string][]string{
	"sipstack/internal/clock": {},
	"sipstack/syntax":         {},
	"sipstack/auth":           {},
	"sipstack/sdp":            {},
	"sipstack/media":          {},
	"sipstack/internal/shard": {"sipstack/internal/clock"},
	"sipstack/transport":      {"sipstack/syntax", "sipstack/internal/clock", "sipstack/obs"},
	"sipstack/obs":            {"sipstack/syntax"},
	// test tools: sipsim must stay independent of the stack (it checks the stack from outside)
	"sipstack/tools/sipsim": {},
	"sipstack/cmd/echouas": {
		"sipstack/syntax", "sipstack/transport", "sipstack/transaction", "sipstack/internal/clock", "sipstack/internal/shard", "sipstack/obs", "sipstack/ua",
	},
	"sipstack/cmd/echobot": {
		"sipstack/syntax", "sipstack/transport", "sipstack/transaction", "sipstack/internal/clock", "sipstack/internal/shard", "sipstack/obs", "sipstack/ua", "sipstack/bot", "sipstack/media", "sipstack/sdp", "sipstack/resolve",
	},
	"sipstack/bot":            {"sipstack/sdp", "sipstack/media"},
	"sipstack/resolve":        {"sipstack/syntax"},
	"sipstack/mctl":           {},
	"sipstack/mediasrv":       {"sipstack/mctl", "sipstack/media", "sipstack/vbg"},
	"sipstack/vbg/pb":         {},
	"sipstack/vbg/ws":         {},
	"sipstack/vbg/grpc":       {},
	"sipstack/vbg":            {"sipstack/vbg/pb", "sipstack/vbg/ws", "sipstack/vbg/grpc"},
	"sipstack/cmd/vbgw":       {"sipstack/b2b", "sipstack/internal/clock", "sipstack/internal/shard", "sipstack/mctl", "sipstack/obs", "sipstack/resolve", "sipstack/syntax", "sipstack/transaction", "sipstack/transport", "sipstack/ua"},
	"sipstack/cmd/vbgw-media": {"sipstack/mediasrv", "sipstack/media", "sipstack/mctl", "sipstack/vbg"},
	"sipstack/b2b":            {"sipstack/ua", "sipstack/sdp", "sipstack/syntax", "sipstack/internal/shard", "sipstack/mctl"},
	// the proxy is a transaction user of its own: no UA code (design chapter 3)
	"sipstack/proxy":        {"sipstack/syntax", "sipstack/transaction", "sipstack/transport", "sipstack/resolve", "sipstack/internal/shard", "sipstack/obs"},
	"sipstack/cmd/sipproxy": {"sipstack/proxy", "sipstack/internal/clock", "sipstack/internal/shard", "sipstack/obs", "sipstack/resolve", "sipstack/syntax", "sipstack/transaction", "sipstack/transport"},
	"sipstack/ua": {
		"sipstack/resolve", "sipstack/auth", "sipstack/sdp", "sipstack/syntax", "sipstack/transport", "sipstack/transaction", "sipstack/internal/shard", "sipstack/obs",
	},
	"sipstack/transaction": {
		"sipstack/syntax", "sipstack/transport", "sipstack/internal/clock", "sipstack/internal/shard", "sipstack/obs",
	},
}

func TestPackageDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", "{{.ImportPath}}|{{join .Imports \",\"}}", "sipstack/...").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		parts := strings.SplitN(line, "|", 2)
		pkg := parts[0]
		if strings.HasPrefix(pkg, "sipstack/test/") {
			continue
		}
		ok, known := allowed[pkg]
		if !known {
			t.Errorf("%s has no entry in the dependency table", pkg)
			continue
		}
		for _, imp := range strings.Split(parts[1], ",") {
			if !strings.HasPrefix(imp, "sipstack/") {
				if strings.Contains(strings.Split(imp, "/")[0], ".") {
					t.Errorf("%s imports external package %s", pkg, imp)
				}
				continue
			}
			found := false
			for _, a := range ok {
				if a == imp {
					found = true
				}
			}
			if !found {
				t.Errorf("%s imports %s, which the dependency table does not allow", pkg, imp)
			}
		}
	}
}

// The signalling and media executables stay apart even transitively: vbgw
// links no RTP code, vbgw-media no SIP code (D-24).
// req: MCT-001
func TestProcessSplit(t *testing.T) {
	for bin, banned := range map[string][]string{
		"sipstack/cmd/vbgw":       {"sipstack/media", "sipstack/mediasrv", "sipstack/vbg"},
		"sipstack/cmd/vbgw-media": {"sipstack/ua", "sipstack/transaction", "sipstack/b2b"},
	} {
		out, err := exec.Command("go", "list", "-deps", bin).Output()
		if err != nil {
			t.Fatal(err)
		}
		for _, dep := range strings.Fields(string(out)) {
			for _, b := range banned {
				if dep == b {
					t.Errorf("%s links %s", bin, b)
				}
			}
		}
	}
}
