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
	"sipstack/sbc":            {"sipstack/syntax"},
	"sipstack/media":          {"sipstack/srtp", "sipstack/stun", "sipstack/dtls"},
	"sipstack/srtp":           {},
	"sipstack/dtls":           {},
	"sipstack/internal/shard": {"sipstack/internal/clock"},
	"sipstack/transport":      {"sipstack/syntax", "sipstack/internal/clock", "sipstack/obs", "sipstack/internal/certs", "sipstack/internal/wsframe", "sipstack/stun"},
	// TLS certificates: standard library only, so the media process may use it (D-24)
	"sipstack/internal/certs":          {},
	"sipstack/internal/certs/certtest": {},
	"sipstack/internal/tlsflag":        {"sipstack/internal/certs", "sipstack/transport"},
	"sipstack/obs":                     {"sipstack/syntax", "sipstack/internal/rtmetrics", "sipstack/internal/buildinfo"},
	"sipstack/internal/buildinfo":      {},
	// test tools: sipsim must stay independent of the stack (it checks the stack from outside)
	"sipstack/tools/sipsim": {},
	"sipstack/tools/soak":   {},
	"sipstack/tools/mkcert": {},
	"sipstack/cmd/echouas": {
		"sipstack/syntax", "sipstack/transport", "sipstack/transaction", "sipstack/internal/clock", "sipstack/internal/shard", "sipstack/obs", "sipstack/ua",
	},
	"sipstack/cmd/echobot": {"sipstack/dtls", "sipstack/internal/buildinfo",
		"sipstack/syntax", "sipstack/transport", "sipstack/transaction", "sipstack/internal/clock", "sipstack/internal/shard", "sipstack/obs", "sipstack/ua", "sipstack/bot", "sipstack/media", "sipstack/sdp", "sipstack/resolve",
		"sipstack/internal/tlsflag", "sipstack/internal/certs",
	},
	"sipstack/bot":            {"sipstack/sdp", "sipstack/media"},
	"sipstack/resolve":        {"sipstack/syntax"},
	"sipstack/mctl":           {},
	"sipstack/mediasrv":       {"sipstack/mctl", "sipstack/media", "sipstack/vbg", "sipstack/srtp", "sipstack/dtls"},
	"sipstack/vbg/pb":         {},
	"sipstack/vbg/ws":         {"sipstack/internal/wsframe"},
	"sipstack/vbg/grpc":       {},
	"sipstack/vbg":            {"sipstack/vbg/pb", "sipstack/vbg/ws", "sipstack/vbg/grpc"},
	"sipstack/cmd/vbgw":       {"sipstack/b2b", "sipstack/internal/clock", "sipstack/internal/shard", "sipstack/mctl", "sipstack/obs", "sipstack/resolve", "sipstack/syntax", "sipstack/transaction", "sipstack/transport", "sipstack/ua", "sipstack/internal/tlsflag", "sipstack/internal/certs", "sipstack/sdp", "sipstack/sbc", "sipstack/cdr", "sipstack/internal/adminapi", "sipstack/auth", "sipstack/internal/buildinfo"},
	"sipstack/cmd/vbgw-media": {"sipstack/mediasrv", "sipstack/media", "sipstack/mctl", "sipstack/vbg", "sipstack/internal/certs", "sipstack/srtp", "sipstack/internal/rtmetrics", "sipstack/dtls", "sipstack/internal/buildinfo"},
	"sipstack/b2b":            {"sipstack/ua", "sipstack/sdp", "sipstack/syntax", "sipstack/internal/shard", "sipstack/mctl", "sipstack/sbc", "sipstack/cdr", "sipstack/obs"},
	// records: obs for the masking rules only
	"sipstack/cdr":                {"sipstack/obs"},
	"sipstack/internal/adminapi":  {"sipstack/obs", "sipstack/internal/certs"},
	"sipstack/internal/wsframe":   {},
	"sipstack/internal/rtmetrics": {},
	"sipstack/stun":               {},
	// the proxy is a transaction user of its own: no UA code (design chapter 3)
	"sipstack/proxy":        {"sipstack/syntax", "sipstack/transaction", "sipstack/transport", "sipstack/resolve", "sipstack/internal/shard", "sipstack/obs", "sipstack/sbc"},
	"sipstack/cmd/sipproxy": {"sipstack/proxy", "sipstack/internal/clock", "sipstack/internal/shard", "sipstack/obs", "sipstack/resolve", "sipstack/syntax", "sipstack/transaction", "sipstack/transport", "sipstack/internal/tlsflag", "sipstack/internal/certs", "sipstack/sbc", "sipstack/internal/adminapi", "sipstack/internal/buildinfo"},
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
// links no RTP or bot code, vbgw-media no SIP code (D-24). vbgw-media is
// checked against an allow list, so a new dependency cannot slip in
// (design review D7).
// req: MCT-001, OPS-014
func TestProcessSplit(t *testing.T) {
	deps := func(bin string) []string {
		out, err := exec.Command("go", "list", "-deps", bin).Output()
		if err != nil {
			t.Fatal(err)
		}
		var mod []string
		for _, d := range strings.Fields(string(out)) {
			if strings.HasPrefix(d, "sipstack/") && d != bin {
				mod = append(mod, d)
			}
		}
		return mod
	}
	mediaOK := map[string]bool{"sipstack/internal/rtmetrics": true, "sipstack/mediasrv": true, "sipstack/media": true, "sipstack/mctl": true, "sipstack/internal/certs": true, "sipstack/srtp": true, "sipstack/stun": true, "sipstack/dtls": true, "sipstack/internal/buildinfo": true,
		"sipstack/internal/wsframe": true, // framing only, no SIP (WSK-012)
		"sipstack/vbg":              true, "sipstack/vbg/ws": true, "sipstack/vbg/grpc": true, "sipstack/vbg/pb": true}
	for _, d := range deps("sipstack/cmd/vbgw-media") {
		if !mediaOK[d] {
			t.Errorf("sipstack/cmd/vbgw-media links %s (allowed: media, mediasrv, mctl, vbg, srtp, stun, internal/certs, internal/wsframe)", d)
		}
	}
	// vbgw is checked against an allow list too, so media code such as srtp
	// cannot come in through a shared package (OPS-014, design review D9).
	// stun is here for SIP keepalives (OUT-004), wsframe for SIP over WS.
	sigOK := map[string]bool{}
	for _, p := range []string{"auth", "syntax", "obs", "cdr", "internal/clock", "internal/shard", "mctl", "sbc", "sdp", "resolve",
		"internal/certs", "internal/wsframe", "internal/rtmetrics", "stun", "transport", "transaction", "ua", "b2b", "internal/adminapi", "internal/tlsflag", "internal/buildinfo"} {
		sigOK["sipstack/"+p] = true
	}
	for _, d := range deps("sipstack/cmd/vbgw") {
		if !sigOK[d] {
			t.Errorf("sipstack/cmd/vbgw links %s, which is not on its allow list", d)
		}
	}
}
