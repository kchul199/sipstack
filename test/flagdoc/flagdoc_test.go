// Package flagdoc keeps docs/flags.md equal to the -h output of the
// executables (DOC-004). After changing a flag:
//
//	go test ./test/flagdoc -update
package flagdoc

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite docs/flags.md from the executables' -h")

// binaries in the order of the document.
var binaries = []struct{ name, pkg, about string }{
	{"vbgw", "./cmd/vbgw", "SIP 시그널링과 B2BUA"},
	{"vbgw-media", "./cmd/vbgw-media", "RTP, SRTP, DTLS, 봇 엔진 연결"},
	{"sipproxy", "./cmd/sipproxy", "SIP proxy와 SBC"},
	{"echobot", "./cmd/echobot", "시험·랩용 에코 UAS"},
}

type fl struct{ name, typ, def, usage string }

var defaultRe = regexp.MustCompile(`\s*\(default (.*)\)$`)

// parse reads flag.PrintDefaults output: "  -name type" then usage lines
// that start with "    \t".
func parse(out string) []fl {
	var fs []fl
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "  -"):
			f := strings.Fields(strings.TrimSpace(line))
			x := fl{name: f[0]}
			if len(f) > 1 {
				x.typ = f[1]
			}
			// a one-letter name keeps its usage on the same line after a tab
			if i := strings.Index(line, "\t"); i > 0 {
				x.typ, x.usage = "", strings.TrimSpace(line[i+1:])
			}
			fs = append(fs, x)
		case strings.HasPrefix(line, "    \t") && len(fs) > 0:
			x := &fs[len(fs)-1]
			x.usage = strings.TrimSpace(x.usage + " " + strings.TrimSpace(line))
		}
	}
	for i := range fs {
		if m := defaultRe.FindStringSubmatch(fs[i].usage); m != nil {
			fs[i].def = m[1]
			fs[i].usage = defaultRe.ReplaceAllString(fs[i].usage, "")
		}
		if fs[i].typ == "" && fs[i].def == "" {
			fs[i].def = "false" // a bool flag
		}
	}
	return fs
}

func cell(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

func render(t *testing.T, root string) []byte {
	t.Helper()
	dir := t.TempDir()
	var b bytes.Buffer
	b.WriteString("# 플래그 참고표 (DOC-004)\n\n")
	b.WriteString("이 문서는 실행 파일의 `-h` 출력에서 만든다. 손으로 고치지 않는다. 플래그를 바꾼 뒤 `go test ./test/flagdoc -update`로 다시 만들고, CI가 둘이 같은지 본다.\n\n")
	b.WriteString("- 모든 플래그에 기본값이 있다. 기본값 칸이 비어 있으면 빈 문자열(끔)이다.\n")
	b.WriteString("- 잘못된 값이면 시작할 때 이유 한 줄과 종료 코드 2로 끝난다.\n")
	b.WriteString("- 비밀값(토큰, 비밀번호)은 플래그보다 환경 변수로 준다. `ps`에 보이지 않는다. 이름은 [runbook.md](runbook.md) 5장.\n")
	b.WriteString("- systemd에서는 `/etc/sipstack/<이름>.env`의 `ARGS`, 컨테이너에서는 명령 인자로 준다(D-58 ⑤). 예시는 `deploy/examples/`.\n")
	for _, x := range binaries {
		out := filepath.Join(dir, x.name)
		cmd := exec.Command("go", "build", "-o", out, x.pkg)
		cmd.Dir = root
		if o, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", x.name, err, o)
		}
		h, _ := exec.Command(out, "-h").CombinedOutput() // -h exits 0 (flag.ErrHelp)
		fs := parse(string(h))
		if len(fs) == 0 {
			t.Fatalf("%s -h: no flags in\n%s", x.name, h)
		}
		for i := range fs { // defaults that depend on the host the document is made on
			if fs[i].name == "-shards" && fs[i].def == strconv.Itoa(runtime.NumCPU()) && x.name == "echobot" {
				fs[i].def = "CPU 수"
			}
		}
		fmt.Fprintf(&b, "\n## %s\n\n%s. 플래그 %d개.\n\n| 플래그 | 형식 | 기본값 | 뜻 |\n| --- | --- | --- | --- |\n", x.name, x.about, len(fs))
		for _, f := range fs {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", f.name, cell(f.typ), cell(f.def), cell(f.usage))
		}
	}
	return b.Bytes()
}

// req: DOC-004
func TestFlagsDocument(t *testing.T) {
	if testing.Short() {
		t.Skip("builds four executables")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	want := render(t, root)
	path := filepath.Join(root, "docs", "flags.md")
	if *update {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("docs/flags.md differs from the executables' -h: run go test ./test/flagdoc -update")
	}
}

// req: DOC-004
func TestParseDefaults(t *testing.T) {
	out := "Usage of x:\n  -admin string\n    \taddress of /healthz\n  -drain duration\n    \ton SIGTERM: wait (default 2m0s)\n  -ice\n    \tanswer ICE\n  -max-calls int\n    \tcalls at most\n    \tsecond line (default 500)\n"
	fs := parse(out)
	if len(fs) != 4 || fs[0].def != "" || fs[1].def != "2m0s" || fs[1].usage != "on SIGTERM: wait" || fs[2].def != "false" || fs[3].usage != "calls at most second line" || fs[3].def != "500" {
		t.Fatalf("%+v", fs)
	}
}
