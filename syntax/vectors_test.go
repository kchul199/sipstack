package syntax

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The RFC 4475 and RFC 5118 messages live in ../testdata/<set>/<name>.sip
// (made by tools/extract_rfc_vectors.py); ../testdata/expect.tsv says what the
// parser must do with each.

type vecRow struct{ set, name, kind, code string }

func readExpect(tb testing.TB) []vecRow {
	f, err := os.Open("../testdata/expect.tsv")
	if err != nil {
		tb.Fatal(err)
	}
	defer f.Close()
	var rows []vecRow
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		if l == "" || l[0] == '#' {
			continue
		}
		c := strings.Split(l, "\t")
		r := vecRow{set: c[0], name: c[1], kind: c[2]}
		if len(c) > 3 {
			r.code = c[3]
		}
		rows = append(rows, r)
	}
	return rows
}

func vectorFiles(tb testing.TB) [][]byte {
	var out [][]byte
	for _, set := range []string{"rfc4475", "rfc5118"} {
		fs, _ := filepath.Glob("../testdata/" + set + "/*.sip")
		for _, f := range fs {
			b, err := os.ReadFile(f)
			if err != nil {
				tb.Fatal(err)
			}
			out = append(out, b)
		}
	}
	return out
}

var clRe = regexp.MustCompile(`(?im)^(content-length|l)([ \t]*:[ \t]*)\d+`)

// fixContentLength sets the Content-Length of a message to its real body length.
func fixContentLength(b []byte) []byte {
	i := bytes.Index(b, []byte("\r\n\r\n"))
	if i < 0 {
		return b
	}
	body := len(b) - (i + 4)
	head := clRe.ReplaceAll(b[:i], []byte("${1}${2}"+strconv.Itoa(body)))
	return append(append([]byte{}, head...), b[i:]...)
}

// req: SYN-072
// Every message file has exactly one row, and every row has a file.
func TestVectors_TableMatchesFiles(t *testing.T) {
	rows := readExpect(t)
	seen := map[string]bool{}
	for _, r := range rows {
		k := r.set + "/" + r.name
		if seen[k] {
			t.Errorf("duplicate row %s", k)
		}
		seen[k] = true
		if _, err := os.Stat("../testdata/" + k + ".sip"); err != nil {
			t.Errorf("row without file: %s", k)
		}
	}
	files := 0
	for _, set := range []string{"rfc4475", "rfc5118"} {
		fs, _ := filepath.Glob("../testdata/" + set + "/*.sip")
		for _, f := range fs {
			files++
			if k := set + "/" + strings.TrimSuffix(filepath.Base(f), ".sip"); !seen[k] {
				t.Errorf("file without row: %s", k)
			}
		}
	}
	if files != len(rows) || files != 61 {
		t.Errorf("%d files, %d rows, want 61 (49 + 12)", files, len(rows))
	}
}

func runVectors(t *testing.T, set string) {
	for _, r := range readExpect(t) {
		if r.set != set {
			continue
		}
		r := r
		t.Run(r.name, func(t *testing.T) {
			b, err := os.ReadFile("../testdata/" + r.set + "/" + r.name + ".sip")
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasSuffix(r.kind, "fixcl") {
				b = fixContentLength(b)
			}
			m, perr := ParseMessage(b, Limits{})
			switch r.kind {
			case "ok", "okfixcl":
				if perr != nil {
					t.Fatalf("want success: %v", perr)
				}
				// what we send out must parse again, to the same start line
				m2, err := ParseMessage(m.Bytes(), Limits{})
				if err != nil {
					t.Fatalf("re-parse of own output: %v\n%q", err, m.Bytes())
				}
				if m2.Method != m.Method || m2.StatusCode != m.StatusCode {
					t.Fatal("round trip changed the start line")
				}
			case "err", "errfixcl":
				pe, ok := perr.(*ParseError)
				if !ok {
					t.Fatalf("want error %q, got %v", r.code, perr)
				}
				if pe.Code.String() != r.code {
					t.Fatalf("error %q, want %q (%v)", pe.Code, r.code, pe)
				}
			case "either":
				_ = m
			default:
				t.Fatal("bad kind " + r.kind)
			}
		})
	}
}

// req: SYN-068, SYN-070, SYN-071
func TestVectors_RFC4475(t *testing.T) { runVectors(t, "rfc4475") }

// req: SYN-069
func TestVectors_RFC5118(t *testing.T) { runVectors(t, "rfc5118") }

// req: SYN-071
// None of the vectors makes the parser panic, whatever limits are set.
func TestVectors_NoPanicUnderLimits(t *testing.T) {
	lims := []Limits{{}, {MaxMessageSize: 300}, {MaxHeaders: 3}, {MaxHeaderLine: 40}, {MaxBody: 10}, {MaxViaHops: 1}}
	for i, b := range vectorFiles(t) {
		for j, l := range lims {
			func() {
				defer func() {
					if v := recover(); v != nil {
						t.Errorf("vector %d limits %d panicked: %v", i, j, v)
					}
				}()
				ParseMessage(b, l)
			}()
		}
		for cut := 0; cut < len(b); cut += 7 { // truncated copies
			ParseMessage(b[:cut], Limits{})
		}
	}
	_ = fmt.Sprint
}

// req: SYN-070
// The multipart message has NUL bytes in its binary part; framing by
// Content-Length must keep them (RFC 4475 §3.1.1.11).
func TestVectors_MultipartFraming(t *testing.T) {
	b, err := os.ReadFile("../testdata/rfc4475/mpart01.sip")
	if err != nil {
		t.Fatal(err)
	}
	m, perr := ParseMessage(b, Limits{})
	if perr != nil {
		t.Fatal(perr)
	}
	if len(m.Body) != 553 || bytes.Count(m.Body, []byte{0}) != 2 {
		t.Fatalf("body %d bytes with %d NUL, want 553 with 2", len(m.Body), bytes.Count(m.Body, []byte{0}))
	}
}
