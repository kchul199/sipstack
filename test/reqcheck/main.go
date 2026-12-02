// Command reqcheck compares `// req: ID` test tags with the requirement IDs in
// docs/requirements/*.md and reports requirements without a test (design ch. 13,
// requirements doc ch. 1).
//
// Usage: go run ./test/reqcheck [-prefix SYN,URI] [-strict] [root]
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	rowRe = regexp.MustCompile(`^\|\s*([A-Z][A-Z0-9]{1,4}-\d{2,3})\s*\|`)
	tagRe = regexp.MustCompile(`//\s*req:\s*(.+)$`)
	idRe  = regexp.MustCompile(`[A-Z][A-Z0-9]{1,4}-\d{2,3}`)
)

func main() {
	prefixes := flag.String("prefix", "", "comma separated ID prefixes to check (default: all)")
	skip := flag.String("skip", "", "comma separated IDs that are known to be open (other milestone, decision pending, document review); they are listed but do not fail -strict")
	strict := flag.Bool("strict", false, "exit 1 if any checked requirement has no test tag")
	evidence := flag.String("evidence", "", "a markdown file whose table rows | ID | ... | name requirements closed by lab evidence or review (no test tag needed)")
	flag.Parse()
	root := "."
	if flag.NArg() > 0 {
		root = flag.Arg(0)
	}
	files, _ := filepath.Glob(filepath.Join(root, "docs", "requirements", "*.md"))
	if len(files) == 0 {
		fmt.Fprintln(os.Stderr, "no docs/requirements/*.md")
		os.Exit(2)
	}
	want, err := rowIDs(files...)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	have := testTags(root)

	filter := func(id string) bool {
		if *prefixes == "" {
			return true
		}
		for _, p := range strings.Split(*prefixes, ",") {
			if strings.HasPrefix(id, strings.TrimSpace(p)+"-") {
				return true
			}
		}
		return false
	}
	byEvidence := map[string]bool{}
	if *evidence != "" {
		if byEvidence, err = rowIDs(*evidence); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	skipped := map[string]bool{}
	for _, id := range strings.Split(*skip, ",") {
		if id = strings.TrimSpace(id); id != "" {
			skipped[id] = true
		}
	}
	var missing, unknown, open, proved []string
	covered := 0
	for id := range want {
		if !filter(id) {
			continue
		}
		if len(have[id]) == 0 {
			if byEvidence[id] {
				proved = append(proved, id)
				covered++
				continue
			}
			if skipped[id] {
				open = append(open, id)
			} else {
				missing = append(missing, id)
			}
		} else {
			covered++
		}
	}
	for id := range have {
		if filter(id) && !want[id] {
			unknown = append(unknown, id)
		}
	}
	sort.Strings(missing)
	sort.Strings(unknown)
	sort.Strings(open)
	total := covered + len(missing) + len(open)
	fmt.Printf("covered %d of %d requirements\n", covered, total)
	if len(missing) > 0 {
		fmt.Println("no test tag:", strings.Join(missing, " "))
	}
	if len(proved) > 0 {
		sort.Strings(proved)
		fmt.Println("closed by evidence (-evidence):", strings.Join(proved, " "))
	}
	if len(open) > 0 {
		fmt.Println("known open (-skip):", strings.Join(open, " "))
	}
	if len(unknown) > 0 {
		fmt.Println("tag without requirement:", strings.Join(unknown, " "))
	}
	if *strict && (len(missing) > 0 || len(unknown) > 0) {
		os.Exit(1)
	}
}

// rowIDs collects the IDs of the table rows | ID | ... in the files.
func rowIDs(files ...string) (map[string]bool, error) {
	ids := map[string]bool{}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(b), "\n") {
			if m := rowRe.FindStringSubmatch(line); m != nil {
				ids[m[1]] = true
			}
		}
	}
	return ids, nil
}

// testTags maps each ID in a // req: tag of a _test.go file under root to
// the files that carry it.
func testTags(root string) map[string][]string {
	have := map[string][]string{}
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, line := range strings.Split(string(b), "\n") {
			if m := tagRe.FindStringSubmatch(line); m != nil {
				for _, id := range idRe.FindAllString(m[1], -1) {
					have[id] = append(have[id], p)
				}
			}
		}
		return nil
	})
	return have
}
