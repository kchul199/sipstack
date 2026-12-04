package depcheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"
)

// flagDefault finds the default of an int flag in a main package's source.
func flagDefault(t *testing.T, file, name string) int {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	v := -1
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok || len(c.Args) < 2 {
			return true
		}
		if sel, ok := c.Fun.(*ast.SelectorExpr); !ok || sel.Sel.Name != "Int" {
			return true
		}
		if lit, ok := c.Args[0].(*ast.BasicLit); ok && lit.Value == strconv.Quote(name) {
			if d, ok := c.Args[1].(*ast.BasicLit); ok {
				v, _ = strconv.Atoi(d.Value)
			}
		}
		return true
	})
	if v < 0 {
		t.Fatalf("%s: no -%s default", file, name)
	}
	return v
}

// The default limits of the two processes fit each other: every call may
// be an agent bridge of two legs (PRF-003, sizing.md).
// req: PRF-003
func TestDefaultLimitsFit(t *testing.T) {
	calls := flagDefault(t, "../../cmd/vbgw/main.go", "max-calls")
	legs := flagDefault(t, "../../cmd/vbgw-media/main.go", "max-calls")
	if legs < 2*calls {
		t.Fatalf("vbgw-media -max-calls %d < 2 x vbgw -max-calls %d", legs, calls)
	}
}
