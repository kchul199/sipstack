package depcheck

import (
	"os"
	"strings"
	"testing"
)

// req: FLT-006
// The reviewer's sign-off is the other half of this requirement; the test
// keeps the document from losing its recovery procedure.
func TestFatalRecoveryDocument(t *testing.T) {
	b, err := os.ReadFile("../../docs/operations-faults.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"recover로 잡히지 않는 오류", "### 절차", "restart: always", "OnFatal"} {
		if !strings.Contains(s, want) {
			t.Errorf("operations-faults.md lacks %q", want)
		}
	}
}
