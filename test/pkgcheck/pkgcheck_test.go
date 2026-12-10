// Package pkgcheck checks the packaging of the executables (PKG).
package pkgcheck

import (
	"bytes"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// build builds pkg into dir with its own empty build cache, the flags of
// deploy/docker/Dockerfile and a fixed version.
func build(t *testing.T, root, dir, pkg string) [32]byte {
	t.Helper()
	out := filepath.Join(dir, "bin")
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false",
		"-ldflags", "-s -w -buildid= -X sipstack/internal/buildinfo.Version=v0.0.0-test -X sipstack/internal/buildinfo.Commit=c -X sipstack/internal/buildinfo.Date=2026-01-01T00:00:00Z",
		"-o", out, pkg)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOCACHE="+filepath.Join(dir, "cache"), "GOFLAGS=")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(b)
}

// Two builds of the same commit, each from an empty cache in another
// directory, give the same bytes (PKG-010).
// req: PKG-010
func TestReproducibleBuild(t *testing.T) {
	if testing.Short() {
		t.Skip("two full builds")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	a := build(t, root, t.TempDir(), "./cmd/vbgw-media")
	b := build(t, root, t.TempDir(), "./cmd/vbgw-media")
	if !bytes.Equal(a[:], b[:]) {
		t.Fatalf("builds differ: %x %x", a, b)
	}
}
