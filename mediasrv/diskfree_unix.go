//go:build unix

package mediasrv

import "syscall"

// freeBytes is the space left for an unprivileged writer in dir's file system.
var freeBytes = func(dir string) (int64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	return int64(st.Bavail) * int64(st.Bsize), true //nolint:gosec // block counts fit
}
