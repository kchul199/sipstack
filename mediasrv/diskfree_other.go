//go:build !unix

package mediasrv

// freeBytes cannot tell here: recordings are not limited by free space.
var freeBytes = func(string) (int64, bool) { return 0, false }
