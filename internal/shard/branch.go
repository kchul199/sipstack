package shard

import (
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"strings"
)

// MagicCookie starts every RFC 3261 branch parameter.
const MagicCookie = "z9hG4bK"

// NewBranch returns "z9hG4bK" + shard id in hex + "." + 16 random hex digits
// (MAT-09). The shard id lets the receiver of a response find the owning
// shard in O(1).
func NewBranch(shardID int) string {
	var r [8]byte
	if _, err := rand.Read(r[:]); err != nil {
		panic("shard: no randomness: " + err.Error())
	}
	return MagicCookie + strconv.FormatInt(int64(shardID), 16) + "." + hex.EncodeToString(r[:])
}

// ShardOf extracts the shard id from a branch made by NewBranch.
func ShardOf(branch string) (int, bool) {
	if !strings.HasPrefix(branch, MagicCookie) {
		return 0, false
	}
	rest := branch[len(MagicCookie):]
	dot := strings.IndexByte(rest, '.')
	if dot <= 0 || dot > 8 {
		return 0, false
	}
	n, err := strconv.ParseInt(rest[:dot], 16, 32)
	if err != nil || n < 0 {
		return 0, false
	}
	return int(n), true
}

// seed is mixed into the Call-ID hash. It is random per process, so an
// attacker who can choose Call-IDs cannot aim them all at one shard
// (security review X-05). Call-ID routing only has to agree within one
// process, and responses find their shard through the branch.
var seed = func() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("shard: no randomness: " + err.Error())
	}
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}()

// Index maps a Call-ID to a shard in [0, n) with a seeded FNV-1a.
func Index(callID string, n int) int {
	if n <= 1 {
		return 0
	}
	h := uint32(2166136261) ^ seed
	for i := 0; i < len(callID); i++ {
		h ^= uint32(callID[i])
		h *= 16777619
	}
	// final mix (murmur3 fmix32): without it the low bits of h, which decide h%n
	// for a power-of-two n, would depend only on the low bits of the seed
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return int(h % uint32(n))
}
