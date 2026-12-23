package main

import (
	"strings"
	"testing"
)

// A memory cost past what argon2id takes (KiB in 32 bits) is refused, never wrapped around to a
// smaller one: 4194304 MiB would be 0 and 4194305 MiB would be 1 MiB.
func TestHashOwnerPasswordMemoryBounds(t *testing.T) {
	const pw = "correct horse battery"
	for _, mib := range []uint{0, maxArgon2MemMiB + 1, maxArgon2MemMiB + 2} {
		if h, err := hashOwnerPassword(pw, mib); err == nil || !strings.Contains(err.Error(), "--memory-mib must be from 1 to 4194303") {
			t.Errorf("%d MiB: hash %q, err %v; want the bound refused", mib, h, err)
		}
	}
	h, err := hashOwnerPassword(pw, defaultArgon2MemMiB)
	if err != nil || !strings.Contains(h, "$m=19456,") {
		t.Errorf("default: hash %q, err %v; want m=19456", h, err)
	}
}
