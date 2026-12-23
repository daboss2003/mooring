package deploylog

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

// A value longer than any line a deploy hands to its Log is not a candidate: it could never match, and a
// strings.Replacer over megabytes of old strings is costly to build and to keep.
func TestNewMaskerSkipsValuesLongerThanALine(t *testing.T) {
	huge := strings.Repeat("A1b2C3d4", (1<<20)/8) // 1 MiB, one line (a keystore stored as base64)
	longLine := strings.Repeat("Zz9", (100<<10)/3+1)
	multi := "-----BEGIN TEST BLOCK-----\n" + longLine + "\nshortline-in-block\n-----END TEST BLOCK-----"
	atCap := strings.Repeat("q", maxSecretBytes)
	overCap := strings.Repeat("r", maxSecretBytes+1)
	// 36 KiB as written, 84 KiB in each percent-encoded form.
	slashes := strings.Repeat("a//", 12<<10)
	if len(url.QueryEscape(slashes)) <= maxSecretBytes || len(url.PathEscape(slashes)) <= maxSecretBytes || len(slashes) > maxSecretBytes {
		t.Fatal("the fixture must fit the cap as written and not once escaped")
	}
	secrets := []string{huge, multi, "s3cretValue!", atCap, overCap, slashes}

	cands := maskCandidates(secrets)
	for _, c := range cands {
		if len(c) > maxSecretBytes {
			t.Errorf("a candidate of %d bytes (%.16q…), want none over %d", len(c), c, maxSecretBytes)
		}
	}
	for _, want := range []string{"s3cretValue!", atCap, slashes, "shortline-in-block", "-----BEGIN TEST BLOCK-----", "-----END TEST BLOCK-----"} {
		if !slices.Contains(cands, want) {
			t.Errorf("no candidate %.24q (%d bytes)", want, len(want))
		}
	}

	mask := NewMasker(secrets, nil)
	for _, c := range []struct{ name, in, want string }{
		{"short secret", "token s3cretValue! end", "token [redacted] end"},
		{"value at the cap", "<" + atCap + ">", "<[redacted]>"},
		{"value under the cap, raw", "x " + slashes, "x [redacted]"},
		{"short line of a value with a long line", "  shortline-in-block", "  [redacted]"},
		{"long value left as it is", "x " + huge, "x " + huge},
		{"long line of a value left as it is", longLine, longLine},
		{"just over the cap left as it is", overCap, overCap},
	} {
		if got := mask(c.in); got != c.want {
			t.Errorf("%s: mask(%.32q… %d bytes) = %.32q… (%d bytes), want %.32q… (%d bytes)", c.name, c.in, len(c.in), got, len(got), c.want, len(c.want))
		}
	}
}

// The cap is no shorter than the longest line a deploy hands to a Log (internal/web cuts at 64 KiB before
// masking): a value that fits such a line is still masked.
func TestMaxSecretBytesFitsALine(t *testing.T) {
	if maxSecretBytes < 64<<10 {
		t.Fatalf("maxSecretBytes = %d, want at least 64 KiB", maxSecretBytes)
	}
}
