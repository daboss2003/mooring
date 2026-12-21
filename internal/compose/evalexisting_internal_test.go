package compose

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// evalExisting walks the path once: 32,000 components (the old version re-resolved every prefix,
// about 9.5 s through definition.Validate) take well under the bound.
func TestAbuse_EvalExistingIsLinear(t *testing.T) {
	rd := t.TempDir()
	long := filepath.Join(rd, strings.TrimSuffix(strings.Repeat("a/", 32000), "/"))
	start := time.Now()
	got := evalExisting(long)
	if d := time.Since(start); d > time.Second {
		t.Errorf("evalExisting of %d bytes took %s", len(long), d)
	}
	if !strings.HasSuffix(got, strings.TrimPrefix(long, rd)) {
		t.Errorf("the missing tail was not kept")
	}
}

// What evalExisting resolves: links met along the path (relative, absolute, chained, to a missing
// target), a file in the middle, a loop, and ".." in a link target, which is taken from where the
// link leads (as the kernel does).
func TestEvalExistingResolves(t *testing.T) {
	rd := t.TempDir()
	real := func(p string) string {
		r, err := filepath.EvalSymlinks(p)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	root := real(rd)
	mk := func(p string) {
		if err := os.MkdirAll(filepath.Join(rd, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ln := func(target, name string) {
		if err := os.Symlink(target, filepath.Join(rd, name)); err != nil {
			t.Fatal(err)
		}
	}
	mk("data/sub")
	mk("other/deep")
	ln("data", "rel")
	ln(filepath.Join(rd, "other"), "abs")
	ln("rel", "chain")
	ln("nothere", "dangling")
	ln("loop", "loop")
	ln("other/deep/..", "up")
	if err := os.WriteFile(filepath.Join(rd, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"data/sub":       root + "/data/sub",
		"rel/sub/x":      root + "/data/sub/x",
		"abs/deep/y":     root + "/other/deep/y",
		"chain/sub":      root + "/data/sub",
		"dangling/z":     root + "/nothere/z",
		"loop/x":         root + "/loop/x",
		"file/x":         root + "/file/x",
		"up/deep":        root + "/other/deep",
		"missing/a/../b": root + "/missing/b",
		"":               root,
		".":              root,
	} {
		if got := evalExisting(filepath.Join(rd, in)); got != want {
			t.Errorf("evalExisting(%q) = %q, want %q", in, got, want)
		}
	}
	if got := evalExisting("/"); got != "/" {
		t.Errorf("evalExisting(/) = %q", got)
	}
}

// A source is judged once per validation, however many entries name it (an anchor used many
// times, or one bind repeated): the file system is read for the first and the answer reused.
func TestJudgeIsCachedPerSource(t *testing.T) {
	calls := 0
	c := newConfiner("/var/lib/mooring-apps/shop", nil, nil, nil)
	inner := c.eval
	c.eval = func(p string) string { calls++; return inner(p) }
	for i := 0; i < 1000; i++ {
		c.judge("./data")
	}
	c.judge("./other")
	// One walk for each new source (the run dir itself was walked when the confiner was made).
	if calls != 2 {
		t.Errorf("the file system was read %d times for 2 sources", calls)
	}
}
