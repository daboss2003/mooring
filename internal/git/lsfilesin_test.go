package git

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// indexRepo is a bare object store made by Open holding one commit of files, written by the real git straight
// into a temporary index (no work tree), so a commit of thousands of files, or of names no file system takes,
// is made in well under a second. Paths are taken as written.
func indexRepo(t *testing.T, files map[string]string) (*Repo, string) {
	t.Helper()
	return indexRepoLinks(t, files, nil)
}

// indexRepoLinks is indexRepo with symbolic links too: links maps a path to the link's target.
func indexRepoLinks(t *testing.T, files, links map[string]string) (*Repo, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	r, err := Open(filepath.Join(t.TempDir(), "objects", "shop"))
	if err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(t.TempDir(), "index")
	gitc := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"--git-dir=" + r.dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_INDEX_FILE="+index,
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
			"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	blobs := map[string]string{}
	var info strings.Builder
	add := func(mode, name, content string) {
		b, ok := blobs[content]
		if !ok {
			b = gitc(content, "hash-object", "-w", "--stdin")
			blobs[content] = b
		}
		fmt.Fprintf(&info, "%s %s\t%s\x00", mode, b, name)
	}
	for name, content := range files {
		add("100644", name, content)
	}
	for name, target := range links {
		add("120000", name, target)
	}
	gitc(info.String(), "update-index", "-z", "--add", "--index-info")
	sha := gitc("", "commit-tree", gitc("", "write-tree"), "-m", "init")
	gitc("", "update-ref", StagedRef, sha)
	return r, sha
}

func lsIn(t *testing.T, r *Repo, sha, dir string) ([]string, bool) {
	t.Helper()
	names, cut, err := r.LsFilesIn(context.Background(), sha, dir)
	if err != nil {
		t.Fatalf("LsFilesIn(%q): %v", dir, err)
	}
	return names, cut
}

var lsInFiles = map[string]string{
	"site/index.html": "<p>", "site/.env": "A=1", "site/sub/b": "", "site2/c": "", "site.txt": "", "sit/g": "",
	"q/site": "", "top": "", "-x/d": "", "a*b/f": "", "axb/h": "", ":/e": "", "SITE/i": "",
}

// A folder lists the files under it, named from the repository root: never a sibling whose name starts the same
// way (site2, site.txt), never a file that has the folder's name. "" and "." are the whole tree. A folder the
// commit doesn't have is an empty list, not an error.
func TestLsFilesInListsTheFolderOnly(t *testing.T) {
	r, sha := indexRepo(t, lsInFiles)
	var all []string
	for f := range lsInFiles {
		all = append(all, f)
	}
	sort.Strings(all)
	for dir, want := range map[string][]string{
		"site":       {"site/.env", "site/index.html", "site/sub/b"},
		"site/sub":   {"site/sub/b"},
		"SITE":       {"SITE/i"},
		"-x":         {"-x/d"},
		"a*b":        {"a*b/f"},
		":":          {":/e"},
		"":           all,
		".":          all,
		"q/site":     nil,
		"top":        nil,
		"nope":       nil,
		"site/sub/b": nil,
	} {
		got, cut := lsIn(t, r, sha, dir)
		if !reflect.DeepEqual(got, want) || cut {
			t.Errorf("LsFilesIn(%q) = %q, cut %v; want %q", dir, got, cut, want)
		}
	}
}

// Abuse: build.dir names the folder, and a folder is a name, nothing else. Pathspec magic (":/" and ":(top)" are
// the repository root to git, ":(literal)" a plain path, the others refused by ls-tree with an error) and
// wildcards are taken as the characters they are: none of these folders exists, so each lists nothing.
func TestAbuseLsFilesInTakesTheFolderLiterally(t *testing.T) {
	r, sha := indexRepo(t, lsInFiles)
	for _, dir := range []string{
		":/site", ":(top)site", ":(literal)site", ":(glob)s*", ":(glob)site", ":!site", ":(exclude)site", ":^site",
		":(icase)site", ":(attr:x)site", "s*", "s?te", "[s]ite", "site*", "*", "**", "Site", "site/*",
	} {
		if got, cut := lsIn(t, r, sha, dir); len(got) != 0 || cut {
			t.Errorf("LsFilesIn(%q) = %q, cut %v; want nothing", dir, got, cut)
		}
	}
}

// Abuse: a folder that is not one clean, relative name of a folder in the tree is refused before git runs, and so
// is a commit that is not a full sha (a leading "-" would be an option to git).
func TestAbuseLsFilesInRefusesBadDirs(t *testing.T) {
	r, sha := indexRepo(t, lsInFiles)
	for _, dir := range []string{
		"/site", "/", "//site", "../site", "..", "site/..", "a/../site2", "site/../site2", "./site", "site/", "site//sub",
		"site/./sub", "site\x00x", "../../etc",
	} {
		if got, cut, err := r.LsFilesIn(context.Background(), sha, dir); err == nil || got != nil || cut {
			t.Errorf("LsFilesIn(%q) = %q, %v, %v; want an error", dir, got, cut, err)
		}
	}
	for _, s := range []string{"HEAD", "main", "-r", "--output=x", sha[:12], strings.ToUpper(sha), sha + ":site"} {
		if got, _, err := r.LsFilesIn(context.Background(), s, "site"); err == nil || got != nil {
			t.Errorf("LsFilesIn(sha %q) = %q, %v; want an error", s, got, err)
		}
	}
	missing := strings.Repeat("0", 40)
	if got, _, err := r.LsFilesIn(context.Background(), missing, "site"); err == nil || got != nil {
		t.Errorf("a commit the store doesn't have: %q, %v", got, err)
	}
}

// At most LsFilesCap names; cut says when git listed more. A folder of exactly LsFilesCap files is whole, and a
// small folder in a repository of many files is whole too.
func TestLsFilesInCap(t *testing.T) {
	for _, n := range []int{LsFilesCap, LsFilesCap + 1} {
		files := map[string]string{"small/.env": "A=1", "small/index.html": "<p>", "top": ""}
		for i := 0; i < n; i++ {
			files[fmt.Sprintf("big/f%05d", i)] = ""
		}
		r, sha := indexRepo(t, files)
		got, cut := lsIn(t, r, sha, "big")
		if len(got) != LsFilesCap || cut != (n > LsFilesCap) {
			t.Errorf("%d files: %d names, cut %v", n, len(got), cut)
		}
		for i, name := range got {
			if want := fmt.Sprintf("big/f%05d", i); name != want {
				t.Fatalf("%d files: name %d is %q, want %q", n, i, name, want)
			}
		}
		if got, cut := lsIn(t, r, sha, "small"); !reflect.DeepEqual(got, []string{"small/.env", "small/index.html"}) || cut {
			t.Errorf("%d files: the small folder: %q, cut %v", n, got, cut)
		}
		if got, cut := lsIn(t, r, sha, ""); len(got) != LsFilesCap || !cut {
			t.Errorf("%d files: the root: %d names, cut %v", n, len(got), cut)
		}
	}
}

// longNames is n paths under long/ of exactly size bytes each, in git's order.
func longNames(n, size int) []string {
	dir := "long/" + strings.Repeat(strings.Repeat("d", 200)+"/", 9)
	out := make([]string, n)
	for i := range out {
		name := dir + fmt.Sprintf("%05d", i)
		out[i] = name + strings.Repeat("f", size-len(name))
	}
	return out
}

// git's stdout is kept up to maxOutputBytes (run): a list of long names can pass that below LsFilesCap names.
// Then cut is true and the last name, cut in the middle, is dropped: every name returned is one of the commit's.
// A list of exactly maxOutputBytes is whole.
func TestLsFilesInOutputCap(t *testing.T) {
	const size = 1999 // 2000 bytes a name with its NUL
	names := longNames(4300, size)
	files := map[string]string{"small/.env": "A=1"}
	for _, n := range names {
		files[n] = ""
	}
	r, sha := indexRepo(t, files)
	start := time.Now()
	got, cut := lsIn(t, r, sha, "long")
	t.Logf("listed %d names in %v", len(got), time.Since(start))
	whole := maxOutputBytes / (size + 1)
	if !cut || len(got) != whole || !reflect.DeepEqual(got, names[:whole]) {
		t.Errorf("cut %v, %d names (want %d)", cut, len(got), whole)
		if len(got) > 0 {
			t.Errorf("last name: %d bytes %q…", len(got[len(got)-1]), got[len(got)-1][len(got[len(got)-1])-20:])
		}
	}
	if got, cut := lsIn(t, r, sha, "small"); !reflect.DeepEqual(got, []string{"small/.env"}) || cut {
		t.Errorf("the small folder: %q, cut %v", got, cut)
	}

	// Exactly maxOutputBytes: whole names to the last byte, nothing more from git.
	names = longNames(whole, size)
	last := "long/z"
	last += strings.Repeat("z", maxOutputBytes-whole*(size+1)-len(last)-1)
	files = map[string]string{last: ""}
	for _, n := range names {
		files[n] = ""
	}
	r, sha = indexRepo(t, files)
	got, cut = lsIn(t, r, sha, "long")
	if cut || len(got) != whole+1 || got[whole] != last {
		t.Errorf("a list of exactly %d bytes: cut %v, %d names", maxOutputBytes, cut, len(got))
	}
}

// A listing its context ends says so: the error is the context's.
func TestLsFilesInContext(t *testing.T) {
	r, sha := indexRepo(t, lsInFiles)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if got, cut, err := r.LsFilesIn(ctx, sha, "site"); !errors.Is(err, context.DeadlineExceeded) || got != nil || cut {
		t.Errorf("an ended context: %q %v %v", got, cut, err)
	}
}

// Abuse: CatFile and FileExists check the entry git finds for the path, so git must take the path as written.
// With pathspec magic, ":(top)evil" was the root's evil to that check (a regular file) while cat-file read the
// entry named ":(top)evil": a symbolic link, whose target CatFile returned.
func TestAbuseTreeEntryTakesThePathLiterally(t *testing.T) {
	r, sha := indexRepoLinks(t, map[string]string{"x": "plain", "evil": "plain", "q/x": "under q"},
		map[string]string{":(top)evil": "/etc/passwd", ":/evil": "/etc/passwd"})
	for _, p := range []string{":(top)evil", ":/evil", ":(top)x", ":/x", ":(literal)x", ":(glob)x", ":!x"} {
		if r.FileExists(context.Background(), sha, p) {
			t.Errorf("FileExists(%q) is true", p)
		}
		if b, err := r.CatFile(context.Background(), sha, p); err == nil {
			t.Errorf("CatFile(%q) = %q", p, b)
		}
	}
	if !r.FileExists(context.Background(), sha, "x") || !r.FileExists(context.Background(), sha, "q/x") {
		t.Error("a plain path is not found")
	}
}

// cut is set by the write that goes past cap, the first or a later one, and never by one that fits.
func TestCappedBufferCut(t *testing.T) {
	c := cappedBuffer{cap: 4}
	if _, err := c.Write([]byte("abcd")); err != nil || c.cut {
		t.Fatalf("a write that fits: cut %v %v", c.cut, err)
	}
	if n, _ := c.Write(nil); n != 0 || c.cut {
		t.Fatalf("an empty write at cap: cut %v", c.cut)
	}
	if n, _ := c.Write([]byte("e")); n != 1 || !c.cut || c.b.String() != "abcd" {
		t.Fatalf("a write past cap: cut %v %q", c.cut, c.b.String())
	}
	c = cappedBuffer{cap: 4}
	if n, _ := c.Write([]byte("abcde")); n != 5 || !c.cut || c.b.String() != "abcd" {
		t.Fatalf("one write past cap: cut %v %q", c.cut, c.b.String())
	}
}
