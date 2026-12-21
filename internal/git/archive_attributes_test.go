package git

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// bareMirror is a bare object store made by Open, as Mooring makes an app's, holding one commit of files with
// message as its commit message: what a fetch leaves, pushed by the real git from a work tree.
func bareMirror(t *testing.T, files map[string]string, message string) (*Repo, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	work := t.TempDir()
	run := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
			"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-q", "-b", "main")
	for name, content := range files {
		p := filepath.Join(work, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("add", "-A")
	run("commit", "-q", "-m", message)
	sha := run("rev-parse", "HEAD")
	r, err := Open(filepath.Join(t.TempDir(), "objects", "shop"))
	if err != nil {
		t.Fatal(err)
	}
	run("push", "-q", r.dir, "HEAD:"+StagedRef)
	return r, sha
}

// A commit's .gitattributes can't change what the checkout writes: with `export-subst` git archive would
// expand `$Format:%B$` in .env to the commit message (a 14-byte blob becoming as long as the message), and
// with `export-ignore` it would leave .env out, so the run dir kept the previous release's. Mooring checks the
// blob (CatFile) before the checkout: the run dir gets exactly that blob. Real git, bare store made by Open.
func TestAbuseArchiveIgnoresTheCommitsExportAttributes(t *testing.T) {
	const blob = "A=$Format:%B$\n"
	message := "release\n\n" + strings.Repeat("B=${X}${X}${X}\n", 2000)
	files := map[string]string{
		".gitattributes":     ".env export-subst\nsub/*.conf export-subst\nkeep.txt export-ignore\n*.ign export-ignore\n",
		".env":               blob,
		"sub/a.conf":         "v=$Format:%H$\n",
		"keep.txt":           "new\n",
		"cfg/settings.ign":   "new\n",
		"mooring.yaml":       "kind: App\n",
		"sub/.gitattributes": "* export-subst export-ignore\n",
	}
	r, sha := bareMirror(t, files, message)
	ctx := context.Background()
	if b, err := r.CatFile(ctx, sha, ".env"); err != nil || string(b) != blob {
		t.Fatalf("the blob: %q %v", b, err)
	}
	dest := t.TempDir()
	// The previous release's copies, which an export-ignore would leave in place.
	for _, rel := range []string{"keep.txt", "cfg/settings.ign"} {
		if err := os.MkdirAll(filepath.Join(dest, filepath.Dir(rel)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dest, rel), []byte("previous\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.ArchiveTo(ctx, sha, dest, nil); err != nil {
		t.Fatalf("archive: %v", err)
	}
	for rel, want := range files {
		got, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(rel)))
		if err != nil || string(got) != want {
			t.Errorf("%s in the run dir: %d bytes (%v), the commit holds %q", rel, len(got), err, want)
		}
	}
}

// Open writes the attributes into a store made before this release, keeps them when they are already there, and
// replaces anything else there whole.
func TestOpenWritesTheArchiveAttributes(t *testing.T) {
	r, _ := bareMirror(t, map[string]string{"f": "x\n"}, "m")
	path := filepath.Join(r.dir, "info", "attributes")
	check := func(when string) {
		t.Helper()
		if b, err := os.ReadFile(path); err != nil || string(b) != archiveAttributes {
			t.Fatalf("%s: info/attributes %q (%v)", when, b, err)
		}
	}
	check("made by Open")
	if err := os.WriteFile(path, []byte("* export-subst\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(r.dir); err != nil {
		t.Fatal(err)
	}
	check("opened again")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(r.dir); err != nil {
		t.Fatal(err)
	}
	check("removed, opened again")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(r.dir); err != nil {
		t.Fatal(err)
	}
	if fi2, err := os.Stat(path); err != nil || !os.SameFile(fi, fi2) {
		t.Errorf("an unchanged file was rewritten: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(r.dir, "info", ".attributes-*")); len(left) != 0 {
		t.Errorf("temporary files left: %q", left)
	}
}
