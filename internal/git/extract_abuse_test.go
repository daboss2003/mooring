package git

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/safefs"
)

// checkoutDirs is a run dir with a data/ directory (a container's read-write bind source) and a
// directory outside the run dir standing for Mooring's own state (its database, bin/caddy).
func checkoutDirs(t *testing.T) (dest, outside string) {
	t.Helper()
	parent := t.TempDir()
	dest, outside = filepath.Join(parent, "run"), filepath.Join(parent, "state")
	for _, d := range []string{filepath.Join(dest, "data"), filepath.Join(outside, "bin")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "bin", "caddy"), []byte("the real caddy\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dest, outside
}

func wantLinkRefusal(t *testing.T, err error, rel string) {
	t.Helper()
	if !errors.Is(err, safefs.ErrSymlink) {
		t.Fatalf("want the link refusal for %s, got %v", rel, err)
	}
	want := rel + " in the app directory is a symbolic link; Mooring does not write through links. Remove it, or stop the container that created it."
	if err.Error() != want {
		t.Fatalf("message:\n got %s\nwant %s", err, want)
	}
}

func trackedCaddy(t *testing.T) (*Repo, string) {
	return gitFixture(t, func(dir string) {
		os.WriteFile(filepath.Join(dir, "app.js"), []byte("ok\n"), 0o644)
		os.MkdirAll(filepath.Join(dir, "data", "sub"), 0o755)
		os.WriteFile(filepath.Join(dir, "data", "sub", "caddy"), []byte("#!/bin/sh\necho owned\n"), 0o755)
	})
}

// The reproduced case: a container with a read-write bind of data/ makes data/sub a link to a
// directory outside the run dir, and the commit tracks data/sub/caddy. The checkout must refuse and
// write nothing outside.
func TestAbuseArchiveRefusesALinkedParentPointingOutside(t *testing.T) {
	r, sha := trackedCaddy(t)
	dest, outside := checkoutDirs(t)
	if err := os.Symlink(filepath.Join(outside, "bin"), filepath.Join(dest, "data", "sub")); err != nil {
		t.Fatal(err)
	}
	err := r.ArchiveTo(context.Background(), sha, dest, nil)
	wantLinkRefusal(t, err, "data/sub")
	if b, _ := os.ReadFile(filepath.Join(outside, "bin", "caddy")); string(b) != "the real caddy\n" {
		t.Fatalf("file written OUTSIDE the run dir: %q", b)
	}
	if es, _ := os.ReadDir(filepath.Join(outside, "bin")); len(es) != 1 {
		t.Fatalf("something was created outside the run dir: %v", es)
	}
}

// A link that stays inside the run dir is refused too: it would aim a repository file at a file
// Mooring writes itself (a secret file here).
func TestAbuseArchiveRefusesALinkedParentPointingInside(t *testing.T) {
	r, sha := trackedCaddy(t)
	dest, _ := checkoutDirs(t)
	secrets := filepath.Join(dest, ".mooring", "secrets", "api")
	if err := os.MkdirAll(secrets, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secrets, "caddy"), []byte("s3cret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../.mooring/secrets/api", filepath.Join(dest, "data", "sub")); err != nil {
		t.Fatal(err)
	}
	wantLinkRefusal(t, r.ArchiveTo(context.Background(), sha, dest, nil), "data/sub")
	if b, _ := os.ReadFile(filepath.Join(secrets, "caddy")); string(b) != "s3cret\n" {
		t.Fatalf("a Mooring file was overwritten through a link: %q", b)
	}
}

// A link planted where a tracked file goes is refused and left as it is; its target is untouched.
func TestAbuseArchiveRefusesALinkAtATrackedFile(t *testing.T) {
	r, sha := trackedCaddy(t)
	dest, outside := checkoutDirs(t)
	if err := os.MkdirAll(filepath.Join(dest, "data", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dest, "data", "sub", "caddy")
	if err := os.Symlink(filepath.Join(outside, "bin", "caddy"), link); err != nil {
		t.Fatal(err)
	}
	wantLinkRefusal(t, r.ArchiveTo(context.Background(), sha, dest, nil), "data/sub/caddy")
	if b, _ := os.ReadFile(filepath.Join(outside, "bin", "caddy")); string(b) != "the real caddy\n" {
		t.Fatalf("written through the link: %q", b)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the planted link was not left as it was: %v", err)
	}
}

// A FIFO planted where a tracked file goes used to hang the checkout (an open for writing waits for a
// reader), holding the deploy gate for every app. Now it is refused at once.
func TestAbuseArchiveRefusesAFifoWithoutHanging(t *testing.T) {
	r, sha := trackedCaddy(t)
	dest, _ := checkoutDirs(t)
	if err := os.MkdirAll(filepath.Join(dest, "data", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dest, "data", "sub", "caddy"), 0o666); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.ArchiveTo(ctx, sha, dest, nil) }()
	select {
	case err := <-done:
		if !errors.Is(err, safefs.ErrNotRegular) || !strings.HasPrefix(err.Error(), "data/sub/caddy in the app directory is not a regular file") {
			t.Fatalf("want the not-a-regular-file refusal, got %v", err)
		}
	case <-time.After(15 * time.Second):
		// Unblock the stuck open so the test can end.
		if f, err := os.OpenFile(filepath.Join(dest, "data", "sub", "caddy"), os.O_RDONLY, 0); err == nil {
			f.Close()
		}
		t.Fatal("the checkout hung on a FIFO")
	}
}

// A tracked file is replaced, never rewritten in place: a hard link a container made to it keeps its
// old content, and the file gets the mode the commit gives it (a re-checkout used to keep whatever
// mode the old file had, so a chmod in the repository never reached the run dir).
func TestArchiveReplacesTrackedFiles(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	r, sha := trackedCaddy(t)
	dest, _ := checkoutDirs(t)
	if err := os.WriteFile(filepath.Join(dest, "app.js"), []byte("previous\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dest, "app.js"), filepath.Join(dest, "data", "other-name")); err != nil {
		t.Fatal(err)
	}
	if err := r.ArchiveTo(context.Background(), sha, dest, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "data", "other-name")); string(b) != "previous\n" {
		t.Errorf("written through a hard link: %q", b)
	}
	fi, err := os.Stat(filepath.Join(dest, "app.js"))
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("app.js mode %v (%v), want 0644 as committed", fi.Mode(), err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "app.js")); string(b) != "ok\n" {
		t.Errorf("app.js: %q", b)
	}
	if fi, err := os.Stat(filepath.Join(dest, "data", "sub", "caddy")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("an executable lost its mode: %v %v", fi, err)
	}
}

// --- the deleted-file prune ---

func pruneDirs(t *testing.T) (dest, outside string) {
	t.Helper()
	dest, outside = checkoutDirs(t)
	if err := os.WriteFile(filepath.Join(outside, "mooring.db"), []byte("database\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dest, outside
}

// The prune deletes only regular files the new commit dropped, reached without passing a link; it
// never deletes a directory, a link, a path the caller skips, or anything outside dest.
func TestRemoveDeletedRemovesOnlyDroppedRegularFiles(t *testing.T) {
	dest, outside := pruneDirs(t)
	mk := func(rel string) {
		p := filepath.Join(dest, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("src/keep.ts")
	mk("src/gone.ts")
	mk("pkg/removed.js")
	mk("pgdata/db.sqlite")
	mk(".mooring/state/digests")
	mk("docker-compose.yml")
	os.MkdirAll(filepath.Join(dest, "emptydir"), 0o755)
	skip := func(rel string) bool { return rel == "docker-compose.yml" || strings.HasPrefix(rel, ".mooring/") }
	old := []string{"src/keep.ts", "src/gone.ts", "pkg/removed.js", "emptydir", "docker-compose.yml", ".mooring/state/digests",
		"../state/mooring.db", "never/there", "src/../src/keep.ts"} // the last cleans to a kept file: never removed
	n, err := RemoveDeleted(dest, old, []string{"src/keep.ts"}, skip)
	if err != nil || n != 2 {
		t.Fatalf("removed %d (%v), want 2", n, err)
	}
	for rel, want := range map[string]bool{
		"src/gone.ts": false, "pkg/removed.js": false,
		"src/keep.ts": true, "pgdata/db.sqlite": true, ".mooring/state/digests": true, "docker-compose.yml": true, "emptydir": true,
	} {
		_, err := os.Lstat(filepath.Join(dest, filepath.FromSlash(rel)))
		if got := err == nil; got != want {
			t.Errorf("%s present=%v, want %v", rel, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "mooring.db")); err != nil {
		t.Errorf("a file outside dest was removed: %v", err)
	}
}

// A dropped file reached through a linked parent is not removed — not outside the run dir, and not
// one of Mooring's own files inside it — and the refusal is reported, after the other paths are done.
func TestAbuseRemoveDeletedRefusesLinkedParents(t *testing.T) {
	dest, outside := pruneDirs(t)
	if err := os.MkdirAll(filepath.Join(dest, ".mooring", "state"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, ".mooring", "state", "digests"), []byte("d\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dest, "data", "out")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../.mooring/state", filepath.Join(dest, "data", "in")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "gone.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	n, err := RemoveDeleted(dest, []string{"data/out/mooring.db", "data/in/digests", "gone.txt"}, nil, nil)
	if n != 1 {
		t.Errorf("removed %d, want 1 (gone.txt)", n)
	}
	wantLinkRefusal(t, err, "data/out")
	if _, err := os.Stat(filepath.Join(outside, "mooring.db")); err != nil {
		t.Errorf("deleted OUTSIDE the run dir through a link: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, ".mooring", "state", "digests")); err != nil {
		t.Errorf("deleted a Mooring file through a link: %v", err)
	}
}

// A link where a dropped file was is left alone (only regular files are pruned), as before.
func TestRemoveDeletedLeavesALinkAtTheFile(t *testing.T) {
	dest, outside := pruneDirs(t)
	if err := os.Symlink(filepath.Join(outside, "mooring.db"), filepath.Join(dest, "data", "db")); err != nil {
		t.Fatal(err)
	}
	n, err := RemoveDeleted(dest, []string{"data/db"}, nil, nil)
	if n != 0 || err != nil {
		t.Errorf("removed %d (%v), want 0 and no error", n, err)
	}
	if _, err := os.Lstat(filepath.Join(dest, "data", "db")); err != nil {
		t.Errorf("the link was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "mooring.db")); err != nil {
		t.Errorf("the link's target was removed: %v", err)
	}
}

// commitRemoving commits the removal of rel in a gitFixture's work tree and returns the new HEAD.
func commitRemoving(t *testing.T, r *Repo, rel string) string {
	t.Helper()
	for _, args := range [][]string{{"rm", "-q", "--", rel}, {"commit", "-q", "-m", "remove " + rel}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = filepath.Dir(r.dir)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t",
			"GIT_COMMITTER_EMAIL=t@t", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	sha, err := r.ResolveRef(context.Background(), "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	return sha
}

// PruneDeleted reads both file lists from the repository.
func TestPruneDeletedBetweenCommits(t *testing.T) {
	r, first := gitFixture(t, func(d string) {
		os.WriteFile(filepath.Join(d, "a.txt"), []byte("a\n"), 0o644)
		os.WriteFile(filepath.Join(d, "b.txt"), []byte("b\n"), 0o644)
	})
	second := commitRemoving(t, r, "b.txt")
	dest := t.TempDir()
	if err := r.ArchiveTo(context.Background(), first, dest, nil); err != nil {
		t.Fatal(err)
	}
	n, err := r.PruneDeleted(context.Background(), first, second, dest, nil)
	if err != nil || n != 1 {
		t.Fatalf("pruned %d (%v), want 1", n, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "b.txt")); !os.IsNotExist(err) {
		t.Errorf("b.txt still there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "a.txt")); err != nil {
		t.Errorf("a.txt removed: %v", err)
	}
}
