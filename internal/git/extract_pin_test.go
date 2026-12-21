package git

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// treeManifest lists every entry under root without following links: path, type and mode, and for a
// regular file its size and a short content hash. Sorted, one entry per line.
func treeManifest(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if rel == "." {
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%s %v", filepath.ToSlash(rel), fi.Mode())
		switch {
		case fi.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			h := sha256.Sum256(b)
			line += fmt.Sprintf(" %d %s", len(b), hex.EncodeToString(h[:4]))
		case fi.Mode()&fs.ModeSymlink != 0:
			dst, _ := os.Readlink(p)
			line += " -> " + dst
		}
		lines = append(lines, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func pinFixture(t *testing.T) (*Repo, string) {
	return gitFixture(t, func(dir string) {
		os.WriteFile(filepath.Join(dir, "README.md"), []byte("# app\n"), 0o644)
		os.MkdirAll(filepath.Join(dir, "bin"), 0o755)
		os.WriteFile(filepath.Join(dir, "bin", "run.sh"), []byte("#!/bin/sh\necho hi\n"), 0o755)
		os.MkdirAll(filepath.Join(dir, "src", "a", "b"), 0o755)
		os.WriteFile(filepath.Join(dir, "src", "a", "b", "c.go"), []byte("package b\n"), 0o644)
		os.WriteFile(filepath.Join(dir, "src", "empty"), nil, 0o644)
		os.MkdirAll(filepath.Join(dir, "data", "seed"), 0o755)
		os.WriteFile(filepath.Join(dir, "data", "seed", "rows.csv"), []byte("a,b\n"), 0o644)
	})
}

// A checkout into an empty run dir produces exactly these files and modes (pinned from the
// implementation before extraction went through internal/safefs).
func TestArchiveCheckoutPinned(t *testing.T) {
	old := syscall.Umask(0o022) // mooring.service runs with systemd's default umask
	t.Cleanup(func() { syscall.Umask(old) })
	r, sha := pinFixture(t)
	dest := t.TempDir()
	if err := r.ArchiveTo(context.Background(), sha, dest, nil); err != nil {
		t.Fatal(err)
	}
	const want = `README.md -rw-r--r-- 6 5f159077
bin drwxr-x---
bin/run.sh -rwxr-xr-x 18 29900186
data drwxr-x---
data/seed drwxr-x---
data/seed/rows.csv -rw-r--r-- 4 5be08c96
src drwxr-x---
src/a drwxr-x---
src/a/b drwxr-x---
src/a/b/c.go -rw-r--r-- 10 983aab87
src/empty -rw-r--r-- 0 e3b0c442`
	if got := treeManifest(t, dest); got != want {
		t.Errorf("checkout:\n%s\n\nwant:\n%s", got, want)
	}
}

// A checkout over the previous deploy's files: contents are replaced, an existing directory keeps its
// mode, and an untracked file in it is left alone.
func TestArchiveRecheckoutPinned(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	r, sha := pinFixture(t)
	dest := t.TempDir()
	os.WriteFile(filepath.Join(dest, "README.md"), []byte("previous deploy, longer than the new one\n"), 0o644)
	os.Mkdir(filepath.Join(dest, "data"), 0o755)
	os.WriteFile(filepath.Join(dest, "data", "app.db"), []byte("container data\n"), 0o600)
	if err := r.ArchiveTo(context.Background(), sha, dest, nil); err != nil {
		t.Fatal(err)
	}
	const want = `README.md -rw-r--r-- 6 5f159077
bin drwxr-x---
bin/run.sh -rwxr-xr-x 18 29900186
data drwxr-xr-x
data/app.db -rw------- 15 bc5a0a46
data/seed drwxr-x---
data/seed/rows.csv -rw-r--r-- 4 5be08c96
src drwxr-x---
src/a drwxr-x---
src/a/b drwxr-x---
src/a/b/c.go -rw-r--r-- 10 983aab87
src/empty -rw-r--r-- 0 e3b0c442`
	if got := treeManifest(t, dest); got != want {
		t.Errorf("re-checkout:\n%s\n\nwant:\n%s", got, want)
	}
}
