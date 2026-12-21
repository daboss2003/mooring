package web

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/safefs"
)

// staleDockerignoreDir plants what a deploy before v0.35.0 could leave at the run dir's root .dockerignore:
// a commit's .dockerignore DIRECTORY (the prune emptied its files but never removed it), here with a file, a
// nested directory and a link out of the app directory still in it. It returns the link's target.
func staleDockerignoreDir(t *testing.T, rd string) string {
	t.Helper()
	writeFile(t, filepath.Join(rd, ".dockerignore", "x"), "from an old commit\n", 0o644)
	writeFile(t, filepath.Join(rd, ".dockerignore", "sub", "y"), "from an old commit\n", 0o644)
	outside := filepath.Join(t.TempDir(), "kept")
	writeFile(t, outside, "outside the app directory\n", 0o600)
	symlink(t, outside, filepath.Join(rd, ".dockerignore", "sub", "link"))
	return outside
}

const staleDockerignoreLine = "removed the .dockerignore directory an earlier deploy left in the app directory; Mooring writes its own .dockerignore file there"

// Mooring owns the run dir's root .dockerignore. A directory there (left by a deploy of a commit that had a
// .dockerignore directory, before the checkout left that name alone) is removed, with a line, and the file
// is written: every later deploy of a build app no longer fails on it. Nothing a link inside points at is
// touched.
func TestRootDockerignoreReplacesAStaleDirectory(t *testing.T) {
	rd := t.TempDir()
	outside := staleDockerignoreDir(t, rd)
	var lines []string
	want := withMooringIgnoreLines([]byte("node_modules\n"))
	if err := writeRootDockerignore(rd, want, func(l string) { lines = append(lines, l) }); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(rd, ".dockerignore"))
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("root .dockerignore: %v %v, want a regular file", fi, err)
	}
	if b, _ := os.ReadFile(filepath.Join(rd, ".dockerignore")); !bytes.Equal(b, want) {
		t.Errorf("root .dockerignore = %q, want %q", b, want)
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "outside the app directory\n" {
		t.Errorf("the link's target: %q %v", b, err)
	}
	if len(lines) != 1 || lines[0] != staleDockerignoreLine {
		t.Errorf("lines %q, want one: %q", lines, staleDockerignoreLine)
	}

	// A file there is written over as before, with no line; so is a missing one.
	lines = nil
	if err := writeRootDockerignore(rd, []byte("a\n"), func(l string) { lines = append(lines, l) }); err != nil || len(lines) != 0 {
		t.Fatalf("over a file: %v, lines %q", err, lines)
	}
	rd2 := t.TempDir()
	if err := writeRootDockerignore(rd2, []byte("a\n"), nil); err != nil {
		t.Fatalf("no file yet: %v", err)
	}
}

// A link at .dockerignore is not a directory Mooring left: it is refused, with why, and kept (nothing it
// points at is removed or written).
func TestRootDockerignoreRefusesALinkToADirectory(t *testing.T) {
	rd := t.TempDir()
	target := t.TempDir()
	writeFile(t, filepath.Join(target, "keep"), "kept\n", 0o644)
	symlink(t, target, filepath.Join(rd, ".dockerignore"))
	var lines []string
	err := writeRootDockerignore(rd, []byte("a\n"), func(l string) { lines = append(lines, l) })
	if !errors.Is(err, safefs.ErrSymlink) || !strings.Contains(err.Error(), ".dockerignore in the app directory is a symbolic link") {
		t.Fatalf("want the link refusal, got %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(rd, ".dockerignore")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was not kept: %v %v", fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(target, "keep")); err != nil || string(b) != "kept\n" {
		t.Errorf("the link's target directory was changed: %q %v", b, err)
	}
	if len(lines) != 0 {
		t.Errorf("lines %q", lines)
	}
}

// The deploy of a build app into such a run dir goes on (here up to the build, which the test runner
// refuses), with the line in its log.
func TestDeployReplacesAStaleDockerignoreDirectory(t *testing.T) {
	var outside string
	_, rd, err, out := deployFixture(t, map[string]string{
		"mooring.yaml": twoBuildsDef, "go.mod": "module x\n\ngo 1.23\n", "main.go": "package main\nfunc main(){}\n",
		".dockerignore": "node_modules\n",
	}, func(rd string) { outside = staleDockerignoreDir(t, rd) })
	if err == nil || !strings.Contains(err.Error(), "build failed") {
		t.Fatalf("expected the deploy to reach the build (write disabled), got %v\n%s", err, out)
	}
	if !strings.Contains(out, staleDockerignoreLine) {
		t.Errorf("no line in the deploy log:\n%s", out)
	}
	if b, rerr := os.ReadFile(filepath.Join(rd, ".dockerignore")); rerr != nil || !bytes.Equal(b, withMooringIgnoreLines([]byte("node_modules\n"))) {
		t.Errorf("root .dockerignore = %q %v", b, rerr)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Errorf("the link's target: %v", err)
	}
}

// The start-up rewrite of an earlier version's build ignore files (refreshBuildIgnores) replaces one too,
// and says so in Mooring's log.
func TestRefreshBuildIgnoresReplacesAStaleDockerignoreDirectory(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	sha := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir("shop"), map[string]string{"mooring.yaml": twoBuildsDef, ".dockerignore": "node_modules\n"})
	rd := e.srv.appRunDir("shop")
	writeFile(t, filepath.Join(rd, ".mooring", "Dockerfile.api"), "FROM scratch\n", 0o644)
	staleDockerignoreDir(t, rd)
	if err := e.srv.refreshBuildIgnores(context.Background(), "shop", sha); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(rd, ".dockerignore")); err != nil || !bytes.Equal(b, withMooringIgnoreLines([]byte("node_modules\n"))) {
		t.Errorf("root .dockerignore = %q %v", b, err)
	}
	if !strings.Contains(logs.String(), staleDockerignoreLine) || !strings.Contains(logs.String(), "app=shop") {
		t.Errorf("log:\n%s", logs.String())
	}
}
