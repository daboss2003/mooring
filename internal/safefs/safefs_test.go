//go:build linux || darwin

package safefs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

// layout is a temp parent holding the root and a directory outside it that must never change.
type layout struct {
	parent, root, outside string
}

func newLayout(t *testing.T) layout {
	t.Helper()
	parent := t.TempDir()
	l := layout{parent: parent, root: filepath.Join(parent, "root"), outside: filepath.Join(parent, "outside")}
	for _, d := range []string{l.root, l.outside} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(l.outside, "keep"), []byte("outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return l
}

func (l layout) mkdir(t *testing.T, rel string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(l.root, rel), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (l layout) link(t *testing.T, target, rel string) {
	t.Helper()
	if err := os.Symlink(target, filepath.Join(l.root, rel)); err != nil {
		t.Fatal(err)
	}
}

// manifest lists everything under dir without following links (type, mode, content hash).
func manifest(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		line := fmt.Sprintf("%s %v", rel, fi.Mode())
		if fi.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			h := sha256.Sum256(b)
			line += " " + hex.EncodeToString(h[:6])
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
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

// guard records the outside directory and the parent's entries, and fails the test if either changes.
func (l layout) guard(t *testing.T) func() {
	t.Helper()
	before := manifest(t, l.outside)
	entries := func() string {
		es, _ := os.ReadDir(l.parent)
		var n []string
		for _, e := range es {
			n = append(n, e.Name())
		}
		return strings.Join(n, ",")
	}
	beforeParent := entries()
	return func() {
		t.Helper()
		if got := manifest(t, l.outside); got != before {
			t.Errorf("the directory outside the root changed:\n%s\nwas:\n%s", got, before)
		}
		if got := entries(); got != beforeParent {
			t.Errorf("entries next to the root changed: %s, was %s", got, beforeParent)
		}
	}
}

func setHook(t *testing.T, h func(step, rel string)) {
	t.Helper()
	hook = h
	t.Cleanup(func() { hook = nil })
}

func wantKind(t *testing.T, err error, kind error, path string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("want a *safefs.Error (%v at %q), got %T %v", kind, path, err, err)
	}
	if !errors.Is(err, kind) {
		t.Fatalf("want %v, got %v", kind, err)
	}
	if e.Path != path {
		t.Fatalf("error names %q, want %q (%v)", e.Path, path, err)
	}
}

func umask(t *testing.T, m int) {
	old := syscall.Umask(m)
	t.Cleanup(func() { syscall.Umask(old) })
}

func mode(t *testing.T, p string) fs.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

func ino(t *testing.T, p string) uint64 {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

// --- normal behaviour ---

func TestWriteFileCreatesParentsAndSetsTheModeExactly(t *testing.T) {
	umask(t, 0o022)
	l := newLayout(t)
	if err := WriteFile(l.root, "a/b/c.conf", []byte("c\n"), WriteOptions{Perm: 0o644, DirPerm: 0o755}); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, filepath.Join(l.root, "a")); m != fs.ModeDir|0o755 {
		t.Errorf("new parent mode %v, want drwxr-xr-x", m)
	}
	if m := mode(t, filepath.Join(l.root, "a/b/c.conf")); m != 0o644 {
		t.Errorf("file mode %v, want 0644", m)
	}
	if b, _ := os.ReadFile(filepath.Join(l.root, "a/b/c.conf")); string(b) != "c\n" {
		t.Errorf("content %q", b)
	}
	// The file mode is exact whatever the umask; new directories follow the umask like os.MkdirAll.
	umask(t, 0o077)
	if err := WriteFile(l.root, "x/y.conf", []byte("y"), WriteOptions{Perm: 0o644, DirPerm: 0o755}); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, filepath.Join(l.root, "x/y.conf")); m != 0o644 {
		t.Errorf("file mode under umask 077: %v, want 0644", m)
	}
	if m := mode(t, filepath.Join(l.root, "x")); m != fs.ModeDir|0o700 {
		t.Errorf("new dir under umask 077: %v, want drwx------", m)
	}
	// Nothing but the written file is left behind (no temporary file).
	es, _ := os.ReadDir(filepath.Join(l.root, "a/b"))
	if len(es) != 1 {
		t.Errorf("a temporary file was left behind: %v", es)
	}
}

func TestWriteFileReplacesAnExistingFile(t *testing.T) {
	l := newLayout(t)
	p := filepath.Join(l.root, "f")
	if err := os.WriteFile(p, []byte("old old old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A second name for the old file: it must keep the old content (the file is replaced, never
	// rewritten in place, so a hard link a container made can't redirect the write).
	if err := os.Link(p, filepath.Join(l.root, "hard")); err != nil {
		t.Fatal(err)
	}
	before := ino(t, p)
	if err := WriteFile(l.root, "f", []byte("new\n"), WriteOptions{Perm: 0o644}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "new\n" {
		t.Errorf("content %q", b)
	}
	if m := mode(t, p); m != 0o644 {
		t.Errorf("mode %v, want 0644", m)
	}
	if ino(t, p) == before {
		t.Error("the file was rewritten in place, not replaced")
	}
	if b, _ := os.ReadFile(filepath.Join(l.root, "hard")); string(b) != "old old old\n" {
		t.Errorf("the hard link's file was written through: %q", b)
	}
}

func TestWriteFromStreamsAndNeedsTheParentWithoutDirPerm(t *testing.T) {
	l := newLayout(t)
	big := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB
	if err := WriteFrom(l.root, "big.bin", bytes.NewReader(big), WriteOptions{Perm: 0o755, NoSync: true}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(l.root, "big.bin")); !bytes.Equal(b, big) {
		t.Errorf("streamed content differs (%d bytes)", len(b))
	}
	err := WriteFile(l.root, "missing/f", []byte("x"), WriteOptions{Perm: 0o644})
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing parent without DirPerm: want ErrNotExist, got %v", err)
	}
	// A reader that fails leaves nothing behind.
	err = WriteFrom(l.root, "partial", io.MultiReader(strings.NewReader("half"), errReader{}), WriteOptions{Perm: 0o644})
	if err == nil {
		t.Fatal("a failing reader must fail the write")
	}
	if _, serr := os.Lstat(filepath.Join(l.root, "partial")); !os.IsNotExist(serr) {
		t.Error("a failed write left the destination")
	}
	if es, _ := os.ReadDir(l.root); len(es) != 1 {
		t.Errorf("a failed write left a temporary file: %v", es)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestMkdirAllLeavesExistingModesAndEnsureDirSetsTheLast(t *testing.T) {
	umask(t, 0o022)
	l := newLayout(t)
	if err := os.MkdirAll(filepath.Join(l.root, "old/inner"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := MkdirAll(l.root, "old/inner/new/deeper", 0o750); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, filepath.Join(l.root, "old/inner")); m != fs.ModeDir|0o700 {
		t.Errorf("an existing directory's mode changed: %v", m)
	}
	if m := mode(t, filepath.Join(l.root, "old/inner/new/deeper")); m != fs.ModeDir|0o750 {
		t.Errorf("new directory %v, want drwxr-x---", m)
	}
	if err := EnsureDir(l.root, "old/inner", 0o755); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, filepath.Join(l.root, "old/inner")); m != fs.ModeDir|0o755 {
		t.Errorf("EnsureDir left %v, want drwxr-xr-x", m)
	}
	if m := mode(t, filepath.Join(l.root, "old")); m != fs.ModeDir|0o700 {
		t.Errorf("EnsureDir changed a parent: %v", m)
	}
	if err := EnsureDir(l.root, "fresh/one", 0o755); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, filepath.Join(l.root, "fresh/one")); m != fs.ModeDir|0o755 {
		t.Errorf("EnsureDir new dir %v", m)
	}
	// A file where a directory is wanted.
	if err := os.WriteFile(filepath.Join(l.root, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	wantKind(t, MkdirAll(l.root, "file/sub", 0o755), ErrNotDir, "file")
	wantKind(t, EnsureDir(l.root, "file", 0o755), ErrNotDir, "file")
}

func TestRemoveLstatOpenReadFile(t *testing.T) {
	l := newLayout(t)
	l.mkdir(t, "d")
	if err := os.WriteFile(filepath.Join(l.root, "d/f"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadFile(l.root, "d/f"); err != nil || string(b) != "hello" {
		t.Fatalf("ReadFile: %q %v", b, err)
	}
	fi, err := Lstat(l.root, "d/f")
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != 5 || fi.Name() != "f" {
		t.Fatalf("Lstat: %v %v", fi, err)
	}
	if fi, err := Lstat(l.root, "d"); err != nil || !fi.IsDir() {
		t.Fatalf("Lstat dir: %v %v", fi, err)
	}
	if _, err := Lstat(l.root, "d/none"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Lstat missing: %v", err)
	}
	wantKind(t, func() error { _, err := Open(l.root, "d"); return err }(), ErrNotRegular, "d")
	if err := Remove(l.root, "d/f"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(l.root, "d/f")); !os.IsNotExist(err) {
		t.Error("Remove left the file")
	}
	if err := Remove(l.root, "d/f"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Remove of a missing file: %v", err)
	}
	wantKind(t, Remove(l.root, "d"), ErrNotRegular, "d")
	if _, err := os.Stat(filepath.Join(l.root, "d")); err != nil {
		t.Error("Remove removed a directory")
	}
}

// The root itself is Mooring's own path and is resolved normally (it may sit behind a link, as
// /var does on macOS); only what is inside it is untrusted.
func TestRootBehindALinkIsUsed(t *testing.T) {
	l := newLayout(t)
	alias := filepath.Join(l.parent, "alias")
	if err := os.Symlink(l.root, alias); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(alias, "f", []byte("x"), WriteOptions{Perm: 0o644}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(l.root, "f")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(filepath.Join(l.parent, "none"), "f", []byte("x"), WriteOptions{Perm: 0o644}); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing root: %v", err)
	}
}

// --- abuse: planted links ---

// ops runs every function against rel, returning the error of each.
func ops(root, rel string) map[string]error {
	out := map[string]error{}
	out["WriteFile"] = WriteFile(root, rel, []byte("planted\n"), WriteOptions{Perm: 0o644})
	out["WriteFile+parents"] = WriteFile(root, rel, []byte("planted\n"), WriteOptions{Perm: 0o644, DirPerm: 0o755})
	out["WriteFrom"] = WriteFrom(root, rel, strings.NewReader("planted\n"), WriteOptions{Perm: 0o644, DirPerm: 0o750, NoSync: true})
	out["MkdirAll"] = MkdirAll(root, rel, 0o755)
	out["EnsureDir"] = EnsureDir(root, rel, 0o777)
	out["Remove"] = Remove(root, rel)
	_, out["Lstat"] = Lstat(root, rel)
	f, err := Open(root, rel)
	if f != nil {
		f.Close()
	}
	out["Open"] = err
	_, out["ReadFile"] = ReadFile(root, rel)
	return out
}

func TestAbuseLinkedParentPointingOutsideIsRefused(t *testing.T) {
	l := newLayout(t)
	l.mkdir(t, "data")
	l.link(t, l.outside, "data/sub") // what a root container with a bind of data/ can do
	done := l.guard(t)
	for name, err := range ops(l.root, "data/sub/keep") {
		t.Run(name, func(t *testing.T) { wantKind(t, err, ErrSymlink, "data/sub") })
	}
	for name, err := range ops(l.root, "data/sub/new/deeper") {
		t.Run(name+"/deeper", func(t *testing.T) { wantKind(t, err, ErrSymlink, "data/sub") })
	}
	done()
}

// A link that stays inside the root is refused too: it could aim a repository file at another file
// Mooring owns (the env file, a secret file).
func TestAbuseLinkedParentPointingInsideIsRefused(t *testing.T) {
	l := newLayout(t)
	l.mkdir(t, ".mooring/secrets/api")
	secretFile := filepath.Join(l.root, ".mooring/secrets/api/DB_PASS")
	if err := os.WriteFile(secretFile, []byte("s3cret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	l.mkdir(t, "data")
	l.link(t, "../.mooring/secrets/api", "data/rel")                     // relative
	l.link(t, filepath.Join(l.root, ".mooring/secrets/api"), "data/abs") // absolute
	before := manifest(t, filepath.Join(l.root, ".mooring"))
	for _, via := range []string{"data/rel", "data/abs"} {
		for name, err := range ops(l.root, via+"/DB_PASS") {
			t.Run(via+"/"+name, func(t *testing.T) { wantKind(t, err, ErrSymlink, via) })
		}
	}
	if got := manifest(t, filepath.Join(l.root, ".mooring")); got != before {
		t.Errorf("Mooring's own files changed through a link:\n%s", got)
	}
}

func TestAbuseLinkAtTheLastComponentIsRefusedAndKept(t *testing.T) {
	l := newLayout(t)
	l.mkdir(t, "data")
	l.link(t, filepath.Join(l.outside, "keep"), "data/file") // a link to a file outside
	l.link(t, l.outside, "data/dir")                         // a link to a directory outside
	if err := os.Chmod(l.outside, 0o700); err != nil {
		t.Fatal(err)
	}
	done := l.guard(t)
	for _, rel := range []string{"data/file", "data/dir"} {
		for name, err := range ops(l.root, rel) {
			if name == "Lstat" {
				continue // Lstat describes the link itself
			}
			t.Run(rel+"/"+name, func(t *testing.T) { wantKind(t, err, ErrSymlink, rel) })
		}
		fi, err := Lstat(l.root, rel)
		if err != nil || fi.Mode()&fs.ModeSymlink == 0 {
			t.Errorf("Lstat %s: %v %v, want the link itself", rel, fi, err)
		}
		if m := mode(t, filepath.Join(l.root, rel)); m&fs.ModeSymlink == 0 {
			t.Errorf("%s is no longer a link", rel)
		}
	}
	done()
}

// A FIFO (or any other special file) is never opened: writing would block until a reader came and
// reading would block until a writer did, holding the deploy.
func TestAbuseSpecialFileIsRefusedWithoutBlocking(t *testing.T) {
	l := newLayout(t)
	l.mkdir(t, "data")
	if err := syscall.Mkfifo(filepath.Join(l.root, "data/fifo"), 0o666); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	result := make(chan map[string]error, 1)
	go func() { result <- ops(l.root, "data/fifo") }()
	select {
	case got := <-result:
		for name, err := range got {
			switch name {
			case "Lstat":
				if err != nil {
					t.Errorf("Lstat of a fifo: %v", err)
				}
			case "MkdirAll", "EnsureDir":
				t.Run(name, func(t *testing.T) { wantKind(t, err, ErrNotDir, "data/fifo") })
			default:
				t.Run(name, func(t *testing.T) { wantKind(t, err, ErrNotRegular, "data/fifo") })
			}
		}
	case <-time.After(10 * time.Second):
		t.Fatal("an operation on a fifo blocked")
	}
	if m := mode(t, filepath.Join(l.root, "data/fifo")); m&fs.ModeNamedPipe == 0 {
		t.Errorf("the fifo was replaced: %v", m)
	}
	// A directory where a file is wanted.
	l.mkdir(t, "data/adir/inner")
	wantKind(t, WriteFile(l.root, "data/adir", []byte("x"), WriteOptions{Perm: 0o644}), ErrNotRegular, "data/adir")
	if _, err := os.Stat(filepath.Join(l.root, "data/adir/inner")); err != nil {
		t.Error("the directory was replaced")
	}
}

// --- abuse: races ---

// A directory swapped for a link just before it is opened is refused: every component is opened
// relative to the directory already opened above it, without following links.
func TestAbuseRaceDirSwappedForLinkBeforeOpenIsRefused(t *testing.T) {
	for _, op := range []string{"write", "mkdir", "remove", "read"} {
		t.Run(op, func(t *testing.T) {
			l := newLayout(t)
			l.mkdir(t, "data/sub")
			if err := os.WriteFile(filepath.Join(l.root, "data/sub/keep"), []byte("in\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			done := l.guard(t)
			swapped := false
			setHook(t, func(step, rel string) {
				if step == stepOpen && rel == "data/sub" && !swapped {
					swapped = true
					swapToLink(t, l, "data/sub", "data/moved")
				}
			})
			var err error
			switch op {
			case "write":
				err = WriteFile(l.root, "data/sub/keep", []byte("planted\n"), WriteOptions{Perm: 0o644, DirPerm: 0o755})
			case "mkdir":
				err = MkdirAll(l.root, "data/sub/new", 0o755)
			case "remove":
				err = Remove(l.root, "data/sub/keep")
			case "read":
				_, err = ReadFile(l.root, "data/sub/keep")
			}
			if !swapped {
				t.Fatal("the hook never ran")
			}
			wantKind(t, err, ErrSymlink, "data/sub")
			done()
		})
	}
}

// swapToLink moves the directory rel aside to moved and puts a link to outside in its place.
func swapToLink(t *testing.T, l layout, rel, moved string) {
	t.Helper()
	if err := os.Rename(filepath.Join(l.root, rel), filepath.Join(l.root, moved)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(l.outside, filepath.Join(l.root, rel)); err != nil {
		t.Fatal(err)
	}
}

// A directory swapped for a link AFTER it was opened: the operation goes on in the directory that
// was opened (moved, still inside the root), never through the link that took its place.
func TestAbuseRaceDirSwappedAfterOpenStaysInTheOpenedDir(t *testing.T) {
	t.Run("write", func(t *testing.T) {
		l := newLayout(t)
		l.mkdir(t, "data/sub")
		done := l.guard(t)
		setHook(t, func(step, rel string) {
			if step == stepCommit && rel == "data/sub/f" {
				swapToLink(t, l, "data/sub", "data/moved")
			}
		})
		if err := WriteFile(l.root, "data/sub/f", []byte("x\n"), WriteOptions{Perm: 0o644}); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(filepath.Join(l.root, "data/moved/f")); err != nil || string(b) != "x\n" {
			t.Errorf("the file did not land in the opened directory: %q %v", b, err)
		}
		done()
	})
	t.Run("mkdir", func(t *testing.T) {
		l := newLayout(t)
		l.mkdir(t, "data/sub")
		done := l.guard(t)
		setHook(t, func(step, rel string) {
			if step == stepOpen && rel == "data/sub/new" {
				swapToLink(t, l, "data/sub", "data/moved")
			}
		})
		if err := EnsureDir(l.root, "data/sub/new/deeper", 0o755); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Lstat(filepath.Join(l.root, "data/moved/new/deeper")); err != nil || !fi.IsDir() {
			t.Errorf("the directories did not land in the opened directory: %v", err)
		}
		done()
	})
	t.Run("remove", func(t *testing.T) {
		// The file itself swapped for a link to an outside file just before the unlink: the link is
		// removed, the outside file is not.
		l := newLayout(t)
		l.mkdir(t, "data")
		if err := os.WriteFile(filepath.Join(l.root, "data/f"), []byte("in\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		done := l.guard(t)
		setHook(t, func(step, rel string) {
			if step == stepCommit && rel == "data/f" {
				os.Remove(filepath.Join(l.root, "data/f"))
				l.link(t, filepath.Join(l.outside, "keep"), "data/f")
			}
		})
		_ = Remove(l.root, "data/f")
		done()
	})
	t.Run("write over a file swapped for a link", func(t *testing.T) {
		l := newLayout(t)
		l.mkdir(t, "data")
		if err := os.WriteFile(filepath.Join(l.root, "data/f"), []byte("in\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		done := l.guard(t)
		setHook(t, func(step, rel string) {
			if step == stepCommit && rel == "data/f" {
				os.Remove(filepath.Join(l.root, "data/f"))
				l.link(t, filepath.Join(l.outside, "keep"), "data/f")
			}
		})
		if err := WriteFile(l.root, "data/f", []byte("new\n"), WriteOptions{Perm: 0o644}); err != nil {
			t.Fatal(err)
		}
		// The link was replaced by the new file; its target is untouched.
		if b, _ := os.ReadFile(filepath.Join(l.root, "data/f")); string(b) != "new\n" || mode(t, filepath.Join(l.root, "data/f"))&fs.ModeSymlink != 0 {
			t.Errorf("data/f: %q %v", b, mode(t, filepath.Join(l.root, "data/f")))
		}
		done()
	})
}

// --- path handling ---

func TestAbuseBadPathsAreRefused(t *testing.T) {
	l := newLayout(t)
	l.mkdir(t, "a")
	done := l.guard(t)
	for _, rel := range []string{
		"", ".", "./", "/", "..", "../outside/keep", "a/../../outside/keep", "a/..", "a/../a",
		"/etc/passwd", l.outside + "/keep", "a\x00b", strings.Repeat("a/", maxPathLen/2) + "x",
	} {
		for name, err := range ops(l.root, rel) {
			t.Run(fmt.Sprintf("%q/%s", rel, name), func(t *testing.T) {
				var e *Error
				if !errors.As(err, &e) || !errors.Is(err, ErrBadPath) {
					t.Fatalf("want ErrBadPath, got %v", err)
				}
			})
		}
	}
	if got := manifest(t, l.root); got != ". drwx------\na drwxr-xr-x" {
		t.Errorf("a refused path created something:\n%s", got)
	}
	done()
}

func TestCleanPathsAreAccepted(t *testing.T) {
	l := newLayout(t)
	for _, rel := range []string{"./a", "a//b", "a/./c", "a/d/", "ok name with spaces", `back\slash`} {
		if err := WriteFile(l.root, rel+"/f", []byte("x"), WriteOptions{Perm: 0o644, DirPerm: 0o755}); err != nil {
			t.Errorf("%q: %v", rel, err)
		}
	}
	for _, want := range []string{"a/f", "a/b/f", "a/c/f", "a/d/f", "ok name with spaces/f", `back\slash/f`} {
		if _, err := os.Stat(filepath.Join(l.root, want)); err != nil {
			t.Errorf("%s missing: %v", want, err)
		}
	}
}

func TestErrorMessages(t *testing.T) {
	l := newLayout(t)
	l.mkdir(t, "data")
	l.link(t, l.outside, "data/sub")
	err := WriteFile(l.root, "data/sub/caddy", []byte("x"), WriteOptions{Perm: 0o644})
	const want = "data/sub in the app directory is a symbolic link; Mooring does not write through links. Remove it, or stop the container that created it."
	if err == nil || err.Error() != want {
		t.Errorf("message:\n got %v\nwant %s", err, want)
	}
	if _, err := ReadFile(l.root, "data/sub/x"); err == nil || !strings.Contains(err.Error(), "data/sub in the app directory is a symbolic link; Mooring does not read through links.") {
		t.Errorf("read message: %v", err)
	}
	// A name with control characters is quoted, so it can't forge lines in a log or a deploy stream.
	l.mkdir(t, "x")
	l.link(t, l.outside, "x/evil\nINFO deploy ok")
	err = WriteFile(l.root, "x/evil\nINFO deploy ok/f", []byte("x"), WriteOptions{Perm: 0o644})
	if err == nil || strings.Contains(err.Error(), "\n") || !strings.HasPrefix(err.Error(), `"x/evil\nINFO deploy ok" in the app directory`) {
		t.Errorf("control characters not quoted: %q", err)
	}
	if err := WriteFile(l.root, "../x", nil, WriteOptions{}); err == nil || err.Error() != `"../x" is not a path inside the app directory` {
		t.Errorf("bad path message: %v", err)
	}
	if err := WriteFile(l.root, "x/evil\nINFO deploy ok", nil, WriteOptions{Perm: 0o644}); err == nil {
		t.Error("want an error")
	}
	if err := MkdirAll(l.root, "data/sub", 0o755); err == nil || err.Error() != "data/sub in the app directory is a symbolic link; Mooring does not write through links. Remove it, or stop the container that created it." {
		t.Errorf("mkdir message: %v", err)
	}
	if err := os.WriteFile(filepath.Join(l.root, "plain"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := MkdirAll(l.root, "plain/d", 0o755); err == nil || err.Error() != "plain in the app directory is not a directory" {
		t.Errorf("not-a-directory message: %v", err)
	}
}
