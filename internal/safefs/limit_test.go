//go:build linux || darwin

package safefs

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
)

const testCap = 1 << 20

func TestReadFileLimitReadsUpToTheCap(t *testing.T) {
	l := newLayout(t)
	exact := bytes.Repeat([]byte("k"), testCap)
	if err := os.WriteFile(filepath.Join(l.root, ".env"), exact, 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := ReadFileLimit(l.root, ".env", testCap)
	if err != nil || !bytes.Equal(b, exact) {
		t.Fatalf("a file of exactly the cap: %d bytes, %v", len(b), err)
	}
	if b, err := ReadFileLimit(l.root, "./.env", testCap); err != nil || len(b) != testCap {
		t.Fatalf("a clean path: %d bytes, %v", len(b), err)
	}
	if _, err := ReadFileLimit(l.root, "none", testCap); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing file: %v", err)
	}
	if _, err := ReadFileLimit(filepath.Join(l.parent, "no-root"), ".env", testCap); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing root: %v", err)
	}
}

func TestAbuseReadFileLimitRefusesAFileOverTheCap(t *testing.T) {
	l := newLayout(t)
	if err := os.WriteFile(filepath.Join(l.root, ".env"), bytes.Repeat([]byte("k"), testCap+1), 0o644); err != nil {
		t.Fatal(err)
	}
	read := false
	setHook(t, func(step, rel string) { read = read || step == stepRead })
	b, err := ReadFileLimit(l.root, ".env", testCap)
	wantKind(t, err, ErrTooLarge, ".env")
	if read {
		t.Error("a file the size check refuses must not be read at all")
	}
	if b != nil {
		t.Errorf("a refused read returned %d bytes", len(b))
	}
	if got, want := err.Error(), ".env in the app directory is larger than 1 MiB"; got != want {
		t.Errorf("message:\n got %s\nwant %s", got, want)
	}
	var e *Error
	if errors.As(err, &e); e.Limit != testCap {
		t.Errorf("Limit = %d", e.Limit)
	}
	for limit, want := range map[int64]string{
		64 << 10: "larger than 64 KiB",
		1000:     "larger than 1000 bytes",
		3 << 20:  "larger than 3 MiB",
	} {
		if err := (&Error{Op: opRead, Path: "f", Err: ErrTooLarge, Limit: limit}); !bytes.Contains([]byte(err.Error()), []byte(want)) {
			t.Errorf("limit %d: %q, want %q", limit, err, want)
		}
	}
}

// The size is checked again on what was actually read: a file that grows after the size check (a
// container writing to a file it mounts) is refused, and no more than cap+1 bytes are read.
func TestAbuseReadFileLimitRefusesAFileThatGrowsDuringTheRead(t *testing.T) {
	l := newLayout(t)
	p := filepath.Join(l.root, ".env")
	if err := os.WriteFile(p, []byte("A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	grew := false
	setHook(t, func(step, rel string) {
		if step == stepRead && rel == ".env" {
			grew = true
			f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			f.Write(bytes.Repeat([]byte("x"), 4*testCap))
			f.Close()
		}
	})
	_, err := ReadFileLimit(l.root, ".env", testCap)
	if !grew {
		t.Fatal("the hook never ran")
	}
	wantKind(t, err, ErrTooLarge, ".env")
}

func TestAbuseReadFileLimitRefusesLinksAndSpecialFiles(t *testing.T) {
	l := newLayout(t)
	l.link(t, filepath.Join(l.outside, "keep"), ".env")
	l.mkdir(t, "d")
	l.link(t, l.outside, "lnk")
	done := l.guard(t)
	_, err := ReadFileLimit(l.root, ".env", testCap)
	wantKind(t, err, ErrSymlink, ".env")
	_, err = ReadFileLimit(l.root, "lnk/keep", testCap)
	wantKind(t, err, ErrSymlink, "lnk")
	_, err = ReadFileLimit(l.root, "d", testCap)
	wantKind(t, err, ErrNotRegular, "d")
	done()

	if err := syscall.Mkfifo(filepath.Join(l.root, "fifo"), 0o666); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	res := make(chan error, 1)
	go func() { _, err := ReadFileLimit(l.root, "fifo", testCap); res <- err }()
	select {
	case err := <-res:
		wantKind(t, err, ErrNotRegular, "fifo")
	case <-time.After(10 * time.Second):
		t.Fatal("ReadFileLimit blocked on a FIFO")
	}
}

func TestReadDirNames(t *testing.T) {
	l := newLayout(t)
	l.mkdir(t, ".mooring/sub")
	for _, n := range []string{"b", "a", "Dockerfile.api"} {
		if err := os.WriteFile(filepath.Join(l.root, ".mooring", n), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	l.link(t, l.outside, ".mooring/lnk")
	got, err := ReadDirNames(l.root, ".mooring")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"Dockerfile.api", "a", "b", "lnk", "sub"}; !equal(got, want) {
		t.Errorf("names %q, want %q", got, want)
	}
	if _, err := ReadDirNames(l.root, "none"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing directory: %v", err)
	}
	_, err = ReadDirNames(l.root, ".mooring/a")
	wantKind(t, err, ErrNotDir, ".mooring/a")
	// A linked directory is refused, never listed.
	done := l.guard(t)
	_, err = ReadDirNames(l.root, ".mooring/lnk")
	wantKind(t, err, ErrSymlink, ".mooring/lnk")
	done()
	if _, err := ReadDirNames(l.root, "../outside"); !errors.Is(err, ErrBadPath) {
		t.Errorf("a path outside the root: %v", err)
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A FIFO or a link swapped in for the checked file between the type check and the open for reading. On
// Linux the file is opened for reading through the O_PATH descriptor that was checked, so the swap
// changes nothing: the checked file is read and the FIFO is never opened. macOS has no O_PATH: the FIFO
// is opened without blocking and then refused.
func TestAbuseFileSwappedBetweenCheckAndOpen(t *testing.T) {
	for _, swap := range []string{"fifo", "link"} {
		t.Run(swap, func(t *testing.T) {
			l := newLayout(t)
			p := filepath.Join(l.root, "f")
			if err := os.WriteFile(p, []byte("checked\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			done := l.guard(t)
			swapped := false
			setHook(t, func(step, rel string) {
				if step != stepReopen || rel != "f" || swapped {
					return
				}
				swapped = true
				if err := os.Rename(p, filepath.Join(l.root, "moved")); err != nil {
					t.Fatal(err)
				}
				var err error
				if swap == "fifo" {
					err = syscall.Mkfifo(p, 0o666)
				} else {
					err = os.Symlink(filepath.Join(l.outside, "keep"), p)
				}
				if err != nil {
					t.Fatal(err)
				}
			})
			res := make(chan struct {
				b   []byte
				err error
			}, 1)
			go func() {
				b, err := ReadFile(l.root, "f")
				res <- struct {
					b   []byte
					err error
				}{b, err}
			}()
			var got struct {
				b   []byte
				err error
			}
			select {
			case got = <-res:
			case <-time.After(10 * time.Second):
				t.Fatal("the read blocked on the swapped-in file")
			}
			if !swapped {
				t.Fatal("the hook never ran")
			}
			if runtime.GOOS == "linux" {
				if got.err != nil || string(got.b) != "checked\n" {
					t.Fatalf("Linux must read the file it checked: %q %v", got.b, got.err)
				}
			} else {
				want := ErrNotRegular
				if swap == "link" {
					want = ErrSymlink
				}
				wantKind(t, got.err, want, "f")
			}
			done()
		})
	}
}
