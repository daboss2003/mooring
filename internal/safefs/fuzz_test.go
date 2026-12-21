//go:build linux || darwin

package safefs

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzPaths drives every function with arbitrary paths in a root holding links of every kind (a loop
// to itself, a link out of the root, a link to a directory inside it) and checks that nothing outside
// the root ever changes and that whatever was created or changed sits at the cleaned path, reached
// without passing a link.
func FuzzPaths(f *testing.F) {
	for _, s := range []string{
		"a", "a/b/c", "../x", "out/keep", "out", "in/in/in/x", "d/f", "dl/f", "dl", "/abs", "a\x00b",
		`..\x`, strings.Repeat("a/", 120) + "z", "", ".", "d/../out/keep", "./d//f/", "d/f/g", "\xff/\n",
	} {
		for op := uint8(0); op < 7; op++ {
			f.Add(s, op)
		}
	}
	f.Fuzz(func(t *testing.T, rel string, op uint8) {
		l := newLayout(t)
		l.mkdir(t, "d")
		if err := os.WriteFile(filepath.Join(l.root, "d/f"), []byte("inside\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		l.link(t, ".", "in")
		l.link(t, "../outside", "out")
		l.link(t, "d", "dl")
		done := l.guard(t)

		var err error
		writes := true
		switch op % 7 {
		case 0:
			err = WriteFile(l.root, rel, []byte("fuzz\n"), WriteOptions{Perm: 0o644})
		case 1:
			err = WriteFrom(l.root, rel, bytes.NewReader([]byte("fuzz\n")), WriteOptions{Perm: 0o600, DirPerm: 0o755, NoSync: true})
		case 2:
			err = MkdirAll(l.root, rel, 0o755)
		case 3:
			err = EnsureDir(l.root, rel, 0o777)
		case 4:
			err = Remove(l.root, rel)
		case 5:
			writes = false
			_, err = Lstat(l.root, rel)
		case 6:
			writes = false
			_, err = ReadFile(l.root, rel)
		}
		done()
		if err != nil {
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("an error that is not a *safefs.Error: %T %v", err, err)
			}
			if strings.ContainsAny(err.Error(), "\n\r\x00") {
				t.Fatalf("the message carries a control character: %q", err)
			}
			return
		}
		if !writes || op%7 == 4 {
			return
		}
		// Success: the cleaned path is inside the root and no component on the way is a link.
		clean := path.Clean("/" + rel)
		if clean == "/" || strings.HasPrefix(rel, "/") || strings.IndexByte(rel, 0) >= 0 {
			t.Fatalf("%q was accepted", rel)
		}
		for _, c := range strings.Split(rel, "/") {
			if c == ".." {
				t.Fatalf("%q was accepted", rel)
			}
		}
		p := l.root
		for _, c := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
			p = filepath.Join(p, c)
			fi, err := os.Lstat(p)
			if err != nil {
				t.Fatalf("%q succeeded but %s is missing: %v", rel, p, err)
			}
			if fi.Mode()&fs.ModeSymlink != 0 {
				t.Fatalf("%q succeeded through the link %s", rel, p)
			}
		}
	})
}
