package backup

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"
)

// memFS records confined writes for assertion.
type memFS struct {
	files map[string][]byte
	modes map[string]int64
	dirs  []string
}

func newMemFS() *memFS { return &memFS{files: map[string][]byte{}, modes: map[string]int64{}} }
func (m *memFS) WriteFile(rel string, mode int64, r io.Reader) error {
	b, _ := io.ReadAll(r)
	m.files[rel] = b
	m.modes[rel] = mode
	return nil
}
func (m *memFS) Mkdir(rel string) error { m.dirs = append(m.dirs, rel); return nil }

// buildTar makes a tar from members (name→body); a nil body + trailing "/" = dir.
func buildTar(t *testing.T, members []tar.Header, bodies map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range members {
		hh := h
		if hh.Typeflag == tar.TypeReg {
			hh.Size = int64(len(bodies[h.Name]))
		}
		if err := tw.WriteHeader(&hh); err != nil {
			t.Fatal(err)
		}
		if hh.Typeflag == tar.TypeReg {
			tw.Write([]byte(bodies[h.Name]))
		}
	}
	tw.Close()
	return buf.Bytes()
}

func extract(t *testing.T, tarBytes []byte, lim ExtractLimits) (*memFS, error) {
	t.Helper()
	fs := newMemFS()
	err := SafeExtract(tar.NewReader(bytes.NewReader(tarBytes)), fs, lim)
	return fs, err
}

func TestSafeExtractHappyPath(t *testing.T) {
	b := buildTar(t, []tar.Header{
		{Name: "data/", Typeflag: tar.TypeDir},
		{Name: "data/file.txt", Typeflag: tar.TypeReg, Mode: 0o644},
	}, map[string]string{"data/file.txt": "hello"})
	fs, err := extract(t, b, SaneLimits())
	if err != nil {
		t.Fatal(err)
	}
	if string(fs.files["data/file.txt"]) != "hello" {
		t.Errorf("file not extracted: %v", fs.files)
	}
}

func TestSafeExtractRejectsTraversal(t *testing.T) {
	for _, name := range []string{"../escape", "../../etc/passwd", "/etc/passwd", "a/../../b"} {
		b := buildTar(t, []tar.Header{{Name: name, Typeflag: tar.TypeReg, Mode: 0o644}}, map[string]string{name: "x"})
		if _, err := extract(t, b, SaneLimits()); err == nil {
			t.Errorf("traversal/absolute %q must be rejected", name)
		}
	}
}

func TestSafeExtractRejectsSpecialFiles(t *testing.T) {
	cases := map[string]byte{
		"symlink":  tar.TypeSymlink,
		"hardlink": tar.TypeLink,
		"device":   tar.TypeBlock,
		"char":     tar.TypeChar,
		"fifo":     tar.TypeFifo,
	}
	for name, typ := range cases {
		h := tar.Header{Name: name, Typeflag: typ, Linkname: "/etc/passwd"}
		b := buildTar(t, []tar.Header{h}, nil)
		if _, err := extract(t, b, SaneLimits()); err == nil {
			t.Errorf("%s member must be rejected", name)
		}
	}
}

func TestSafeExtractZipBombCaps(t *testing.T) {
	// Total-bytes cap.
	big := buildTar(t, []tar.Header{{Name: "big", Typeflag: tar.TypeReg}}, map[string]string{"big": strings.Repeat("x", 5000)})
	if _, err := extract(t, big, ExtractLimits{MaxTotalBytes: 1000, MaxMemberBytes: 1 << 30, MaxMembers: 10}); err == nil {
		t.Error("exceeding the total-bytes cap must be rejected")
	}
	// Member-count cap.
	var hdrs []tar.Header
	bodies := map[string]string{}
	for i := 0; i < 50; i++ {
		n := "f" + string(rune('a'+i%26)) + string(rune('0'+i/26))
		hdrs = append(hdrs, tar.Header{Name: n, Typeflag: tar.TypeReg})
		bodies[n] = "y"
	}
	many := buildTar(t, hdrs, bodies)
	if _, err := extract(t, many, ExtractLimits{MaxTotalBytes: 1 << 30, MaxMemberBytes: 1 << 30, MaxMembers: 10}); err == nil {
		t.Error("exceeding the member-count cap must be rejected")
	}
}

func TestSafeExtractStripsSetuid(t *testing.T) {
	// A member with setuid + setgid + sticky → only permission bits survive.
	b := buildTar(t, []tar.Header{{Name: "f", Typeflag: tar.TypeReg, Mode: 0o4755}}, map[string]string{"f": "x"})
	fs, err := extract(t, b, SaneLimits())
	if err != nil {
		t.Fatal(err)
	}
	if fs.modes["f"]&0o7000 != 0 {
		t.Errorf("setuid/setgid/sticky must be stripped, got mode %o", fs.modes["f"])
	}
}

func TestSafeExtractSkipsRootDir(t *testing.T) {
	// A "./" root entry is a no-op, not an error (normal tarballs include it).
	b := buildTar(t, []tar.Header{
		{Name: "./", Typeflag: tar.TypeDir},
		{Name: "f", Typeflag: tar.TypeReg, Mode: 0o644},
	}, map[string]string{"f": "x"})
	if _, err := extract(t, b, SaneLimits()); err != nil {
		t.Errorf("a './' root entry must be skipped, not error: %v", err)
	}
}

// legacyTypeflags rewrites every header block of a tar (the first member at block 0, each next one
// after its body) to typeflag '\x00' (the pre-POSIX "regular file", tar.TypeRegA, which tar.Writer
// no longer writes) and recomputes its checksum.
func legacyTypeflags(t *testing.T, b []byte, members int) []byte {
	t.Helper()
	out := append([]byte(nil), b...)
	off := 0
	for i := 0; i < members; i++ {
		hdr := out[off : off+512]
		size, err := strconv.ParseInt(strings.TrimRight(string(hdr[124:136]), "\x00 "), 8, 64)
		if err != nil {
			t.Fatalf("member %d: size field: %v", i, err)
		}
		hdr[156] = 0
		copy(hdr[148:156], "        ")
		sum := 0
		for _, c := range hdr {
			sum += int(c)
		}
		copy(hdr[148:156], fmt.Sprintf("%06o\x00 ", sum))
		off += 512 + int((size+511)/512)*512
	}
	return out
}

// A backup written by an old tar marks regular files with typeflag '\x00' (tar.TypeRegA); it must still
// restore: the file as a file, and a '\x00' member whose name ends in "/" as a directory.
func TestSafeExtractLegacyRegularFileType(t *testing.T) {
	b := buildTar(t, []tar.Header{
		{Name: "olddir/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "olddir/old.txt", Typeflag: tar.TypeReg, Mode: 0o644},
	}, map[string]string{"olddir/old.txt": "legacy body"})
	b = legacyTypeflags(t, b, 2)
	// The archive really carries the legacy flag (the reader is what maps it).
	if b[156] != 0 || b[512+156] != 0 {
		t.Fatalf("typeflags not rewritten: %q %q", b[156], b[512+156])
	}
	fs, err := extract(t, b, SaneLimits())
	if err != nil {
		t.Fatalf("a legacy archive must restore: %v", err)
	}
	if got := string(fs.files["olddir/old.txt"]); got != "legacy body" {
		t.Errorf("legacy regular file = %q, want %q (files %v)", got, "legacy body", fs.files)
	}
	if len(fs.dirs) != 1 || fs.dirs[0] != "olddir" {
		t.Errorf("legacy directory entry: dirs = %v, want [olddir]", fs.dirs)
	}
}

func TestSafeExtractMemberSizeCap(t *testing.T) {
	b := buildTar(t, []tar.Header{{Name: "f", Typeflag: tar.TypeReg}}, map[string]string{"f": strings.Repeat("z", 2000)})
	if _, err := extract(t, b, ExtractLimits{MaxTotalBytes: 1 << 30, MaxMemberBytes: 1000, MaxMembers: 10}); err == nil {
		t.Error("a member exceeding the per-file cap must be rejected")
	}
}
