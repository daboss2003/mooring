// Package safefs reads and writes inside an app directory without ever following a symbolic link.
//
// An app directory holds Mooring's own files (the generated compose, rendered config and secret
// files, certificates) next to directories that containers mount read-write. A container usually
// runs as root, so it can put a link, a FIFO or a device node anywhere inside a directory it has
// mounted. Every function here takes the directory (root) and a path inside it (rel) and walks rel one
// component at a time, opening each directory relative to the one opened before it with O_NOFOLLOW.
// So:
//
//   - a link anywhere on the path, pointing outside the root or inside it, is refused (*Error wrapping
//     ErrSymlink), never followed — a link inside the root could aim a repository file at the env file
//     or a secret file;
//   - a directory swapped for a link while an operation runs cannot redirect it: the operation goes on
//     in the directory already opened;
//   - an existing file is never opened for writing. A write goes to a new file created exclusively in
//     the same directory and is renamed over the old name, so a link, a hard link, a FIFO or a device
//     node at that name is never written through. The name is checked first and anything but a regular
//     file is refused.
//
// The root itself is Mooring's own path and is resolved normally. rel must be relative and may not
// hold "..": a bad path is refused (ErrBadPath) before anything is touched. Errors name the path
// relative to the root.
//
// Only Linux and macOS are supported; elsewhere every function fails with ErrUnsupported.
package safefs

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	// ErrSymlink: a component of the path is a symbolic link.
	ErrSymlink = errors.New("is a symbolic link")
	// ErrNotDir: a component that must be a directory is something else.
	ErrNotDir = errors.New("is not a directory")
	// ErrNotRegular: the file to write, read or remove exists and is not a regular file.
	ErrNotRegular = errors.New("is not a regular file")
	// ErrBadPath: the path is empty, absolute, holds "..", a NUL byte, or is too long.
	ErrBadPath = errors.New("is not a path inside the app directory")
	// ErrTooLarge: the file to read is larger than the limit the caller set (Error.Limit).
	ErrTooLarge = errors.New("is too large")
	// ErrUnsupported: this platform has no way to walk a path without following links.
	ErrUnsupported = errors.New("safe file access is not available on this platform")
)

// Error is the error of every function in this package.
type Error struct {
	Op    string // what was being done: "write", "mkdir", "chmod", "remove", "read" or "stat"
	Path  string // the component at fault, relative to the root ("" for the root itself)
	Err   error  // ErrSymlink, ErrNotDir, ErrNotRegular, ErrBadPath, ErrTooLarge, ErrUnsupported or a system error
	Limit int64  // with ErrTooLarge: the limit in bytes
}

func (e *Error) Unwrap() error { return e.Err }

func (e *Error) Error() string {
	p := display(e.Path)
	switch {
	case errors.Is(e.Err, ErrSymlink):
		verb := "write through"
		if e.Op == opRead || e.Op == opStat {
			verb = "read through"
		}
		return p + " in the app directory is a symbolic link; Mooring does not " + verb + " links. Remove it, or stop the container that created it."
	case errors.Is(e.Err, ErrNotDir), errors.Is(e.Err, ErrNotRegular):
		return p + " in the app directory " + e.Err.Error()
	case errors.Is(e.Err, ErrTooLarge):
		return p + " in the app directory is larger than " + sizeText(e.Limit)
	case errors.Is(e.Err, ErrBadPath):
		return strconv.Quote(cut(e.Path)) + " " + e.Err.Error()
	case e.Path == "":
		return e.Op + " the app directory: " + e.Err.Error()
	}
	return e.Op + " " + p + " in the app directory: " + e.Err.Error()
}

const (
	opWrite  = "write"
	opMkdir  = "mkdir"
	opChmod  = "chmod"
	opRemove = "remove"
	opRead   = "read"
	opStat   = "stat"
)

// maxPathLen bounds rel (Linux's PATH_MAX): a longer path could not be used through the kernel either.
const maxPathLen = 4096

// display is the path as an error shows it: as is when it is plain printable text, otherwise quoted
// (a name from a repository or a container could carry a newline that forges a log line).
func display(p string) string {
	p = cut(p)
	plain := p != "" && utf8.ValidString(p)
	for _, r := range p {
		if !unicode.IsPrint(r) || r == '"' {
			plain = false
			break
		}
	}
	if plain {
		return p
	}
	return strconv.Quote(p)
}

// sizeText is n bytes as an error message shows it: in MiB or KiB when it is a whole number of them.
func sizeText(n int64) string {
	switch {
	case n > 0 && n%(1<<20) == 0:
		return strconv.FormatInt(n>>20, 10) + " MiB"
	case n > 0 && n%(1<<10) == 0:
		return strconv.FormatInt(n>>10, 10) + " KiB"
	}
	return strconv.FormatInt(n, 10) + " bytes"
}

// cut shortens a very long path for an error message.
func cut(p string) string {
	if len(p) <= 512 {
		return p
	}
	n := 512
	for n > 0 && !utf8.RuneStart(p[n]) {
		n--
	}
	return p[:n] + "…"
}

// split checks rel and returns its components. "" and "." components are dropped; ".." anywhere,
// an absolute path, a NUL byte or an over-long path is refused, and so is a path naming the root.
func split(op, rel string) ([]string, error) {
	bad := &Error{Op: op, Path: rel, Err: ErrBadPath}
	if rel == "" || len(rel) > maxPathLen || strings.IndexByte(rel, 0) >= 0 || strings.HasPrefix(rel, "/") {
		return nil, bad
	}
	var comps []string
	for _, c := range strings.Split(rel, "/") {
		switch c {
		case "", ".":
			continue
		case "..":
			return nil, bad
		}
		comps = append(comps, c)
	}
	if len(comps) == 0 {
		return nil, bad
	}
	return comps, nil
}

// WriteOptions are the options of WriteFile and WriteFrom.
type WriteOptions struct {
	Perm    fs.FileMode // the file's mode, set exactly (the umask does not apply)
	DirPerm fs.FileMode // when non-zero, missing parent directories are created with it (the umask applies, as with os.MkdirAll); when zero they must exist
	NoSync  bool        // skip the fsync of the file and of its directory (a checkout writes thousands of files and needs no durability)
}

// WriteFile replaces rel with a new file holding data (see WriteFrom).
func WriteFile(root, rel string, data []byte, o WriteOptions) error {
	return WriteFrom(root, rel, bytes.NewReader(data), o)
}

// WriteFrom replaces rel with a new file holding what r yields: written to a new temporary file in
// rel's directory, given mode o.Perm, synced, and renamed over rel. rel must not exist or be a regular
// file; a link there is refused and left as it is. On any failure the temporary file is removed and
// rel is untouched.
func WriteFrom(root, rel string, r io.Reader, o WriteOptions) error {
	comps, err := split(opWrite, rel)
	if err != nil {
		return err
	}
	return writeFrom(root, comps, r, o)
}

// MkdirAll creates the directory rel and any missing parents with perm (the umask applies); existing
// directories are left as they are. Every existing component must be a directory, not a link.
func MkdirAll(root, rel string, perm fs.FileMode) error {
	comps, err := split(opMkdir, rel)
	if err != nil {
		return err
	}
	return mkdirAll(root, comps, perm, false)
}

// EnsureDir is MkdirAll, then sets rel's own mode to exactly perm (whether it was created or not).
func EnsureDir(root, rel string, perm fs.FileMode) error {
	comps, err := split(opMkdir, rel)
	if err != nil {
		return err
	}
	return mkdirAll(root, comps, perm, true)
}

// Remove removes rel, which must be a regular file. A link there is refused (ErrSymlink) and kept.
func Remove(root, rel string) error {
	comps, err := split(opRemove, rel)
	if err != nil {
		return err
	}
	return remove(root, comps)
}

// Lstat describes rel itself: a link at rel is described, not followed. Every parent must be a
// directory, not a link.
func Lstat(root, rel string) (fs.FileInfo, error) {
	comps, err := split(opStat, rel)
	if err != nil {
		return nil, err
	}
	return lstat(root, comps)
}

// Open opens rel for reading. It must be a regular file; a FIFO or device is refused without being
// opened for use, so it can't block or have side effects (on macOS, see openRegular in
// safefs_darwin.go, one swapped in during the call is opened without blocking, then refused).
func Open(root, rel string) (*os.File, error) {
	comps, err := split(opRead, rel)
	if err != nil {
		return nil, err
	}
	return open(root, comps)
}

// ReadFile reads the whole of rel (see Open).
func ReadFile(root, rel string) ([]byte, error) {
	f, err := Open(root, rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, &Error{Op: opRead, Path: rel, Err: err}
	}
	return b, nil
}

// ReadFileLimit reads the whole of rel (see Open) when it holds at most max bytes. A larger file is
// refused (ErrTooLarge) after reading at most max+1 bytes of it, also when it grows during the read.
func ReadFileLimit(root, rel string, max int64) ([]byte, error) {
	comps, err := split(opRead, rel)
	if err != nil {
		return nil, err
	}
	if max < 0 {
		max = 0
	}
	f, err := open(root, comps)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rel = join(comps)
	tooLarge := &Error{Op: opRead, Path: rel, Err: ErrTooLarge, Limit: max}
	if fi, err := f.Stat(); err == nil && fi.Size() > max {
		return nil, tooLarge
	}
	callHook(stepRead, comps)
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, &Error{Op: opRead, Path: rel, Err: err}
	}
	if int64(len(b)) > max {
		return nil, tooLarge
	}
	return b, nil
}

// ReadDirNames lists the names in the directory rel, sorted, without following a link on the way: a
// link to a directory is refused, never listed. Entries are named whatever they are (a link inside is
// listed by its own name).
func ReadDirNames(root, rel string) ([]string, error) {
	comps, err := split(opRead, rel)
	if err != nil {
		return nil, err
	}
	return readDirNames(root, comps)
}

// Test seams: hook runs before each directory component is opened (stepOpen, the path up to it), just
// before the final rename or unlink (stepCommit, the full path), between the type check of a file to
// read and its open for reading (stepReopen), and between ReadFileLimit's size check and its read
// (stepRead).
const (
	stepOpen   = "open"
	stepCommit = "commit"
	stepReopen = "reopen"
	stepRead   = "read"
)

var hook func(step, rel string)

func join(comps []string) string { return strings.Join(comps, "/") }

func callHook(step string, comps []string) {
	if hook != nil {
		hook(step, join(comps))
	}
}
