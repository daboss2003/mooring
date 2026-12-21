//go:build linux || darwin

package safefs

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"sort"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// O_NONBLOCK so a FIFO swapped in at the last moment can't block an open.
	dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	tmpFlags = unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC
)

func retry(f func() (int, error)) (int, error) {
	for {
		v, err := f()
		if err != unix.EINTR {
			return v, err
		}
	}
}

func retry0(f func() error) error {
	for {
		if err := f(); err != unix.EINTR {
			return err
		}
	}
}

func kindOf(st *unix.Stat_t) uint32 { return uint32(st.Mode) & unix.S_IFMT }

func lstatAt(dir int, name string, st *unix.Stat_t) error {
	return retry0(func() error { return unix.Fstatat(dir, name, st, unix.AT_SYMLINK_NOFOLLOW) })
}

// openDirs opens the directory that comps names below root: each component relative to the directory
// opened before it, never through a link. With create, missing components are made with perm. The
// caller closes the returned descriptor.
func openDirs(op, root string, comps []string, create bool, perm fs.FileMode) (int, error) {
	fd, err := retry(func() (int, error) { return unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0) })
	if err != nil {
		return -1, &Error{Op: op, Err: err}
	}
	for i, name := range comps {
		callHook(stepOpen, comps[:i+1])
		next, err := retry(func() (int, error) { return unix.Openat(fd, name, dirFlags, 0) })
		if err == unix.ENOENT && create {
			merr := retry0(func() error { return unix.Mkdirat(fd, name, uint32(perm.Perm())) })
			if merr != nil && merr != unix.EEXIST {
				_ = unix.Close(fd) // a read-only directory fd: closing it can lose nothing
				return -1, &Error{Op: op, Path: join(comps[:i+1]), Err: merr}
			}
			next, err = retry(func() (int, error) { return unix.Openat(fd, name, dirFlags, 0) })
		}
		if err != nil {
			kind := dirFailure(fd, name, err)
			_ = unix.Close(fd) // a read-only directory fd: closing it can lose nothing
			return -1, &Error{Op: op, Path: join(comps[:i+1]), Err: kind}
		}
		_ = unix.Close(fd) // a read-only directory fd: closing it can lose nothing
		fd = next
	}
	return fd, nil
}

// dirFailure says why name in dir could not be opened as a directory.
func dirFailure(dir int, name string, err error) error {
	var st unix.Stat_t
	if lstatAt(dir, name, &st) == nil {
		switch kindOf(&st) {
		case unix.S_IFLNK:
			return ErrSymlink
		case unix.S_IFDIR:
			return err
		default:
			return ErrNotDir
		}
	}
	if err == unix.ELOOP {
		return ErrSymlink
	}
	return err
}

// regularOrAbsent checks name in dir: nil when it is a regular file, ENOENT when it is absent,
// ErrSymlink or ErrNotRegular otherwise.
func regularOrAbsent(dir int, name string, st *unix.Stat_t) error {
	if err := lstatAt(dir, name, st); err != nil {
		return err
	}
	switch kindOf(st) {
	case unix.S_IFREG:
		return nil
	case unix.S_IFLNK:
		return ErrSymlink
	}
	return ErrNotRegular
}

func writeFrom(root string, comps []string, r io.Reader, o WriteOptions) error {
	rel := join(comps)
	dir, err := openDirs(opWrite, root, comps[:len(comps)-1], o.DirPerm != 0, o.DirPerm)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	base := comps[len(comps)-1]
	var st unix.Stat_t
	if err := regularOrAbsent(dir, base, &st); err != nil && err != unix.ENOENT {
		return &Error{Op: opWrite, Path: rel, Err: err}
	}
	tmp, f, err := createTemp(dir)
	if err != nil {
		return &Error{Op: opWrite, Path: rel, Err: err}
	}
	committed := false
	defer func() {
		if !committed {
			_ = unix.Unlinkat(dir, tmp, 0)
		}
	}()
	_, err = io.Copy(f, r)
	if err == nil {
		err = f.Chmod(o.Perm.Perm()) // fchmod: exact, whatever the umask
	}
	if err == nil && !o.NoSync {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return &Error{Op: opWrite, Path: rel, Err: err}
	}
	callHook(stepCommit, comps)
	// rename(2) never follows a link at the new name: whatever was put there since the check above is
	// replaced, not written through. A directory there makes it fail.
	if err := retry0(func() error { return unix.Renameat(dir, tmp, dir, base) }); err != nil {
		if lstatAt(dir, base, &st) == nil && kindOf(&st) == unix.S_IFDIR {
			err = ErrNotRegular
		}
		return &Error{Op: opWrite, Path: rel, Err: err}
	}
	committed = true
	if !o.NoSync {
		// Intentional: a failed directory fsync is ignored — the file is complete and in place, and some
		// filesystems refuse fsync on a directory.
		_ = unix.Fsync(dir)
	}
	return nil
}

// createTemp creates a new, empty, 0600 file in dir under a random name nobody else can have made.
func createTemp(dir int) (string, *os.File, error) {
	for i := 0; i < 100; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", nil, err
		}
		name := ".mooring-" + hex.EncodeToString(b[:]) + ".tmp"
		fd, err := retry(func() (int, error) { return unix.Openat(dir, name, tmpFlags, 0o600) })
		if err == unix.EEXIST {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		return name, os.NewFile(uintptr(fd), name), nil
	}
	return "", nil, unix.EEXIST
}

func mkdirAll(root string, comps []string, perm fs.FileMode, exact bool) error {
	fd, err := openDirs(opMkdir, root, comps, true, perm)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if !exact {
		return nil
	}
	callHook(stepCommit, comps)
	if err := retry0(func() error { return unix.Fchmod(fd, uint32(perm.Perm())) }); err != nil {
		return &Error{Op: opChmod, Path: join(comps), Err: err}
	}
	return nil
}

func remove(root string, comps []string) error {
	rel := join(comps)
	dir, err := openDirs(opRemove, root, comps[:len(comps)-1], false, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	base := comps[len(comps)-1]
	var st unix.Stat_t
	if err := regularOrAbsent(dir, base, &st); err != nil {
		return &Error{Op: opRemove, Path: rel, Err: err}
	}
	callHook(stepCommit, comps)
	// unlink(2) removes a link itself, never its target, should one have been swapped in since the check.
	if err := retry0(func() error { return unix.Unlinkat(dir, base, 0) }); err != nil {
		return &Error{Op: opRemove, Path: rel, Err: err}
	}
	return nil
}

func lstat(root string, comps []string) (fs.FileInfo, error) {
	dir, err := openDirs(opStat, root, comps[:len(comps)-1], false, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	base := comps[len(comps)-1]
	st := new(unix.Stat_t)
	if err := lstatAt(dir, base, st); err != nil {
		return nil, &Error{Op: opStat, Path: join(comps), Err: err}
	}
	return &fileInfo{name: base, st: st}, nil
}

func open(root string, comps []string) (*os.File, error) {
	rel := join(comps)
	dir, err := openDirs(opRead, root, comps[:len(comps)-1], false, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	// openRegular (per platform) never hands back anything but the regular file it checked.
	fd, err := openRegular(dir, comps[len(comps)-1], comps)
	if err != nil {
		return nil, &Error{Op: opRead, Path: rel, Err: err}
	}
	return os.NewFile(uintptr(fd), rel), nil
}

func readDirNames(root string, comps []string) ([]string, error) {
	fd, err := openDirs(opRead, root, comps, false, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		_ = unix.Close(fd) // a read-only directory fd: closing it can lose nothing
		return nil, &Error{Op: opRead, Path: join(comps), Err: err}
	}
	f := os.NewFile(uintptr(fd), join(comps))
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, &Error{Op: opRead, Path: join(comps), Err: err}
	}
	sort.Strings(names)
	return names, nil
}

type fileInfo struct {
	name string
	st   *unix.Stat_t
}

func (fi *fileInfo) Name() string { return fi.name }
func (fi *fileInfo) Size() int64  { return fi.st.Size }
func (fi *fileInfo) IsDir() bool  { return fi.Mode().IsDir() }
func (fi *fileInfo) Sys() any     { return fi.st }
func (fi *fileInfo) ModTime() time.Time {
	sec, nsec := fi.st.Mtim.Unix()
	return time.Unix(sec, nsec)
}

func (fi *fileInfo) Mode() fs.FileMode {
	raw := uint32(fi.st.Mode)
	m := fs.FileMode(raw & 0o777)
	switch kindOf(fi.st) {
	case unix.S_IFDIR:
		m |= fs.ModeDir
	case unix.S_IFLNK:
		m |= fs.ModeSymlink
	case unix.S_IFIFO:
		m |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		m |= fs.ModeSocket
	case unix.S_IFCHR:
		m |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFBLK:
		m |= fs.ModeDevice
	}
	if raw&unix.S_ISUID != 0 {
		m |= fs.ModeSetuid
	}
	if raw&unix.S_ISGID != 0 {
		m |= fs.ModeSetgid
	}
	if raw&unix.S_ISVTX != 0 {
		m |= fs.ModeSticky
	}
	return m
}
