//go:build !linux && !darwin

package safefs

import (
	"io"
	"io/fs"
	"os"
)

// Without openat and O_NOFOLLOW on every component there is no way to keep the guarantee, so every
// function fails closed.

func unsupported(op string, comps []string) error {
	return &Error{Op: op, Path: join(comps), Err: ErrUnsupported}
}

func writeFrom(root string, comps []string, r io.Reader, o WriteOptions) error {
	return unsupported(opWrite, comps)
}

func mkdirAll(root string, comps []string, perm fs.FileMode, exact bool) error {
	return unsupported(opMkdir, comps)
}

func remove(root string, comps []string) error { return unsupported(opRemove, comps) }

func lstat(root string, comps []string) (fs.FileInfo, error) {
	return nil, unsupported(opStat, comps)
}

func open(root string, comps []string) (*os.File, error) { return nil, unsupported(opRead, comps) }

func readDirNames(root string, comps []string) ([]string, error) {
	return nil, unsupported(opRead, comps)
}
