//go:build !unix

package edge

import "os"

// The managed edge is Linux-only; off Unix the pin checks content alone.

func openNoFollow(path string) (*os.File, error) {
	if fi, err := os.Lstat(path); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, errNotRegular
	}
	return os.Open(path)
}

var errNotRegular = &os.PathError{Op: "open", Err: os.ErrInvalid}

func isSymlinkErr(err error) bool { return err == errNotRegular }

func ownerAllowed(os.FileInfo) bool { return true }

func tryLockDir(*os.File) (bool, error) { return true, nil }
