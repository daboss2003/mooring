//go:build unix

package edge

import (
	"errors"
	"os"
	"syscall"
)

// openNoFollow opens path read-only, refusing a symlink at the path (ELOOP). O_NONBLOCK: a FIFO put at
// the path can't block the open; the caller refuses anything that is not a regular file.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- read-only, no link followed; callers pass a path in the data dir (the Caddy build or its record)
}

func isSymlinkErr(err error) bool { return errors.Is(err, syscall.ELOOP) }

// ownerAllowed reports whether fi belongs to root, to this process's user or, when this process is
// root (doctor, setup), to the account it runs Caddy as (dropRoot): the same accounts hardenCaddyCmd
// accepts.
func ownerAllowed(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	euid := uint32(os.Geteuid()) // #nosec G115 -- a 32-bit uid_t on unix (this file's build tag), never negative
	if st.Uid == 0 || st.Uid == euid {
		return true
	}
	if euid == 0 {
		if attr, ok := dropRoot(); ok && attr != nil && attr.Credential != nil {
			return st.Uid == attr.Credential.Uid
		}
	}
	return false
}

// tryLockDir takes an exclusive advisory lock on the open directory d without waiting.
func tryLockDir(d *os.File) (bool, error) {
	for {
		err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK):
			return false, nil
		}
		return false, err
	}
}
