//go:build linux

package safefs

import (
	"fmt"
	"strconv"

	"golang.org/x/sys/unix"
)

// openRegular opens name in dir for reading, and only when it is a regular file. O_PATH|O_NOFOLLOW gives a
// descriptor for the entry itself without opening it for use (a FIFO can't block, a device's open routine
// doesn't run, a link is not followed); fstat says what it is; only a regular file is then opened for
// reading, through /proc/self/fd/<n>, which reaches the inode that descriptor holds — whatever has been
// put at name since.
func openRegular(dir int, name string, comps []string) (int, error) {
	pfd, err := retry(func() (int, error) { return unix.Openat(dir, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0) })
	if err != nil {
		return -1, err
	}
	defer unix.Close(pfd)
	var st unix.Stat_t
	if err := unix.Fstat(pfd, &st); err != nil {
		return -1, err
	}
	switch kindOf(&st) {
	case unix.S_IFREG:
	case unix.S_IFLNK:
		return -1, ErrSymlink
	default:
		return -1, ErrNotRegular
	}
	callHook(stepReopen, comps)
	// No O_NOFOLLOW here: /proc/self/fd/<n> is the kernel's link to the open file, and following it is the
	// point. No O_NONBLOCK: the inode is the regular file just checked.
	fd, err := retry(func() (int, error) {
		return unix.Open("/proc/self/fd/"+strconv.Itoa(pfd), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	})
	if err != nil {
		// %v, not %w: a missing /proc must not read as a missing file to a caller that treats that as absent.
		return -1, fmt.Errorf("reopen through /proc/self/fd (is /proc mounted?): %v", err)
	}
	var got unix.Stat_t
	if err := unix.Fstat(fd, &got); err != nil || kindOf(&got) != unix.S_IFREG || got.Dev != st.Dev || got.Ino != st.Ino {
		_ = unix.Close(fd) // read-only and handed to nobody: closing it can lose nothing
		return -1, ErrNotRegular
	}
	return fd, nil
}
