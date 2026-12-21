//go:build darwin

package safefs

import "golang.org/x/sys/unix"

// O_NONBLOCK so a FIFO swapped in at the last moment can't block the open; O_NOCTTY so a terminal device
// can't become the process's controlling terminal.
const readFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY

// openRegular opens name in dir for reading, and only when it is a regular file.
//
// Intentional: macOS has no O_PATH, so the type is checked before the open (fstatat) and again after it
// (fstat, same device and inode). A FIFO or device swapped in between the two is opened — without
// blocking (O_NONBLOCK) and without becoming the controlling terminal (O_NOCTTY), and a device's open
// routine runs — and then refused. Mooring runs on Linux, which opens nothing but the checked file
// (safefs_linux.go); macOS is a development platform.
func openRegular(dir int, name string, comps []string) (int, error) {
	var pre unix.Stat_t
	if err := regularOrAbsent(dir, name, &pre); err != nil {
		return -1, err
	}
	callHook(stepReopen, comps)
	fd, err := retry(func() (int, error) { return unix.Openat(dir, name, readFlags, 0) })
	if err != nil {
		if err == unix.ELOOP {
			err = ErrSymlink
		}
		return -1, err
	}
	var st unix.Stat_t
	// The fd is read-only and handed to nobody on these paths: closing it can lose nothing.
	if err := unix.Fstat(fd, &st); err != nil || kindOf(&st) != unix.S_IFREG || st.Dev != pre.Dev || st.Ino != pre.Ino {
		_ = unix.Close(fd)
		return -1, ErrNotRegular
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}
