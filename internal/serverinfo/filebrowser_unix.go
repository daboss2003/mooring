//go:build unix

package serverinfo

import (
	"os"
	"syscall"
)

// readFlags opens a file for Read: no symlink as the last component, and no wait on a FIFO swapped in after
// the checks (Read then refuses anything that isn't a regular file).
const readFlags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
