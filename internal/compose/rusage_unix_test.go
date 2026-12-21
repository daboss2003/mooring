//go:build darwin || linux

package compose_test

import (
	"os"
	"runtime"
	"syscall"
)

// maxRSS is the largest resident set, in bytes, of the process ps describes and the children it waited for (-1
// when unknown).
func maxRSS(ps *os.ProcessState) int64 {
	ru, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok {
		return -1
	}
	if runtime.GOOS == "linux" {
		return int64(ru.Maxrss) << 10 // KiB on Linux, bytes on macOS
	}
	return int64(ru.Maxrss)
}
