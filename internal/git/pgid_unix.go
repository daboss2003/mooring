//go:build unix

package git

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// inOwnGroup runs cmd in a process group of its own and makes a cancel SIGKILL the whole group:
// git's children (git-remote-https and its fetch-pack, ssh) die with it instead of running on with
// a lock such as shallow.lock held, which the next fetch would take for stale and delete.
func inOwnGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}
