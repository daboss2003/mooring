//go:build !unix

package git

import "os/exec"

func inOwnGroup(cmd *exec.Cmd) {}
