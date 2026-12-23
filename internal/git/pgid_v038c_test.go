//go:build unix

package git

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// childLeavingGit installs a fake git that starts a child in its own process group (as git
// starts git-remote-https, fetch-pack or ssh), records the child's pid, then waits. The child
// is killed when the test ends.
func childLeavingGit(t *testing.T) (*Repo, string) {
	t.Helper()
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child")
	script := "#!/bin/sh\n" +
		"sleep 60 &\n" +
		"echo $! > '" + pidFile + ".tmp'\n" +
		"mv '" + pidFile + ".tmp' '" + pidFile + "'\n" +
		"wait\n"
	bin := filepath.Join(dir, "git")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { // #nosec G306 -- test stub must be executable
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if pid := readPid(pidFile); pid > 1 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &Repo{dir: repoDir, binary: bin}, pidFile
}

func readPid(path string) int {
	b, err := os.ReadFile(path) // #nosec G304 -- a file in the test's temp dir
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return pid
}

// processGone reports whether pid no longer runs: no such process, or a zombie its new parent
// hasn't reaped yet.
func processGone(pid int) bool {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return true
	}
	if runtime.GOOS == "linux" {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat") // #nosec G304 -- procfs path built from a pid
		if err != nil {
			return true
		}
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		return i >= 0 && i+2 < len(s) && s[i+2] == 'Z'
	}
	out, err := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
	return err != nil || strings.HasPrefix(strings.TrimSpace(string(out)), "Z")
}

// A cancelled git command takes its children with it: git runs in its own process group and
// the cancel kills the group, so no git-remote-https or fetch-pack is left holding a lock
// that the next fetch would take for stale.
func TestCancelKillsGitsChildren(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(ctx context.Context, r *Repo) error
	}{
		{"runner", func(ctx context.Context, r *Repo) error {
			_, _, err := r.run(ctx, nil, "version")
			return err
		}},
		{"https fetch", func(ctx context.Context, r *Repo) error {
			_, err := r.Fetch(ctx, "https://git.example.test/o/r.git", "refs/heads/main", Creds{})
			return err
		}},
		{"archive", func(ctx context.Context, r *Repo) error {
			return r.ArchiveTo(ctx, fakeSha, t.TempDir(), nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, pidFile := childLeavingGit(t)
			stubLookup(t, []string{"203.0.113.5"}, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline) && readPid(pidFile) == 0; time.Sleep(20 * time.Millisecond) {
				}
				cancel()
			}()
			if err := tc.call(ctx, r); err == nil {
				t.Fatal("a cancelled command returned no error")
			}
			pid := readPid(pidFile)
			if pid == 0 {
				t.Fatal("the fake git never started its child")
			}
			for deadline := time.Now().Add(3 * time.Second); !processGone(pid); time.Sleep(20 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("git's child %d still runs after the cancelled command returned", pid)
				}
			}
		})
	}
}
