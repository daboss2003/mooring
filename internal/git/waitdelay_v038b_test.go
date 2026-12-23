package git

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// pipeHoldingGit installs a fake git that leaves a child behind holding its stdout and
// stderr open (as git-remote-https or ssh can when git is killed) and then waits. The child
// leaves git's process group, so the group kill on cancel misses it and only WaitDelay frees
// the pipes. The children are killed when the test ends.
func pipeHoldingGit(t *testing.T) (*Repo, string) {
	t.Helper()
	dir := t.TempDir()
	pids := filepath.Join(dir, "pids")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" +
		"GIT_TEST_HELPER=leave-group GIT_TEST_PIDS='" + pids + "' " + shJoin(self) + " -test.run='^TestHelperProcessLeavesGroup$' &\n" +
		"while [ ! -s '" + pids + "' ]; do sleep 0.02; done\n" + // the child has left the group
		"echo $$ >> '" + pids + "'\n" +
		"exec sleep 30\n"
	bin := filepath.Join(dir, "git")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { // #nosec G306 -- test stub must be executable
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b, _ := os.ReadFile(pids)
		for _, f := range strings.Fields(string(b)) {
			if pid, err := strconv.Atoi(f); err == nil && pid > 1 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &Repo{dir: repoDir, binary: bin}, pids
}

// TestHelperProcessLeavesGroup is not a test: pipeHoldingGit runs the test binary as a child
// of its fake git that moves to a process group of its own, records its pid, and then holds
// the pipes it inherited.
func TestHelperProcessLeavesGroup(t *testing.T) {
	if os.Getenv("GIT_TEST_HELPER") != "leave-group" {
		t.Skip("helper process for pipeHoldingGit")
	}
	if err := syscall.Setpgid(0, 0); err != nil {
		os.Exit(2)
	}
	f, err := os.OpenFile(os.Getenv("GIT_TEST_PIDS"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		os.Exit(2)
	}
	_, _ = f.WriteString(strconv.Itoa(os.Getpid()) + "\n")
	_ = f.Close()
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

// A cancelled git command returns within about WaitDelay (5 s) even when a child git left
// behind still holds its output pipes. The context is cancelled once the fake git is
// running with its child.
func TestGitReturnsPromptlyWhenChildHoldsPipes(t *testing.T) {
	const limit = 7 * time.Second
	timed := func(t *testing.T, name, pids string, call func(ctx context.Context) error) error {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var cancelled time.Time
		go func() {
			for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
				if b, _ := os.ReadFile(pids); len(strings.Fields(string(b))) == 2 {
					break
				}
			}
			cancelled = time.Now()
			cancel()
		}()
		err := call(ctx)
		<-ctx.Done()
		if d := time.Since(cancelled); d > limit {
			t.Errorf("%s returned %v after the cancel, want under %v", name, d.Round(time.Second), limit)
		}
		if err == nil {
			t.Errorf("%s returned no error for a cancelled command", name)
		}
		return err
	}

	t.Run("runner", func(t *testing.T) {
		t.Parallel()
		r, pids := pipeHoldingGit(t)
		err := timed(t, "run", pids, func(ctx context.Context) error {
			_, _, err := r.run(ctx, nil, "version")
			return err
		})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("run: err %v, want the context's error", err)
		}
	})
	t.Run("https fetch", func(t *testing.T) {
		t.Parallel()
		r, pids := pipeHoldingGit(t)
		stubLookup(t, []string{"203.0.113.5"}, nil)
		timed(t, "Fetch", pids, func(ctx context.Context) error {
			_, err := r.Fetch(ctx, "https://git.example.test/o/r.git", "refs/heads/main", Creds{})
			return err
		})
	})
	t.Run("archive", func(t *testing.T) {
		t.Parallel()
		r, pids := pipeHoldingGit(t)
		err := timed(t, "ArchiveTo", pids, func(ctx context.Context) error {
			return r.ArchiveTo(ctx, fakeSha, t.TempDir(), nil)
		})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("ArchiveTo: err %v, want the context's error", err)
		}
	})
}
