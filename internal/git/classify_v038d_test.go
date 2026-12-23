package git

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const couldNotRead = "fatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists.\n"

// "403" means authentication only in git's and curl's HTTP wording. An address or port in one of
// ssh's lines that holds "403" is no answer from an HTTP server.
func TestClassify403OnlyAsHTTPWording(t *testing.T) {
	for _, log := range []string{
		"Connection closed by 2001:db8:403::7 port 22\r\n",
		"kex_exchange_identification: read: Connection reset by peer\r\nConnection reset by 2001:db8:403::7 port 22\r\n",
		"Connection closed by 203.0.113.5 port 4030\r\n",
		"Connection closed by 203.0.113.5 port 2403\r\n",
		"ssh: connect to host 2001:db8:403::7 port 22: Connection refused\r\n",
	} {
		err := fetchError(context.Background(), []byte(log), []byte(couldNotRead), errors.New("exit status 128"))
		if err.Error() != "git: network error reaching the remote" {
			t.Errorf("ssh log %q classified %q, want the network error", log, err)
		}
	}
	// What git prints for an HTTP 403 (git 2.54, curl 8.14): on the first request, and on the
	// pack request ("RPC failed"); older curl adds the reason phrase.
	for _, stderr := range []string{
		"remote: Permission to o/r.git denied to someone.\nfatal: unable to access 'https://git.example.test/o/r.git/': The requested URL returned error: 403\n",
		"fatal: unable to access 'https://git.example.test/o/r.git/': The requested URL returned error: 403 Forbidden\n",
		"error: RPC failed; HTTP 403 curl 22 The requested URL returned error: 403\nfatal: the remote end hung up unexpectedly\n",
		"error: RPC failed; HTTP 403 curl 22\nfatal: the remote end hung up unexpectedly\n",
	} {
		if err := fetchError(context.Background(), nil, []byte(stderr), errors.New("exit status 128")); err.Error() != "git: authentication failed" {
			t.Errorf("%q classified %q, want authentication failed", stderr, err)
		}
	}
}

// The stale-lock repair sees git's lock error however long ssh's log is, and however much git
// printed before it; the operator log shows git's lines first.
func TestStaleLockSeenPastALongSSHLog(t *testing.T) {
	const lock = "fatal: Unable to create '/var/lib/mooring/git/o.git/shallow.lock': File exists.\n"
	long := strings.Repeat("debug1: a line ssh logged at LogLevel DEBUG\r\n", 70)
	err := fetchError(context.Background(), []byte(long), []byte(lock), errors.New("exit status 128"))
	if !strings.Contains(err.Error(), "stale lock") {
		t.Errorf("message %q, want the stale lock", err)
	}
	if !StaleLock(err) {
		t.Error("StaleLock = false behind a long ssh log; the repair would not run")
	}
	if raw := RawStderr(err); !strings.HasPrefix(raw, "fatal: Unable to create") || !strings.Contains(raw, "debug1:") {
		t.Errorf("RawStderr %q, want git's lines first, then ssh's", raw)
	}

	remote := strings.Repeat("remote: a message the server printed\n", 40)
	if err := fetchError(context.Background(), nil, []byte(remote+lock), errors.New("exit status 128")); !StaleLock(err) {
		t.Error("StaleLock = false after 1 KiB of server lines; the repair would not run")
	}
	// A fetch whose context ended is not repaired, whatever git printed as it was killed.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := fetchError(ctx, nil, []byte(lock), errors.New("signal: killed")); StaleLock(err) {
		t.Error("StaleLock = true for a cancelled fetch")
	}
}

// End to end over ssh: git's lock error behind a long ssh log clears the lock and retries.
func TestFetchSSHClearsAStaleLockBehindALongLog(t *testing.T) {
	long := strings.Repeat("debug1: a line ssh logged at LogLevel DEBUG\r\n", 70)
	r, dump := sshGit(t, map[string]sshOut{"203.0.113.5": {long, "fatal: Unable to create '/x/shallow.lock': File exists.\n"}})
	stubLookup(t, []string{"203.0.113.5"}, nil)
	lockFile := filepath.Join(r.dir, "shallow.lock")
	if err := os.WriteFile(lockFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := r.Fetch(context.Background(), "git@git.example.test:o/r.git", "refs/heads/main", keyCreds)
	if err == nil || !StaleLock(err) {
		t.Fatalf("err %v, want the stale lock again from the stub", err)
	}
	if _, serr := os.Stat(lockFile); !os.IsNotExist(serr) {
		t.Errorf("shallow.lock is still there (stat: %v); the repair did not run", serr)
	}
	if got := sshAttempts(t, dump, true); len(got) != 2 {
		t.Errorf("git fetch ran %d times, want twice (the retry after clearing the lock)", len(got))
	}
}
