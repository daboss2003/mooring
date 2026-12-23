package git

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const staleMsg = "git: a previous git operation was interrupted and left a stale lock in the local clone (Mooring clears it and retries automatically)"

// What OpenSSH writes to its -E log when the server's SSH_MSG_DISCONNECT carries git's lock
// line (captured from real ssh against a fake server, address changed).
const forgedLockLog = "Received disconnect from 203.0.113.5 port 22:2: x\r\nfatal: Unable to create '/var/lib/mooring/git/app/shallow.lock': File exists.\r\n\r\nDisconnected from 203.0.113.5 port 22\r\n"

// Abuse: ssh's -E log holds text the server chose (a disconnect message), so it never makes a
// fetch a stale lock: only git's own stderr does. Everything else is still classified on git's
// stderr and ssh's log together.
func TestAbuseStaleLockDecidedFromGitsOwnStderr(t *testing.T) {
	for _, log := range []string{
		forgedLockLog,
		strings.ReplaceAll(forgedLockLog, "\r", ""),
		"Received disconnect from 203.0.113.5 port 22:2: Another git process seems to be running in this repository\r\nDisconnected from 203.0.113.5 port 22\r\n",
		"Received disconnect from 203.0.113.5 port 22:2: Unable to create '/x/index.lock'\r\nDisconnected from 203.0.113.5 port 22\r\n",
	} {
		err := fetchError(context.Background(), []byte(log), []byte(couldNotRead), errors.New("exit status 128"))
		if StaleLock(err) {
			t.Errorf("ssh log %q made the fetch a stale lock", log)
		}
		if err.Error() == staleMsg {
			t.Errorf("ssh log %q gave the stale-lock message", log)
		}
		if err.Error() != "git: command failed" {
			t.Errorf("ssh log %q classified %q, want git: command failed", log, err)
		}
		if raw := RawStderr(err); !strings.HasPrefix(raw, "fatal: Could not read") || !strings.Contains(raw, "Received disconnect") {
			t.Errorf("RawStderr %q, want git's lines, then ssh's", raw)
		}
	}
	// The rest still reads ssh's log: an auth failure ssh logged next to the forged line.
	err := fetchError(context.Background(), []byte("git@git.example.test: Permission denied (publickey).\r\n"+forgedLockLog), []byte(couldNotRead), errors.New("exit status 128"))
	if StaleLock(err) || err.Error() != "git: authentication failed" {
		t.Errorf("auth failure in ssh's log: %q stale=%v, want authentication failed, not stale", err, StaleLock(err))
	}

	// git's own lock error is a stale lock with no ssh log, with an ordinary one, and with a forged one.
	const lock = "fatal: Unable to create '/var/lib/mooring/git/o.git/shallow.lock': File exists.\n"
	for _, log := range []string{"", "Warning: Permanently added '203.0.113.5' (ED25519) to the list of known hosts.\r\n", forgedLockLog} {
		var l []byte
		if log != "" {
			l = []byte(log)
		}
		err := fetchError(context.Background(), l, []byte(lock), errors.New("exit status 128"))
		if !StaleLock(err) || err.Error() != staleMsg {
			t.Errorf("git's lock error with ssh log %q: %q stale=%v, want the stale lock", log, err, StaleLock(err))
		}
	}
	for _, stderr := range []string{
		"fatal: Unable to create '/x/index.lock': File exists.\n\nAnother git process seems to be running in this repository\n",
		"error: cannot lock ref 'refs/mooring/staged': Unable to create '/x/refs/mooring/staged.lock': File exists.\n",
	} {
		if err := fetchError(context.Background(), []byte(forgedLockLog), []byte(stderr), errors.New("exit status 128")); !StaleLock(err) {
			t.Errorf("git's own %q not a stale lock", stderr)
		}
	}
}

// End to end over ssh: a lock line in ssh's log clears nothing and fetches once.
func TestAbuseFetchSSHLogNeverClearsLocks(t *testing.T) {
	r, dump := sshGit(t, map[string]sshOut{"203.0.113.5": {forgedLockLog, couldNotRead}})
	stubLookup(t, []string{"203.0.113.5"}, nil)
	lockFile := filepath.Join(r.dir, "shallow.lock")
	if err := os.WriteFile(lockFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := r.Fetch(context.Background(), "git@git.example.test:o/r.git", "refs/heads/main", keyCreds)
	if err == nil || StaleLock(err) || err.Error() == staleMsg {
		t.Fatalf("err %v (stale=%v), want a failure that is not a stale lock", err, StaleLock(err))
	}
	if _, serr := os.Stat(lockFile); serr != nil {
		t.Errorf("shallow.lock was removed (stat: %v); ssh's log ran the repair", serr)
	}
	if got := sshAttempts(t, dump, true); len(got) != 1 {
		t.Errorf("git fetch ran %d times, want once", len(got))
	}
}
