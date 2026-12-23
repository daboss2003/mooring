package git

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSSH puts a fake ssh first on PATH for the real git. For an address in fail it writes
// that attempt's log to the file its -E option names and its stderr to stderr, and exits 255
// as ssh does; for any other address it serves src with git upload-pack, as the server would.
// It returns files listing, one line per run, the HostName and the -E path ssh was given.
func fakeSSH(t *testing.T, src string, fail map[string]sshOut) (hosts, logs string) {
	t.Helper()
	dir := t.TempDir()
	hosts, logs = filepath.Join(dir, "hosts"), filepath.Join(dir, "logs")
	var cases strings.Builder
	for addr, out := range fail {
		base := filepath.Join(dir, strings.ReplaceAll(addr, ":", "_"))
		if err := os.WriteFile(base+".log", []byte(out.log), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(base+".err", []byte(out.stderr), 0o600); err != nil {
			t.Fatal(err)
		}
		cases.WriteString("  '" + addr + "') cat '" + base + ".log' >> \"$log\"; cat '" + base + ".err' >&2; exit 255;;\n")
	}
	script := "#!/bin/sh\n" +
		"log= host=\n" +
		"while [ $# -gt 1 ]; do\n" +
		"  case \"$1\" in\n" +
		"    -E) log=$2; shift;;\n" +
		"    -o) case \"$2\" in HostName=*) host=${2#HostName=};; esac; shift;;\n" +
		"    -i|-p|-l|-F) shift;;\n" +
		"  esac\n" +
		"  shift\n" +
		"done\n" +
		"echo \"$host\" >> '" + hosts + "'\n" +
		"echo \"$log\" >> '" + logs + "'\n" +
		"case \"$host\" in\n" + cases.String() + "esac\n" +
		"exec git upload-pack '" + src + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil { // #nosec G306 -- test stub must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return hosts, logs
}

func lines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- a file in the test's temp dir
	if err != nil {
		t.Fatalf("fake ssh never ran: %v", err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

// Abuse: over ssh the server's lines reach git's stderr without a "remote: " prefix, so a
// server could print ssh's connect-failure line and make Mooring move on to the next address.
// Real git runs a fake ssh: only the line ssh itself writes to its private -E log moves the
// fetch on, with or without a key; the same line on stderr, inside ssh's log before ssh's own
// last line, or naming another address doesn't. The log goes with the credential dir.
func TestAbuseSSHConnectFailureComesFromSSHsOwnLog(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	src, want := gitFixture(t, func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "mooring.yaml"), []byte("services: {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	const refused = "ssh: connect to host 203.0.113.5 port 22: Connection refused"
	for _, tc := range []struct {
		name  string
		out   sshOut
		creds Creds
		retry bool
	}{
		{"ssh's own line, no key", sshOut{refused + "\r\n", ""}, Creds{}, true},
		{"ssh's own line, key", sshOut{refused + "\r\n", ""}, keyCreds, true},
		{"server's line on stderr", sshOut{"", refused + "\n"}, Creds{}, false},
		{"server's line on stderr, key", sshOut{"", refused + "\n"}, keyCreds, false},
		{"server's line inside ssh's log", sshOut{"Received disconnect from 203.0.113.5 port 22:2: x\r\n" + refused + "\r\n\r\nDisconnected from 203.0.113.5 port 22\r\n", ""}, Creds{}, false},
		{"line for another address", sshOut{"ssh: connect to host 198.51.100.9 port 22: Connection refused\r\n", ""}, Creds{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hosts, logs := fakeSSH(t, filepath.Dir(src.dir), map[string]sshOut{"203.0.113.5": tc.out})
			stubLookup(t, []string{"203.0.113.5", "198.51.100.7"}, nil)
			r, err := Open(filepath.Join(t.TempDir(), "repo"))
			if err != nil {
				t.Fatal(err)
			}
			sha, err := r.Fetch(context.Background(), "git@git.example.test:o/r.git", "refs/heads/main", tc.creds)
			got := strings.Join(lines(t, hosts), " ")
			if tc.retry {
				if err != nil || sha != want {
					t.Fatalf("Fetch = %q, %v; want the second address to serve %s", sha, err, want)
				}
				if got != "203.0.113.5 198.51.100.7" {
					t.Errorf("attempts %q, want 203.0.113.5 then 198.51.100.7", got)
				}
			} else {
				if err == nil {
					t.Fatalf("Fetch = %q; want the first address's failure", sha)
				}
				if got != "203.0.113.5" {
					t.Errorf("attempts %q, want only 203.0.113.5", got)
				}
			}
			for _, l := range lines(t, logs) {
				if filepath.Base(l) != "ssh.log" {
					t.Errorf("ssh's -E file %q, want ssh.log in the credential dir", l)
				}
				if _, err := os.Stat(l); !os.IsNotExist(err) {
					t.Errorf("ssh's log %s outlived the fetch (stat: %v)", l, err)
				}
			}
		})
	}
}

// Each attempt reads only what ssh logged in that attempt: the error is the last address's own
// (an auth failure there, not the first address's refused connection).
func TestFetchSSHErrorIsTheLastAttemptsOwn(t *testing.T) {
	r, dump := sshGit(t, map[string]sshOut{
		"203.0.113.5":  {"ssh: connect to host 203.0.113.5 port 22: Connection refused\r\n", "fatal: Could not read from remote repository.\n"},
		"198.51.100.7": {"git@git.example.test: Permission denied (publickey).\r\n", "fatal: Could not read from remote repository.\n"},
	})
	stubLookup(t, []string{"203.0.113.5", "198.51.100.7", "192.0.2.9"}, nil)
	_, err := r.Fetch(context.Background(), "git@git.example.test:o/r.git", "refs/heads/main", keyCreds)
	if err == nil || err.Error() != "git: authentication failed" {
		t.Errorf("err %v, want the second address's authentication failure", err)
	}
	if raw := RawStderr(err); strings.Contains(raw, "203.0.113.5") || !strings.Contains(raw, "Permission denied") {
		t.Errorf("RawStderr %q, want only the second attempt's ssh messages", raw)
	}
	if got := sshAttempts(t, dump, true); strings.Join(got, " ") != "203.0.113.5 198.51.100.7" {
		t.Errorf("attempts %q, want the first two addresses", got)
	}
}

// The decision reads the end of ssh's log, however long the log is.
func TestFetchSSHReadsTheEndOfALongLog(t *testing.T) {
	long := strings.Repeat("Warning: a line ssh logged before connecting\r\n", 3000) // ~130 KiB
	r, dump := sshGit(t, map[string]sshOut{"203.0.113.5": {long + "ssh: connect to host 203.0.113.5 port 22: Connection refused\r\n", ""}})
	stubLookup(t, []string{"203.0.113.5", "198.51.100.7"}, nil)
	if sha, err := r.Fetch(context.Background(), "git@git.example.test:o/r.git", "refs/heads/main", keyCreds); err != nil || sha != fakeSha {
		t.Fatalf("Fetch = %q, %v; want the second address to fetch", sha, err)
	}
	if got := sshAttempts(t, dump, true); strings.Join(got, " ") != "203.0.113.5 198.51.100.7" {
		t.Errorf("attempts %q, want both addresses", got)
	}
}
