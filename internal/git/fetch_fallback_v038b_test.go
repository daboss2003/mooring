package git

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fakeSha = "0123456789abcdef0123456789abcdef01234567"

func resolveArgs(args []string) []string {
	var out []string
	for i, a := range args {
		if strings.HasPrefix(a, "http.curloptResolve=") {
			if i == 0 || args[i-1] != "-c" {
				out = append(out, "(not after -c) "+a)
				continue
			}
			out = append(out, strings.TrimPrefix(a, "http.curloptResolve="))
		}
	}
	return out
}

// An https fetch pins the host to every address that passed the check, in resolver order,
// de-duplicated (an IPv4-mapped IPv6 address is its IPv4 address), IPv6 in brackets, in ONE
// CURLOPT_RESOLVE entry, so curl can move on to the next address the way it would have
// on its own.
func TestFetchHTTPSPinsEveryCheckedAddress(t *testing.T) {
	r, dump, _ := stubGit(t)
	stubLookup(t, []string{"2001:db8::5", "203.0.113.5", "::ffff:203.0.113.5", "198.51.100.7", "2001:db8::5"}, nil)
	_, _ = r.Fetch(context.Background(), "https://git.example.test:8443/o/r.git", "refs/heads/main", Creds{})
	args, _ := readDump(t, dump)
	got := resolveArgs(args)
	want := "git.example.test:8443:[2001:db8::5],203.0.113.5,198.51.100.7"
	if len(got) != 1 || got[0] != want {
		t.Fatalf("resolve entries %q, want exactly [%q]", got, want)
	}
	if indexOf(args, "fetch") < indexOf(args, "http.curloptResolve="+want) {
		t.Errorf("the resolve setting must come before the fetch subcommand: %q", args)
	}
}

// At most 8 addresses are pinned, the first 8 the resolver gave; every address is still
// checked, so a blocked one past the cap refuses the fetch.
func TestFetchPinsAtMostEightAddresses(t *testing.T) {
	var ten []string
	for i := 1; i <= 10; i++ {
		ten = append(ten, fmt.Sprintf("203.0.113.%d", i))
	}
	r, dump, _ := stubGit(t)
	stubLookup(t, ten, nil)
	_, _ = r.Fetch(context.Background(), "https://git.example.test/o/r.git", "refs/heads/main", Creds{})
	args, _ := readDump(t, dump)
	got := resolveArgs(args)
	want := "git.example.test:443:" + strings.Join(ten[:8], ",")
	if len(got) != 1 || got[0] != want {
		t.Fatalf("resolve entries %q, want exactly [%q]", got, want)
	}

	r, _, marker := stubGit(t)
	stubLookup(t, append(ten[:9:9], "127.0.0.1"), nil)
	_, err := r.Fetch(context.Background(), "https://git.example.test/o/r.git", "refs/heads/main", Creds{})
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("a loopback 10th address: err %v, want the loopback refusal", err)
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Error("git ran although the 10th address is loopback")
	}
}

// sshOut is what one failed ssh attempt leaves: log is what ssh writes to its -E file (its
// own messages), stderr what reaches git's stderr (git's lines and the server's).
type sshOut struct{ log, stderr string }

// sshGit installs a fake git. Its fetch fails as ssh would for each address in fail and
// succeeds for any other address; rev-parse answers fakeSha. Every fetch appends its
// GIT_SSH_COMMAND to the returned dump, one line each.
func sshGit(t *testing.T, fail map[string]sshOut) (*Repo, string) {
	t.Helper()
	dir := t.TempDir()
	dump := filepath.Join(dir, "dump")
	var cases strings.Builder
	n := 0
	for addr, out := range fail {
		n++
		logFile, errFile := filepath.Join(dir, fmt.Sprintf("%d.log", n)), filepath.Join(dir, fmt.Sprintf("%d.err", n))
		if err := os.WriteFile(logFile, []byte(out.log), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(errFile, []byte(out.stderr), 0o600); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&cases, "  *\"HostName='%s' \"*) cat '%s' >> \"$log\"; cat '%s' >&2; exit 128;;\n", addr, logFile, errFile)
	}
	script := "#!/bin/sh\n" +
		"for a in \"$@\"; do case \"$a\" in rev-parse) echo " + fakeSha + "; exit 0;; esac; done\n" +
		"printf '%s\\n' \"$GIT_SSH_COMMAND\" >> '" + dump + "'\n" +
		"cmd=$GIT_SSH_COMMAND\n" +
		"eval \"set -- $cmd\"\n" +
		"log=\n" +
		"while [ $# -gt 0 ]; do [ \"$1\" = -E ] && log=$2; shift; done\n" +
		"case \"$cmd\" in\n" + cases.String() + "esac\n" +
		"exit 0\n"
	bin := filepath.Join(dir, "git")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { // #nosec G306 -- test stub must be executable
		t.Fatal(err)
	}
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &Repo{dir: repoDir, binary: bin}, dump
}

// sshAttempts returns the HostName of each fetch the fake git saw, checking every attempt
// kept the pin options.
func sshAttempts(t *testing.T, dump string, withKey bool) []string {
	t.Helper()
	b, err := os.ReadFile(dump)
	if err != nil {
		t.Fatalf("fake git never fetched: %v", err)
	}
	var hosts []string
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		for _, want := range []string{"ssh -E '", "-o CheckHostIP=no", "-o HostKeyAlias='git.example.test'", "-o BatchMode=yes", "-o ConnectTimeout=20"} {
			if !strings.Contains(l, want) {
				t.Errorf("attempt %q lacks %q", l, want)
			}
		}
		if withKey && !strings.Contains(l, "StrictHostKeyChecking=yes") {
			t.Errorf("attempt %q dropped the pinned known_hosts check", l)
		}
		i := strings.Index(l, "HostName='")
		if i < 0 {
			t.Fatalf("attempt %q is not pinned", l)
		}
		rest := l[i+len("HostName='"):]
		hosts = append(hosts, rest[:strings.IndexByte(rest, '\'')])
	}
	return hosts
}

var keyCreds = Creds{SSHKey: "test-key-material", KnownHosts: "git.example.test ssh-ed25519 AAAAtest"}

// ssh connects to one address: when it could not connect to a checked address, the fetch
// tries the next one, in resolver order.
func TestFetchSSHTriesNextAddressWhenConnectFails(t *testing.T) {
	for _, why := range []string{
		"Connection refused",
		"Connection timed out",
		"Operation timed out",
		"No route to host",
		"Network is unreachable",
		"Address family not supported by protocol",
		"Cannot assign requested address",
	} {
		t.Run(why, func(t *testing.T) {
			r, dump := sshGit(t, map[string]sshOut{"2001:db8::5": {
				log:    "ssh: connect to host 2001:db8::5 port 22: " + why + "\r\n",
				stderr: "fatal: Could not read from remote repository.\n",
			}})
			stubLookup(t, []string{"2001:db8::5", "203.0.113.5"}, nil)
			sha, err := r.Fetch(context.Background(), "git@git.example.test:o/r.git", "refs/heads/main", keyCreds)
			if err != nil || sha != fakeSha {
				t.Fatalf("Fetch = %q, %v; want the second address to fetch %s", sha, err, fakeSha)
			}
			if got := sshAttempts(t, dump, true); strings.Join(got, " ") != "2001:db8::5 203.0.113.5" {
				t.Errorf("attempts %q, want [2001:db8::5 203.0.113.5]", got)
			}
		})
	}
}

// Any failure other than a failed connect ends the fetch at that address: the host key, the
// credentials and the repo are the same at every address. Only ssh's own log can say ssh could
// not connect: the server's lines reach git's stderr unprefixed (ForceCommand, git-shell, the
// pre-auth banner), and a line the server sends inside ssh's log (a disconnect message) is
// followed by ssh's own last line.
func TestFetchSSHStopsOnOtherFailures(t *testing.T) {
	const fatal = "fatal: Could not read from remote repository.\n"
	for _, tc := range []struct {
		out sshOut
		msg string
	}{
		{sshOut{"Host key verification failed.\r\n", fatal}, "host key verification failed"},
		{sshOut{"git@git.example.test: Permission denied (publickey).\r\n", fatal}, "authentication failed"},
		{sshOut{"", "ERROR: Repository not found.\n" + fatal}, "repository or ref not found"},
		{sshOut{"", "ssh: connect to host 203.0.113.5 port 22: Connection refused\nfatal: protocol error: bad pack header\n"}, "network error"},
		{sshOut{"", "remote: ssh: connect to host 203.0.113.5 port 22: Connection refused\nfatal: protocol error: bad pack header\n"}, "network error"},
		{sshOut{"Received disconnect from 203.0.113.5 port 22:2: x\r\nssh: connect to host 203.0.113.5 port 22: Connection refused\r\n\r\nDisconnected from 203.0.113.5 port 22\r\n", fatal}, "network error"},
		{sshOut{"ssh: connect to host 198.51.100.9 port 22: Connection refused\r\n", fatal}, "network error"},
		{sshOut{"kex_exchange_identification: Connection closed by remote host\r\n", fatal}, "network error"},
	} {
		r, dump := sshGit(t, map[string]sshOut{"203.0.113.5": tc.out})
		stubLookup(t, []string{"203.0.113.5", "198.51.100.7"}, nil)
		_, err := r.Fetch(context.Background(), "git@git.example.test:o/r.git", "refs/heads/main", keyCreds)
		if err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%q: err %v, want %q", tc.out, err, tc.msg)
		}
		if got := sshAttempts(t, dump, true); len(got) != 1 || got[0] != "203.0.113.5" {
			t.Errorf("%q: attempts %q, want only the first address", tc.out, got)
		}
	}
}

// At most 4 addresses are tried; the last failure is the one reported.
func TestFetchSSHTriesAtMostFourAddresses(t *testing.T) {
	addrs := []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5", "203.0.113.6"}
	fail := map[string]sshOut{}
	for _, a := range addrs {
		fail[a] = sshOut{"ssh: connect to host " + a + " port 2222: Connection refused\r\n", "fatal: Could not read from remote repository.\n"}
	}
	r, dump := sshGit(t, fail)
	stubLookup(t, addrs, nil)
	_, err := r.Fetch(context.Background(), "ssh://git@git.example.test:2222/o/r.git", "refs/heads/main", Creds{})
	if err == nil || !strings.Contains(err.Error(), "network error") {
		t.Fatalf("err %v, want the network error", err)
	}
	b, _ := os.ReadFile(dump)
	var got []string
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if !strings.Contains(l, "HostKeyAlias='[git.example.test]:2222'") {
			t.Errorf("attempt %q lost the port-2222 host key alias", l)
		}
		i := strings.Index(l, "HostName='")
		rest := l[i+len("HostName='"):]
		got = append(got, rest[:strings.IndexByte(rest, '\'')])
	}
	if strings.Join(got, " ") != "203.0.113.1 203.0.113.2 203.0.113.3 203.0.113.4" {
		t.Errorf("attempts %q, want the first four addresses", got)
	}
}

// https never repeats the fetch itself: curl walks the pinned list.
func TestFetchHTTPSDoesNotRetryAddresses(t *testing.T) {
	r, dump, _ := stubGit(t)
	stubLookup(t, []string{"203.0.113.5", "198.51.100.7"}, nil)
	_, _ = r.Fetch(context.Background(), "https://git.example.test/o/r.git", "refs/heads/main", Creds{})
	args, _ := readDump(t, dump)
	n := 0
	for _, a := range args {
		if a == "fetch" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("git fetch ran %d times, want once", n)
	}
}

// When every attempt failed to connect, the error says so, whatever ssh's reason, and an
// address in ssh's line can't make it read as something else ("403" in an IPv6 address).
func TestClassifySSHConnectFailure(t *testing.T) {
	for _, line := range []string{
		"ssh: connect to host 2001:db8::5 port 22: No route to host",
		"ssh: connect to host 2001:db8::5 port 22: Address family not supported by protocol",
		"ssh: connect to host 2001:db8:403::5 port 22: Connection refused",
	} {
		err := classifyErr([]byte(line+"\nfatal: Could not read from remote repository.\n"), errors.New("exit status 128"))
		if err.Error() != "git: network error reaching the remote" {
			t.Errorf("%q classified %q, want the network error", line, err)
		}
	}
}
