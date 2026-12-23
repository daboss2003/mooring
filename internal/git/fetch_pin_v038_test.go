package git

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Hosts git, ssh or curl would read as a loopback address (inet_aton short forms, octal,
// hex, a bare 32-bit number) or as shell text are refused before anything resolves them.
func TestValidateRepoURLRefusesNumericAndOddHosts(t *testing.T) {
	bad := []string{
		"https://127.1/o/r",
		"https://2130706433/o/r",
		"https://0x7f000001/o/r",
		"https://0177.0.0.1/o/r",
		"git@0177.0.0.1:o/r",
		"git@127.1:o/r",
		"git@$(id):o/r",
		"git@`id`:o/r",
		"ssh://git@0x7f.1/o/r",
		"https://git_host.example.com/o/r",
		"https://-git.example.com/o/r",
		"https://git-.example.com/o/r",
		"https://git..example.com/o/r",
		"https://git.example.com./o/r",
		"https://git.example.123/o/r",
		"git@exa mple.com:o/r",
		"git@[::1]:o/r",
	}
	for _, u := range bad {
		if err := ValidateRepoURL(u); err == nil {
			t.Errorf("ValidateRepoURL(%q) accepted an odd host", u)
		} else if strings.Contains(err.Error(), "$(id)") || strings.Contains(err.Error(), "`id`") {
			t.Errorf("ValidateRepoURL(%q) echoed the host: %v", u, err)
		}
	}
	good := []string{
		"https://github.com/o/r.git",
		"https://git.example.com/o/r",
		"https://my-git-01.example.com/o/r",
		"https://gitserver/o/r",
		"https://Git.Example.COM/o/r",
		"https://203.0.113.9/o/r",
		"https://[2001:db8::1]/o/r",
		"ssh://git@git.example.com:2222/o/r.git",
		"git@gitlab.internal:o/r.git",
		"git@192.0.2.10:o/r.git",
		"https://1password.example.com/o/r",
	}
	for _, u := range good {
		if err := ValidateRepoURL(u); err != nil {
			t.Errorf("ValidateRepoURL(%q) refused a valid URL: %v", u, err)
		}
	}
}

// stubGit installs a fake git binary that records its argv and GIT_SSH_COMMAND into
// dump (one line each) and touches marker, then fails. It never talks to a network.
func stubGit(t *testing.T) (r *Repo, dump, marker string) {
	t.Helper()
	dir := t.TempDir()
	dump = filepath.Join(dir, "dump")
	marker = filepath.Join(dir, "ran")
	script := "#!/bin/sh\n" +
		"touch '" + marker + "'\n" +
		"for a in \"$@\"; do printf 'ARG=%s\\n' \"$a\"; done >> '" + dump + "'\n" +
		"printf 'SSH=%s\\n' \"$GIT_SSH_COMMAND\" >> '" + dump + "'\n" +
		"exit 1\n"
	bin := filepath.Join(dir, "git")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { // #nosec G306 -- test stub must be executable
		t.Fatal(err)
	}
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &Repo{dir: repoDir, binary: bin}, dump, marker
}

// stubLookup makes Fetch's DNS answer addrs (or fail with err) and records the names asked.
func stubLookup(t *testing.T, addrs []string, err error) *[]string {
	t.Helper()
	var asked []string
	prev := lookupHost
	lookupHost = func(_ context.Context, host string) ([]netip.Addr, error) {
		asked = append(asked, host)
		if err != nil {
			return nil, err
		}
		var out []netip.Addr
		for _, a := range addrs {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	t.Cleanup(func() { lookupHost = prev })
	return &asked
}

// A name that resolves to a blocked address — alone or among good ones — is refused
// before git runs.
func TestFetchRefusesNameResolvingToBlockedAddress(t *testing.T) {
	for _, tc := range []struct {
		addrs []string
		class string
	}{
		{[]string{"127.0.0.1"}, "loopback"},
		{[]string{"203.0.113.5", "127.0.0.1"}, "loopback"},
		{[]string{"169.254.169.254"}, "link-local"},
		{[]string{"::1"}, "loopback"},
	} {
		for _, url := range []string{"https://git.example.test/o/r.git", "git@git.example.test:o/r.git"} {
			r, _, marker := stubGit(t)
			stubLookup(t, tc.addrs, nil)
			_, err := r.Fetch(context.Background(), url, "refs/heads/main", Creds{SSHKey: "test-key-material", KnownHosts: "git.example.test ssh-ed25519 AAAAtest"})
			if err == nil {
				t.Fatalf("%s → %v: fetch was not refused", url, tc.addrs)
			}
			if !strings.Contains(err.Error(), tc.class) {
				t.Errorf("%s → %v: error %q should name the address class %q", url, tc.addrs, err, tc.class)
			}
			if _, serr := os.Stat(marker); serr == nil {
				t.Errorf("%s → %v: git ran although the host resolves to a blocked address", url, tc.addrs)
			}
		}
	}
}

// A lookup failure or an empty answer fails closed: git never gets to resolve the name
// itself.
func TestFetchRefusesUnresolvableHost(t *testing.T) {
	for _, tc := range []struct {
		addrs []string
		err   error
	}{
		{nil, errors.New("lookup git.example.test: no such host")},
		{nil, nil},
	} {
		r, _, marker := stubGit(t)
		stubLookup(t, tc.addrs, tc.err)
		_, err := r.Fetch(context.Background(), "https://git.example.test/o/r.git", "refs/heads/main", Creds{})
		if err == nil {
			t.Fatalf("lookup %v/%v: fetch was not refused", tc.addrs, tc.err)
		}
		if !strings.Contains(err.Error(), "resolve") {
			t.Errorf("lookup %v/%v: error %q should say the host could not be resolved", tc.addrs, tc.err, err)
		}
		if _, serr := os.Stat(marker); serr == nil {
			t.Error("git ran although the host could not be resolved")
		}
	}
}

func readDump(t *testing.T, dump string) (args []string, ssh string) {
	t.Helper()
	b, err := os.ReadFile(dump)
	if err != nil {
		t.Fatalf("stub git never ran: %v", err)
	}
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		switch {
		case strings.HasPrefix(l, "ARG="):
			args = append(args, strings.TrimPrefix(l, "ARG="))
		case strings.HasPrefix(l, "SSH="):
			ssh = strings.TrimPrefix(l, "SSH=")
		}
	}
	return args, ssh
}

// git connects to the address that was checked: ssh through HostName (host key still
// checked under the name), https through curl's resolve list (git 2.37 and later honour it).
func TestFetchPinsCheckedAddress(t *testing.T) {
	const resolve = "http.curloptResolve=git.example.test:443:203.0.113.5,198.51.100.7"

	t.Run("https", func(t *testing.T) {
		r, dump, _ := stubGit(t)
		asked := stubLookup(t, []string{"203.0.113.5", "198.51.100.7"}, nil)
		_, _ = r.Fetch(context.Background(), "https://Git.Example.Test/o/r.git", "refs/heads/main", Creds{Token: "test-token"})
		args, _ := readDump(t, dump)
		i := indexOf(args, resolve)
		if i < 1 || args[i-1] != "-c" {
			t.Fatalf("argv lacks `-c %s`: %q", resolve, args)
		}
		if f := indexOf(args, "fetch"); f < i {
			t.Errorf("the resolve setting must come before the fetch subcommand: %q", args)
		}
		if len(*asked) != 1 || (*asked)[0] != "git.example.test" {
			t.Errorf("looked up %q, want exactly the URL's host once", *asked)
		}
	})

	// git before 2.37 ignores the setting, as it ignores any key it doesn't know; git's version
	// is never asked, so a failed `git version` can't leave a fetch unpinned.
	t.Run("https is pinned whatever git's version", func(t *testing.T) {
		r, dump, _ := stubGit(t) // fails every command, `git version` included
		stubLookup(t, []string{"203.0.113.5"}, nil)
		_, _ = r.Fetch(context.Background(), "https://git.example.test/o/r.git", "refs/heads/main", Creds{})
		args, _ := readDump(t, dump)
		if indexOf(args, "http.curloptResolve=git.example.test:443:203.0.113.5") < 0 {
			t.Fatalf("argv lacks the resolve setting: %q", args)
		}
		if indexOf(args, "version") >= 0 {
			t.Errorf("git was asked its version: %q", args)
		}
	})

	t.Run("https IPv6 address is bracketed, explicit port kept", func(t *testing.T) {
		r, dump, _ := stubGit(t)
		stubLookup(t, []string{"2001:db8::5"}, nil)
		_, _ = r.Fetch(context.Background(), "https://git.example.test:8443/o/r.git", "refs/heads/main", Creds{})
		args, _ := readDump(t, dump)
		if indexOf(args, "http.curloptResolve=git.example.test:8443:[2001:db8::5]") < 0 {
			t.Fatalf("argv lacks the bracketed IPv6 resolve entry: %q", args)
		}
	})

	t.Run("https IP literal is not looked up or pinned", func(t *testing.T) {
		r, dump, _ := stubGit(t)
		asked := stubLookup(t, []string{"198.51.100.7"}, nil)
		for _, u := range []string{"https://203.0.113.9/o/r.git", "https://[::ffff:203.0.113.9]/o/r.git", "https://[2001:db8::9]:8443/o/r.git"} {
			_, _ = r.Fetch(context.Background(), u, "refs/heads/main", Creds{})
		}
		args, _ := readDump(t, dump)
		for _, a := range args {
			if strings.Contains(a, "curloptResolve") {
				t.Fatalf("an IP-literal host was pinned: %q", args)
			}
		}
		if len(*asked) != 0 {
			t.Errorf("an IP-literal host was looked up: %q", *asked)
		}
	})

	for _, tc := range []struct {
		name, url, alias string
		creds            Creds
	}{
		{"ssh scp-style with key", "git@git.example.test:o/r.git", "git.example.test", Creds{SSHKey: "test-key-material", KnownHosts: "git.example.test ssh-ed25519 AAAAtest"}},
		{"ssh url without key", "ssh://git@git.example.test/o/r.git", "git.example.test", Creds{}},
		{"ssh url on port 2222", "ssh://git@git.example.test:2222/o/r.git", "[git.example.test]:2222", Creds{SSHKey: "test-key-material", KnownHosts: "[git.example.test]:2222 ssh-ed25519 AAAAtest"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, dump, _ := stubGit(t)
			stubLookup(t, []string{"203.0.113.5"}, nil)
			_, _ = r.Fetch(context.Background(), tc.url, "refs/heads/main", tc.creds)
			_, ssh := readDump(t, dump)
			for _, want := range []string{"-o CheckHostIP=no", "-o HostName='203.0.113.5'", "-o HostKeyAlias='" + tc.alias + "'", "-o BatchMode=yes"} {
				if !strings.Contains(ssh, want) {
					t.Errorf("GIT_SSH_COMMAND %q lacks %q", ssh, want)
				}
			}
			if tc.creds.SSHKey != "" && !strings.Contains(ssh, "StrictHostKeyChecking=yes") {
				t.Errorf("GIT_SSH_COMMAND %q dropped the pinned known_hosts check", ssh)
			}
		})
	}
}

func indexOf(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}
