package git

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The scp form takes a bracketed IPv6 address, as git does, with the address checks every
// other form gets.
func TestValidateRepoURLBracketedIPv6SCP(t *testing.T) {
	for _, u := range []string{
		"git@[2001:db8::1]:owner/repo.git",
		"[2001:db8::1]:owner/repo.git",
		"git@[2001:DB8::1]:owner/repo.git",
		"git@[::ffff:203.0.113.9]:owner/repo.git",
		"git@[2001:db8::1]:2222:owner/repo.git",
	} {
		if err := ValidateRepoURL(u); err != nil {
			t.Errorf("ValidateRepoURL(%q) refused a bracketed IPv6 scp URL: %v", u, err)
		}
		if RepoScheme(u) != "ssh" {
			t.Errorf("RepoScheme(%q) = %q, want ssh", u, RepoScheme(u))
		}
	}
	if h := RepoHostName("git@[2001:db8::1]:owner/repo.git"); h != "2001:db8::1" {
		t.Errorf("RepoHostName = %q, want 2001:db8::1", h)
	}
}

// Abuse: a bracketed scp host is refused when its address is blocked (loopback, mapped
// loopback, link-local, multicast, unspecified), when it names a zone, and when the brackets
// hold anything but an IPv6 address or git would read the URL another way. A zone is refused
// in every form. No refusal echoes the URL.
func TestAbuseValidateRepoURLBracketedSCP(t *testing.T) {
	blocked := []string{
		"git@[::1]:o/r.git",
		"[::1]:o/r.git",
		"git@[::ffff:127.0.0.1]:o/r.git",
		"git@[fe80::1]:o/r.git",
		"git@[ff02::1]:o/r.git",
		"git@[::]:o/r.git",
	}
	zoned := []string{
		"git@[2001:db8::1%eth0]:o/r.git",
		"git@[fe80::1%eth0]:o/r.git",
		"ssh://git@[2001:db8::1%25eth0]/o/r.git",
		"https://[2001:db8::1%25eth0]/o/r.git",
	}
	garbage := []string{
		"git@[git.example.com]:o/r.git",
		"git@[192.0.2.10]:o/r.git",
		"git@[]:o/r.git",
		"git@[$(id)]:o/r.git",
		"git@[2001:db8::1]x:o/r.git",
		"git@[2001:db8::1]/o/r.git",
		"git@[2001:db8::1:o/r.git",
		"git@[2001:db8::1]]:o/r.git",
		"git@[[2001:db8::1]]:o/r.git",
		"git@[2001:db8::1]",
		"a/b@[2001:db8::1]:o/r.git",
		"git@git.example.com:o/r@[::1]:x",
		"git@git.example.com:o/r@[2001:db8::1]:x",
		"[2001:db8::1]:o/r@[::1]:x",
		"[2001:db8::1]:o/r@[2001:db8::2]:x",
		"git@git.example.com]:o/r.git",
	}
	check := func(list []string, want string) {
		t.Helper()
		for _, u := range list {
			err := ValidateRepoURL(u)
			if err == nil {
				t.Errorf("ValidateRepoURL(%q) accepted it", u)
				continue
			}
			if !strings.Contains(err.Error(), want) {
				t.Errorf("ValidateRepoURL(%q) = %q, want it to say %q", u, err, want)
			}
			if strings.Contains(err.Error(), "$(id)") || strings.Contains(err.Error(), "eth0") {
				t.Errorf("ValidateRepoURL(%q) echoed the URL: %v", u, err)
			}
		}
	}
	check(blocked, "loopback/link-local/metadata")
	check(zoned, "zone")
	check(garbage, "repo URL")

	for _, u := range append(append(blocked, zoned...), garbage...) {
		r, _, marker := stubGit(t)
		asked := stubLookup(t, []string{"203.0.113.7"}, nil)
		if _, err := r.Fetch(context.Background(), u, "refs/heads/main", Creds{}); err == nil {
			t.Errorf("Fetch(%q) was not refused", u)
		}
		if _, serr := os.Stat(marker); serr == nil {
			t.Errorf("Fetch(%q): git ran", u)
		}
		if len(*asked) != 0 {
			t.Errorf("Fetch(%q) resolved %q", u, *asked)
		}
	}
}

// A bracketed IPv6 scp URL is pinned like an ssh:// one: ssh connects to the address itself
// (HostName), checks the host key recorded under it (HostKeyAlias), and nothing is looked up.
func TestFetchPinsBracketedIPv6SCP(t *testing.T) {
	r, dump, _ := stubGit(t)
	asked := stubLookup(t, []string{"198.51.100.7"}, nil)
	_, _ = r.Fetch(context.Background(), "git@[2001:db8::1]:o/r.git", "refs/heads/main", Creds{})
	_, ssh := readDump(t, dump)
	for _, want := range []string{"-o HostName='2001:db8::1'", "-o HostKeyAlias='2001:db8::1'", "-o CheckHostIP=no"} {
		if !strings.Contains(ssh, want) {
			t.Errorf("GIT_SSH_COMMAND %q lacks %q", ssh, want)
		}
	}
	if len(*asked) != 0 {
		t.Errorf("an IPv6 literal was looked up: %q", *asked)
	}

	r, dump, _ = stubGit(t)
	_, _ = r.Fetch(context.Background(), "git@[::ffff:203.0.113.9]:o/r.git", "refs/heads/main", Creds{})
	if _, ssh = readDump(t, dump); !strings.Contains(ssh, "-o HostName='203.0.113.9'") {
		t.Errorf("a mapped IPv4 address must be pinned as IPv4: %q", ssh)
	}
}

// The real git fetches a bracketed IPv6 scp URL through the pinned ssh.
func TestFetchBracketedIPv6SCPWithRealGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	src, want := gitFixture(t, func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "mooring.yaml"), []byte("services: {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	hosts, _ := fakeSSH(t, filepath.Dir(src.dir), nil)
	r, err := Open(filepath.Join(t.TempDir(), "repo"))
	if err != nil {
		t.Fatal(err)
	}
	sha, err := r.Fetch(context.Background(), "git@[2001:db8::1]:owner/repo.git", "refs/heads/main", Creds{})
	if err != nil || sha != want {
		t.Fatalf("Fetch = %q, %v; want %s", sha, err, want)
	}
	if got := strings.Join(lines(t, hosts), " "); got != "2001:db8::1" {
		t.Errorf("ssh connected to %q, want 2001:db8::1", got)
	}
}
