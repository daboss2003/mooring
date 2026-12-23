package git

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	errDashURL  = `repo URL must not start with "-"`
	errSpaceURL = "repo URL must not contain spaces or control characters (write a space in the path as %20)"
)

// Abuse: a repo URL git could read as an option (a leading "-", also after the surrounding
// whitespace ValidateRepoURL trims) or that holds whitespace or a control character inside is
// refused before anything resolves it or runs git, and the refusal doesn't echo the URL.
func TestAbuseValidateRepoURLRefusesOptionLikeAndSpacedURLs(t *testing.T) {
	for _, tc := range []struct{ url, want string }{
		{"--upload-pack=touch MARK@[2001:db8::1]:p", errDashURL},
		{"--upload-pack=touch MARK@git.example.test:o/r", errDashURL},
		{"--upload-pack=touchMARK@git.example.test:o/r", errDashURL},
		{" \t-oProxyCommand=id@git.example.test:o/r", errDashURL},
		{"-git.example.test:o/r", errDashURL},
		{"git@git.example.test:o/r --upload-pack=touch", errSpaceSCP}, // user@host:path: the advice is the ssh:// form
		{"https://git.example.test/o/r\n--upload-pack=touch", errSpaceURL},
		{"https://git.example.test/o r.git", errSpaceURL},
		{"https://git.example.test/o/r\t.git", errSpaceURL},
		{"git@git.example.test:o/r\x00.git", errSpaceSCP},
		{"git@git.example.test:o/r\x7f.git", errSpaceSCP},
		{"git@git.example.test:o/r\x1b[2J.git", errSpaceSCP},
		{"git@git.example.test:o/r\u0085.git", errSpaceSCP},
		{"git@git.example.test:o/r\u00a0.git", errSpaceSCP},
		{"https://git.example.test/o/r\u2028.git", errSpaceURL},
	} {
		err := ValidateRepoURL(tc.url)
		if err == nil || err.Error() != tc.want {
			t.Errorf("ValidateRepoURL(%q) = %v, want %q", tc.url, err, tc.want)
			continue
		}
		if strings.Contains(err.Error(), "upload-pack") || strings.Contains(err.Error(), "example.test") {
			t.Errorf("ValidateRepoURL(%q) echoed the URL: %v", tc.url, err)
		}
		r, _, marker := stubGit(t)
		asked := stubLookup(t, []string{"203.0.113.5"}, nil)
		if _, ferr := r.Fetch(context.Background(), tc.url, "refs/heads/main", Creds{}); ferr == nil || ferr.Error() != tc.want {
			t.Errorf("Fetch(%q) = %v, want %q", tc.url, ferr, tc.want)
		}
		if _, serr := os.Stat(marker); serr == nil {
			t.Errorf("Fetch(%q) ran git", tc.url)
		}
		if len(*asked) != 0 {
			t.Errorf("Fetch(%q) resolved %q", tc.url, *asked)
		}
	}
	// Surrounding whitespace is trimmed, as before; a URL with a hyphen past its first character is fine.
	for _, u := range []string{" https://git.example.test/o/r.git\n", "git@git.example.test:o/my-repo.git", "https://git.example.test/o/r%20x.git"} {
		if err := ValidateRepoURL(u); err != nil {
			t.Errorf("ValidateRepoURL(%q) refused a valid URL: %v", u, err)
		}
	}
}

// git reads the repo URL as the repository, never as an option: "--" comes right before it,
// and the URL is the one ValidateRepoURL checked, trimmed.
func TestFetchPassesTheURLAfterDoubleDash(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"https://git.example.test/o/r.git", "https://git.example.test/o/r.git"},
		{"git@git.example.test:o/r.git", "git@git.example.test:o/r.git"},
		{" https://git.example.test/o/r.git\n", "https://git.example.test/o/r.git"},
	} {
		r, dump, _ := stubGit(t)
		stubLookup(t, []string{"203.0.113.5"}, nil)
		if _, err := r.Fetch(context.Background(), tc.in, "refs/heads/main", Creds{}); err == nil {
			t.Fatalf("Fetch(%q) succeeded against a failing git", tc.in)
		}
		args, _ := readDump(t, dump)
		n := len(args)
		if n < 3 || args[n-3] != "--" || args[n-2] != tc.want || args[n-1] != "+refs/heads/main:"+StagedRef {
			t.Errorf("Fetch(%q) ran git %q, want it to end with -- %q +refs/heads/main:%s", tc.in, args, tc.want, StagedRef)
		}
		if i := indexOf(args, "fetch"); i < 0 || i > n-3 {
			t.Errorf("Fetch(%q) ran git %q, want fetch before --", tc.in, args)
		}
	}
}

// Abuse: with ValidateRepoURL bypassed, real git still takes an option-like URL as the
// repository. The refspec argument here is a second repository, so that a git reading the URL as
// an option would have one to run it against; a recording ssh shows what git asked it to run.
func TestAbuseFetchReadsAnOptionLikeURLAsTheRepository(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	args := filepath.Join(dir, "ssh.args")
	ssh := filepath.Join(dir, "ssh")
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done >> '" + args + "'\nexit 255\n"
	if err := os.WriteFile(ssh, []byte(script), 0o755); err != nil { // #nosec G306 -- test stub must be executable
		t.Fatal(err)
	}
	for _, u := range []string{
		"--upload-pack=touch MARK@git.example.test:o/r",
		"--upload-pack=touch MARK@[2001:db8::1]:p",
	} {
		r, err := Open(filepath.Join(t.TempDir(), "repo"))
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(args)
		_, ferr := r.fetchOnce(context.Background(), []string{"GIT_SSH_COMMAND=" + shJoin(ssh)}, nil, u, "git.example.test:o/r", "")
		if ferr == nil {
			t.Fatalf("fetchOnce(%q) succeeded", u)
		}
		if b, err := os.ReadFile(args); err == nil && strings.Contains(string(b), "touch") { // #nosec G304 -- a file in the test's temp dir
			t.Errorf("fetchOnce(%q): git took the URL as --upload-pack and asked ssh to run:\n%s", u, b)
		}
	}
}

// A deadline or cancel that ends the fetch while the host is being resolved says so, as one
// that ends it while git runs does, and keeps the context's error for errors.Is; the resolver's
// own error stays in the operator log. A lookup that fails on its own is still a DNS failure.
func TestFetchSaysTimedOutOrCancelledWhileResolvingTheHost(t *testing.T) {
	prev := lookupHost
	t.Cleanup(func() { lookupHost = prev })
	lookupHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
		<-ctx.Done()
		// What net.Resolver returns for a lookup its context ended.
		return nil, &net.DNSError{Err: ctx.Err().Error(), Name: host, IsTimeout: errors.Is(ctx.Err(), context.DeadlineExceeded)}
	}
	for _, url := range []string{"https://git.example.test/o/r.git", "git@git.example.test:o/r.git"} {
		for _, tc := range []struct {
			name string
			ctx  func() (context.Context, context.CancelFunc)
			msg  string
			is   error
		}{
			{"deadline", func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 100*time.Millisecond)
			}, "git: fetch timed out", context.DeadlineExceeded},
			{"cancel", func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				time.AfterFunc(100*time.Millisecond, cancel)
				return ctx, cancel
			}, "git: fetch cancelled", context.Canceled},
		} {
			t.Run(url+"/"+tc.name, func(t *testing.T) {
				r, _, marker := stubGit(t)
				ctx, cancel := tc.ctx()
				defer cancel()
				_, err := r.Fetch(ctx, url, "refs/heads/main", Creds{})
				if err == nil || err.Error() != tc.msg {
					t.Fatalf("err %v, want %q", err, tc.msg)
				}
				if !errors.Is(err, tc.is) {
					t.Errorf("errors.Is(%v, %v) = false", err, tc.is)
				}
				if raw := RawStderr(err); !strings.Contains(raw, "git.example.test") {
					t.Errorf("RawStderr %q lost the resolver's error", raw)
				}
				if _, serr := os.Stat(marker); serr == nil {
					t.Error("git ran after the lookup failed")
				}
			})
		}
	}
	stubLookup(t, nil, &net.DNSError{Err: "no such host", Name: "git.example.test", IsNotFound: true})
	r, _, _ := stubGit(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := r.Fetch(ctx, "https://git.example.test/o/r.git", "refs/heads/main", Creds{}); err == nil || !strings.Contains(err.Error(), "could not resolve the repo host") {
		t.Errorf("a lookup that failed on its own: err %v, want the DNS failure", err)
	}
}
