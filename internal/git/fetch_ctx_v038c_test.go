package git

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// hangingGit installs a fake git that prints a line on stderr, touches the returned marker and
// then hangs, as a fetch from a stalled server does.
func hangingGit(t *testing.T) (*Repo, string) {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "printed")
	script := "#!/bin/sh\nprintf 'remote: Counting objects: 1\\n' >&2\ntouch '" + marker + "'\nexec sleep 30\n"
	bin := filepath.Join(dir, "git")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { // #nosec G306 -- test stub must be executable
		t.Fatal(err)
	}
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &Repo{dir: repoDir, binary: bin}, marker
}

// A fetch its context ended says so, keeps the context's error for errors.Is, and keeps git's
// stderr for the operator log: a deadline is "timed out", a cancel is "cancelled".
func TestFetchSaysTimedOutOrCancelled(t *testing.T) {
	for _, url := range []string{"https://git.example.test/o/r.git", "git@git.example.test:o/r.git"} {
		for _, tc := range []struct {
			name string
			ctx  func(marker string) (context.Context, context.CancelFunc)
			msg  string
			is   error
		}{
			{"deadline", func(string) (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 2*time.Second)
			}, "git: fetch timed out", context.DeadlineExceeded},
			{"cancel", func(marker string) (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				go func() {
					for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
						if _, err := os.Stat(marker); err == nil {
							break
						}
					}
					cancel()
				}()
				return ctx, cancel
			}, "git: fetch cancelled", context.Canceled},
		} {
			t.Run(url+"/"+tc.name, func(t *testing.T) {
				r, marker := hangingGit(t)
				stubLookup(t, []string{"203.0.113.5", "198.51.100.7"}, nil)
				ctx, cancel := tc.ctx(marker)
				defer cancel()
				_, err := r.Fetch(ctx, url, "refs/heads/main", Creds{})
				if err == nil {
					t.Fatal("a fetch whose context ended returned no error")
				}
				if err.Error() != tc.msg {
					t.Errorf("err %q, want %q", err, tc.msg)
				}
				if !errors.Is(err, tc.is) {
					t.Errorf("errors.Is(%v, %v) = false", err, tc.is)
				}
				if raw := RawStderr(err); !strings.Contains(raw, "Counting objects") {
					t.Errorf("RawStderr %q lost git's stderr", raw)
				}
			})
		}
	}
}

// A deadline that ends the fetch while git reads the fetched ref says so too.
func TestFetchSaysTimedOutWhileResolvingTheRef(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in rev-parse) exec sleep 30;; esac; done\nexit 0\n"
	bin := filepath.Join(dir, "git")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { // #nosec G306 -- test stub must be executable
		t.Fatal(err)
	}
	r := &Repo{dir: dir, binary: bin}
	stubLookup(t, []string{"203.0.113.5"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := r.Fetch(ctx, "https://git.example.test/o/r.git", "refs/heads/main", Creds{})
	if err == nil || err.Error() != "git: fetch timed out" || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err %v, want git: fetch timed out wrapping the deadline", err)
	}
}
