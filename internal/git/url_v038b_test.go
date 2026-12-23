package git

import (
	"context"
	"os"
	"testing"
)

// The check before every fetch refuses whatever ValidateRepoURL refuses, with the same
// message, before anything resolves the host: a repo URL stored before v0.38 with a host
// git, ssh or curl would read as a loopback address (an inet_aton short form) is refused
// even when the server's DNS answers that name with a public address.
func TestCheckRemoteAppliesStrictHostRule(t *testing.T) {
	bad := []string{
		"https://127.1/o/r.git",
		"https://2130706433/o/r.git",
		"https://0x7f000001/o/r.git",
		"https://0177.0.0.1/o/r.git",
		"git@127.1:o/r.git",
		"git@0x7f000001:o/r.git",
		"ssh://git@0177.0.0.1/o/r.git",
		"https://git_host.example.com/o/r.git",
		"http://git.example.com/o/r.git",
		"https://localhost/o/r.git",
	}
	for _, u := range bad {
		want := ValidateRepoURL(u)
		if want == nil {
			t.Fatalf("fixture %q must be a URL ValidateRepoURL refuses", u)
		}
		asked := stubLookup(t, []string{"203.0.113.7"}, nil)
		_, err := checkRemote(context.Background(), u)
		if err == nil {
			t.Errorf("checkRemote(%q) accepted a host the strict rule refuses", u)
		} else if err.Error() != want.Error() {
			t.Errorf("checkRemote(%q) = %q, want ValidateRepoURL's %q", u, err, want)
		}
		if len(*asked) != 0 {
			t.Errorf("checkRemote(%q) resolved %q before refusing", u, *asked)
		}

		r, _, marker := stubGit(t)
		asked = stubLookup(t, []string{"203.0.113.7"}, nil)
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
