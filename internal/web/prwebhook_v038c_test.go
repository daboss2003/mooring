package web

import (
	"context"
	"net/http"
	"testing"

	"github.com/daboss2003/mooring/internal/gitstore"
)

// A stored repo URL with no owner/name in it refuses every pull_request event with a 422 that says so and how
// to fix it, not that the pull request is for another repository; the audit detail keeps the cause.
func TestPRWebhookRepoURLWithoutOwnerName(t *testing.T) {
	pe := prEnv(t)
	for _, repoURL := range []string{"https://git.example.com/shop.git", "https://github.com/shop"} {
		if err := pe.srv.gitStore.Save(context.Background(), gitstore.SaveInput{
			Project: "shop", RepoURL: repoURL, Ref: "refs/heads/main",
			ComposePath: "docker-compose.yml", BuildPolicy: "never",
		}); err != nil {
			t.Fatal(err)
		}
		for _, action := range []string{"opened", "closed"} {
			b := freshPR(9)
			b.action = action
			resp := pe.sendPR(b.String())
			if body, want := readBody(resp), "the app's repo URL has no GitHub owner/name — update it in Mooring\n"; resp.StatusCode != http.StatusUnprocessableEntity || body != want {
				t.Errorf("%s, %s: %d %q, want 422 %q", repoURL, action, resp.StatusCode, body, want)
			}
			if d, want := lastWebhookDeny(t, pe), "the app's repo URL has no owner/name to compare the event's repository with"; d != want {
				t.Errorf("%s, %s: audit detail %q, want %q", repoURL, action, d, want)
			}
		}
	}
	if !pe.srv.deployQueue.empty() {
		t.Errorf("queued %v", pe.srv.deployQueue.keys())
	}
}

// The reconnect flow's parser drops a trailing .git in any case, as repoFullName does.
func TestParseGitHubRepoGitSuffixAnyCase(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/Example/App.GIT":     "Example/App",
		"git@github.com:Example/App.Git":         "Example/App",
		"ssh://git@github.com/Example/App.gIt":   "Example/App",
		"https://github.com/Example/App.git":     "Example/App",
		"https://github.com/Example/App":         "Example/App",
		"https://github.com/Example/App.github":  "Example/App.github",
		"https://github.com/Example/App.GIT.git": "Example/App.GIT",
	} {
		if o, n, ok := parseGitHubRepo(in); !ok || o+"/"+n != want {
			t.Errorf("parseGitHubRepo(%q) = %q/%q %v, want %q", in, o, n, ok, want)
		}
	}
	for _, bad := range []string{"git@github.com:Example/.GIT", "https://github.com/.Git", "git@github.com:onlyone.GIT"} {
		if o, n, ok := parseGitHubRepo(bad); ok {
			t.Errorf("parseGitHubRepo(%q) = %q/%q, want refused", bad, o, n)
		}
	}
}
