package web

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/gitstore"
)

// waitPreviewGone waits until the git row of slug is gone (the teardown runs after the 202).
func waitPreviewGone(t *testing.T, s *Server, slug string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, exists, err := s.gitStore.Get(context.Background(), slug)
		if err != nil {
			t.Fatal(err)
		}
		if !exists {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the preview %s was never torn down", slug)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A "closed" delivered late (its pull request last updated an hour ago, before this process started) still
// removes the preview; the signature, the repository and the replay check still apply to it.
func TestPRWebhookLateClosedRemovesPreview(t *testing.T) {
	pe := newPlaneEnv(t)
	ctx := context.Background()
	if err := pe.srv.gitStore.SetPreviewEnabled(ctx, "shop", true); err != nil {
		t.Fatal(err)
	}
	if err := pe.srv.gitStore.RegisterPreview(ctx, "shop", "shop-pr7", previewRef(7)); err != nil {
		t.Fatal(err)
	}
	saved := processStart
	processStart = time.Now()
	t.Cleanup(func() { processStart = saved })
	hourOld := prAt(time.Now().Add(-time.Hour))

	// Another repository: refused whatever the action, before anything is torn down.
	other := prBody{action: "closed", number: 7, updated: hourOld, repo: "acme/other", base: "acme/other", fork: "acme/other"}
	if resp := pe.sendPR(other.String()); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("late closed for another repository: status %d, want 422", resp.StatusCode)
	}
	// A bad signature: refused.
	closed := prBody{action: "closed", number: 7, updated: hourOld, repo: "o/shop", base: "o/shop", fork: "o/shop"}
	bad := pe.do(planeReq{method: "POST", target: "/webhook/pr/" + pe.token, client: planeOutsider(1), body: closed.String(),
		hdr: signedPRHdr("not-the-secret", closed.String(), "pull_request")})
	if bad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("late closed with a bad signature: status %d, want 401", bad.StatusCode)
	}
	if _, exists, _ := pe.srv.gitStore.Get(context.Background(), "shop-pr7"); !exists {
		t.Fatal("a refused delivery tore the preview down")
	}

	if resp := pe.sendPR(closed.String()); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("late closed: status %d, want 202", resp.StatusCode)
	}
	waitPreviewGone(t, pe.srv, "shop-pr7")
	waitGateFree(t, pe.srv)
	// The same delivery again is a replay.
	if resp := pe.sendPR(closed.String()); resp.StatusCode != http.StatusConflict {
		t.Errorf("the late closed again: status %d, want 409", resp.StatusCode)
	}
	if d := lastWebhookDeny(t, pe); !strings.Contains(d, "replay") {
		t.Errorf("audit detail %q, want the replay named", d)
	}

	// Signed before this process started, inside the window: accepted too (a delivery across a restart).
	if err := pe.srv.gitStore.RegisterPreview(ctx, "shop", "shop-pr8", previewRef(8)); err != nil {
		t.Fatal(err)
	}
	restart := prBody{action: "closed", number: 8, updated: prAt(processStart.Add(-30 * time.Second)), repo: "o/shop", base: "o/shop", fork: "o/shop"}
	if resp := pe.sendPR(restart.String()); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("closed updated before the start: status %d, want 202", resp.StatusCode)
	}
	waitPreviewGone(t, pe.srv, "shop-pr8")
	waitGateFree(t, pe.srv)
}

// Every other action keeps the freshness window: an hour-old "opened" or "synchronize" is refused as stale
// and nothing is queued.
func TestPRWebhookLateOpenStillRefused(t *testing.T) {
	pe := prEnv(t)
	for _, action := range []string{"opened", "synchronize", "reopened"} {
		b := freshPR(7)
		b.action, b.updated = action, prAt(time.Now().Add(-time.Hour))
		if resp := pe.sendPR(b.String()); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s an hour old: status %d, want 401", action, resp.StatusCode)
		}
		if d := lastWebhookDeny(t, pe); !strings.Contains(d, "stale") {
			t.Errorf("%s: audit detail %q, want stale", action, d)
		}
	}
	if !pe.srv.deployQueue.empty() {
		t.Errorf("queued %v", pe.srv.deployQueue.keys())
	}
}

// The stored repo URL is matched without regard to case and to a trailing .git in any case; a real mismatch
// stays refused and says how to fix a renamed or transferred repository.
func TestPRWebhookRepoURLCaseAndGitSuffix(t *testing.T) {
	pe := prEnv(t)
	if err := pe.srv.gitStore.Save(context.Background(), gitstore.SaveInput{
		Project: "shop", RepoURL: "https://github.com/Example/App.GIT", Ref: "refs/heads/main",
		ComposePath: "docker-compose.yml", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	ok := prBody{action: "opened", number: 7, updated: prAt(time.Now()), repo: "example/app", base: "example/app", fork: "someone/app"}
	if resp := pe.sendPR(ok.String()); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("example/app against App.GIT: status %d, want 202", resp.StatusCode)
	}
	other := prBody{action: "opened", number: 8, updated: prAt(time.Now()), repo: "example/other", base: "example/other", fork: "example/other"}
	resp := pe.sendPR(other.String())
	body := readBody(resp)
	const hint = " — if the repository was renamed or transferred, update the app's repo URL in Mooring"
	if resp.StatusCode != http.StatusUnprocessableEntity || body != "the pull request is not for this app's repository"+hint+"\n" {
		t.Errorf("example/other: %d %q, want 422 with the hint", resp.StatusCode, body)
	}
	if d := lastWebhookDeny(t, pe); d != `event for repository "example/other" (base "example/other"), not the app's repository Example/App`+hint {
		t.Errorf("audit detail %q", d)
	}
	// A stored URL with no owner/name: refused without the rename hint.
	if err := pe.srv.gitStore.Save(context.Background(), gitstore.SaveInput{
		Project: "shop", RepoURL: "https://git.example.com/shop.git", Ref: "refs/heads/main",
		ComposePath: "docker-compose.yml", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	resp = pe.sendPR(freshPR(9).String())
	if body := readBody(resp); resp.StatusCode != http.StatusUnprocessableEntity || strings.Contains(body, "renamed") {
		t.Errorf("no owner/name: %d %q", resp.StatusCode, body)
	}
}

func TestRepoFullNameGitSuffixAnyCase(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/Example/App.GIT":    "Example/App",
		"https://github.com/Example/App.Git/":   "Example/App",
		"git@github.com:Example/App.gIt":        "Example/App",
		"ssh://git@github.com/Example/App.GIT":  "Example/App",
		"https://github.com/Example/App.github": "Example/App.github",
	} {
		if o, n, ok := repoFullName(in); !ok || o+"/"+n != want {
			t.Errorf("repoFullName(%q) = %q/%q %v, want %q", in, o, n, ok, want)
		}
	}
	for _, bad := range []string{"https://github.com/Example/.GIT", "https://github.com/.GIT"} {
		if o, n, ok := repoFullName(bad); ok {
			t.Errorf("repoFullName(%q) = %q/%q, want refused", bad, o, n)
		}
	}
}
