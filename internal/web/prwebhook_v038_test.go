package web

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/gitstore"
)

// prEnv is the plane env with previews on for "shop" (stored repo https://github.com/o/shop.git) and the git
// gate held, so an accepted open is queued (deployQueue), never deployed.
func prEnv(t *testing.T) *planeEnv {
	t.Helper()
	pe := newPlaneEnv(t)
	if err := pe.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
		t.Fatal(err)
	}
	if !pe.srv.gitDeploy.TryAcquire() {
		t.Fatal("hold the git gate")
	}
	t.Cleanup(pe.srv.gitDeploy.Release)
	return pe
}

// prBody is a pull_request event as GitHub sends it, with the fields the handler reads.
type prBody struct {
	action           string
	number           int
	updated          string // pull_request.updated_at; "" leaves it out
	repo, base, fork string
}

func (b prBody) String() string {
	pr := map[string]any{
		"head": map[string]any{"ref": "feature-x", "repo": map[string]any{"full_name": b.fork}},
		"base": map[string]any{"ref": "main", "repo": map[string]any{"full_name": b.base}},
	}
	if b.updated != "" {
		pr["updated_at"] = b.updated
	}
	out, _ := json.Marshal(map[string]any{
		"action": b.action, "number": b.number, "pull_request": pr,
		"repository": map[string]any{"full_name": b.repo},
	})
	return string(out)
}

func prAt(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// freshPR is an "opened" event for PR n of o/shop, updated now.
func freshPR(n int) prBody {
	return prBody{action: "opened", number: n, updated: prAt(time.Now()), repo: "o/shop", base: "o/shop", fork: "o/shop"}
}

// sendPR posts body to the PR webhook of "shop", signed with its secret, from outside ip_allowlist.
func (pe *planeEnv) sendPR(body string) *http.Response {
	return pe.do(planeReq{method: "POST", target: "/webhook/pr/" + pe.token, client: planeOutsider(1), body: body, hdr: signedPRHdr(pe.secret, body, "pull_request")})
}

// lastWebhookDeny is the detail of the newest refused git_webhook row ("" when none).
func lastWebhookDeny(t *testing.T, pe *planeEnv) string {
	t.Helper()
	rows := secAuditRows(t, pe.testEnv, "git_webhook")
	for i := len(rows) - 1; i >= 0; i-- {
		if rows[i].Outcome == "deny" {
			return rows[i].Detail
		}
	}
	return ""
}

// GitHub's "Redeliver", or a captured delivery sent again, carries the same signed body: refused as a replay
// (409, audited), and nothing more is queued.
func TestPRWebhookReplayRefused(t *testing.T) {
	pe := prEnv(t)
	body := freshPR(7).String()
	if resp := pe.sendPR(body); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("first delivery: status %d, want 202", resp.StatusCode)
	}
	if got := pe.srv.deployQueue.keys(); !slices.Equal(got, []string{prQueueKey("shop", 7)}) {
		t.Fatalf("queue after the first delivery = %v", got)
	}
	pe.srv.deployQueue.remove(prQueueKey("shop", 7))
	if resp := pe.sendPR(body); resp.StatusCode != http.StatusConflict {
		t.Fatalf("the same delivery again: status %d, want 409", resp.StatusCode)
	}
	if !pe.srv.deployQueue.empty() {
		t.Errorf("a replay queued a deploy: %v", pe.srv.deployQueue.keys())
	}
	if d := lastWebhookDeny(t, pe); !strings.Contains(d, "replay") {
		t.Errorf("audit detail %q, want the replay named", d)
	}
	// A replayed "closed" is refused too: it would tear the preview down again.
	closed := freshPR(8)
	closed.action = "closed"
	if resp := pe.sendPR(closed.String()); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("closed: status %d, want 202", resp.StatusCode)
	}
	if resp := pe.sendPR(closed.String()); resp.StatusCode != http.StatusConflict {
		t.Errorf("closed again: status %d, want 409", resp.StatusCode)
	}
}

// A delivery whose pull request was last updated more than 5 minutes ago, more than 60 s ahead, or without a
// readable updated_at is refused as stale (401, like the push webhook), and nothing is queued.
func TestPRWebhookStaleDeliveryRefused(t *testing.T) {
	pe := prEnv(t)
	now := time.Now()
	// A process started an hour ago, so only the window decides (TestPRWebhookSignedBeforeStartRefused
	// covers the start).
	saved := processStart
	processStart = now.Add(-time.Hour)
	t.Cleanup(func() { processStart = saved })
	for name, updated := range map[string]string{
		"10 minutes old":  prAt(now.Add(-10 * time.Minute)),
		"2 minutes ahead": prAt(now.Add(2 * time.Minute)),
		"missing":         "",
		"not a time":      "yesterday",
	} {
		b := freshPR(7)
		b.updated = updated
		if resp := pe.sendPR(b.String()); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, resp.StatusCode)
		}
		if !pe.srv.deployQueue.empty() {
			t.Fatalf("%s: queued %v", name, pe.srv.deployQueue.keys())
		}
		if d := lastWebhookDeny(t, pe); !strings.Contains(d, "stale") {
			t.Errorf("%s: audit detail %q, want stale", name, d)
		}
	}
	// Inside the window (4 minutes old, 30 s ahead): accepted.
	for i, updated := range []time.Time{now.Add(-4 * time.Minute), now.Add(30 * time.Second)} {
		b := freshPR(10 + i)
		b.updated = prAt(updated)
		if resp := pe.sendPR(b.String()); resp.StatusCode != http.StatusAccepted {
			t.Errorf("updated %v: status %d, want 202", updated, resp.StatusCode)
		}
	}
}

// The replay cache is in memory: a pull request updated before this process started could be a delivery the
// previous process accepted, so it is refused as stale.
func TestPRWebhookSignedBeforeStartRefused(t *testing.T) {
	pe := prEnv(t)
	saved := processStart
	processStart = time.Now()
	t.Cleanup(func() { processStart = saved })
	b := freshPR(7)
	b.updated = prAt(processStart.Add(-30 * time.Second))
	if resp := pe.sendPR(b.String()); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", resp.StatusCode)
	}
	if !pe.srv.deployQueue.empty() {
		t.Errorf("queued %v", pe.srv.deployQueue.keys())
	}
	if d := lastWebhookDeny(t, pe); !strings.Contains(d, "before this Mooring process started") {
		t.Errorf("audit detail %q", d)
	}
}

// The event must be for the app's own repository: repository.full_name and pull_request.base.repo.full_name
// both equal the owner/name of the stored repo URL. Another repository is refused (422) and nothing is queued.
func TestPRWebhookOtherRepositoryRefused(t *testing.T) {
	pe := prEnv(t)
	for name, b := range map[string]prBody{
		"other repository":      {repo: "acme/other", base: "acme/other", fork: "acme/other"},
		"other base":            {repo: "o/shop", base: "acme/other", fork: "o/shop"},
		"other repository too":  {repo: "acme/other", base: "o/shop", fork: "o/shop"},
		"no repository":         {base: "o/shop", fork: "o/shop"},
		"same name other owner": {repo: "acme/shop", base: "acme/shop", fork: "acme/shop"},
	} {
		b.action, b.number, b.updated = "opened", 7, prAt(time.Now())
		if resp := pe.sendPR(b.String()); resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s: status %d, want 422", name, resp.StatusCode)
		}
		if !pe.srv.deployQueue.empty() {
			t.Fatalf("%s: queued %v", name, pe.srv.deployQueue.keys())
		}
		if d := lastWebhookDeny(t, pe); !strings.Contains(d, "o/shop") {
			t.Errorf("%s: audit detail %q, want the app's repository named", name, d)
		}
	}
	// A "closed" for another repository can't tear down this app's preview either.
	closed := prBody{action: "closed", number: 7, updated: prAt(time.Now()), repo: "acme/other", base: "acme/other", fork: "acme/other"}
	if resp := pe.sendPR(closed.String()); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("closed for another repository: status %d, want 422", resp.StatusCode)
	}
	// A stored repo URL with no owner/name in it fails closed.
	if err := pe.srv.gitStore.Save(context.Background(), gitstore.SaveInput{
		Project: "shop", RepoURL: "https://git.example.com/shop.git", Ref: "refs/heads/main",
		ComposePath: "docker-compose.yml", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	if resp := pe.sendPR(freshPR(9).String()); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("stored repo URL without owner/name: status %d, want 422", resp.StatusCode)
	}
	if !pe.srv.deployQueue.empty() {
		t.Errorf("queued %v", pe.srv.deployQueue.keys())
	}
}

// The comparison ignores case and the URL's form, and the head repository (a fork) is not compared.
func TestPRWebhookRepositoryMatchCaseAndForms(t *testing.T) {
	pe := prEnv(t)
	if err := pe.srv.gitStore.Save(context.Background(), gitstore.SaveInput{
		Project: "shop", RepoURL: "git@github.com:Acme/Shop.git", Ref: "refs/heads/main",
		ComposePath: "docker-compose.yml", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	b := prBody{action: "opened", number: 7, updated: prAt(time.Now()), repo: "acme/shop", base: "acme/shop", fork: "forker/shop"}
	if resp := pe.sendPR(b.String()); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status %d, want 202", resp.StatusCode)
	}
	if got := pe.srv.deployQueue.keys(); !slices.Equal(got, []string{prQueueKey("shop", 7)}) {
		t.Errorf("queue = %v", got)
	}
}

func TestRepoFullName(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/Acme/Shop.git":           "Acme/Shop",
		"https://github.com/Acme/Shop":               "Acme/Shop",
		"https://github.com/Acme/Shop/":              "Acme/Shop",
		"https://github.com/Acme/Shop.git/":          "Acme/Shop",
		"  https://github.com/acme/shop.git  ":       "acme/shop",
		"git@github.com:Acme/Shop.git":               "Acme/Shop",
		"github.com:Acme/Shop":                       "Acme/Shop",
		"git@github.com:/Acme/Shop.git":              "Acme/Shop",
		"ssh://git@github.com/Acme/Shop.git":         "Acme/Shop",
		"ssh://git@ssh.github.com:443/Acme/Shop.git": "Acme/Shop",
		"https://ghe.example.com/Acme/Shop.git":      "Acme/Shop",
		"https://ghe.example.com:8443/Acme/Shop.git": "Acme/Shop",
		"ssh://git@ghe.example.com:2222/Acme/Shop":   "Acme/Shop",
		"https://git.example.com/group/sub/shop.git": "sub/shop",
		"https://github.com/Acme/Shop.git?ref=main":  "Acme/Shop",
	} {
		o, n, ok := repoFullName(in)
		if !ok || o+"/"+n != want {
			t.Errorf("repoFullName(%q) = %q/%q %v, want %q", in, o, n, ok, want)
		}
	}
	for _, bad := range []string{"", "https://github.com/", "https://github.com/Acme", "https://git.example.com/shop.git", "git@github.com:Shop.git", "github.com", "/Acme/Shop", "https://github.com/Acme/..", "https://github.com/Acme/a b", "https://github.com/Acme/.git", "https://github.com/%2e%2e/Shop"} {
		if o, n, ok := repoFullName(bad); ok {
			t.Errorf("repoFullName(%q) = %q/%q, want refused", bad, o, n)
		}
	}
}

// GitHub's ping (sent when the webhook is added) is answered as before: 204 once signed, no freshness or
// repository fields needed.
func TestPRWebhookPingUnchanged(t *testing.T) {
	pe := prEnv(t)
	body := `{"zen":"Keep it logically awesome.","hook_id":1}`
	for i := 0; i < 2; i++ { // the same ping twice: not a replay
		resp := pe.do(planeReq{method: "POST", target: "/webhook/pr/" + pe.token, client: planeOutsider(1), body: body, hdr: signedPRHdr(pe.secret, body, "ping")})
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("ping %d: status %d, want 204", i, resp.StatusCode)
		}
	}
}
