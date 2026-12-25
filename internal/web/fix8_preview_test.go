package web

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/gitstore"
)

// fix8PProtect makes base a protected project for the rest of the test.
func fix8PProtect(t *testing.T, e *testEnv, base string) {
	t.Helper()
	saved := e.srv.cfg.ProtectedProjects
	e.srv.cfg.ProtectedProjects = append(slices.Clone(saved), base)
	t.Cleanup(func() { e.srv.cfg.ProtectedProjects = saved })
}

// fix8PWritePlane gives the server a write plane that is on, so a preview deploy let through gets as far as
// registering the preview; lcDocker (which the caller sets up) stands in for the docker CLI.
func fix8PWritePlane(e *testEnv) {
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
}

// fix8PFetchEndsAtOnce puts a file where slug's git object store goes, so a fetch of slug fails at once, off the
// network (git.Open refuses it).
func fix8PFetchEndsAtOnce(t *testing.T, e *testEnv, slug string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(e.srv.gitObjectDir(slug)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.srv.gitObjectDir(slug), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// fix8PNoPreview fails the test when slug is registered or has an env.
func fix8PNoPreview(t *testing.T, e *testEnv, slug, when string) {
	t.Helper()
	if cfg, ok, err := e.srv.gitStore.Get(context.Background(), slug); err != nil || ok {
		t.Errorf("%s: the preview %s is registered (%+v, %v)", when, slug, cfg, err)
	}
	if entries, _, err := e.srv.envStore.Current(slug); err != nil || len(entries) != 0 {
		t.Errorf("%s: the preview %s has an env (%d entries, %v)", when, slug, len(entries), err)
	}
}

// fix8PDenyRows lists the refused git_webhook rows whose detail is detail.
func fix8PDenyRows(t *testing.T, e *testEnv, detail string) []secAuditRow {
	t.Helper()
	var out []secAuditRow
	for _, r := range secAuditRows(t, e, "git_webhook") {
		if r.Outcome == "deny" && r.Detail == detail {
			out = append(out, r)
		}
	}
	return out
}

// fix8PEnv is the plane env with previews on for "shop", "shop" a protected project with an env literal, a
// write plane that is on, and pull request n's fetch failing at once.
func fix8PEnv(t *testing.T, n int) *planeEnv {
	t.Helper()
	pe := newPlaneEnv(t)
	if err := pe.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
		t.Fatal(err)
	}
	saveEnvEntries(t, pe.testEnv, "shop", histLit("LOG_LEVEL", "info"))
	fix8PWritePlane(pe.testEnv)
	fix8PFetchEndsAtOnce(t, pe.testEnv, fmt.Sprintf("shop-pr%d", n))
	fix8PProtect(t, pe.testEnv, "shop")
	return pe
}

// A signed "opened", "synchronize", "reopened" or "ready_for_review" for a protected base answers 403 protected
// project, audited and logged, with the gate free or busy: nothing is queued or run, so no preview is registered and
// no env is copied. An unsigned call still answers 401 and a stale one 401: only a caller with the secret, sending
// an event that is fresh, learns that the base is protected. The delivery is recorded as any accepted one: the
// same body again is a replay.
func TestFix8PreviewWebhookRefusesAnOpenedOrUpdatedPullRequest(t *testing.T) {
	calls := lcDocker(t, "")
	for i, action := range []string{"opened", "synchronize", "reopened", "ready_for_review"} {
		for _, busy := range []bool{false, true} {
			n := 7 + i
			slug := fmt.Sprintf("shop-pr%d", n)
			when := fmt.Sprintf("%s, gate busy %v", action, busy)
			pe := fix8PEnv(t, n)
			logs := fix4Logs(pe.testEnv, slog.LevelWarn)
			if busy && !pe.srv.gitDeploy.TryAcquire() {
				t.Fatal("hold the gate")
			}
			b := freshPR(n)
			b.action = action

			unsigned := pe.do(planeReq{method: "POST", target: "/webhook/pr/" + pe.token, client: planeOutsider(1), body: b.String(),
				hdr: map[string]string{"Content-Type": "application/json", "X-GitHub-Event": "pull_request"}})
			stale := b
			stale.updated = prAt(time.Now().Add(-time.Hour))
			staleResp := pe.sendPR(stale.String())
			resp := pe.sendPR(b.String())
			body := readBody(resp)
			again := pe.sendPR(b.String())
			queued := pe.srv.deployQueue.keys()
			if busy {
				pe.srv.gitDeploy.Release()
			}
			waitGateFree(t, pe.srv) // a call let through runs in the background

			if unsigned.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s: unsigned call answered %d, want 401", when, unsigned.StatusCode)
			}
			if staleResp.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s: stale call answered %d, want 401", when, staleResp.StatusCode)
			}
			if resp.StatusCode != http.StatusForbidden || body != "protected project\n" {
				t.Errorf("%s: answer %d %q, want 403 protected project", when, resp.StatusCode, body)
			}
			if again.StatusCode != http.StatusConflict {
				t.Errorf("%s: the same delivery again answered %d, want 409 (the refused delivery is recorded)", when, again.StatusCode)
			}
			if len(queued) != 0 {
				t.Errorf("%s: queued %v", when, queued)
			}
			fix8PNoPreview(t, pe.testEnv, slug, when)
			if rows := fix8PDenyRows(t, pe.testEnv, "protected project"); len(rows) != 1 || rows[0].Target != "shop" || rows[0].Level != "security" {
				t.Errorf("%s: protected-project deny rows %+v, want one for shop", when, rows)
			}
			got := logs.String()
			if !strings.Contains(got, fmt.Sprintf(`msg="preview webhook: not deployed: protected project" base=shop pr=%d`, n)) {
				t.Errorf("%s: log:\n%s", when, got)
			}
			if strings.Contains(got, "preview deploy failed") {
				t.Errorf("%s: a preview deploy ran:\n%s", when, got)
			}
		}
	}
	if c := calls(); len(c) != 0 {
		t.Errorf("docker was run: %q", c)
	}
}

// A "closed" for a protected base goes on as for any base: it answers 202, cancels the pull request's queued
// deploy and removes its preview.
func TestFix8PreviewWebhookClosedStillRemovesThePreview(t *testing.T) {
	calls := lcDocker(t, "")
	pe := newPlaneEnv(t)
	ctx := context.Background()
	if err := pe.srv.gitStore.SetPreviewEnabled(ctx, "shop", true); err != nil {
		t.Fatal(err)
	}
	if err := pe.srv.gitStore.RegisterPreview(ctx, "shop", "shop-pr7", previewRef(7)); err != nil {
		t.Fatal(err)
	}
	fix8PProtect(t, pe.testEnv, "shop")
	if !pe.srv.gitDeploy.TryAcquire() {
		t.Fatal("hold the gate")
	}
	pe.srv.deployQueue.add(pendingDeploy{key: prQueueKey("shop", 7), project: "shop", pr: 7, queued: time.Now()})
	closed := freshPR(7)
	closed.action = "closed"
	resp := pe.sendPR(closed.String())
	queued := pe.srv.deployQueue.keys()
	pe.srv.gitDeploy.Release() // the teardown waits for the gate
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("closed: status %d %q, want 202", resp.StatusCode, readBody(resp))
	}
	if len(queued) != 0 {
		t.Errorf("the queued deploy of the closed pull request is still waiting: %v", queued)
	}
	waitPreviewGone(t, pe.srv, "shop-pr7")
	waitGateFree(t, pe.srv)
	if rows := fix8PDenyRows(t, pe.testEnv, "protected project"); len(rows) != 0 {
		t.Errorf("closed was refused as a protected project: %+v", rows)
	}
	if c := calls(); len(c) != 0 {
		t.Errorf("docker was run: %q", c)
	}
}

// createOrUpdatePreview, the core every preview deploy goes through, refuses a protected base before anything is
// registered, copied or fetched. The same base, not protected, gets as far as registering its preview.
func TestFix8PreviewCoreRefusesAProtectedBase(t *testing.T) {
	calls := lcDocker(t, "")
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	if err := e.srv.gitStore.Save(ctx, gitstore.SaveInput{Project: "shop", RepoURL: "https://example.com/o/shop.git",
		Ref: "refs/heads/main", ComposePath: "docker-compose.yml", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.gitStore.SetPreviewEnabled(ctx, "shop", true); err != nil {
		t.Fatal(err)
	}
	saveEnvEntries(t, e, "shop", histLit("LOG_LEVEL", "info"))
	fix8PWritePlane(e)
	fix8PFetchEndsAtOnce(t, e, "shop-pr7")
	fix8PFetchEndsAtOnce(t, e, "shop-pr8")
	saved := e.srv.cfg.ProtectedProjects
	fix8PProtect(t, e, "shop")

	var lines []string
	onLine := func(l string) { lines = append(lines, l) }
	err := e.srv.createOrUpdatePreview(ctx, "shop", 7, onLine)
	if want := `preview: "shop" is a protected project`; err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
	fix8PNoPreview(t, e, "shop-pr7", "protected")
	if len(lines) != 0 {
		t.Errorf("deploy log %q", lines)
	}

	// Premise: not protected, the same call registers the preview (its fetch then fails at once).
	e.srv.cfg.ProtectedProjects = saved
	if err := e.srv.createOrUpdatePreview(ctx, "shop", 8, onLine); err == nil || strings.Contains(err.Error(), "protected") {
		t.Fatalf("not protected: err = %v, want the fetch's failure", err)
	}
	if cfg, ok, _ := e.srv.gitStore.Get(ctx, "shop-pr8"); !ok || cfg.PreviewOf != "shop" {
		t.Fatalf("premise: the preview of a base that is not protected must be registered: %+v %v", cfg, ok)
	}
	if c := calls(); len(c) != 0 {
		t.Errorf("docker was run: %q", c)
	}
}

// A queued preview deploy of a protected base is skipped with its own log line, before it reads anything: nothing
// is registered, and no "preview deploy failed" is logged for it.
func TestFix8PreviewQueuedEntryOfAProtectedBaseIsSkipped(t *testing.T) {
	calls := lcDocker(t, "")
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	if err := e.srv.gitStore.Save(ctx, gitstore.SaveInput{Project: "shop", RepoURL: "https://example.com/o/shop.git",
		Ref: "refs/heads/main", ComposePath: "docker-compose.yml", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.gitStore.SetPreviewEnabled(ctx, "shop", true); err != nil {
		t.Fatal(err)
	}
	saveEnvEntries(t, e, "shop", histLit("LOG_LEVEL", "info"))
	fix8PWritePlane(e)
	fix8PFetchEndsAtOnce(t, e, "shop-pr7")
	fix8PProtect(t, e, "shop")
	logs := fix4Logs(e, slog.LevelInfo)

	run := func(n int) string {
		t.Helper()
		e.srv.deployQueue.add(pendingDeploy{key: prQueueKey("shop", n), project: "shop", pr: n, queued: time.Now()})
		if !e.srv.startPendingDeploy() {
			t.Fatal("the queued entry must start")
		}
		waitGateFree(t, e.srv)
		if keys := e.srv.deployQueue.keys(); len(keys) != 0 {
			t.Fatalf("queue %v", keys)
		}
		return logs.String()
	}
	got := run(7)
	if !strings.Contains(got, `msg="queued preview deploy not run: protected project" project=shop pr=7`) {
		t.Errorf("log %q, want the skip with its reason", got)
	}
	if strings.Contains(got, "preview deploy failed") {
		t.Errorf("the skip is logged as a failed deploy:\n%s", got)
	}
	fix8PNoPreview(t, e, "shop-pr7", "queued")

	// Before it reads anything: with the base's repository settings unreadable, it is still the skip that is logged.
	failRepoReads(t, e)
	got = run(8)
	if !strings.Contains(got, `msg="queued preview deploy not run: protected project" project=shop pr=8`) {
		t.Errorf("log %q, want the skip of pr 8", got)
	}
	if strings.Contains(got, "could not be read") {
		t.Errorf("the skip read the base's settings first:\n%s", got)
	}
	if c := calls(); len(c) != 0 {
		t.Errorf("docker was run: %q", c)
	}
}

// The previews switch can't be turned on for a protected project (403 protected project, a preview_toggle deny
// entry, nothing stored); turning it off stays allowed. The same switch turns previews on for the app before it is
// protected.
func TestFix8PreviewToggleRefusesOnForAProtectedProject(t *testing.T) {
	e := savedRepo(t)
	ctx := context.Background()
	sess, csrf := e.authed(t)
	post := func(v string) *http.Response {
		t.Helper()
		return e.req(t, "POST", "/apps/shop/preview", "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
			[]*http.Cookie{sess, csrf}, url.Values{"enabled": {v}, "csrf_token": {csrf.Value}})
	}
	enabled := func() bool {
		t.Helper()
		cfg, ok, err := e.srv.gitStore.Get(ctx, "shop")
		if err != nil || !ok {
			t.Fatalf("read shop: %v %v", ok, err)
		}
		return cfg.PreviewEnabled
	}
	// Premise: the switch turns previews on for an app that is not protected.
	if resp := post("1"); resp.StatusCode != http.StatusSeeOther || !enabled() {
		t.Fatalf("premise: ON for an app that is not protected answered %d, enabled %v", resp.StatusCode, enabled())
	}
	if err := e.srv.gitStore.SetPreviewEnabled(ctx, "shop", false); err != nil {
		t.Fatal(err)
	}
	before := len(secAuditRows(t, e, "preview_toggle"))

	fix8PProtect(t, e, "shop")
	for _, on := range []string{"on", "1"} {
		resp := post(on)
		if body := readBody(resp); resp.StatusCode != http.StatusForbidden || body != "protected project\n" {
			t.Errorf("enabled=%s: %d %q, want 403 protected project", on, resp.StatusCode, body)
		}
		if enabled() {
			t.Fatalf("enabled=%s: previews were turned on for a protected project", on)
		}
	}
	rows := secAuditRows(t, e, "preview_toggle")[before:]
	if len(rows) != 2 {
		t.Fatalf("preview_toggle rows %+v, want two refusals", rows)
	}
	for _, r := range rows {
		if r.Outcome != "deny" || r.Level != "security" || r.Target != "shop" || r.Detail != "protected project" || r.Actor != "operator" {
			t.Errorf("row %+v, want a security deny for shop: protected project", r)
		}
	}

	// Off stays allowed (previews turned on before the project was protected).
	if err := e.srv.gitStore.SetPreviewEnabled(ctx, "shop", true); err != nil {
		t.Fatal(err)
	}
	if resp := post("0"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("OFF for a protected project answered %d, want 303", resp.StatusCode)
	}
	if enabled() {
		t.Error("OFF did not turn previews off")
	}
	rows = secAuditRows(t, e, "preview_toggle")
	if last := rows[len(rows)-1]; last.Outcome != "ok" || last.Detail != "enabled=false" {
		t.Errorf("the OFF row %+v", last)
	}
}
