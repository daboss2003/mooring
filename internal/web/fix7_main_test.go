package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/gitstore"
)

// A signed webhook call to a protected project's token is refused (403, audited, logged) and nothing is fetched,
// deployed or queued, whether the gate is free or busy. An unsigned call still answers 401: the refusal says the
// project is protected only to a caller that holds the signing secret.
func TestFix7WebhookRefusesAProtectedProject(t *testing.T) {
	for i, busy := range []bool{false, true} {
		e := savedRepo(t)
		logs := fix4Logs(e, slog.LevelWarn)
		ctx := context.Background()
		token, _, err := e.srv.gitStore.RotateWebhook(ctx, "shop")
		if err != nil {
			t.Fatal(err)
		}
		_, secret, ok := e.srv.gitStore.WebhookLookup(token)
		if !ok {
			t.Fatal("lookup")
		}
		e.srv.cfg.ProtectedProjects = append(e.srv.cfg.ProtectedProjects, "shop")
		// Intentional: the repository read fails, so a call let through answers 500 at once (it reads the settings
		// with the gate free, and before it queues) and no test fetch ever reaches the network.
		failRepoReads(t, e)
		if busy && !e.srv.gitDeploy.TryAcquire() {
			t.Fatal("gate")
		}
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		unsigned := e.req(t, "POST", "/webhook/"+token, "203.0.113.5:5000",
			map[string]string{"X-Mooring-Timestamp": ts, "X-Mooring-Nonce": "u-" + strconv.Itoa(i), "X-Mooring-Signature": strings.Repeat("0", 64)}, nil, nil)
		_ = unsigned.Body.Close()
		nonce := "n-" + strconv.Itoa(i)
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(ts + "." + nonce))
		resp := e.req(t, "POST", "/webhook/"+token, "203.0.113.5:5000",
			map[string]string{"X-Mooring-Timestamp": ts, "X-Mooring-Nonce": nonce, "X-Mooring-Signature": hex.EncodeToString(mac.Sum(nil))}, nil, nil)
		var body bytes.Buffer
		_, _ = body.ReadFrom(resp.Body)
		if busy {
			e.srv.gitDeploy.Release()
		}
		if unsigned.StatusCode != http.StatusUnauthorized {
			t.Errorf("gate busy %v: unsigned call answered %d, want 401", busy, unsigned.StatusCode)
		}
		if resp.StatusCode != http.StatusForbidden || body.String() != "protected project\n" {
			t.Errorf("gate busy %v: answer %d %q, want 403 protected project", busy, resp.StatusCode, body.String())
		}
		if keys := e.srv.deployQueue.keys(); len(keys) != 0 {
			t.Errorf("gate busy %v: queued %v", busy, keys)
		}
		gateFree(t, e)
		if got := logs.String(); !strings.Contains(got, `msg="webhook: not fetched: protected project" project=shop`) {
			t.Errorf("gate busy %v: log:\n%s", busy, got)
		}
		if got := whAllEventText(t, e); !strings.Contains(got, "git_webhook") || !strings.Contains(got, "protected project") {
			t.Errorf("gate busy %v: no git_webhook deny entry naming the protected project:\n%s", busy, got)
		}
	}
}

// fetchAndMaybeDeploy, the core of every webhook run (a queued one included), skips a protected project and logs
// why, whoever calls it.
func TestFix7QueuedWebhookSkipsAProtectedProject(t *testing.T) {
	e := savedRepo(t)
	logs := fix4Logs(e, slog.LevelInfo)
	e.srv.cfg.ProtectedProjects = append(e.srv.cfg.ProtectedProjects, "shop")
	// Intentional: as above, a fetch let through fails at its first read, off the network, and logs that it failed.
	failRepoReads(t, e)
	e.srv.fetchAndMaybeDeploy(context.Background(), "shop", "webhook")
	got := logs.String()
	if strings.Contains(got, "git fetch failed") {
		t.Errorf("a protected project was fetched:\n%s", got)
	}
	if !strings.Contains(got, `msg="webhook: not fetched: protected project" project=shop via=webhook`) {
		t.Errorf("log %q, want the skip with its reason", got)
	}
}

// The ops settings page of a protected project shows the settings without a form, and says why; any other app's
// page keeps its form.
func TestFix7OpsPageOfAProtectedProjectIsReadOnly(t *testing.T) {
	e, _, _ := opsConfigEnv(t, appOpsSpec+appOpsCompose)
	sess, csrf := e.authed(t)
	page := func() string {
		t.Helper()
		resp := e.req(t, "GET", "/apps/shop/ops-config", "127.0.0.1:1", nil, []*http.Cookie{sess, csrf}, nil)
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET ops-config = %d: %.300q", resp.StatusCode, b)
		}
		return string(b)
	}
	open := page()
	for _, want := range []string{`action="/apps/shop/ops-config"`, `name="base_url"`, `name="secret"`} {
		if !strings.Contains(open, want) {
			t.Errorf("premise: the page of an app that is not protected lacks %s", want)
		}
	}
	e.srv.cfg.ProtectedProjects = []string{"shop"}
	locked := page()
	for _, gone := range []string{`action="/apps/shop/ops-config"`, `name="enabled"`, `name="base_url"`, `name="secret"`, `name="clear_secret"`, "Save ops config"} {
		if strings.Contains(locked, gone) {
			t.Errorf("the protected project's page still has %s", gone)
		}
	}
	for _, want := range []string{"protected project", "http://api:8080", "/ops", "X-Ops-Secret"} {
		if !strings.Contains(locked, want) {
			t.Errorf("the protected project's page lacks %q", want)
		}
	}
	if strings.Contains(locked, "a-long-enough-secret-value") {
		t.Error("the page shows the stored secret")
	}
}

// The Automation page of a protected project offers no Enable previews button (the toggle refuses it) and says why;
// with previews on, Disable previews stays. Any other app keeps the button.
func TestFix8AutomationPageOfAProtectedProjectOffersNoPreviews(t *testing.T) {
	e := buildGitHubServer(t)
	if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{
		Project: "shop", RepoURL: "git@github.com:octocat/app.git", Ref: "refs/heads/main", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	sess, _ := e.login(t, "127.0.0.1:1", testPassword, "")
	if sess == nil {
		t.Fatal("login failed")
	}
	page := func() string {
		t.Helper()
		return readBody(e.req(t, "GET", "/apps/shop/git/automation", "127.0.0.1:1", nil, []*http.Cookie{sess}, nil))
	}
	if b := page(); !strings.Contains(b, "Enable previews") {
		t.Fatal("premise: the page of an app that is not protected offers Enable previews")
	}
	e.srv.cfg.ProtectedProjects = []string{"shop"}
	b := page()
	if strings.Contains(b, "Enable previews") || strings.Contains(b, `action="/apps/shop/preview"`) {
		t.Error("the protected project's page still offers Enable previews")
	}
	if !strings.Contains(b, "protected project") {
		t.Error("the protected project's page does not say why previews are not offered")
	}
	if err := e.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
		t.Fatal(err)
	}
	b = page()
	if !strings.Contains(b, "Disable previews") {
		t.Error("a protected project with previews on must still offer Disable previews")
	}
	if strings.Contains(b, "Payload URL") || strings.Contains(b, "A preview is deployed when") {
		t.Error("a protected project with previews on still shows the GitHub webhook setup for previews")
	}
}
