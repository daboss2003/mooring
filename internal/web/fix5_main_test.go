package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/apitoken"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/sandbox"
	"github.com/daboss2003/mooring/internal/session"
)

// fix5GitSave posts the app's Repository page form (handleGitSave) for "shop".
func fix5GitSave(t *testing.T, e *testEnv, repoURL string) *http.Response {
	t.Helper()
	sess, csrf := e.authed(t)
	return e.req(t, "POST", "/apps/shop/git", "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
		[]*http.Cookie{sess, csrf}, fix5Form(csrf.Value, "repo_url", repoURL, "git_ref", "refs/heads/main"))
}

// The Repository page of an app deployed without mooring.yaml offers Connect repository: like every other connect,
// it refuses the name, and saves no repo app beside the provisioned one.
func TestFix5GitSaveRefusesAProvisionedName(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix5ProvisionedShop(t, e)
	resp := fix5GitSave(t, e, "https://github.com/o/other.git")
	body := readBody(resp)
	want := `"shop" is already an app deployed without mooring.yaml; nothing was saved`
	if resp.StatusCode != http.StatusConflict || !strings.Contains(body, want) {
		t.Errorf("status %d body %q, want 409 with %q", resp.StatusCode, strings.TrimSpace(body), want)
	}
	fix5NoRepoApp(t, e)
}

// When whether the name is an app deployed without mooring.yaml can't be read, the Repository page saves nothing.
func TestFix5GitSaveRefusedOnAFailedProvisionedRead(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix5UnreadableProvisionedShop(t, e)
	resp := fix5GitSave(t, e, "https://github.com/o/other.git")
	body := readBody(resp)
	want := `could not check whether "shop" is already an app`
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, want) {
		t.Errorf("status %d body %q, want 503 with %q", resp.StatusCode, strings.TrimSpace(body), want)
	}
	fix5NoRepoApp(t, e)
}

// The check refuses only the provisioned name: the Repository page still edits a repo app's settings, and still
// connects a name that is no app yet.
func TestFix5GitSaveStillSavesARepoAppAndANewName(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix5RepoShop(t, e)
	fix5ProvisionedOther(t, e)
	if resp := fix5GitSave(t, e, "https://github.com/o/moved.git"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("editing the repo app: status %d body %q, want 303", resp.StatusCode, strings.TrimSpace(readBody(resp)))
	}
	cfg, ok, err := e.srv.gitStore.Get(context.Background(), "shop")
	if err != nil || !ok || cfg.RepoURL != "https://github.com/o/moved.git" {
		t.Errorf("shop after the edit: %+v %v %v", cfg, ok, err)
	}

	// An older pair (a repo app and an app deployed without mooring.yaml under one name, which older versions could
	// create): the repo app's settings stay editable.
	ep := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix5RepoShop(t, ep)
	fix5ProvisionedShop(t, ep)
	if resp := fix5GitSave(t, ep, "https://github.com/o/pair.git"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("editing an older pair's repo app: status %d body %q, want 303", resp.StatusCode, strings.TrimSpace(readBody(resp)))
	}
	if cfg, ok, err := ep.srv.gitStore.Get(context.Background(), "shop"); err != nil || !ok || cfg.RepoURL != "https://github.com/o/pair.git" {
		t.Errorf("the older pair's repo app after the edit: %+v %v %v", cfg, ok, err)
	}

	e2 := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	if resp := fix5GitSave(t, e2, "https://github.com/o/shop.git"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("a new name: status %d body %q, want 303", resp.StatusCode, strings.TrimSpace(readBody(resp)))
	}
	if _, ok, err := e2.srv.gitStore.Get(context.Background(), "shop"); err != nil || !ok {
		t.Errorf("shop is not a repo app after the connect (%v, %v)", ok, err)
	}
}

// fix5ProvisionedOther makes "other" an app deployed without mooring.yaml (a name the test does not save).
func fix5ProvisionedOther(t *testing.T, e *testEnv) {
	t.Helper()
	fix5ProvisionedShop(t, e)
	if _, err := e.srv.db.Exec(`UPDATE app_provisioned SET slug = 'other' WHERE slug = 'shop'`); err != nil {
		t.Fatal(err)
	}
}

// An upload for an app known only from the latest snapshot reads nothing before its save: a database that stays
// busy past the bound at the save answers "stayed busy", audited, and saves nothing.
func TestFix5SetupUploadBusyAtTheSave(t *testing.T) {
	setLifecycleAfterWait(t, 300*time.Millisecond)
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.gitStore = nil
	e.srv.snapFn = func() *monitor.Snapshot { return &monitor.Snapshot{Apps: []monitor.App{{Project: "shop"}}} }
	release := holdDB(t, e.srv.db.DB)
	// Busy past the save's bound (300ms), free again within the audit entry's (300ms more).
	time.AfterFunc(450*time.Millisecond, release)
	w := httptest.NewRecorder()
	e.srv.handleSetupSync(w, fix4SyncRequest(t, context.Background(), sandbox.TriggerOnDemand))
	want := "Mooring's database stayed busy, so the setup script was not saved; try again"
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("status %d body %q, want 503 %q", w.Code, strings.TrimSpace(w.Body.String()), want)
	}
	var found bool
	for _, r := range secAuditRows(t, e, "setup_sync") {
		if r.Outcome == "error" && r.Detail == "the database stayed busy" {
			found = true
		}
	}
	if !found {
		t.Errorf("no setup_sync error audit entry %q: %+v", "the database stayed busy", secAuditRows(t, e, "setup_sync"))
	}
	if _, ok, err := e.srv.setupStore.Get("shop"); err != nil || ok {
		t.Errorf("a script was saved (%v, %v)", ok, err)
	}
}

// The provisioned delete runs to its end when the client leaves during its `down`: the work is detached from the
// request, as an app delete's teardown.
func TestFix5ProvisionDeleteRunsToItsEndWhenTheClientLeaves(t *testing.T) {
	calls := lcDocker(t, "case \"$*\" in *' down '*) sleep 1 ;; esac\n")
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	fix5SeedProv(t, e, "shop")
	base := fix5Serve(t, 60*time.Second, "shop", e.srv.handleProvisionDelete)
	client := &http.Client{Timeout: 200 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if _, err := client.PostForm(base+"/", url.Values{"password": {testPassword}}); err == nil {
		t.Fatal("the client got its answer before it left: the `down` did not run long enough for this test")
	}
	waitFor(t, "the delete's end", func() bool { return !e.srv.deleteRunning("shop") && len(secAuditRows(t, e, "provision_delete")) > 0 })
	rows := secAuditRows(t, e, "provision_delete")
	if len(rows) != 1 || rows[0].Outcome != "ok" {
		t.Errorf("audit %+v, want one ok entry (calls %q)", rows, fix5CallsOf(e, "shop", calls))
	}
	if _, ok, err := e.srv.provStore.Get("shop"); err != nil || ok {
		t.Errorf("the registry row is kept (%v, %v)", ok, err)
	}
	if _, err := os.Stat(e.srv.appRunDir("shop")); !os.IsNotExist(err) {
		t.Errorf("the run dir is kept: %v", err)
	}
}

// Each write deadline a delete page sets covers the longest it can still take before it answers: the teardown's own
// bound (appTeardownTimeout) and then its audit entry (lifecycleAfterWait), with time to write the answer.
func TestFix5DeletePagesDeadlineCoversTheWorstPath(t *testing.T) {
	lcDocker(t, "")
	worst := appTeardownTimeout + lifecycleAfterWait + 30*time.Second
	check := func(t *testing.T, what string, w *fix5DeadlineWriter) {
		t.Helper()
		if w.Code != http.StatusSeeOther {
			t.Fatalf("%s: status %d %q", what, w.Code, strings.TrimSpace(w.Body.String()))
		}
		if len(w.set) != 2 {
			t.Fatalf("%s: deadlines set %v, want two (before the first wait, before the teardown)", what, w.set)
		}
		for _, d := range w.set {
			if d < worst || d > 15*time.Minute {
				t.Errorf("%s: deadlines set %v, want each at least %s and bounded", what, w.set, worst)
			}
		}
	}
	t.Run("provisioned delete", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
		fix5SeedProv(t, e, "shop")
		r := httptest.NewRequest(http.MethodPost, "/apps/shop/provision-delete", strings.NewReader(url.Values{"password": {testPassword}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("project", "shop")
		r = r.WithContext(withClientIP(withSession(r.Context(), &session.Session{Username: "operator"}), netip.MustParseAddr(fix5Peer)))
		w := &fix5DeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
		e.srv.handleProvisionDelete(w, r)
		check(t, "provisioned delete", w)
	})
	t.Run("app delete", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
		e.srv.docker = newFakeEngine(t).client() // the app has no run dir: the delete reads its containers' mounts
		fix5RepoShop(t, e)
		r := httptest.NewRequest(http.MethodPost, "/apps/shop/delete", strings.NewReader(url.Values{"password": {testPassword}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("project", "shop")
		r = r.WithContext(withClientIP(withSession(r.Context(), &session.Session{Username: "operator"}), netip.MustParseAddr(fix5Peer)))
		w := &fix5DeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
		e.srv.handleAppDelete(w, r)
		check(t, "app delete", w)
	})
}

// The API deploy's deadline reaches the connection through the API plane's own writer (bareNotFoundWriter): a fetch
// slower than the server's WriteTimeout still gets its answer.
func TestFix5APIDeployDeadlineThroughTheAPIPlane(t *testing.T) {
	e := buildServer(t, []string{"192.0.2.0/24"}, false, nil, "") // 127.0.0.1 is outside the allowlist
	e.srv.apiTokens = apitoken.NewStore(e.srv.db)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	oldLimiter, oldFetch := apiDeployLimiter, apiFetch
	apiDeployLimiter = newRateLimiter(apiDeployPerMinute, time.Minute)
	t.Cleanup(func() { apiDeployLimiter, apiFetch = oldLimiter, oldFetch })
	const sha = "0123456789abcdef0123456789abcdef01234567"
	configureRepo(t, e, "shop", sha)
	apiFetch = func(_ *Server, _ context.Context, project string) (gitstore.Config, string, error) {
		time.Sleep(700 * time.Millisecond) // a slow fetch: past the WriteTimeout below
		return gitstore.Config{Project: project, UpdateState: "up_to_date"}, sha, nil
	}
	now := time.Now()
	m, err := apitoken.Mint([]string{"deploy:write:shop"}, []string{"127.0.0.0/8"}, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.apiTokens.Insert(context.Background(), m.Record, "ci", now); err != nil {
		t.Fatal(err)
	}
	e.srv.refreshTokenUnion(context.Background())
	ts := httptest.NewUnstartedServer(e.srv.Handler())
	ts.Config.WriteTimeout = 200 * time.Millisecond
	ts.Start()
	defer ts.Close()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/apps/shop/deploy", nil)
	req.Header.Set("Authorization", "Bearer "+m.Plaintext)
	began := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("no answer after %s: %v", time.Since(began).Round(time.Millisecond), err)
	}
	body := readBody(resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "up_to_date") {
		t.Fatalf("status %d %q, want 200 up_to_date after the slow fetch", resp.StatusCode, strings.TrimSpace(body))
	}
}
