package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/github"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/sandbox"
)

// fix5RepoShop makes "shop" a repo app.
func fix5RepoShop(t *testing.T, e *testEnv) {
	t.Helper()
	if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "shop", RepoURL: "https://github.com/o/shop.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
}

// fix5ProvisionedShop makes "shop" an app deployed without mooring.yaml.
func fix5ProvisionedShop(t *testing.T, e *testEnv) {
	t.Helper()
	if e.srv.provStore == nil {
		e.srv.provStore = provstore.New(e.srv.db)
	}
	if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
		t.Fatal(err)
	}
}

// fix5UnreadableProvisionedShop makes "shop" an app deployed without mooring.yaml whose registry row can't be read.
func fix5UnreadableProvisionedShop(t *testing.T, e *testEnv) {
	t.Helper()
	fix5ProvisionedShop(t, e)
	if _, err := e.srv.db.Exec(`UPDATE app_provisioned SET created_at = 'x' WHERE slug = 'shop'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.srv.provStore.Get("shop"); err == nil {
		t.Fatal("premise: the registry row can be read")
	}
}

// fix5SyncAudit fails the test unless the upload wrote one setup_sync audit entry with outcome and detail, at the
// security level.
func fix5SyncAudit(t *testing.T, e *testEnv, outcome audit.Outcome, detail string) {
	t.Helper()
	rows := secAuditRows(t, e, "setup_sync")
	if len(rows) != 1 || rows[0].Outcome != string(outcome) || rows[0].Level != string(audit.Security) || rows[0].Detail != detail {
		t.Errorf("setup_sync audit entries %+v, want one %s/%s with detail %q", rows, outcome, audit.Security, detail)
	}
}

// fix5SetupSaved fails the test unless "shop" has a stored setup script.
func fix5SetupSaved(t *testing.T, e *testEnv) {
	t.Helper()
	if _, ok, err := e.srv.setupStore.Get("shop"); err != nil || !ok {
		t.Errorf("no setup script is stored (%v, %v)", ok, err)
	}
}

// fix5Upload runs one upload of "shop"'s setup script on another goroutine and hands its answer back.
func fix5Upload(e *testEnv, r *http.Request) <-chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		e.srv.handleSetupSync(w, r)
		done <- w
	}()
	return done
}

const fix5Busy = "Mooring's database stayed busy, so the setup script was not saved; try again"

// --- 1. A busy database gives the setup upload's documented answer ---

// An upload while the database is busy from the start answers that the database stayed busy, whether it gives up
// at the read of the app's repository settings or at the read of whether it is an app deployed without
// mooring.yaml; a client that leaves while the upload waits for the database leaves the save to end, which is not
// counted as busy.
func TestFix5SetupUploadOnABusyDatabase(t *testing.T) {
	t.Run("busy from the start", func(t *testing.T) {
		setLifecycleAfterWait(t, 300*time.Millisecond)
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		fix5RepoShop(t, e)
		// Busy past the read's bound (300ms), free again within the audit entry's (300ms more).
		time.AfterFunc(450*time.Millisecond, holdDB(t, e.srv.db.DB))
		w := httptest.NewRecorder()
		e.srv.handleSetupSync(w, fix4SyncRequest(t, context.Background(), sandbox.TriggerOnDemand))
		if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != fix5Busy {
			t.Fatalf("status %d body %q, want 503 %q", w.Code, strings.TrimSpace(w.Body.String()), fix5Busy)
		}
		fix4NoSetupSaved(t, e)
		fix5SyncAudit(t, e, audit.Error, "the database stayed busy")
	})
	t.Run("busy at the check that the app exists", func(t *testing.T) {
		setLifecycleAfterWait(t, 300*time.Millisecond)
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		fix5ProvisionedShop(t, e)
		e.srv.gitStore = nil // the check that "shop" is an app deployed without mooring.yaml is the upload's first wait
		release := holdDB(t, e.srv.db.DB)
		done := fix5Upload(e, fix4SyncRequest(t, context.Background(), sandbox.TriggerOnDemand))
		var w *httptest.ResponseRecorder
		select {
		case w = <-done:
		case <-time.After(2 * time.Second):
			release()
			<-done
			t.Fatal("the upload waited for the database past its bound")
		}
		release()
		if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != fix5Busy {
			t.Fatalf("status %d body %q, want 503 %q", w.Code, strings.TrimSpace(w.Body.String()), fix5Busy)
		}
		fix4NoSetupSaved(t, e)
	})
	t.Run("the client leaves while the upload waits for the database", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		fix5RepoShop(t, e)
		release := holdDB(t, e.srv.db.DB)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := fix5Upload(e, fix4SyncRequest(t, ctx, sandbox.TriggerOnDemand))
		waitFor(t, "the upload's save mark", func() bool {
			e.srv.heldDownMu.Lock()
			defer e.srv.heldDownMu.Unlock()
			return e.srv.heldDown["shop"][captureMarkID] == 1
		})
		time.Sleep(50 * time.Millisecond) // the upload waits for the database
		cancel()
		time.Sleep(100 * time.Millisecond)
		release()
		w := fix3Wait(t, done, "the upload")
		if w.Code != http.StatusSeeOther {
			t.Fatalf("status %d body %q, want 303", w.Code, strings.TrimSpace(w.Body.String()))
		}
		fix5SetupSaved(t, e)
		fix5SyncAudit(t, e, audit.OK, "")
	})
}

// --- 2. A setup script upload for an app that doesn't exist is refused ---

// An upload for a name that is no app saves nothing: 404, audited.
func TestFix5SetupUploadForAMissingApp(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	w := httptest.NewRecorder()
	e.srv.handleSetupSync(w, fix4SyncRequest(t, context.Background(), sandbox.TriggerOnDemand))
	if w.Code != http.StatusNotFound || strings.TrimSpace(w.Body.String()) != "app not found" {
		t.Fatalf("status %d body %q, want 404 %q", w.Code, strings.TrimSpace(w.Body.String()), "app not found")
	}
	fix4NoSetupSaved(t, e)
	fix5SyncAudit(t, e, audit.Deny, "app not found")
	e.srv.heldDownMu.Lock()
	defer e.srv.heldDownMu.Unlock()
	if len(e.srv.heldDown) != 0 {
		t.Errorf("marks left behind: %v", e.srv.heldDown)
	}
}

// An upload is saved for every kind of app the dashboard lists: a repo app, an app deployed without mooring.yaml,
// and one only running (the latest snapshot).
func TestFix5SetupUploadForAKnownApp(t *testing.T) {
	for _, c := range []struct {
		name string
		make func(*testing.T, *testEnv)
	}{
		{"a repo app", fix5RepoShop},
		{"an app deployed without mooring.yaml", fix5ProvisionedShop},
		{"an app only running", func(_ *testing.T, e *testEnv) {
			e.srv.snapFn = func() *monitor.Snapshot { return &monitor.Snapshot{Apps: []monitor.App{{Project: "shop"}}} }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			c.make(t, e)
			w := httptest.NewRecorder()
			e.srv.handleSetupSync(w, fix4SyncRequest(t, context.Background(), sandbox.TriggerOnDemand))
			if w.Code != http.StatusSeeOther {
				t.Fatalf("status %d body %q, want 303", w.Code, strings.TrimSpace(w.Body.String()))
			}
			fix5SetupSaved(t, e)
			fix5SyncAudit(t, e, audit.OK, "")
		})
	}
}

// An upload whose check that the app exists fails (an unreadable registry row) saves nothing: 503, audited.
func TestFix5SetupUploadWhenTheAppCantBeChecked(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix5UnreadableProvisionedShop(t, e)
	w := httptest.NewRecorder()
	e.srv.handleSetupSync(w, fix4SyncRequest(t, context.Background(), sandbox.TriggerOnDemand))
	const want = "could not check whether the app exists; try again"
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("status %d body %q, want 503 %q", w.Code, strings.TrimSpace(w.Body.String()), want)
	}
	fix4NoSetupSaved(t, e)
	fix5SyncAudit(t, e, audit.Error, "the app could not be checked")
}

// The check that the app exists runs inside the upload's save mark: a delete that begins while the check waits for
// the database waits for the upload to end before it stops anything, then removes the script with the app.
func TestFix5SetupUploadRacingADeleteLeavesNoScript(t *testing.T) {
	calls := lcDocker(t, "")
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	fix5RepoShop(t, e)
	// With its compose file, the delete reads no database before its down (run in the app's run dir).
	if err := e.srv.writeComposeFile("shop", []byte("services: {}\n")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.srv.appRunDir("shop"), 0o700); err != nil {
		t.Fatal(err)
	}
	req := fix4SyncRequest(t, context.Background(), sandbox.TriggerOnDemand)
	// The upload's check waits for the database.
	release := holdDB(t, e.srv.db.DB)
	upload := fix5Upload(e, req)
	time.Sleep(100 * time.Millisecond) // the upload reaches the database
	var gateErr error
	var errs []error
	del := make(chan struct{})
	go func() {
		defer close(del)
		gateErr, errs = e.srv.teardownApp(context.Background(), "shop")
	}()
	fix3DeleteHeldOff(t, e, time.Second, func() string {
		select {
		case <-del:
			return "the delete ended"
		default:
		}
		for _, c := range calls() {
			if strings.Contains(c, " down ") {
				return "the delete ran its down"
			}
		}
		return ""
	})
	release()
	if w := fix3Wait(t, upload, "the upload"); w.Code != http.StatusSeeOther {
		t.Fatalf("the upload: %d %q", w.Code, w.Body.String())
	}
	fix3Wait(t, del, "the delete")
	if gateErr != nil || len(errs) != 0 {
		t.Fatalf("the delete: %v %v", gateErr, errs)
	}
	fix4NoSetupSaved(t, e)
}

// --- 3. Connect refuses a slug already used by an app deployed without mooring.yaml ---

const fix5ProvisionedTaken = `&#34;shop&#34; is already an app deployed without mooring.yaml; nothing was saved — delete it first, or connect the repository under another name`

// fix5Form is a dashboard POST form with the CSRF token and the key/value pairs kv.
func fix5Form(csrf string, kv ...string) url.Values {
	v := url.Values{"csrf_token": {csrf}}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

// fix5NoRepoApp fails the test when "shop" was saved as a repo app, or when its registry row is gone.
func fix5NoRepoApp(t *testing.T, e *testEnv) {
	t.Helper()
	if _, ok, err := e.srv.gitStore.Get(context.Background(), "shop"); err != nil || ok {
		t.Errorf("shop is a repo app now (%v, %v)", ok, err)
	}
	var n int
	if err := e.srv.db.QueryRow(`SELECT COUNT(*) FROM app_provisioned WHERE slug = 'shop'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("shop's registry rows: %d (%v)", n, err)
	}
}

// fix5GitHub gives e a GitHub authorization and a GitHub whose deploy-key calls are counted.
func fix5GitHub(t *testing.T, e *testEnv) *atomic.Int32 {
	t.Helper()
	var keyCalls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keyCalls.Add(1)
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(mock.Close)
	e.srv.githubClient = github.New(mock.Client(), mock.URL, mock.URL)
	if err := e.srv.gitStore.SaveGitHubConn(context.Background(), "octocat", "gho_token"); err != nil {
		t.Fatal(err)
	}
	return &keyCalls
}

// fix5ConnectFlows runs every connect flow for the name "shop", made what it is by prepare, and hands each answer to
// check (keyCalls: the GitHub deploy-key calls; nil for the flows that make none).
func fix5ConnectFlows(t *testing.T, prepare func(*testing.T, *testEnv), check func(t *testing.T, e *testEnv, resp *http.Response, github bool, keyCalls *atomic.Int32)) {
	hdr := map[string]string{"Origin": "https://example.com"}
	two := []discoveredFile{{Path: "mooring.yaml", Slug: "shop"}, {Path: "mooring.staging.yaml", Slug: "shop-staging"}}
	for _, c := range []struct {
		name  string
		files []discoveredFile
		kv    []string
	}{
		{"by URL, one mooring file", []discoveredFile{{Path: "mooring.yaml", Slug: "shop"}}, []string{"repo_url", "https://github.com/o/other.git", "git_ref", "refs/heads/dev"}},
		{"by URL, several mooring files", two, []string{"repo_url", "https://github.com/o/other.git", "git_ref", "refs/heads/dev"}},
		{"by URL, no mooring file", nil, []string{"repo_url", "https://github.com/o/other.git", "git_ref", "refs/heads/dev", "name", "shop"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			prepare(t, e)
			fix4Discover(t, c.files...)
			sess, csrf := e.authed(t)
			check(t, e, e.req(t, "POST", "/git", "127.0.0.1:1", hdr, []*http.Cookie{sess, csrf}, fix5Form(csrf.Value, c.kv...)), false, nil)
		})
	}
	t.Run("the chooser", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		prepare(t, e)
		handle := e.srv.discoFlash.put(&discoveryStash{repoURL: "https://github.com/o/other.git", ref: "refs/heads/dev",
			candidates: []discoveryCandidate{{Path: "mooring.yaml", Slug: "shop", Label: "default"}}})
		sess, csrf := e.authed(t)
		check(t, e, e.req(t, "POST", "/git/choose", "127.0.0.1:1", hdr, []*http.Cookie{sess, csrf},
			fix5Form(csrf.Value, "handle", handle, "path", "mooring.yaml")), false, nil)
	})
	t.Run("the chooser, GitHub", func(t *testing.T) {
		e := buildGitHubServer(t)
		keyCalls := fix5GitHub(t, e)
		prepare(t, e)
		handle := e.srv.discoFlash.put(&discoveryStash{github: true, ghOwner: "octocat", ghName: "storefront", ghBranch: "dev",
			candidates: []discoveryCandidate{{Path: "mooring.yaml", Slug: "shop", Label: "default"}}})
		sess, csrf := e.authed(t)
		check(t, e, e.req(t, "POST", "/git/choose", "127.0.0.1:1", hdr, []*http.Cookie{sess, csrf},
			fix5Form(csrf.Value, "handle", handle, "path", "mooring.yaml")), false, keyCalls)
	})
	t.Run("add as app", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		prepare(t, e)
		if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "web", RepoURL: "https://github.com/o/other.git", Ref: "refs/heads/dev", BuildPolicy: "never"}); err != nil {
			t.Fatal(err)
		}
		e.srv.pendingApps.Store(&[]pendingApp{{Slug: "shop", Name: "shop", Path: "mooring.shop.yaml", RepoURL: "https://github.com/o/other.git", Ref: "refs/heads/dev", SourceProject: "web"}})
		sess, csrf := e.authed(t)
		check(t, e, e.req(t, "POST", "/git/add-definition", "127.0.0.1:1", hdr, []*http.Cookie{sess, csrf},
			fix5Form(csrf.Value, "slug", "shop", "path", "mooring.shop.yaml")), false, nil)
		if len(e.srv.pendingAppsList()) != 1 {
			t.Error("the definition left the pending list")
		}
	})
	for _, c := range []struct {
		name, repo string // the repository's name: the app's slug when it has no mooring file
		files      []discoveredFile
	}{
		{"GitHub, one mooring file", "octocat/storefront", []discoveredFile{{Path: "mooring.yaml", Slug: "shop"}}},
		{"GitHub, several mooring files", "octocat/storefront", two},
		{"GitHub, no mooring file", "octocat/shop", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := buildGitHubServer(t)
			keyCalls := fix5GitHub(t, e)
			prepare(t, e)
			fix4Discover(t, c.files...)
			sess, csrf := e.authed(t)
			check(t, e, e.req(t, "POST", "/github/connect-repo", "127.0.0.1:1", hdr, []*http.Cookie{sess, csrf},
				fix5Form(csrf.Value, "full_name", c.repo, "branch", "dev")), true, keyCalls)
		})
	}
}

// Connecting a repository under the name of an app deployed without mooring.yaml saves nothing, in every connect
// flow, and installs no deploy key: the connect page names the app (the GitHub flow answers 409 with it). With
// several mooring files, the file of that name is listed under Skipped and the other is offered (fix round 6).
func TestFix5ConnectRefusesAProvisionedName(t *testing.T) {
	fix5ConnectFlows(t, fix5ProvisionedShop, func(t *testing.T, e *testEnv, resp *http.Response, gh bool, keyCalls *atomic.Int32) {
		t.Helper()
		body := readBody(resp)
		if strings.HasSuffix(t.Name(), "several_mooring_files") {
			if resp.StatusCode != http.StatusOK || !strings.Contains(body, fix6SkippedShop) || !strings.Contains(body, "Create shop-staging →") {
				t.Errorf("status %d, want the chooser with shop-staging offered and %q:\n%.400s", resp.StatusCode, fix6SkippedShop, body)
			}
		} else {
			want, code := fix5ProvisionedTaken, http.StatusOK
			if gh {
				want, code = strings.ReplaceAll(fix5ProvisionedTaken, "&#34;", `"`), http.StatusConflict
			}
			if resp.StatusCode != code || !strings.Contains(body, want) {
				t.Errorf("status %d, want %d with %q:\n%.400s", resp.StatusCode, code, want, body)
			}
		}
		if keyCalls != nil {
			if n := keyCalls.Load(); n != 0 {
				t.Errorf("%d calls to GitHub's deploy keys", n)
			}
		}
		fix5NoRepoApp(t, e)
	})
}

// A connect whose read of whether the name is an app deployed without mooring.yaml fails saves nothing, as one
// whose repo app read fails (nameReadError): the GitHub flow answers 503.
func TestFix5ConnectRefusedOnAFailedProvisionedRead(t *testing.T) {
	fix5ConnectFlows(t, fix5UnreadableProvisionedShop, func(t *testing.T, e *testEnv, resp *http.Response, gh bool, keyCalls *atomic.Int32) {
		t.Helper()
		body := readBody(resp)
		want, code := fix4NameUnread, http.StatusOK
		if gh {
			want, code = `could not check whether "shop" is already an app`, http.StatusServiceUnavailable
		}
		if resp.StatusCode != code || !strings.Contains(body, want) {
			t.Errorf("status %d, want %d with %q:\n%.400s", resp.StatusCode, code, want, body)
		}
		if keyCalls != nil {
			if n := keyCalls.Load(); n != 0 {
				t.Errorf("%d calls to GitHub's deploy keys", n)
			}
		}
		fix5NoRepoApp(t, e)
	})
}
