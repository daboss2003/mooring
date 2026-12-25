package web

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/git"
	"github.com/daboss2003/mooring/internal/github"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/sandbox"
)

// --- 1. The delete pages' answer arrives past the server's WriteTimeout ---

// fix4Serve serves e's handler on a real HTTP server whose WriteTimeout is writeTimeout, and returns its URL.
func fix4Serve(t *testing.T, e *testEnv, writeTimeout time.Duration) string {
	t.Helper()
	ts := httptest.NewUnstartedServer(e.srv.Handler())
	ts.Config.WriteTimeout = writeTimeout
	ts.Start()
	t.Cleanup(ts.Close)
	return ts.URL
}

// fix4Post posts form to base+path as a signed-in browser would, follows no redirect, and returns the answer.
func fix4Post(t *testing.T, base, path string, cookies []*http.Cookie, form url.Values) (*http.Response, string, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, string(b), err
}

// fix4HoldCapture records a setup run of "shop" saving its captured outputs (beginCapture) until the returned func
// (idempotent, also a cleanup) ends it.
func fix4HoldCapture(t *testing.T, e *testEnv) (end func()) {
	t.Helper()
	run, ok := e.srv.beginSetupRun("shop")
	if !ok || !e.srv.beginCapture("shop", run) {
		t.Fatal("premise: the capture began")
	}
	var once sync.Once
	end = func() {
		once.Do(func() {
			e.srv.endCapture("shop")
			e.srv.endSetupRun("shop", run)
		})
	}
	t.Cleanup(end)
	return end
}

// The app delete and the provisioned app's delete wait for a setup run's capture past the server's WriteTimeout,
// and their answer still reaches the browser: the 409 when the capture outlasts the wait, the redirect when it ends
// in time.
func TestFix4DeletePagesAnswerPastTheServersWriteTimeout(t *testing.T) {
	seedRepo := func(t *testing.T, e *testEnv) {
		if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "shop", RepoURL: "https://github.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
			t.Fatal(err)
		}
	}
	seedProv := func(t *testing.T, e *testEnv) {
		if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
			SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, path string
		seed       func(*testing.T, *testEnv)
		ends       bool // the capture ends before the delete gives up
		code       int
	}{
		{"app delete refused", "/apps/shop/delete", seedRepo, false, http.StatusConflict},
		{"app delete done", "/apps/shop/delete", seedRepo, true, http.StatusSeeOther},
		{"provisioned delete refused", "/apps/shop/provision-delete", seedProv, false, http.StatusConflict},
		{"provisioned delete done", "/apps/shop/provision-delete", seedProv, true, http.StatusSeeOther},
	} {
		t.Run(c.name, func(t *testing.T) {
			// The delete waits for the capture twice lifecycleAfterWait: 4s, past the server's 150ms. lifecycleAfterWait
			// also bounds the delete's password check (reauth), so it leaves room for argon2 under the race detector.
			setLifecycleAfterWait(t, 2*time.Second)
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			sess, csrf := e.authed(t)
			c.seed(t, e)
			base := fix4Serve(t, e, 150*time.Millisecond)
			end := fix4HoldCapture(t, e)
			if c.ends {
				time.AfterFunc(2500*time.Millisecond, end)
			}
			began := time.Now()
			resp, body, err := fix4Post(t, base, c.path, []*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}, "password": {testPassword}})
			if err != nil {
				t.Fatalf("no answer after %s: %v", time.Since(began).Round(time.Millisecond), err)
			}
			if took := time.Since(began); took < 300*time.Millisecond {
				t.Fatalf("premise: the delete answered in %s, before it waited past the WriteTimeout", took)
			}
			if resp.StatusCode != c.code {
				t.Fatalf("status %d body %q, want %d", resp.StatusCode, body, c.code)
			}
			if c.code == http.StatusConflict && !strings.Contains(body, "nothing was deleted") {
				t.Fatalf("body %q", body)
			}
			if c.code == http.StatusSeeOther && resp.Header.Get("Location") != "/" {
				t.Fatalf("redirect to %q", resp.Header.Get("Location"))
			}
		})
	}
}

// --- 2. A setup run checks for a delete once it has the docker slot ---

const fix4RunRefused = "[refused: the app is being deleted; nothing was run]"

// fix4RunWaitingForTheSlot starts a setup run of "shop" (fix3Script) while the docker slot is held, and returns once
// the run is in progress: its body arrives on the returned channel when it ends. ran reports whether its script ran;
// release gives the slot back (once; also a cleanup).
func fix4RunWaitingForTheSlot(t *testing.T) (e *testEnv, body <-chan string, ran func() bool, release func()) {
	t.Helper()
	var did atomic.Bool
	e, form := fix2SetupEnv(t, fix3Produces, func(_ context.Context, scratch string) (sandbox.RunResult, error) {
		did.Store(true)
		return sandbox.RunResult{Output: "ran"}, fix3Script(scratch)
	})
	if err := e.srv.dockerSem.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	var releaseOnce sync.Once
	release = func() { releaseOnce.Do(e.srv.dockerSem.Release) }
	t.Cleanup(release)
	out := make(chan string, 1)
	go func() {
		w := httptest.NewRecorder()
		e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form))
		out <- w.Body.String()
	}()
	waitFor(t, "the run's mark", func() bool {
		e.srv.heldDownMu.Lock()
		defer e.srv.heldDownMu.Unlock()
		for k := range e.srv.heldDown["shop"] {
			if strings.HasPrefix(k, setupRunMarkPrefix) {
				return true
			}
		}
		return false
	})
	time.Sleep(50 * time.Millisecond) // the run reaches its wait for the slot
	return e, out, did.Load, release
}

// A setup run that waited for the docker slot while a delete of the app was marked runs nothing once it has the
// slot: no self-test, no script, no run record; it gives the slot back, ends with the refusal line and writes one
// audit entry. Also when that delete has already ended (it removed the app's script and runs).
func TestFix4SetupRunRefusedOnceItHasTheSlotAfterADelete(t *testing.T) {
	for _, c := range []struct {
		name  string
		whole bool // the delete ends before the run has the slot
	}{
		{"a whole delete during the wait", true},
		{"a delete still running", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, body, ran, release := fix4RunWaitingForTheSlot(t)
			selfTests := 0
			setupSandbox.SelfTest = func(context.Context, sandbox.Config) error { selfTests++; return nil }
			if c.whole {
				if gateErr, errs := e.srv.teardownApp(context.Background(), "shop"); gateErr != nil || len(errs) != 0 {
					t.Fatalf("the delete: %v %v", gateErr, errs)
				}
			} else {
				e.srv.markDelete("shop")
				t.Cleanup(func() { e.srv.endDeleteMark("shop") })
			}
			release()
			b := fix3Wait(t, body, "the setup run")
			if ran() || selfTests != 0 {
				t.Fatalf("the script ran (%v) or the self-test ran (%d) for an app being deleted:\n%s", ran(), selfTests, b)
			}
			if last := fix3Last(b); last != fix4RunRefused {
				t.Fatalf("last line %q, want %q:\n%s", last, fix4RunRefused, b)
			}
			if got := setupRunOutcomes(t, e); len(got) != 0 {
				t.Fatalf("run records %q, want none", got)
			}
			fix3SetupAudit(t, e, "the app is being deleted")
			fix3NothingCaptured(t, e)
			if !e.srv.dockerSem.TryAcquire() {
				t.Fatal("the run kept the docker slot")
			}
			e.srv.dockerSem.Release()
		})
	}
}

// A setup run refused for want of the docker slot, or whose self-test failed, writes no "blocked" run record when a
// delete of the app was marked since the run began: the delete removed the app's runs, and a record written after
// it would outlive the app. Without a delete the record is written, as before.
func TestFix4SetupBlockedRecordNotWrittenAfterADelete(t *testing.T) {
	t.Run("slot wait timed out", func(t *testing.T) {
		for _, deleted := range []bool{true, false} {
			t.Run(fmt.Sprintf("deleted=%v", deleted), func(t *testing.T) {
				old := setupSlotWait
				setupSlotWait = 800 * time.Millisecond
				t.Cleanup(func() { setupSlotWait = old })
				e, body, ran, _ := fix4RunWaitingForTheSlot(t)
				if deleted {
					if gateErr, errs := e.srv.teardownApp(context.Background(), "shop"); gateErr != nil || len(errs) != 0 {
						t.Fatalf("the delete: %v %v", gateErr, errs)
					}
				}
				b := fix3Wait(t, body, "the setup run")
				if ran() || !strings.HasPrefix(fix3Last(b), "[blocked: another docker action held the docker slot") {
					t.Fatalf("ran %v:\n%s", ran(), b)
				}
				want := []string{"blocked"}
				if deleted {
					want = nil
				}
				if got := setupRunOutcomes(t, e); fmt.Sprint(got) != fmt.Sprint(want) {
					t.Fatalf("run records %q, want %q", got, want)
				}
			})
		}
	})
	t.Run("self-test failed", func(t *testing.T) {
		var e *testEnv
		e, form := fix2SetupEnv(t, fix3Produces, func(context.Context, string) (sandbox.RunResult, error) {
			t.Error("the script ran after a failed self-test")
			return sandbox.RunResult{}, nil
		})
		setupSandbox.SelfTest = func(context.Context, sandbox.Config) error {
			if gateErr, errs := e.srv.teardownApp(context.Background(), "shop"); gateErr != nil || len(errs) != 0 {
				t.Errorf("the delete: %v %v", gateErr, errs)
			}
			return errBoom
		}
		w := httptest.NewRecorder()
		e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form))
		if last := fix3Last(w.Body.String()); last != "[blocked: sandbox self-test failed: boom]" {
			t.Fatalf("last line %q", last)
		}
		if got := setupRunOutcomes(t, e); len(got) != 0 {
			t.Fatalf("run records %q, want none", got)
		}
	})
}

// --- 3. Restart Mooring is refused while a setup run is in progress ---

// Restart Mooring is refused, naming the app, while a setup run of it is in progress, from its start to its end,
// its script and its save of what the script produced included; once the run has ended the restart goes ahead.
func TestFix4RestartRefusedWhileASetupRunIsInProgress(t *testing.T) {
	t.Run("the page", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true})
		run, ok := w.srv.beginSetupRun("shop")
		if !ok {
			t.Fatal("premise: the run began")
		}
		owner := w.session(t, "operator")
		resp, body := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", w.code(t)))
		const want = "Mooring was not restarted: a setup run of shop is running. Try again when it ends."
		if resp.StatusCode != http.StatusConflict || !strings.Contains(body, want) || len(w.restarts) != 0 {
			t.Fatalf("restart during a setup run = %d, %d restarts, want 409 %q", resp.StatusCode, len(w.restarts), want)
		}
		w.srv.endSetupRun("shop", run)
		if resp, body := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", w.code(t))); resp.StatusCode != http.StatusOK || len(w.restarts) != 1 {
			t.Fatalf("restart after the run = %d, %d restarts:\n%.300s", resp.StatusCode, len(w.restarts), body)
		}
	})
	blockers := func(e *testEnv) string { return strings.Join(e.srv.restartBlockers(), ", ") }
	t.Run("during the script", func(t *testing.T) {
		in, out := make(chan struct{}), make(chan struct{})
		e, form := fix2SetupEnv(t, nil, func(context.Context, string) (sandbox.RunResult, error) {
			close(in)
			<-out
			return sandbox.RunResult{}, nil
		})
		done := runAsync(func() { e.srv.handleSetupRun(httptest.NewRecorder(), setupRunRequest(context.Background(), form)) })
		fix3Wait(t, in, "the script")
		if got := blockers(e); got != "a setup run of shop" {
			t.Errorf("blockers during the script: %q", got)
		}
		close(out)
		waitClosed(t, done, 30*time.Second, "the setup run")
		if got := blockers(e); got != "" {
			t.Errorf("blockers after the run: %q", got)
		}
	})
	t.Run("during the save", func(t *testing.T) {
		e, start, entered, release := fix3SlowCapture(t, false, nil)
		body := start()
		fix3Wait(t, entered, "the capture")
		if got := blockers(e); got != "a setup run of shop" {
			t.Errorf("blockers during the save: %q", got)
		}
		release()
		fix3Wait(t, body, "the setup run")
		if got := blockers(e); got != "" {
			t.Errorf("blockers after the run: %q", got)
		}
	})
}

// --- 4. The paced lifecycle path closes its record before the client has read the output ---

// A paced operator restart (the start gate on, no now=1) closes its deploy record before its client has read the
// action's output, on success and when nothing started.
func TestFix4PacedLifecycleRecordClosedBeforeASlowClientReadTheOutput(t *testing.T) {
	for _, c := range []struct {
		name, extra, outcome, last string
	}{
		{"done", "", "ok", "[done]"},
		{"nothing started", "exit 1 ;;", "error", "[failed: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			setStreamKeepalive(t, time.Hour)
			extra := "echo STALL ;;"
			if c.extra != "" {
				extra = "echo STALL; " + c.extra
			}
			calls := lcDocker(t, "case \"$*\" in *'restart -- '*) "+extra+" esac\n")
			e, wd := lcEnv(t, true)
			e.srv.snapFn = lcSlotSnapshot(calls, wd)
			body := stallRun(t, e.srv.runner.Semaphore(), "STALL", func(w http.ResponseWriter) {
				e.srv.runLifecycle(w, httptest.NewRequest(http.MethodPost, "/apps/shop/restart", nil), "shop", "", "restart")
			}, func() string {
				var finished int64
				var outcome string
				if err := e.srv.db.QueryRow(`SELECT finished_at, outcome FROM deploys ORDER BY id DESC LIMIT 1`).Scan(&finished, &outcome); err != nil {
					return "no deploy record: " + err.Error()
				}
				if finished == 0 || outcome != c.outcome {
					return fmt.Sprintf("the deploy record is still open (finished_at %d, outcome %q)", finished, outcome)
				}
				return ""
			})
			if !strings.Contains(body, "one service at a time") {
				t.Fatalf("premise: the restart was paced:\n%s", body)
			}
			if last := fix3Last(body); !strings.HasPrefix(last, c.last) {
				t.Fatalf("last line %q, want %q:\n%s", last, c.last, body)
			}
		})
	}
}

// --- 5. Connect flows refuse on a failed "already exists" read ---

const fix4Original = "https://github.com/o/original.git"

// fix4UnreadableApp connects "shop" to fix4Original and leaves its row so that reading it fails (gitStore.Get) while
// saving over it still works.
func fix4UnreadableApp(t *testing.T, e *testEnv) {
	t.Helper()
	ctx := context.Background()
	if err := e.srv.gitStore.Save(ctx, gitstore.SaveInput{Project: "shop", RepoURL: fix4Original, Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.db.Exec(`UPDATE app_git SET auto_deploy = 'x' WHERE project = 'shop'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.srv.gitStore.Get(ctx, "shop"); err == nil {
		t.Fatal("premise: the app's row can be read")
	}
}

// fix4AppKept fails the test unless "shop"'s row is as fix4UnreadableApp left it.
func fix4AppKept(t *testing.T, e *testEnv) {
	t.Helper()
	var repo, ref, ad string
	if err := e.srv.db.QueryRow(`SELECT repo_url, git_ref, CAST(auto_deploy AS TEXT) FROM app_git WHERE project = 'shop'`).Scan(&repo, &ref, &ad); err != nil {
		t.Fatal(err)
	}
	if repo != fix4Original || ref != "refs/heads/main" || ad != "x" {
		t.Errorf("the app was overwritten: repo %q ref %q auto_deploy %q", repo, ref, ad)
	}
}

// fix4Discover makes a connect's discovery find files, without git.
func fix4Discover(t *testing.T, files ...discoveredFile) {
	t.Helper()
	old := discoverRepo
	discoverRepo = func(*Server, context.Context, string, string, git.Creds) ([]discoveredFile, error) { return files, nil }
	t.Cleanup(func() { discoverRepo = old })
}

const fix4NameUnread = `could not check whether &#34;shop&#34; is already an app`

// Connecting a name that is taken, while the app's row can't be read, saves nothing: each connect flow answers with
// its error page (the GitHub flow with 503), and the app keeps its repository, ref and auto-deploy setting.
func TestFix4ConnectRefusedOnAFailedNameRead(t *testing.T) {
	hdr := map[string]string{"Origin": "https://example.com"}
	form := func(csrf string, kv ...string) url.Values {
		v := url.Values{"csrf_token": {csrf}}
		for i := 0; i+1 < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	refused := func(t *testing.T, e *testEnv, resp *http.Response) {
		t.Helper()
		body := readBody(resp)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, fix4NameUnread) {
			t.Errorf("status %d, want the connect page with %q:\n%.400s", resp.StatusCode, fix4NameUnread, body)
		}
		fix4AppKept(t, e)
	}
	t.Run("by URL, one mooring file", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		fix4UnreadableApp(t, e)
		fix4Discover(t, discoveredFile{Path: "mooring.yaml", Slug: "shop"})
		sess, csrf := e.authed(t)
		refused(t, e, e.req(t, "POST", "/git", "127.0.0.1:1", hdr, []*http.Cookie{sess, csrf},
			form(csrf.Value, "repo_url", "https://github.com/o/other.git", "git_ref", "refs/heads/dev", "auto_deploy", "on")))
	})
	t.Run("by URL, no mooring file", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		fix4UnreadableApp(t, e)
		fix4Discover(t)
		sess, csrf := e.authed(t)
		refused(t, e, e.req(t, "POST", "/git", "127.0.0.1:1", hdr, []*http.Cookie{sess, csrf},
			form(csrf.Value, "repo_url", "https://github.com/o/other.git", "git_ref", "refs/heads/dev", "name", "shop", "auto_deploy", "on")))
	})
	t.Run("the chooser", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		fix4UnreadableApp(t, e)
		handle := e.srv.discoFlash.put(&discoveryStash{repoURL: "https://github.com/o/other.git", ref: "refs/heads/dev", autoDeploy: true,
			candidates: []discoveryCandidate{{Path: "mooring.yaml", Slug: "shop", Label: "default"}}})
		sess, csrf := e.authed(t)
		refused(t, e, e.req(t, "POST", "/git/choose", "127.0.0.1:1", hdr, []*http.Cookie{sess, csrf},
			form(csrf.Value, "handle", handle, "path", "mooring.yaml")))
	})
	t.Run("add a sibling definition", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		fix4UnreadableApp(t, e)
		if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "web", RepoURL: "https://github.com/o/other.git", Ref: "refs/heads/dev", BuildPolicy: "never"}); err != nil {
			t.Fatal(err)
		}
		e.srv.pendingApps.Store(&[]pendingApp{{Slug: "shop", Name: "shop", Path: "mooring.shop.yaml", RepoURL: "https://github.com/o/other.git", Ref: "refs/heads/dev", SourceProject: "web"}})
		sess, csrf := e.authed(t)
		refused(t, e, e.req(t, "POST", "/git/add-definition", "127.0.0.1:1", hdr, []*http.Cookie{sess, csrf},
			form(csrf.Value, "slug", "shop", "path", "mooring.shop.yaml")))
		if len(e.srv.pendingAppsList()) != 1 {
			t.Error("the definition left the pending list")
		}
	})
	for _, c := range []struct {
		name, repo string // the repository's name: the app's slug when it has no mooring file
		files      []discoveredFile
	}{
		{"github, one mooring file", "octocat/storefront", []discoveredFile{{Path: "mooring.yaml", Slug: "shop"}}},
		{"github, no mooring file", "octocat/shop", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := buildGitHubServer(t)
			var keyCalls atomic.Int32
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				keyCalls.Add(1)
				w.WriteHeader(http.StatusCreated)
			}))
			defer mock.Close()
			e.srv.githubClient = github.New(mock.Client(), mock.URL, mock.URL)
			if err := e.srv.gitStore.SaveGitHubConn(context.Background(), "octocat", "gho_token"); err != nil {
				t.Fatal(err)
			}
			fix4UnreadableApp(t, e)
			fix4Discover(t, c.files...)
			sess, csrf := e.authed(t)
			resp := e.req(t, "POST", "/github/connect-repo", "127.0.0.1:1", hdr, []*http.Cookie{sess, csrf},
				form(csrf.Value, "full_name", c.repo, "branch", "dev"))
			body := readBody(resp)
			if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, `could not check whether "shop" is already an app`) {
				t.Errorf("status %d body %q, want 503", resp.StatusCode, body)
			}
			if n := keyCalls.Load(); n != 0 {
				t.Errorf("%d calls to GitHub's deploy keys", n)
			}
			fix4AppKept(t, e)
		})
	}
}

// --- 6. The setup upload fails closed ---

// fix4SyncRequest is an upload of a mooring.yaml whose spec.setup has trigger, for handleSetupSync.
func fix4SyncRequest(t *testing.T, ctx context.Context, trigger string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("definition", "mooring.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte(setupYAML("shop", "echo hi", trigger)))
	_ = mw.Close()
	r := httptest.NewRequest(http.MethodPost, "/apps/shop/setup/sync", &buf).WithContext(ctx)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.SetPathValue("project", "shop")
	return r
}

// fix4NoSetupSaved fails the test when "shop" has a stored setup script.
func fix4NoSetupSaved(t *testing.T, e *testEnv) {
	t.Helper()
	if _, ok, err := e.srv.setupStore.Get("shop"); err != nil || ok {
		t.Errorf("a setup script is stored (%v, %v)", ok, err)
	}
}

// fix4SyncAudit fails the test unless the upload wrote one setup_sync audit entry: an error at the security level,
// with detail.
func fix4SyncAudit(t *testing.T, e *testEnv, detail string) {
	t.Helper()
	rows := secAuditRows(t, e, "setup_sync")
	if len(rows) != 1 || rows[0].Outcome != string(audit.Error) || rows[0].Level != string(audit.Security) || rows[0].Detail != detail {
		t.Errorf("setup_sync audit entries %+v, want one %s/%s with detail %q", rows, audit.Error, audit.Security, detail)
	}
}

// The setup upload saves nothing when the app's repository settings can't be read (it can't tell whether the app
// auto-deploys, which an auto trigger is refused on) — 503 — or while the app is being deleted — 409 — and audits it.
func TestFix4SetupUploadFailsClosed(t *testing.T) {
	t.Run("the repository settings can't be read", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		fix4UnreadableApp(t, e)
		w := httptest.NewRecorder()
		e.srv.handleSetupSync(w, fix4SyncRequest(t, context.Background(), sandbox.TriggerOnFirstDeploy))
		if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != "the app's repository settings could not be read; try again" {
			t.Fatalf("status %d body %q, want 503", w.Code, w.Body.String())
		}
		fix4NoSetupSaved(t, e)
		fix4SyncAudit(t, e, "the app's repository settings could not be read")
	})
	t.Run("the app is being deleted", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		e.srv.markDelete("shop")
		t.Cleanup(func() { e.srv.endDeleteMark("shop") })
		w := httptest.NewRecorder()
		e.srv.handleSetupSync(w, fix4SyncRequest(t, context.Background(), sandbox.TriggerOnDemand))
		if w.Code != http.StatusConflict || strings.TrimSpace(w.Body.String()) != "the app is being deleted" {
			t.Fatalf("status %d body %q, want 409", w.Code, w.Body.String())
		}
		fix4NoSetupSaved(t, e)
		fix4SyncAudit(t, e, "the app is being deleted")
	})
	t.Run("the database stays busy", func(t *testing.T) {
		setLifecycleAfterWait(t, 300*time.Millisecond)
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		e.srv.gitStore = nil // the upload's first wait for the database is its check that the app exists
		// Busy past the check's bound (300ms), free again within the audit entry's (300ms more).
		time.AfterFunc(450*time.Millisecond, holdDB(t, e.srv.db.DB))
		w := httptest.NewRecorder()
		e.srv.handleSetupSync(w, fix4SyncRequest(t, context.Background(), sandbox.TriggerOnDemand))
		if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != "Mooring's database stayed busy, so the setup script was not saved; try again" {
			t.Fatalf("status %d body %q, want 503", w.Code, w.Body.String())
		}
		fix4NoSetupSaved(t, e)
		fix4SyncAudit(t, e, "the database stayed busy")
	})
}

// A delete that begins while an upload saves the app's setup script waits for the save to end before it removes
// anything, then removes the script with the app: a script saved after the delete removed the app's would outlive
// it.
func TestFix4AppDeleteWaitsForASetupUploadInProgress(t *testing.T) {
	calls := lcDocker(t, "")
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "shop", RepoURL: fix4Original, Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil { // an upload is saved for an app only
		t.Fatal(err)
	}
	// With its compose file, the delete reads no database before its down (run in the app's run dir).
	if err := e.srv.writeComposeFile("shop", []byte("services: {}\n")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.srv.appRunDir("shop"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The upload waits for the database inside its save.
	release := holdDB(t, e.srv.db.DB)
	upload := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		e.srv.handleSetupSync(w, fix4SyncRequest(t, context.Background(), sandbox.TriggerOnDemand))
		upload <- w
	}()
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
			return fmt.Sprintf("the delete ended (%v)", gateErr)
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
