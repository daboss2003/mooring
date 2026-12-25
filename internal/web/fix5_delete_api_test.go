package web

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/session"
	"github.com/daboss2003/mooring/internal/store"
)

// --- shared fixtures ---

// setAppTeardownTimeout sets appTeardownTimeout to d for the test.
func setAppTeardownTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := appTeardownTimeout
	appTeardownTimeout = d
	t.Cleanup(func() { appTeardownTimeout = old })
}

// fix5Peer is the client address the fix5 handlers see.
const fix5Peer = "203.0.113.9"

// fix5Serve serves h for project on a real server whose WriteTimeout is writeTimeout, with the signed-in operator
// and fix5Peer in each request's context, as the middleware hands them on (the middleware itself reads the database,
// which these tests keep busy). It returns the server's URL.
func fix5Serve(t *testing.T, writeTimeout time.Duration, project string, h http.HandlerFunc) string {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("project", project)
		ctx := withClientIP(withSession(r.Context(), &session.Session{Username: "operator"}), netip.MustParseAddr(fix5Peer))
		h(w, r.WithContext(ctx))
	}))
	ts.Config.WriteTimeout = writeTimeout
	ts.Start()
	t.Cleanup(ts.Close)
	return ts.URL
}

// fix5Answer is one answer of a fix5Serve server, or the error of a request that got none.
type fix5Answer struct {
	code int
	body string
	took time.Duration
	err  error
}

// fix5PostAsync posts form to base and returns the answer on the channel.
func fix5PostAsync(base string, form url.Values) <-chan fix5Answer {
	out := make(chan fix5Answer, 1)
	go func() {
		began := time.Now()
		client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.PostForm(base+"/", form)
		if err != nil {
			out <- fix5Answer{err: err, took: time.Since(began)}
			return
		}
		defer resp.Body.Close()
		b := new(strings.Builder)
		buf := make([]byte, 4096)
		for {
			n, rerr := resp.Body.Read(buf)
			b.Write(buf[:n])
			if rerr != nil {
				break
			}
		}
		out <- fix5Answer{code: resp.StatusCode, body: strings.TrimSpace(b.String()), took: time.Since(began)}
	}()
	return out
}

// fix5AnswerWithin waits at most d for an answer; past it, it releases the database and fails the test.
func fix5AnswerWithin(t *testing.T, d time.Duration, release func(), what string, answer <-chan fix5Answer) fix5Answer {
	t.Helper()
	select {
	case a := <-answer:
		release()
		return a
	case <-time.After(d):
		release()
		<-answer
		t.Fatalf("%s still waited for the database %s after its bound of %s", what, d, lifecycleAfterWait)
	}
	return fix5Answer{}
}

// fix5SeedProv registers a provisioned app slug with its compose file and run dir.
func fix5SeedProv(t *testing.T, e *testEnv, slug string) {
	t.Helper()
	if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: slug, Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"` + slug + `","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.writeComposeFile(slug, []byte("services: {}\n")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.srv.appRunDir(slug), 0o700); err != nil {
		t.Fatal(err)
	}
}

// fix5ProvIntact fails the test unless the provisioned app slug is still whole: run dir, compose directory and
// registry row.
func fix5ProvIntact(t *testing.T, e *testEnv, slug string) {
	t.Helper()
	if _, err := os.Stat(e.srv.appRunDir(slug)); err != nil {
		t.Errorf("the run dir was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.srv.cfg.DataDir, "compose", slug)); err != nil {
		t.Errorf("the compose directory was removed: %v", err)
	}
	if _, ok, err := e.srv.provStore.Get(slug); !ok || err != nil {
		t.Errorf("the registry row is gone (%v, %v)", ok, err)
	}
}

// fix5ProvDelete runs the provisioned delete of slug, with the operator's password, and returns its answer.
func fix5ProvDelete(e *testEnv, slug string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/apps/"+slug+"/provision-delete", strings.NewReader(url.Values{"password": {testPassword}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("project", slug)
	r = r.WithContext(withClientIP(withSession(r.Context(), &session.Session{Username: "operator"}), netip.MustParseAddr(fix5Peer)))
	w := httptest.NewRecorder()
	e.srv.handleProvisionDelete(w, r)
	return w
}

// fix5SecondProvStore gives the server a provisioned-app registry in a database of its own, so a test can keep that
// registry busy while the main database answers. It returns that database.
func fix5SecondProvStore(t *testing.T, e *testEnv) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "prov.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	e.srv.provStore = provstore.New(db)
	return db
}

// fix5CallsOf is the docker calls (lcDocker) made in slug's run dir of this test's server: a detached teardown left
// by an earlier test can call the stand-in too.
func fix5CallsOf(e *testEnv, slug string, calls func() []string) []string {
	var out []string
	for _, c := range calls() {
		if strings.Contains(c, " --project-directory "+e.srv.appRunDir(slug)+" ") {
			out = append(out, c)
		}
	}
	return out
}

// --- 1. the provisioned delete deletes nothing when its `down` fails ---

// A provisioned app's delete whose `down` waits for the docker slot past the delete's bound (another docker action
// holds it) deletes nothing: it answers 409 saying why, keeps the run dir, the compose directory and the registry
// row, runs no docker command, and writes one audit entry. The answer reaches the browser past the server's
// WriteTimeout.
func TestFix5ProvisionDeleteSlotWaitPastTheBoundDeletesNothing(t *testing.T) {
	calls := lcDocker(t, "")
	// lifecycleAfterWait bounds the delete's password check (reauth) too: room for argon2 under the race detector.
	setLifecycleAfterWait(t, 2*time.Second)
	setAppTeardownTimeout(t, 700*time.Millisecond)
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	sem := dockerexec.NewSemaphore()
	e.srv.runner = dockerexec.NewRunner(sem, true, "")
	e.srv.dockerSem = sem
	fix5SeedProv(t, e, "shop")
	if err := sem.Acquire(context.Background()); err != nil { // another docker action holds the slot
		t.Fatal(err)
	}
	defer sem.Release()
	sess, csrf := e.authed(t)
	base := fix4Serve(t, e, 150*time.Millisecond)
	resp, body, err := fix4Post(t, base, "/apps/shop/provision-delete", []*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}, "password": {testPassword}})
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	const want = `could not stop and remove "shop"'s containers — nothing was deleted: context deadline exceeded`
	if resp.StatusCode != http.StatusConflict || strings.TrimSpace(body) != want {
		t.Fatalf("answer %d %q, want 409 %q", resp.StatusCode, body, want)
	}
	fix5ProvIntact(t, e, "shop")
	if c := fix5CallsOf(e, "shop", calls); len(c) != 0 {
		t.Fatalf("docker calls %q, want none", c)
	}
	rows := secAuditRows(t, e, "provision_delete")
	if len(rows) != 1 || rows[0].Outcome != string(audit.Deny) || rows[0].Level != string(audit.Security) ||
		rows[0].Detail != "aborted before teardown: "+want || rows[0].Actor != "operator" || rows[0].Target != "shop" {
		t.Fatalf("audit rows %+v, want one deny/security %q", rows, "aborted before teardown: "+want)
	}
	if e.srv.deleteRunning("shop") {
		t.Fatal("the delete's mark outlived the delete")
	}
	gateFree(t, e)
}

// A provisioned app's delete whose `down` fails deletes nothing and says why; once the `down` works, the delete
// removes the app.
func TestFix5ProvisionDeleteFailedDownDeletesNothing(t *testing.T) {
	calls := lcDocker(t, lcFailOn(" down "))
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	fix5SeedProv(t, e, "shop")
	w := fix5ProvDelete(e, "shop")
	const want = `could not stop and remove "shop"'s containers — nothing was deleted: exit status 1`
	if w.Code != http.StatusConflict || strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("answer %d %q, want 409 %q", w.Code, w.Body.String(), want)
	}
	fix5ProvIntact(t, e, "shop")
	if c := fix5CallsOf(e, "shop", calls); len(c) != 1 || !strings.HasSuffix(c[0], " down --remove-orphans") {
		t.Fatalf("docker calls %q, want the one down", c)
	}
	rows := secAuditRows(t, e, "provision_delete")
	if len(rows) != 1 || rows[0].Outcome != string(audit.Deny) || rows[0].Detail != "aborted before teardown: "+want {
		t.Fatalf("audit rows %+v", rows)
	}
	if e.srv.deleteRunning("shop") {
		t.Fatal("the delete's mark outlived the delete")
	}

	lcDocker(t, "") // the down works from here
	if w := fix5ProvDelete(e, "shop"); w.Code != http.StatusSeeOther {
		t.Fatalf("the delete once the down works: %d %q", w.Code, w.Body.String())
	}
	if _, err := os.Stat(e.srv.appRunDir("shop")); !os.IsNotExist(err) {
		t.Fatalf("the run dir is still there: %v", err)
	}
	if _, ok, _ := e.srv.provStore.Get("shop"); ok {
		t.Fatal("the registry row is still there")
	}
	if rows := secAuditRows(t, e, "provision_delete"); len(rows) != 2 || rows[1].Outcome != string(audit.OK) {
		t.Fatalf("audit rows %+v, want the refusal then ok", rows)
	}
}

// While Mooring can't run Docker commands (the write plane is off), a provisioned app's delete is refused as an app
// delete is: 403 with the reason, no docker command, nothing deleted.
func TestFix5ProvisionDeleteRefusedWithTheWritePlaneOff(t *testing.T) {
	calls := lcDocker(t, "")
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	const reason = "write plane disabled: host below the RAM+swap resource gate"
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, reason)
	fix5SeedProv(t, e, "shop")
	w := fix5ProvDelete(e, "shop")
	if w.Code != http.StatusForbidden || strings.TrimSpace(w.Body.String()) != reason {
		t.Fatalf("answer %d %q, want 403 %q", w.Code, w.Body.String(), reason)
	}
	fix5ProvIntact(t, e, "shop")
	if c := fix5CallsOf(e, "shop", calls); len(c) != 0 {
		t.Fatalf("docker calls %q, want none", c)
	}
	if e.srv.deleteRunning("shop") {
		t.Fatal("a refused delete left a mark")
	}
}

// A provisioned app's delete refused for the deploy gate is audited like the other refusals before anything is
// removed.
func TestFix5ProvisionDeleteGateRefusalAudited(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix5SeedProv(t, e, "shop")
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("gate")
	}
	w := fix5ProvDelete(e, "shop")
	e.srv.gitDeploy.Release()
	const want = "a deploy is in progress; delete the app when it has finished"
	if w.Code != http.StatusConflict || strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("answer %d %q", w.Code, w.Body.String())
	}
	fix5ProvIntact(t, e, "shop")
	if rows := secAuditRows(t, e, "provision_delete"); len(rows) != 1 || rows[0].Outcome != string(audit.Deny) || rows[0].Detail != "aborted before teardown: "+want {
		t.Fatalf("audit rows %+v", rows)
	}
}

// A removal that fails after the `down` succeeded is in the audit entry: an error naming it, not ok.
func TestFix5ProvisionDeleteCleanupErrorAudited(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix5SeedProv(t, e, "shop")
	if _, err := e.srv.db.Exec(`CREATE TRIGGER fix5_keep_prov BEFORE DELETE ON app_provisioned BEGIN SELECT RAISE(ABORT, 'kept by the test'); END`); err != nil {
		t.Fatal(err)
	}
	if w := fix5ProvDelete(e, "shop"); w.Code != http.StatusSeeOther {
		t.Fatalf("answer %d %q", w.Code, w.Body.String())
	}
	rows := secAuditRows(t, e, "provision_delete")
	if len(rows) != 1 || rows[0].Outcome != string(audit.Error) ||
		!strings.HasPrefix(rows[0].Detail, "1 teardown error(s) after containers were removed; first: provision registry: ") ||
		!strings.Contains(rows[0].Detail, "kept by the test") {
		t.Fatalf("audit rows %+v, want one error naming the registry row", rows)
	}
}

// A delete of an app whose compose file is there but whose run dir is not stops the app by project name, as one
// with no compose file: docker can't run in a project directory that doesn't exist, and the delete would be refused
// every time. (The app has no container that mounts anything from the missing folder: TestFix6DeleteWithAMissingRunDir.)
func TestFix5DeleteWithoutARunDirStopsTheAppByName(t *testing.T) {
	t.Run("provisioned delete", func(t *testing.T) {
		calls := lcDocker(t, "")
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
		e.srv.docker = newFakeEngine(t).client()
		if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "legacy", Source: "generated", ComposePath: "docker-compose.yml",
			SpecJSON: `{"slug":"legacy","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
			t.Fatal(err)
		}
		if err := e.srv.writeComposeFile("legacy", []byte("services: {}\n")); err != nil {
			t.Fatal(err)
		}
		if w := fix5ProvDelete(e, "legacy"); w.Code != http.StatusSeeOther {
			t.Fatalf("answer %d %q", w.Code, w.Body.String())
		}
		var downs []string
		for _, c := range calls() {
			if strings.HasPrefix(c, "compose -p legacy ") {
				downs = append(downs, c)
			}
		}
		if len(downs) != 1 || downs[0] != "compose -p legacy down --remove-orphans" {
			t.Fatalf("docker calls %q, want the down by project name", downs)
		}
		if _, ok, _ := e.srv.provStore.Get("legacy"); ok {
			t.Fatal("the registry row is still there")
		}
		if _, err := os.Lstat(filepath.Join(e.srv.cfg.DataDir, "compose", "legacy")); !os.IsNotExist(err) {
			t.Fatalf("the compose directory is still there: %v", err)
		}
	})
	t.Run("app delete", func(t *testing.T) {
		calls := lcDocker(t, "")
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
		e.srv.docker = newFakeEngine(t).client()
		if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "legacy", RepoURL: "https://example.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
			t.Fatal(err)
		}
		if err := e.srv.writeComposeFile("legacy", []byte("services: {}\n")); err != nil {
			t.Fatal(err)
		}
		if gateErr, errs := e.srv.teardownApp(context.Background(), "legacy"); gateErr != nil || len(errs) != 0 {
			t.Fatalf("teardown: %v %v", gateErr, errs)
		}
		var downs []string
		for _, c := range calls() {
			if strings.HasPrefix(c, "compose -p legacy ") {
				downs = append(downs, c)
			}
		}
		if len(downs) != 1 || downs[0] != "compose -p legacy down --volumes --remove-orphans" {
			t.Fatalf("docker calls %q, want the down by project name", downs)
		}
		if _, ok, _ := e.srv.gitStore.Get(context.Background(), "legacy"); ok {
			t.Fatal("the app's repository settings are still there")
		}
	})
}

// --- 2. the API deploy's early answers arrive ---

// The answers an API deploy gives before it has the gate arrive past the server's WriteTimeout (here the bound, as
// in production): the 500 after the repository lookup and the refusal's audit entry both waited for a busy database,
// and the 429 and 403 after their audit entry waited.
func TestFix5APIDeployEarlyAnswersArrivePastTheWriteTimeout(t *testing.T) {
	const bound = 400 * time.Millisecond
	for _, c := range []struct {
		name    string
		project string
		prep    func(t *testing.T, a *apiDeployEnv, tok string)
		code    int
		took    time.Duration // at least
	}{
		{"lookup and audit wait", "shop", func(*testing.T, *apiDeployEnv, string) {}, http.StatusInternalServerError, 2 * bound},
		{"rate limited", "shop", func(_ *testing.T, _ *apiDeployEnv, tok string) {
			for range apiDeployPerMinute {
				apiDeployLimiter.allow(tok)
			}
		}, http.StatusTooManyRequests, bound},
		{"protected project", "shop", func(_ *testing.T, a *apiDeployEnv, _ string) {
			a.e.srv.cfg.ProtectedProjects = []string{"shop"}
		}, http.StatusForbidden, bound},
	} {
		t.Run(c.name, func(t *testing.T) {
			setLifecycleAfterWait(t, bound)
			a := newAPIDeployEnv(t)
			configureRepo(t, a.e, "shop", "0123456789abcdef0123456789abcdef01234567")
			tok := "t-" + strings.ReplaceAll(c.name, " ", "-")
			c.prep(t, a, tok)
			ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.SetPathValue("project", c.project)
				a.e.srv.handleAPIDeploy(w, r.WithContext(withClientIP(withTokenID(r.Context(), tok), netip.MustParseAddr("198.51.100.5"))))
			}))
			ts.Config.WriteTimeout = bound
			ts.Start()
			defer ts.Close()
			release := holdDB(t, a.e.srv.db.DB)
			began := time.Now()
			resp, err := http.Post(ts.URL+"/api/v1/apps/"+c.project+"/deploy", "application/json", nil)
			took := time.Since(began)
			release()
			if err != nil {
				t.Fatalf("no answer after %s: %v", took.Round(time.Millisecond), err)
			}
			resp.Body.Close()
			if resp.StatusCode != c.code {
				t.Fatalf("status %d, want %d", resp.StatusCode, c.code)
			}
			if took < c.took {
				t.Fatalf("premise: answered after %s, before the waits (%s)", took, c.took)
			}
		})
	}
}

// fix5DeadlineWriter records each write deadline set on it (http.ResponseController), as its distance from when it
// was set.
type fix5DeadlineWriter struct {
	*httptest.ResponseRecorder
	mu  sync.Mutex
	set []time.Duration
}

func (w *fix5DeadlineWriter) SetWriteDeadline(d time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.set = append(w.set, time.Until(d))
	return nil
}

// The API deploy's write deadline covers every bounded wait: first, before anything waits, the lookups and the
// refusal's audit entry; then, once it has the gate, the fetch's settings, credentials and record writes, the read
// after the fetch, the fetch itself (its plan's bound) and the audit entry. It stays bounded.
func TestFix5APIDeployDeadlineCoversTheWorstPath(t *testing.T) {
	a := newAPIDeployEnv(t)
	configureRepo(t, a.e, "shop", "0123456789abcdef0123456789abcdef01234567")
	apiFetch = func(_ *Server, _ context.Context, project string) (gitstore.Config, string, error) {
		return gitstore.Config{Project: project, UpdateState: "up_to_date"}, "0123456789abcdef0123456789abcdef01234567", nil
	}
	w := &fix5DeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	a.e.srv.handleAPIDeploy(w, apiDeployRequest(context.Background(), "shop", "t1"))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d %q", w.Code, w.Body.String())
	}
	L := lifecycleAfterWait
	before, after := 2*L, 5*L+gitFetchTimeout+30*time.Second
	if len(w.set) != 2 || w.set[0] < before || w.set[1] < after || w.set[1] > 15*time.Minute {
		t.Fatalf("deadlines set %v: want two, the first at least %s, the second at least %s and bounded", w.set, before, after)
	}
}

// --- 3. the delete pages extend their deadline before their first wait ---

// The refusals of the delete pages reach the browser past the server's WriteTimeout when the database is slow to
// answer their first checks (the app's existence, the protected project's audit entry, the re-authentication).
func TestFix5DeletePagesRefusalsArriveOnASlowDatabase(t *testing.T) {
	seedRepo := func(t *testing.T, e *testEnv) {
		if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "shop", RepoURL: "https://example.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
			t.Fatal(err)
		}
	}
	appDelete := func(e *testEnv) http.HandlerFunc { return e.srv.handleAppDelete }
	provDelete := func(e *testEnv) http.HandlerFunc { return e.srv.handleProvisionDelete }
	for _, c := range []struct {
		name     string
		project  string
		handler  func(*testEnv) http.HandlerFunc
		seed     func(*testing.T, *testEnv)
		password string
		code     int
		body     string
	}{
		{"app delete: wrong password", "shop", appDelete, seedRepo, "wrong", http.StatusForbidden, "password or 2FA code incorrect — app not deleted"},
		{"app delete: unknown app", "nope", appDelete, seedRepo, testPassword, http.StatusNotFound, "app not found"},
		{"app delete: locked out", "shop", appDelete, func(t *testing.T, e *testEnv) {
			seedRepo(t, e)
			for range peerMaxFailures {
				e.srv.recordFailure(context.Background(), fix5Peer, "operator")
			}
		}, testPassword, http.StatusTooManyRequests, "too many attempts — try again later"},
		{"app delete: protected project", "shop", appDelete, func(t *testing.T, e *testEnv) {
			seedRepo(t, e)
			e.srv.cfg.ProtectedProjects = []string{"shop"}
		}, testPassword, http.StatusForbidden, "protected project"},
		{"provisioned delete: wrong password", "shop", provDelete, func(t *testing.T, e *testEnv) { fix5SeedProv(t, e, "shop") }, "wrong", http.StatusForbidden, "password or 2FA code incorrect — app not deleted"},
		{"provisioned delete: locked out", "shop", provDelete, func(t *testing.T, e *testEnv) {
			fix5SeedProv(t, e, "shop")
			for range peerMaxFailures {
				e.srv.recordFailure(context.Background(), fix5Peer, "operator")
			}
		}, testPassword, http.StatusTooManyRequests, "too many attempts — try again later"},
		{"provisioned delete: unknown app", "nope", provDelete, func(t *testing.T, e *testEnv) { fix5SeedProv(t, e, "shop") }, "", http.StatusNotFound, "app not found"},
		{"provisioned delete: write plane off", "shop", provDelete, func(t *testing.T, e *testEnv) {
			fix5SeedProv(t, e, "shop")
			e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "write plane disabled")
		}, "", http.StatusForbidden, "write plane disabled"},
	} {
		t.Run(c.name, func(t *testing.T) {
			setLifecycleAfterWait(t, 5*time.Second) // the checks wait for the slow database, they don't give up
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			c.seed(t, e)
			base := fix5Serve(t, 150*time.Millisecond, c.project, c.handler(e))
			release := holdDB(t, e.srv.db.DB)
			time.AfterFunc(400*time.Millisecond, release)
			a := <-fix5PostAsync(base, url.Values{"password": {c.password}})
			if a.err != nil {
				t.Fatalf("no answer after %s: %v", a.took.Round(time.Millisecond), a.err)
			}
			if a.took < 300*time.Millisecond {
				t.Fatalf("premise: answered after %s, before the database did", a.took)
			}
			if a.code != c.code || a.body != c.body {
				t.Fatalf("answer %d %q, want %d %q", a.code, a.body, c.code, c.body)
			}
		})
	}
}

const (
	fix5LookupRefused = `could not check whether "shop" is an app (Mooring's database could not be read) — nothing was deleted; try again`
	fix5ReauthLate    = "Mooring's database did not answer in time — app not deleted; try again"
)

// With the database busy past the checks' bound, the delete pages answer 503 at the bound, past the server's
// WriteTimeout, and delete nothing: the app's existence could not be read, or the re-authentication did not finish.
func TestFix5DeletePagesStuckDatabaseAnswer503(t *testing.T) {
	t.Run("app delete: the app's existence", func(t *testing.T) {
		setLifecycleAfterWait(t, 300*time.Millisecond)
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "shop", RepoURL: "https://example.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
			t.Fatal(err)
		}
		base := fix5Serve(t, 150*time.Millisecond, "shop", e.srv.handleAppDelete)
		release := holdDB(t, e.srv.db.DB)
		a := fix5AnswerWithin(t, 3*time.Second, release, "the app delete's existence check", fix5PostAsync(base, url.Values{"password": {testPassword}}))
		if a.err != nil || a.code != http.StatusServiceUnavailable || a.body != fix5LookupRefused {
			t.Fatalf("answer %d %q (%v), want 503 %q", a.code, a.body, a.err, fix5LookupRefused)
		}
		if _, ok, err := e.srv.gitStore.Get(context.Background(), "shop"); !ok || err != nil {
			t.Fatalf("the app's repository settings are gone (%v, %v)", ok, err)
		}
	})
	t.Run("app delete: the provisioned registry", func(t *testing.T) {
		setLifecycleAfterWait(t, 300*time.Millisecond)
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		provDB := fix5SecondProvStore(t, e)
		base := fix5Serve(t, 150*time.Millisecond, "shop", e.srv.handleAppDelete)
		release := holdDB(t, provDB.DB)
		a := fix5AnswerWithin(t, 3*time.Second, release, "the app delete's provisioned-app lookup", fix5PostAsync(base, url.Values{"password": {testPassword}}))
		if a.err != nil || a.code != http.StatusServiceUnavailable || a.body != fix5LookupRefused {
			t.Fatalf("answer %d %q (%v), want 503 %q", a.code, a.body, a.err, fix5LookupRefused)
		}
	})
	t.Run("app delete: the re-authentication", func(t *testing.T) {
		setLifecycleAfterWait(t, 300*time.Millisecond)
		setAppTeardownTimeout(t, 500*time.Millisecond)
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		// The app is known from the containers alone, so the re-authentication is the first wait for the database.
		e.srv.gitStore, e.srv.provStore = nil, nil
		e.srv.snapFn = func() *monitor.Snapshot {
			return &monitor.Snapshot{Apps: []monitor.App{{Project: "shop", Services: []monitor.ServiceStatus{{Service: "web", Image: "nginx:1.27"}}}}}
		}
		if err := os.MkdirAll(e.srv.appRunDir("shop"), 0o700); err != nil {
			t.Fatal(err)
		}
		base := fix5Serve(t, 150*time.Millisecond, "shop", e.srv.handleAppDelete)
		release := holdDB(t, e.srv.db.DB)
		a := fix5AnswerWithin(t, 3*time.Second, release, "the app delete's re-authentication", fix5PostAsync(base, url.Values{"password": {testPassword}}))
		if a.err != nil || a.code != http.StatusServiceUnavailable || a.body != fix5ReauthLate {
			t.Fatalf("answer %d %q (%v), want 503 %q", a.code, a.body, a.err, fix5ReauthLate)
		}
		if _, err := os.Stat(e.srv.appRunDir("shop")); err != nil {
			t.Fatalf("the run dir was removed: %v", err)
		}
		gateFree(t, e)
	})
	t.Run("app delete: the protected project's audit entry", func(t *testing.T) {
		setLifecycleAfterWait(t, 300*time.Millisecond)
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		e.srv.cfg.ProtectedProjects = []string{"shop"}
		base := fix5Serve(t, 150*time.Millisecond, "shop", e.srv.handleAppDelete)
		release := holdDB(t, e.srv.db.DB)
		a := fix5AnswerWithin(t, 3*time.Second, release, "the protected project's audit entry", fix5PostAsync(base, nil))
		if a.err != nil || a.code != http.StatusForbidden || a.body != "protected project" {
			t.Fatalf("answer %d %q (%v), want 403", a.code, a.body, a.err)
		}
	})
	t.Run("provisioned delete: the registry", func(t *testing.T) {
		setLifecycleAfterWait(t, 300*time.Millisecond)
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		fix5SeedProv(t, e, "shop")
		base := fix5Serve(t, 150*time.Millisecond, "shop", e.srv.handleProvisionDelete)
		release := holdDB(t, e.srv.db.DB)
		a := fix5AnswerWithin(t, 3*time.Second, release, "the provisioned delete's lookup", fix5PostAsync(base, nil))
		if a.err != nil || a.code != http.StatusServiceUnavailable || a.body != fix5LookupRefused {
			t.Fatalf("answer %d %q (%v), want 503 %q", a.code, a.body, a.err, fix5LookupRefused)
		}
		fix5ProvIntact(t, e, "shop")
	})
	t.Run("provisioned delete: the re-authentication", func(t *testing.T) {
		setLifecycleAfterWait(t, 300*time.Millisecond)
		setAppTeardownTimeout(t, 500*time.Millisecond)
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		// The registry is in a database of its own, so the re-authentication is the first wait for the main one.
		fix5SecondProvStore(t, e)
		fix5SeedProv(t, e, "shop")
		// The audit log is in a database of its own too, so the refusal's entry can be written while the main one
		// is busy.
		auditDB, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { auditDB.Close() })
		e.srv.audit = audit.New(auditDB, e.srv.log)
		base := fix5Serve(t, 150*time.Millisecond, "shop", e.srv.handleProvisionDelete)
		release := holdDB(t, e.srv.db.DB)
		a := fix5AnswerWithin(t, 3*time.Second, release, "the provisioned delete's re-authentication", fix5PostAsync(base, url.Values{"password": {testPassword}}))
		if a.err != nil || a.code != http.StatusServiceUnavailable || a.body != fix5ReauthLate {
			t.Fatalf("answer %d %q (%v), want 503 %q", a.code, a.body, a.err, fix5ReauthLate)
		}
		fix5ProvIntact(t, e, "shop")
		gateFree(t, e)
		var n int
		if err := auditDB.QueryRow(`SELECT COUNT(*) FROM events WHERE action = 'provision_delete' AND outcome = 'deny' AND detail = ?`,
			"re-auth not completed: "+recordLate).Scan(&n); err != nil || n != 1 {
			t.Errorf("provision_delete deny entries for the late re-auth: %d (%v), want 1", n, err)
		}
	})
}

// The API deploy's provisioned-app lookup (after the repository lookup found no git app) waits for the database at
// most its bound: with the provisioned registry busy, the request answers 500 and the gate is free.
func TestFix5APIDeployProvisionedLookupWaitsAtMostItsBound(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	a := newAPIDeployEnv(t)
	provDB := fix5SecondProvStore(t, a.e)
	w := httptest.NewRecorder()
	endsWithin(t, 3*time.Second, holdDB(t, provDB.DB), "the API deploy's provisioned-app lookup", func() {
		a.e.srv.handleAPIDeploy(w, apiDeployRequest(context.Background(), "legacy", "t1"))
	})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status %d %q, want 500", w.Code, w.Body.String())
	}
	gateFree(t, a.e)
}

// --- 4. a fetch stopped by a database read says why in the log ---

const fix5LateRead = `err="could not read the repository settings: Mooring's database did not answer in time (context deadline exceeded)"`

// fix5LastFetchError is the app's recorded fetch error.
func fix5LastFetchError(t *testing.T, e *testEnv) string {
	t.Helper()
	cfg, ok, err := e.srv.gitStore.Get(context.Background(), "shop")
	if err != nil || !ok {
		t.Fatalf("read the app: %v %v", ok, err)
	}
	return cfg.LastFetchError
}

// Fetch now, stopped because the database did not answer the settings read: Last fetch error is unchanged and the
// log has the reason.
func TestFix5FetchNowLogsWhyItStopped(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	e := savedRepo(t)
	logs := fix4Logs(e, slog.LevelWarn)
	before := fix5LastFetchError(t, e)
	r := httptest.NewRequest(http.MethodPost, "/apps/shop/git/fetch", nil)
	r.SetPathValue("project", "shop")
	w := httptest.NewRecorder()
	endsWithin(t, 3*time.Second, holdDB(t, e.srv.db.DB), "Fetch now", func() { e.srv.handleGitFetch(w, r) })
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status %d", w.Code)
	}
	got := logs.String()
	if !strings.Contains(got, `level=WARN msg="git fetch failed" project=shop via=dashboard `+fix5LateRead) {
		t.Fatalf("log %q, want the fetch failure with its reason", got)
	}
	if after := fix5LastFetchError(t, e); after != before {
		t.Fatalf("Last fetch error %q, want it unchanged (%q)", after, before)
	}
}

// A webhook or queued fetch stopped the same way logs the reason too.
func TestFix5WebhookFetchLogsWhyItStopped(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	e := savedRepo(t)
	logs := fix4Logs(e, slog.LevelWarn)
	endsWithin(t, 3*time.Second, holdDB(t, e.srv.db.DB), "the webhook fetch", func() {
		e.srv.fetchAndMaybeDeploy(context.Background(), "shop", "webhook")
	})
	got := logs.String()
	if !strings.Contains(got, `level=WARN msg="git fetch failed" project=shop via=webhook `+fix5LateRead) {
		t.Fatalf("log %q, want the fetch failure with its reason", got)
	}
}
