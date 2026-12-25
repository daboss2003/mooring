package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/deploylog"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/gitstore"
)

// --- shared fixtures ---

// failRepoReads makes every read of the app_git table fail at once with a database error (not a timeout): the
// column every read selects is renamed. The webhook token lookup and the other tables still work.
func failRepoReads(t *testing.T, e *testEnv) {
	t.Helper()
	if _, err := e.srv.db.Exec(`ALTER TABLE app_git RENAME COLUMN preview_of TO preview_of_gone`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.srv.gitStore.Get(context.Background(), "shop"); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("premise: the repository read must fail at once, got %v", err)
	}
}

// fix4Logs captures the server's log at level and above.
func fix4Logs(e *testEnv, level slog.Level) *syncBuf {
	var logs syncBuf
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: level}))
	return &logs
}

// apiDeployRequest is the API deploy request for project as requireToken hands it on: token id and client address
// in its context.
func apiDeployRequest(ctx context.Context, project, tokenID string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/apps/"+project+"/deploy", nil)
	r.SetPathValue("project", project)
	return r.WithContext(withClientIP(withTokenID(ctx, tokenID), netip.MustParseAddr("198.51.100.5")))
}

// stagedAfterHold is an API fetch that finds a new commit and leaves the database busy from its end (hold).
func stagedAfterHold(t *testing.T, hold *dbHold, sha string) func(*Server, context.Context, string) (gitstore.Config, string, error) {
	return func(s *Server, _ context.Context, project string) (gitstore.Config, string, error) {
		hold.take(t, s.db.DB)
		return gitstore.Config{Project: project, UpdateState: "update_available", StagedCommit: sha}, sha, nil
	}
}

// apiBusyMsg is the answer to an API deploy whose fetch stopped because Mooring's database did not answer in time.
const apiBusyMsg = "Mooring's database did not answer in time; try again"

// --- 1. the API deploy's audit entries wait at most their bound ---

// Every audit entry of an API deploy waits for the database at most lifecycleAfterWait, whatever its caller's
// context: the queued-request entry, the refusals, the up-to-date and the deploy-started entries all go through it.
func TestFix4APIDeployAuditEntryWaitsAtMostItsBound(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	e := savedRepo(t)
	endsWithin(t, 3*time.Second, holdDB(t, e.srv.db.DB), "the api_deploy audit entry", func() {
		e.srv.auditAPIDeploy(context.Background(), "api:t1", "198.51.100.5", "shop", audit.OK, "queued; another git operation in progress")
	})
}

// With the database busy from the end of the fetch, an API deploy answers once the re-read and the refusal's audit
// entry gave up at their bounds, and the gate is free while the database is still busy.
func TestFix4APIDeployRefusalAuditDoesNotKeepTheGate(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	a := newAPIDeployEnv(t)
	configureRepo(t, a.e, "shop", "0123456789abcdef0123456789abcdef01234567")
	tok, _ := a.mint(t, "deploy:write:shop")
	var hold dbHold
	apiFetch = stagedAfterHold(t, &hold, "b123456789abcdef0123456789abcdef01234567")
	code, free := 0, false
	endsWithin(t, 3*time.Second, hold.end, "the API deploy request", func() {
		code = a.e.req(t, "POST", "/api/v1/apps/shop/deploy", apiPeer, bearer(tok), nil, nil).StatusCode
		if free = a.e.srv.gitDeploy.TryAcquire(); free {
			a.e.srv.gitDeploy.Release()
		}
	})
	if code != http.StatusInternalServerError || !free {
		t.Fatalf("status %d, gate free %v: want 500 and the gate free while the database is busy", code, free)
	}
}

// A queued API request's audit entry waits for the database at most its bound too: with the database busy from the
// end of its fetch, the request ends and the gate's holder can go on.
func TestFix4APIQueuedAPIDeployAuditWaitsAtMostItsBound(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	a := newAPIDeployEnv(t)
	configureRepo(t, a.e, "shop", "0123456789abcdef0123456789abcdef01234567")
	_, id := a.mint(t, "deploy:write:shop")
	var hold dbHold
	apiFetch = stagedAfterHold(t, &hold, "b123456789abcdef0123456789abcdef01234567")
	queued := pendingDeploy{key: apiQueueKey("shop"), project: "shop", source: queuedFromAPI, tokenID: id, ip: "198.51.100.5"}
	endsWithin(t, 3*time.Second, hold.end, "the queued API deploy", func() { a.e.srv.runQueuedAPIDeploy(context.Background(), queued) })
}

// The API deploy's first read of the app's settings (before it takes the gate) waits for the database at most its
// bound: with the database busy, the request answers 500 and the gate is free.
func TestFix4APIDeployRepoLookupWaitsAtMostItsBound(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	a := newAPIDeployEnv(t)
	configureRepo(t, a.e, "shop", "0123456789abcdef0123456789abcdef01234567")
	w := httptest.NewRecorder()
	endsWithin(t, 3*time.Second, holdDB(t, a.e.srv.db.DB), "the API deploy's repository lookup", func() {
		a.e.srv.handleAPIDeploy(w, apiDeployRequest(context.Background(), "shop", "t1"))
	})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", w.Code)
	}
	gateFree(t, a.e)
}

// --- 3. an API deploy on a busy database says so ---

// An API deploy whose fetch stopped because the database did not answer the settings read answers 503 saying so,
// and reads nothing more: one read waited for the database, not two.
func TestFix4APIDeployBusyDatabaseAnswers503(t *testing.T) {
	setLifecycleAfterWait(t, 300*time.Millisecond)
	e := savedRepo(t) // apiFetch is doFetch
	db := e.srv.db.DB
	release := holdDB(t, db)
	waits := db.Stats().WaitCount
	var plan apiDeployPlan
	endsWithin(t, 5*time.Second, release, "the API deploy's plan", func() { plan = e.srv.planAPIDeploy(context.Background(), "shop", "api:t1") })
	reads := db.Stats().WaitCount - waits
	status, msg, outcome, detail := plan.refusal()
	if status != http.StatusServiceUnavailable || msg != apiBusyMsg || outcome != audit.Error || detail != "fetch not run: "+recordLate {
		t.Fatalf("answer %d %q, audit %s %q: want 503 %q", status, msg, outcome, detail, apiBusyMsg)
	}
	if reads != 1 {
		t.Fatalf("%d reads waited for the busy database, want 1 (the fetch's settings read)", reads)
	}
}

// The same through the whole request: the database is busy from the start of the fetch.
func TestFix4APIDeployBusyDatabaseRequest(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	a := newAPIDeployEnv(t)
	configureRepo(t, a.e, "shop", "0123456789abcdef0123456789abcdef01234567")
	tok, _ := a.mint(t, "deploy:write:shop")
	var hold dbHold
	apiFetch = func(s *Server, ctx context.Context, project string) (gitstore.Config, string, error) {
		hold.take(t, s.db.DB)
		return s.doFetch(ctx, project)
	}
	var resp *http.Response
	endsWithin(t, 3*time.Second, hold.end, "the API deploy request", func() {
		resp = a.e.req(t, "POST", "/api/v1/apps/shop/deploy", apiPeer, bearer(tok), nil, nil)
	})
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable || body["error"] != apiBusyMsg {
		t.Fatalf("answer %d %v, want 503 %q", resp.StatusCode, body, apiBusyMsg)
	}
	gateFree(t, a.e)
}

// slowRepoReads makes each read of app_git hold the database for a moment (its rows are behind a view that first
// counts to 20000: some milliseconds, under the race detector some tenths of a second); writes to app_git fail from
// then on.
func slowRepoReads(t *testing.T, e *testEnv) {
	t.Helper()
	for _, q := range []string{
		`ALTER TABLE app_git RENAME TO app_git_slow`,
		`CREATE VIEW app_git AS SELECT * FROM app_git_slow WHERE
			(WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 20000) SELECT count(*) FROM c) > 0`,
	} {
		if _, err := e.srv.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

// fix4WaitUntil polls cond for at most 5 seconds.
func fix4WaitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: never happened", what)
		}
		time.Sleep(50 * time.Microsecond)
	}
}

// A fetch whose credentials read gives up at its bound (the settings read was answered) says that the database did
// not answer, not "could not load credentials", and the API deploy answers 503.
func TestFix4APIFetchCredentialsReadLateSaysTheDatabaseDidNotAnswer(t *testing.T) {
	setLifecycleAfterWait(t, 3*time.Second) // far longer than a slowed read takes
	e := savedRepo(t)
	slowRepoReads(t, e)
	db := e.srv.db.DB
	var plan apiDeployPlan
	var fetchErr error
	old := apiFetch
	apiFetch = func(s *Server, ctx context.Context, project string) (gitstore.Config, string, error) {
		cfg, sha, err := s.doFetch(ctx, project)
		fetchErr = err
		return cfg, sha, err
	}
	t.Cleanup(func() { apiFetch = old })
	done := runAsync(func() { plan = e.srv.planAPIDeploy(context.Background(), "shop", "api:t1") })
	// The settings read holds the only connection while its view counts; a hold queued now gets the connection
	// when that read returns it, before the credentials read asks for it.
	fix4WaitUntil(t, "the settings read", func() bool { return db.Stats().InUse == 1 })
	before := db.Stats().WaitCount
	var hold dbHold
	taken := make(chan struct{})
	go func() { hold.take(t, db); close(taken) }()
	fix4WaitUntil(t, "the hold queued behind the settings read", func() bool { return db.Stats().WaitCount > before })
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		hold.end()
		<-done
		t.Fatal("the plan did not end")
	}
	select {
	case <-taken:
	case <-time.After(10 * time.Second):
		t.Fatal("premise: the hold never got the connection")
	}
	hold.end()
	if fetchErr == nil || !strings.HasPrefix(fetchErr.Error(), "could not read the credentials: ") {
		t.Fatalf("fetch error %v: want the credentials read's (the settings read was answered)", fetchErr)
	}
	if !errors.Is(fetchErr, errRecordLate) || !strings.Contains(fetchErr.Error(), recordLate) || strings.Contains(fetchErr.Error(), "could not load credentials") {
		t.Fatalf("fetch error %v: want one that says %q", fetchErr, recordLate)
	}
	if status, msg, _, _ := plan.refusal(); status != http.StatusServiceUnavailable || msg != apiBusyMsg {
		t.Fatalf("answer %d %q, want 503 %q", status, msg, apiBusyMsg)
	}
}

// A credentials read that fails for another reason (a value that doesn't decrypt) keeps today's text and record, and
// the API deploy answers the fetch-failed 502 with it.
func TestFix4APIFetchCredentialsReadErrorKeepsItsText(t *testing.T) {
	e := savedRepo(t)
	if _, err := e.srv.db.Exec(`UPDATE app_git SET cred_enc = x'00' WHERE project = 'shop'`); err != nil {
		t.Fatal(err)
	}
	plan := e.srv.planAPIDeploy(context.Background(), "shop", "api:t1")
	if status, msg, _, _ := plan.refusal(); status != http.StatusBadGateway || msg != "git fetch failed: could not load credentials" {
		t.Fatalf("answer %d %q, want the fetch-failed 502", status, msg)
	}
	if cfg, _, err := e.srv.gitStore.Get(context.Background(), "shop"); err != nil || cfg.LastFetchError != "could not load credentials" {
		t.Fatalf("last fetch error %q (%v)", cfg.LastFetchError, err)
	}
}

// --- 2 and 5. the webhook's read error ---

// A signed webhook call whose repository read fails answers 500 "internal error", logs why and queues nothing,
// whether the gate is free or busy.
func TestFix4APIWebhookRepoReadErrorAnswers500(t *testing.T) {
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
		failRepoReads(t, e)
		if _, _, ok := e.srv.gitStore.WebhookLookup(token); !ok {
			t.Fatal("premise: the token lookup must still work")
		}
		if busy && !e.srv.gitDeploy.TryAcquire() {
			t.Fatal("gate")
		}
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		nonce := "n-" + strconv.Itoa(i)
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(ts + "." + nonce))
		hdr := map[string]string{"X-Mooring-Timestamp": ts, "X-Mooring-Nonce": nonce, "X-Mooring-Signature": hex.EncodeToString(mac.Sum(nil))}
		resp := e.req(t, "POST", "/webhook/"+token, "203.0.113.5:5000", hdr, nil, nil)
		var body bytes.Buffer
		_, _ = body.ReadFrom(resp.Body)
		if busy {
			e.srv.gitDeploy.Release()
		}
		if resp.StatusCode != http.StatusInternalServerError || body.String() != "internal error\n" {
			t.Errorf("gate busy %v: answer %d %q, want 500 internal error", busy, resp.StatusCode, body.String())
		}
		if keys := e.srv.deployQueue.keys(); len(keys) != 0 {
			t.Errorf("gate busy %v: queued %v", busy, keys)
		}
		if !strings.Contains(logs.String(), "webhook: the repository settings could not be read") {
			t.Errorf("gate busy %v: log:\n%s", busy, logs.String())
		}
		gateFree(t, e)
	}
}

// --- 5. the other fail-closed branches ---

// A due scheduled task of an app with no compose file whose repository settings can't be read stays due (it may be
// deployed), and Mooring's log says why.
func TestFix4APIScheduledTaskStaysDueOnARepoReadError(t *testing.T) {
	e := savedRepo(t)
	e.srv.dockerSem = dockerexec.NewSemaphore()
	logs := fix4Logs(e, slog.LevelWarn)
	failRepoReads(t, e)
	task := definition.ScheduledTask{Name: "nightly", Service: "web", Every: "1h"}
	if ran := e.srv.runScheduledTask(context.Background(), "shop", task, time.Now().Unix()); ran {
		t.Fatal("the task counted as run: it must stay due")
	}
	if !strings.Contains(logs.String(), "scheduled task not started: the app's repository settings can't be read") {
		t.Fatalf("log:\n%s", logs.String())
	}
}

// checkEnvSecrets fails the deploy when it can't read the app's repository settings (it can't tell a preview), also
// when every secret has a value.
func TestFix4APICheckEnvSecretsFailsOnARepoReadError(t *testing.T) {
	e := savedRepo(t)
	saveShopSecret(t, e, "DB_PASSWORD", "example-value")
	d, err := definition.Parse([]byte(envRefDef("")))
	if err != nil {
		t.Fatal(err)
	}
	failRepoReads(t, e)
	err = e.srv.checkEnvSecrets(context.Background(), "shop", d, func(string) {})
	if err == nil || !strings.HasPrefix(err.Error(), "could not read the repository settings: ") {
		t.Fatalf("checkEnvSecrets = %v, want the read's error", err)
	}
}

// fix4PreviewBase is the base app shop with previews on, a runner that may write, and no preview registered.
func fix4PreviewBase(t *testing.T) *testEnv {
	t.Helper()
	e := savedRepo(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	if err := e.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
		t.Fatal(err)
	}
	return e
}

// A preview whose repository settings can't be read stops there, before its count of live previews and before
// anything is registered.
func TestFix4APIPreviewStopsOnARepoReadError(t *testing.T) {
	e := fix4PreviewBase(t)
	failRepoReads(t, e)
	err := e.srv.createOrUpdatePreview(context.Background(), "shop", 7, func(string) {})
	if err == nil || !strings.HasPrefix(err.Error(), `preview: can't read "shop-pr7"'s repository settings: `) {
		t.Fatalf("err = %v, want the read's error", err)
	}
}

// A preview whose count of the base app's live previews can't be read stops there, before anything is registered.
func TestFix4APIPreviewStopsOnACountError(t *testing.T) {
	e := fix4PreviewBase(t)
	// The preview's own row (none) still reads; a count evaluates preview_of on every row and fails.
	for _, q := range []string{
		`ALTER TABLE app_git RENAME COLUMN preview_of TO preview_of_raw`,
		`ALTER TABLE app_git RENAME TO app_git_raw`,
		`CREATE VIEW app_git AS SELECT *, json_extract(preview_of_raw, '$') AS preview_of FROM app_git_raw`,
	} {
		if _, err := e.srv.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, err := e.srv.gitStore.Get(context.Background(), "shop-pr7"); err != nil || ok {
		t.Fatalf("premise: the preview's own read must work: %v %v", ok, err)
	}
	err := e.srv.createOrUpdatePreview(context.Background(), "shop", 7, func(string) {})
	if err == nil || !strings.HasPrefix(err.Error(), `preview: can't count "shop"'s live previews: `) {
		t.Fatalf("err = %v, want the count's error", err)
	}
	var n int
	if qerr := e.srv.db.QueryRow(`SELECT COUNT(*) FROM app_git_raw WHERE project = 'shop-pr7'`).Scan(&n); qerr != nil || n != 0 {
		t.Fatalf("the preview was registered: %d %v", n, qerr)
	}
}

// A queued API request whose app settings can't be read when it runs records that in the audit log, logs it, and
// fetches nothing.
func TestFix4APIQueuedAPIDeployRepoReadError(t *testing.T) {
	a := newAPIDeployEnv(t)
	s := a.e.srv
	configureRepo(t, a.e, "shop", "0123456789abcdef0123456789abcdef01234567")
	_, id := a.mint(t, "deploy:write:shop")
	logs := fix4Logs(a.e, slog.LevelWarn)
	fetched := false
	apiFetch = func(*Server, context.Context, string) (gitstore.Config, string, error) {
		fetched = true
		return gitstore.Config{}, "", errors.New("fetched")
	}
	failRepoReads(t, a.e)
	s.runQueuedAPIDeploy(context.Background(), pendingDeploy{key: apiQueueKey("shop"), project: "shop", source: queuedFromAPI, tokenID: id, ip: "198.51.100.5"})
	ev := deployAudit(t, s)
	if len(ev) == 0 {
		t.Fatal("no audit entry")
	}
	if last := ev[len(ev)-1]; last.Outcome != string(audit.Error) || last.Target != "shop" || last.Detail != "queued request: the app's repository settings could not be read" {
		t.Fatalf("audit %+v", last)
	}
	if fetched {
		t.Fatal("the request fetched")
	}
	if !strings.Contains(logs.String(), "queued api deploy: the repository settings could not be read") {
		t.Fatalf("log:\n%s", logs.String())
	}
}

// --- 4. deploy logs: a client that left is not an error ---

// A deploy-log request whose client left while the app was looked up logs no error; a read that fails otherwise
// still does, and answers 500.
func TestFix4APIDeployLogsClientLeftLogsNoError(t *testing.T) {
	e := savedRepo(t)
	e.srv.deployLogs = deploylog.NewStore(filepath.Join(t.TempDir(), "deploy-logs"))
	logs := fix4Logs(e, slog.LevelDebug)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest(http.MethodGet, "/apps/shop/git/deploy-logs", nil).WithContext(gone)
	r.SetPathValue("project", "shop")
	if _, ok := e.srv.deployLogApp(httptest.NewRecorder(), r); ok {
		t.Fatal("a request whose lookup failed went on")
	}
	if strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("a client that left was logged as an error:\n%s", logs.String())
	}
	failRepoReads(t, e)
	r = httptest.NewRequest(http.MethodGet, "/apps/shop/git/deploy-logs", nil)
	r.SetPathValue("project", "shop")
	w := httptest.NewRecorder()
	if _, ok := e.srv.deployLogApp(w, r); ok || w.Code != http.StatusInternalServerError {
		t.Fatalf("read error: ok %v, status %d", ok, w.Code)
	}
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "deploy logs: repository lookup failed") {
		t.Fatalf("a failed read was not logged as an error:\n%s", logs.String())
	}
}
