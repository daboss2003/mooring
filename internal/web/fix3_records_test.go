package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/gitstore"
)

// refuseWrites makes the database refuse every update of app_git's column col whose new value is when (an SQL
// expression over NEW), at once, with the error a full disk gives.
func refuseWrites(t *testing.T, e *testEnv, name, col, when string) {
	t.Helper()
	q := `CREATE TRIGGER ` + name + ` BEFORE UPDATE OF ` + col + ` ON app_git WHEN ` + when + ` BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`
	if _, err := e.srv.db.Exec(q); err != nil {
		t.Fatal(err)
	}
}

// diskFull is the database's error text a refused write carries (refuseWrites).
const diskFull = "database or disk is full"

// lineWith is the deploy output's line that starts with prefix and ends with suffix ("" when there is none).
func lineWith(out, prefix, suffix string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, prefix) && strings.HasSuffix(l, suffix) {
			return l
		}
	}
	return ""
}

// A setup capture's save, with the count of env versions to keep that the server wires (EnvKeepVersions, which
// reads the repository store), gives up at the capture's bound while the database stays busy: the run ends and
// fails, says nothing was saved, and saved nothing.
func TestSetupCaptureWithTheProductionKeepCountGivesUpAtItsBound(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	var hold dbHold
	e, form := fix2CaptureEnv(t, &hold)
	// No SetKeepVersions: the count is the one New wired.
	w := newStalledClient("\x00never")
	start := time.Now()
	done := runAsync(func() { e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form)) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		hold.end()
		<-done
		t.Fatalf("the capture still waited for the database 5s after its bound of %s (it waited as long as the database stayed busy):\n%s", lifecycleAfterWait, w.String())
	}
	took := time.Since(start)
	hold.end()
	fix2CaptureNotSaved(t, e, w.String())
	t.Logf("the run ended %s after it started, with the database busy throughout", took.Round(time.Millisecond))
}

// A deploy whose deployed commit, or a rollback whose pause of auto-deploy, the database refuses at once (a full
// disk, an I/O error) says so with the database's error, as for one that didn't answer in time: no line says
// auto-deploy was paused, the auto_deploy_paused audit entry is an error that says why, and the deploy itself
// worked. When the database takes them, the lines say so and no warning is written.
func TestGitDeployRecordRefusalsAreSaid(t *testing.T) {
	const deployedWarn, deployedEnd = "warning: could not record the deployed commit: ", "; the repository page shows the previous one until the next deploy"
	const pauseWarn, pauseEnd = "warning: could not pause auto-deploy: ", " — turn it off on the repo page"
	const paused = "auto-deploy paused (rolled back below the branch tip) — re-enable it on the repo page once resolved"
	for _, c := range []struct {
		name             string
		rollback, refuse bool
	}{
		{"deploy, refused", false, true},
		{"rollback with auto-deploy on, refused", true, true},
		{"rollback with auto-deploy on, taken", true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			setLifecycleAfterWait(t, 2*time.Second)
			m := newMountDeploy(t)
			m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), mountReleaseYAML("          - {source: data, target: /data}\n"))
			m.cfg = configureRepo(t, m.e, "shop", m.sha)
			if c.rollback {
				if _, err := m.e.srv.db.Exec(`UPDATE app_git SET auto_deploy = 1 WHERE project = 'shop'`); err != nil {
					t.Fatal(err)
				}
				m.cfg.AutoDeploy = true
			}
			if c.refuse {
				refuseWrites(t, m.e, "no_pause", "auto_deploy", "NEW.auto_deploy = 0")
				refuseWrites(t, m.e, "no_deployed", "deployed_commit", "NEW.deployed_commit != ''")
			}
			source := map[bool]string{false: "manual", true: "rollback"}[c.rollback]
			if _, err := m.e.srv.deployRepoApp(context.Background(), m.cfg, m.sha, source, "operator", c.rollback, true, m.onLine); err != nil {
				t.Fatalf("deploy: %v\n%s", err, m.output())
			}
			out := m.output()
			cfg, _, err := m.e.srv.gitStore.Get(context.Background(), "shop")
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, recordLate) {
				t.Fatalf("a refused write was reported as late:\n%s", out)
			}
			warned := lineWith(out, deployedWarn, deployedEnd)
			deployedAt := strings.Index(out, "\ndeployed "+shortSha(m.sha))
			if !c.refuse {
				if warned != "" || cfg.DeployedCommit != m.sha {
					t.Fatalf("taken: deployed commit %q, warning %q:\n%s", cfg.DeployedCommit, warned, out)
				}
			} else if cfg.DeployedCommit == m.sha || !strings.Contains(warned, diskFull) || deployedAt < strings.Index(out, warned) {
				t.Fatalf("refused: deployed commit %q, want it unrecorded and a warning with the database's error before the deployed line, got %q:\n%s", cfg.DeployedCommit, warned, out)
			}
			if !c.rollback {
				return
			}
			rows := secAuditRows(t, m.e, "auto_deploy_paused")
			if len(rows) != 1 {
				t.Fatalf("auto_deploy_paused audit rows %+v, want one", rows)
			}
			if !c.refuse {
				if cfg.AutoDeploy || !strings.Contains(out, "\n"+paused+"\n") || lineWith(out, pauseWarn, pauseEnd) != "" || rows[0].Outcome != "ok" {
					t.Fatalf("taken: auto_deploy=%v, audit %+v:\n%s", cfg.AutoDeploy, rows[0], out)
				}
				return
			}
			if !cfg.AutoDeploy || strings.Contains(out, "auto-deploy paused") {
				t.Fatalf("refused: auto_deploy=%v, want it still on and no line saying it was paused:\n%s", cfg.AutoDeploy, out)
			}
			if l := lineWith(out, pauseWarn, pauseEnd); !strings.Contains(l, diskFull) {
				t.Fatalf("refused: want %q…%q with the database's error:\n%s", pauseWarn, pauseEnd, out)
			}
			if rows[0].Outcome != "error" || !strings.Contains(rows[0].Detail, "not recorded: ") || !strings.Contains(rows[0].Detail, diskFull) {
				t.Fatalf("refused: auto_deploy_paused audit %+v, want an error saying it was not recorded and why", rows[0])
			}
		})
	}
}

// recordWrite's result follows the write: nil when the write returned nil (in time or not: the record was made),
// the write's own error when it failed within the bound, errRecordLate when it failed once the bound had passed.
// The write's context is detached from the caller's and bounded.
func TestRecordWriteFollowsTheWrite(t *testing.T) {
	setLifecycleAfterWait(t, 100*time.Millisecond)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	refused := errors.New(diskFull)
	for _, c := range []struct {
		name  string
		write func(context.Context) error
		want  error
	}{
		{"written", func(c context.Context) error { return c.Err() }, nil},
		{"refused", func(context.Context) error { return refused }, refused},
		{"late", func(c context.Context) error { <-c.Done(); return errors.New("interrupted (9)") }, errRecordLate},
		{"written past the bound", func(c context.Context) error { <-c.Done(); return nil }, nil},
	} {
		if got := recordWrite(gone, c.write); got != c.want {
			t.Errorf("%s: recordWrite = %v, want %v", c.name, got, c.want)
		}
	}
	if errRecordLate.Error() != recordLate {
		t.Fatalf("errRecordLate says %q", errRecordLate)
	}
}

// savedRepo is a server with the repo app shop connected (a token credential).
func savedRepo(t *testing.T) *testEnv {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	tok := "ghp_exampletoken"
	if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "shop", RepoURL: "https://example.com/o/r.git",
		Ref: "refs/heads/main", ComposePath: "docker-compose.yml", BuildPolicy: "never", NewCred: &tok, CredKind: "token"}); err != nil {
		t.Fatal(err)
	}
	return e
}

// endsWithin runs f and fails the test unless it returns within d; the database hold (release) ends either way.
func endsWithin(t *testing.T, d time.Duration, release func(), what string, f func()) {
	t.Helper()
	done := runAsync(f)
	select {
	case <-done:
	case <-time.After(d):
		release()
		<-done
		t.Fatalf("%s still waited for the database %s after its bound of %s", what, d, lifecycleAfterWait)
	}
	release()
}

// The repository reads made with the gitDeploy gate held (heldRepo, heldCreds) wait for the database at most
// lifecycleAfterWait, also when the caller's context never ends, and a read that runs out of time is an error,
// never "not configured". They are detached from the caller's context: a client that left doesn't end them.
func TestHeldRepoReadsWaitAtMostTheirBound(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	e := savedRepo(t)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if cfg, ok, err := e.srv.heldRepo(gone, "shop"); err != nil || !ok || cfg.Project != "shop" {
		t.Fatalf("heldRepo after the client left = %+v %v %v, want the app", cfg, ok, err)
	}
	if creds, err := e.srv.heldCreds(gone, "shop"); err != nil || creds.Token == "" {
		t.Fatalf("heldCreds after the client left: %v", err)
	}
	var ok bool
	var err error
	endsWithin(t, 5*time.Second, holdDB(t, e.srv.db.DB), "heldRepo", func() { _, ok, err = e.srv.heldRepo(context.Background(), "shop") })
	if !errors.Is(err, context.DeadlineExceeded) || ok {
		t.Fatalf("heldRepo with the database busy = %v %v, want its bound's deadline", ok, err)
	}
	endsWithin(t, 5*time.Second, holdDB(t, e.srv.db.DB), "heldCreds", func() { _, err = e.srv.heldCreds(context.Background(), "shop") })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("heldCreds with the database busy = %v, want its bound's deadline", err)
	}
}

// A fetch (the Fetch button, a webhook's, the poller's) reads the repository's settings with the gate held: with
// the database busy from the start, the fetch fails within the reads' bound with an error that says the settings
// could not be read, the Fetch button's request ends and the gate is free.
func TestGitFetchRepoReadsWaitAtMostTheirBound(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	e := savedRepo(t)
	var err error
	endsWithin(t, 5*time.Second, holdDB(t, e.srv.db.DB), "the fetch", func() { _, _, err = e.srv.doFetch(context.Background(), "shop") })
	if err == nil || err.Error() == "repository not configured" || !errors.Is(err, context.DeadlineExceeded) || !strings.HasPrefix(err.Error(), "could not read the repository settings: ") {
		t.Fatalf("fetch with the database busy = %v, want the read's error", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/apps/shop/git/fetch", nil)
	r.SetPathValue("project", "shop")
	w := httptest.NewRecorder()
	endsWithin(t, 5*time.Second, holdDB(t, e.srv.db.DB), "the Fetch button", func() { e.srv.handleGitFetch(w, r) })
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status %d, want 303", w.Code)
	}
	gateFree(t, e)
}

// A queued preview deploy re-reads the base app's settings with the gate held: with the database busy, the read
// gives up at its bound, the gate is free again, and Mooring's log says why the preview didn't run.
func TestQueuedPreviewRecheckWaitsAtMostItsBound(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	e := savedRepo(t)
	var logs syncBuf
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	e.srv.deployQueue.add(pendingDeploy{key: prQueueKey("shop", 7), project: "shop", pr: 7, queued: time.Now()})
	release := holdDB(t, e.srv.db.DB)
	defer release()
	if !e.srv.startPendingDeploy() {
		t.Fatal("the queued preview did not start")
	}
	gateFree(t, e)
	release()
	if !strings.Contains(logs.String(), "queued preview deploy not run: the base app's repository settings could not be read") {
		t.Fatalf("log:\n%s", logs.String())
	}
}

// An API deploy re-reads the app's settings after its fetch, with the gate held: with the database busy from the
// end of the fetch, the read gives up at its bound and the plan says the settings could not be read (not that the
// app changed).
func TestAPIDeployRereadWaitsAtMostItsBound(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	e := savedRepo(t)
	sha := strings.Repeat("b", 40)
	var hold dbHold
	old := apiFetch
	apiFetch = func(s *Server, _ context.Context, project string) (gitstore.Config, string, error) {
		hold.take(t, s.db.DB)
		return gitstore.Config{Project: project, UpdateState: "update_available", StagedCommit: sha}, sha, nil
	}
	t.Cleanup(func() { apiFetch = old })
	var plan apiDeployPlan
	endsWithin(t, 5*time.Second, hold.end, "the API deploy's plan", func() { plan = e.srv.planAPIDeploy(context.Background(), "shop", "api:t1") })
	if plan.verdict != apiDeployInternal || plan.reason != "the app's repository settings could not be read" {
		t.Fatalf("plan with the database busy after the fetch = %+v", plan)
	}
}

// The record of what keeps an app from running reads the app's settings on its caller's context (a deploy's and
// every other caller's is bounded): with the database busy, the read ends with that context and the record is
// left as it is (known=false).
func TestAppRulesRepoReadEndsWithItsContext(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	e := savedRepo(t)
	ctx, cancel := afterAction(context.Background()) // as a deploy's deferred record and the other callers make it
	defer cancel()
	known := true
	endsWithin(t, 5*time.Second, holdDB(t, e.srv.db.DB), "appRules", func() { _, known = e.srv.appRules(ctx, "shop") })
	if known {
		t.Fatal("a record whose repository read failed counted as known")
	}
}

// The repository reads of a compose call's missing-file error (deploysApp) and of a scheduled task's check
// (appDeployed), both made with the gate or the docker slot held, wait for the database at most
// lifecycleAfterWait: one that runs out of time counts as an app Mooring deploys, and is an error to the task.
func TestComposeErrorAndTaskRepoReadsWaitAtMostTheirBound(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	e := savedRepo(t)
	deploys := false
	endsWithin(t, 5*time.Second, holdDB(t, e.srv.db.DB), "deploysApp", func() { deploys = e.srv.deploysApp("web") })
	if !deploys {
		t.Fatal("an app whose repository couldn't be read counted as one Mooring doesn't deploy")
	}
	var deployed bool
	var err error
	endsWithin(t, 5*time.Second, holdDB(t, e.srv.db.DB), "appDeployed", func() { deployed, err = e.srv.appDeployed(context.Background(), "shop") })
	if !errors.Is(err, context.DeadlineExceeded) || deployed {
		t.Fatalf("appDeployed with the database busy = %v %v, want its bound's deadline", deployed, err)
	}
	if deployed, err := e.srv.appDeployed(context.Background(), "shop"); err != nil || deployed {
		t.Fatalf("appDeployed of a connected, never deployed app = %v %v", deployed, err)
	}
}
