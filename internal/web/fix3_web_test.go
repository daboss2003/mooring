package web

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/sandbox"
	"github.com/daboss2003/mooring/internal/scale"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/selfheal"
	"github.com/daboss2003/mooring/internal/session"
)

// fix3Produces is what fix3Script's setup script produces: a captured env value and a captured file.
var fix3Produces = []string{"env:TOKEN", "file:out.txt"}

// fix3Script writes, into a setup run's scratch dir, the outputs fix3Produces names.
func fix3Script(scratch string) error {
	if err := os.WriteFile(filepath.Join(scratch, ".mooring.env"), []byte("TOKEN=abc123\n"), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(scratch, "out.txt"), []byte("captured\n"), 0o600)
}

// fix3NothingCaptured fails the test when anything fix3Script produced was saved: the env value in the env store,
// the file in the app's run dir.
func fix3NothingCaptured(t *testing.T, e *testEnv) {
	t.Helper()
	if _, ok, err := e.srv.envStore.Get("shop", "TOKEN"); err != nil || ok {
		t.Errorf("the captured env value is in the env store (%v, %v)", ok, err)
	}
	if _, err := os.Lstat(filepath.Join(e.srv.appRunDir("shop"), "out.txt")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the captured file is in the run dir: %v", err)
	}
}

// fix3SetupAudit fails the test unless the setup run wrote exactly one audit entry: an error at the security level,
// with detail.
func fix3SetupAudit(t *testing.T, e *testEnv, detail string) {
	t.Helper()
	rows := secAuditRows(t, e, "setup_run")
	if len(rows) != 1 || rows[0].Outcome != string(audit.Error) || rows[0].Level != string(audit.Security) || rows[0].Detail != detail {
		t.Errorf("setup_run audit entries %+v, want one %s/%s with detail %q", rows, audit.Error, audit.Security, detail)
	}
}

// fix3Last is the body's last line.
func fix3Last(body string) string {
	lines := bodyLines(body)
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1]
}

const fix3CaptureRefused = "[capture refused: the app is being deleted; nothing was saved]"

// A setup run of an app that is being deleted is refused before anything runs: 409, an audit entry, no run record,
// and the script never runs.
func TestFix3SetupRunRefusedWhileTheAppIsBeingDeleted(t *testing.T) {
	ran := false
	e, form := fix2SetupEnv(t, fix3Produces, func(_ context.Context, scratch string) (sandbox.RunResult, error) {
		ran = true
		return sandbox.RunResult{}, fix3Script(scratch)
	})
	e.srv.markDelete("shop")
	t.Cleanup(func() { e.srv.endDeleteMark("shop") })
	w := httptest.NewRecorder()
	e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form))
	if w.Code != http.StatusConflict || strings.TrimSpace(w.Body.String()) != "the app is being deleted" {
		t.Fatalf("status %d body %q, want 409 %q", w.Code, w.Body.String(), "the app is being deleted")
	}
	if ran {
		t.Fatal("the script ran")
	}
	if got := setupRunOutcomes(t, e); len(got) != 0 {
		t.Fatalf("run records %q, want none", got)
	}
	fix3SetupAudit(t, e, "the app is being deleted")
	fix3NothingCaptured(t, e)
}

// A delete of the app marked during a setup run, after the run began, keeps the run from saving anything its
// script produced, also when that delete has ended before the capture: the run ends with the refusal line, is
// recorded as failed (when the delete left its record) and audited, and after the delete nothing captured exists
// in the run dir or in the env store.
func TestFix3SetupCaptureRefusedOnceADeleteWasMarked(t *testing.T) {
	t.Run("marked at the end of the script", func(t *testing.T) {
		var e *testEnv
		e, form := fix2SetupEnv(t, fix3Produces, func(_ context.Context, scratch string) (sandbox.RunResult, error) {
			if err := fix3Script(scratch); err != nil {
				return sandbox.RunResult{}, err
			}
			e.srv.markDelete("shop")
			return sandbox.RunResult{Output: "ran"}, nil
		})
		t.Cleanup(func() { e.srv.endDeleteMark("shop") })
		w := httptest.NewRecorder()
		e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form))
		if last := fix3Last(w.Body.String()); last != fix3CaptureRefused || strings.Contains(w.Body.String(), "[done]") {
			t.Fatalf("last line %q, want %q:\n%s", last, fix3CaptureRefused, w.Body.String())
		}
		if got := setupRunOutcomes(t, e); len(got) != 1 || got[0] != "error" {
			t.Fatalf("run records %q, want [error]", got)
		}
		fix3SetupAudit(t, e, "the app is being deleted")
		fix3NothingCaptured(t, e)
	})
	t.Run("a whole delete during the script", func(t *testing.T) {
		var e *testEnv
		var gateErr error
		e, form := fix2SetupEnv(t, fix3Produces, func(_ context.Context, scratch string) (sandbox.RunResult, error) {
			if err := fix3Script(scratch); err != nil {
				return sandbox.RunResult{}, err
			}
			gateErr, _ = e.srv.teardownApp(context.Background(), "shop")
			return sandbox.RunResult{Output: "ran"}, nil
		})
		w := httptest.NewRecorder()
		e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form))
		if gateErr != nil {
			t.Fatalf("the delete: %v", gateErr)
		}
		if e.srv.deleteRunning("shop") {
			t.Fatal("premise: the delete has ended before the capture")
		}
		if last := fix3Last(w.Body.String()); last != fix3CaptureRefused {
			t.Fatalf("last line %q, want %q:\n%s", last, fix3CaptureRefused, w.Body.String())
		}
		fix3SetupAudit(t, e, "the app is being deleted")
		fix3NothingCaptured(t, e)
	})
	t.Run("a delete waiting for the docker slot", func(t *testing.T) {
		calls := lcDocker(t, "")
		var e *testEnv
		type result struct {
			gateErr error
			errs    []error
		}
		del := make(chan result, 1)
		e, form := fix2SetupEnv(t, fix3Produces, func(_ context.Context, scratch string) (sandbox.RunResult, error) {
			if err := fix3Script(scratch); err != nil {
				return sandbox.RunResult{}, err
			}
			go func() {
				g, errs := e.srv.teardownApp(context.Background(), "shop")
				del <- result{g, errs}
			}()
			waitFor(t, "the delete's mark", func() bool { return e.srv.deleteRunning("shop") })
			return sandbox.RunResult{Output: "ran"}, nil
		})
		// The delete's `down` waits for the docker slot the run holds.
		e.srv.runner = dockerexec.NewRunner(e.srv.dockerSem, true, "")
		w := httptest.NewRecorder()
		e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form))
		var r result
		select {
		case r = <-del:
		case <-time.After(30 * time.Second):
			t.Fatal("the delete did not end")
		}
		if r.gateErr != nil {
			t.Fatalf("the delete: %v", r.gateErr)
		}
		downs := 0
		for _, c := range calls() {
			if strings.Contains(c, " down ") {
				downs++
			}
		}
		if downs != 1 {
			t.Fatalf("premise: the delete ran one down: %q", calls())
		}
		if last := fix3Last(w.Body.String()); last != fix3CaptureRefused {
			t.Fatalf("last line %q, want %q:\n%s", last, fix3CaptureRefused, w.Body.String())
		}
		fix3NothingCaptured(t, e)
	})
}

// fix3SlowCapture is a setup run of fix3Script whose capture waits in the env store's count of versions to keep,
// which reads no database, until release is called; entered is closed once the capture waits there. The waiting
// ignores the capture's context when ignoreCtx is set (a capture that outlasts its bound). seed, when set, runs
// before that count is installed.
func fix3SlowCapture(t *testing.T, ignoreCtx bool, seed func(*testEnv)) (e *testEnv, start func() <-chan string, entered <-chan struct{}, release func()) {
	t.Helper()
	e, form := fix2SetupEnv(t, fix3Produces, func(_ context.Context, scratch string) (sandbox.RunResult, error) {
		return sandbox.RunResult{Output: "ran"}, fix3Script(scratch)
	})
	if seed != nil {
		seed(e)
	}
	in, out := make(chan struct{}), make(chan struct{})
	var inOnce, outOnce sync.Once
	release = func() { outOnce.Do(func() { close(out) }) }
	t.Cleanup(release)
	e.srv.envStore.SetKeepVersions(func(ctx context.Context, _ string) int {
		inOnce.Do(func() { close(in) })
		if ignoreCtx {
			<-out
		} else {
			select {
			case <-out:
			case <-ctx.Done():
			}
		}
		return envstore.KeepVersions
	})
	start = func() <-chan string {
		body := make(chan string, 1)
		go func() {
			w := httptest.NewRecorder()
			e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form))
			body <- w.Body.String()
		}()
		return body
	}
	return e, start, in, release
}

func fix3Wait[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(30 * time.Second):
		t.Fatalf("%s did not end", what)
		var zero T
		return zero
	}
}

// fix3DeleteHeldOff watches a delete of "shop" begun while a setup run saves its captured outputs, for d: it fails
// the test as soon as changed reports what the delete did meanwhile, or when the delete's mark was never seen.
func fix3DeleteHeldOff(t *testing.T, e *testEnv, d time.Duration, changed func() string) {
	t.Helper()
	marked := false
	for deadline := time.Now().Add(d); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		marked = marked || e.srv.deleteRunning("shop")
		if what := changed(); what != "" {
			t.Fatalf("%s while a setup run saved its captured outputs", what)
		}
	}
	if !marked {
		t.Fatal("the delete never marked itself")
	}
}

// fix3RunDirGone reports whether the app's run dir has been removed.
func fix3RunDirGone(e *testEnv) bool {
	_, err := os.Stat(e.srv.appRunDir("shop"))
	return errors.Is(err, fs.ErrNotExist)
}

// An app delete that begins while a setup run saves what its script produced waits for the save to end before it
// removes anything, then removes what was saved.
func TestFix3AppDeleteWaitsForACaptureInProgress(t *testing.T) {
	calls := lcDocker(t, "")
	e, start, entered, release := fix3SlowCapture(t, false, nil)
	e.srv.runner = dockerexec.NewRunner(e.srv.dockerSem, true, "")
	body := start()
	fix3Wait(t, entered, "the wait for the capture")
	var gateErr error
	var errs []error
	del := make(chan struct{})
	go func() {
		defer close(del)
		gateErr, errs = e.srv.teardownApp(context.Background(), "shop")
	}()
	fix3DeleteHeldOff(t, e, 1500*time.Millisecond, func() string {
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
		if fix3RunDirGone(e) {
			return "the delete removed the run dir"
		}
		return ""
	})
	release()
	if last := fix3Last(fix3Wait(t, body, "the setup run")); last != "[done]" {
		t.Fatalf("the run: last line %q, want [done]", last)
	}
	fix3Wait(t, del, "the delete")
	if gateErr != nil || len(errs) != 0 {
		t.Fatalf("the delete: %v %v", gateErr, errs)
	}
	fix3NothingCaptured(t, e)
}

// A capture that outlasts its bound keeps a delete that began meanwhile from removing anything: the delete gives
// up, nothing deleted, after twice lifecycleAfterWait.
func TestFix3AppDeleteRefusedWhenACaptureOutlastsItsBound(t *testing.T) {
	setLifecycleAfterWait(t, 100*time.Millisecond)
	ctx := context.Background()
	e, start, entered, release := fix3SlowCapture(t, true, func(e *testEnv) {
		if err := e.srv.gitStore.Save(ctx, gitstore.SaveInput{Project: "shop", RepoURL: "https://github.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.srv.envStore.Save(ctx, "shop", []envstore.Entry{{Key: "KEEP", Value: secret.New("kept"), Secret: true}}, "op"); err != nil {
			t.Fatal(err)
		}
	})
	body := start()
	fix3Wait(t, entered, "the wait for the capture")
	began := time.Now()
	gateErr, errs := e.srv.teardownApp(ctx, "shop")
	if gateErr == nil || !strings.Contains(gateErr.Error(), "nothing was deleted") || len(errs) != 0 {
		t.Fatalf("the delete: %v %v, want a refusal that deleted nothing", gateErr, errs)
	}
	if took := time.Since(began); took < 2*lifecycleAfterWait || took > 10*time.Second {
		t.Fatalf("the delete gave up after %s, want twice lifecycleAfterWait (%s)", took, 2*lifecycleAfterWait)
	}
	if _, ok, _ := e.srv.gitStore.Get(ctx, "shop"); !ok {
		t.Error("the app's git config was deleted")
	}
	if _, ok, err := e.srv.envStore.Get("shop", "KEEP"); err != nil || !ok {
		t.Errorf("the app's env values were deleted (%v, %v)", ok, err)
	}
	if _, err := os.Stat(e.srv.appRunDir("shop")); err != nil {
		t.Errorf("the run dir was removed: %v", err)
	}
	if e.srv.deleteRunning("shop") {
		t.Error("the delete's mark outlived the delete")
	}
	release()
	fix3Wait(t, body, "the setup run")
}

// The legacy provisioned app's delete waits, like an app delete, for a setup run's capture in progress before it
// removes the run dir; it answers 409 and removes nothing when the capture outlasts its bound.
func TestFix3ProvisionDeleteWaitsForACaptureInProgress(t *testing.T) {
	provDelete := func(e *testEnv) <-chan *httptest.ResponseRecorder {
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			r := httptest.NewRequest(http.MethodPost, "/apps/shop/provision-delete", strings.NewReader(url.Values{"password": {testPassword}}.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.SetPathValue("project", "shop")
			r = r.WithContext(withSession(r.Context(), &session.Session{Username: "operator"}))
			w := httptest.NewRecorder()
			e.srv.handleProvisionDelete(w, r)
			done <- w
		}()
		return done
	}
	saveProv := func(t *testing.T, e *testEnv) {
		t.Helper()
		if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
			SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("waits", func(t *testing.T) {
		e, start, entered, release := fix3SlowCapture(t, false, nil)
		saveProv(t, e)
		body := start()
		fix3Wait(t, entered, "the wait for the capture")
		done := provDelete(e)
		var answered *httptest.ResponseRecorder
		fix3DeleteHeldOff(t, e, 1500*time.Millisecond, func() string {
			select {
			case answered = <-done:
				return fmt.Sprintf("the delete answered %d", answered.Code)
			default:
			}
			if fix3RunDirGone(e) {
				return "the delete removed the run dir"
			}
			return ""
		})
		release()
		fix3Wait(t, body, "the setup run")
		if w := fix3Wait(t, done, "the delete"); w.Code != http.StatusSeeOther {
			t.Fatalf("the delete: %d %q", w.Code, w.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(e.srv.appRunDir("shop"), "out.txt")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("the captured file outlived the delete: %v", err)
		}
	})
	t.Run("gives up", func(t *testing.T) {
		// The delete's password check (reauth) runs under lifecycleAfterWait too: with less, its argon2 verify under the
		// race detector can outlast it and the delete answers 503 before it waits for the capture.
		setLifecycleAfterWait(t, 2*time.Second)
		e, start, entered, release := fix3SlowCapture(t, true, nil)
		saveProv(t, e)
		body := start()
		fix3Wait(t, entered, "the wait for the capture")
		w := fix3Wait(t, provDelete(e), "the delete")
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "nothing was deleted") {
			t.Fatalf("the delete: %d %q, want 409", w.Code, w.Body.String())
		}
		if _, ok, _ := e.srv.provStore.Get("shop"); !ok {
			t.Error("the app's record was deleted")
		}
		if _, err := os.Stat(e.srv.appRunDir("shop")); err != nil {
			t.Errorf("the run dir was removed: %v", err)
		}
		release()
		fix3Wait(t, body, "the setup run")
	})
}

// A setup run that fails writes an audit entry (an error, at the security level) on every path: the script exited
// non-zero, the capture was rejected (the detail never quotes the reason), the scratch dir could not be made.
func TestFix3SetupRunAuditsEveryFailure(t *testing.T) {
	t.Run("script exited", func(t *testing.T) {
		e, form := fix2SetupEnv(t, nil, func(context.Context, string) (sandbox.RunResult, error) {
			return sandbox.RunResult{ExitCode: 3}, nil
		})
		w := httptest.NewRecorder()
		e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form))
		if last := fix3Last(w.Body.String()); last != "[script exited 3]" {
			t.Fatalf("last line %q", last)
		}
		fix3SetupAudit(t, e, "script exited 3")
	})
	t.Run("capture rejected", func(t *testing.T) {
		e, form := fix2SetupEnv(t, []string{"env:TOKEN"}, func(_ context.Context, scratch string) (sandbox.RunResult, error) {
			// A value the capture refuses (an interpolation sequence).
			return sandbox.RunResult{}, os.WriteFile(filepath.Join(scratch, ".mooring.env"), []byte("TOKEN=sec${ret}\n"), 0o600)
		})
		w := httptest.NewRecorder()
		e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form))
		if last := fix3Last(w.Body.String()); !strings.HasPrefix(last, "[capture rejected: ") {
			t.Fatalf("last line %q", last)
		}
		fix3SetupAudit(t, e, "capture rejected")
	})
	t.Run("scratch dir", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can write a 0500 directory")
		}
		e, form := fix2SetupEnv(t, nil, func(context.Context, string) (sandbox.RunResult, error) {
			t.Error("the script ran without a scratch dir")
			return sandbox.RunResult{}, nil
		})
		root := filepath.Dir(e.srv.appRunDir("shop"))
		if err := os.Chmod(root, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(root, 0o700) })
		w := httptest.NewRecorder()
		e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form))
		if last := fix3Last(w.Body.String()); last != "[error: could not create scratch dir]" {
			t.Fatalf("last line %q", last)
		}
		fix3SetupAudit(t, e, "could not create scratch dir")
	})
}

// fix3ProvisionDeploy runs the legacy provision deploy of "shop" (one nginx service) and returns its output.
func fix3ProvisionDeploy(t *testing.T, e *testEnv) string {
	t.Helper()
	if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/apps/shop/provision-deploy", nil)
	r.SetPathValue("project", "shop")
	w := httptest.NewRecorder()
	e.srv.handleProvisionDeploy(w, r)
	return w.Body.String()
}

// fix3ProvisionBlocked fails the test unless the provision deploy was blocked with want, brought nothing up, and
// left a closed, failed deploy record and one denied audit entry with detail.
func fix3ProvisionBlocked(t *testing.T, e *testEnv, body, want, detail string, calls func() []string) {
	t.Helper()
	if !strings.Contains(body, "deploy blocked: "+want) || strings.Contains(body, "[done]") {
		t.Fatalf("want %q in:\n%s", "deploy blocked: "+want, body)
	}
	for _, c := range calls() {
		if strings.Contains(c, " up ") {
			t.Fatalf("something was brought up: %q", calls())
		}
	}
	rows := secAuditRows(t, e, "provision_deploy")
	if len(rows) != 1 || rows[0].Outcome != string(audit.Deny) || rows[0].Level != string(audit.Security) || rows[0].Detail != detail {
		t.Errorf("provision_deploy audit entries %+v, want one %s/%s with detail %q", rows, audit.Deny, audit.Security, detail)
	}
	var action, source, outcome string
	var finished int64
	if err := e.srv.db.QueryRow(`SELECT action, source, finished_at, outcome FROM deploys ORDER BY id DESC LIMIT 1`).Scan(&action, &source, &finished, &outcome); err != nil {
		t.Fatalf("no deploy record: %v", err)
	}
	if action != "deploy" || source != "provision" || finished == 0 || outcome != "error" {
		t.Errorf("deploy record %s/%s finished %d outcome %q, want deploy/provision, closed, error", action, source, finished, outcome)
	}
}

// Each "deploy blocked" path of the legacy provision deploy from its stop step on writes an audit entry and a
// deploy record, as its earlier blocked paths write an audit entry.
func TestFix3ProvisionDeployBlockedAfterTheStopStepIsRecorded(t *testing.T) {
	t.Run("the stop step", func(t *testing.T) {
		web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
		m := newMountDeploy(t, web)
		m.engine.failList = true
		body := fix3ProvisionDeploy(t, m.e)
		fix3ProvisionBlocked(t, m.e, body, "could not read this app's containers", "stop step failed", m.docker.calls)
	})
	t.Run("the compose file", func(t *testing.T) {
		calls := lcDocker(t, "")
		e, _ := lcEnv(t, false)
		old := composeWriteFault
		composeWriteFault = func(slug, _ string) error {
			if slug == "shop" {
				return errors.New("disk full")
			}
			return nil
		}
		t.Cleanup(func() { composeWriteFault = old })
		body := fix3ProvisionDeploy(t, e)
		fix3ProvisionBlocked(t, e, body, "could not write the compose file", "compose file write failed", calls)
	})
	t.Run("the config files", func(t *testing.T) {
		calls := lcDocker(t, "")
		e, _ := lcEnv(t, false)
		if err := e.srv.cfgStore.SaveCertBinding(context.Background(), "shop", cfgstore.CertBinding{BindingName: "web_cert", Hostname: "app.example.com", SyncDirRel: "certs", Required: true}); err != nil {
			t.Fatal(err)
		}
		body := fix3ProvisionDeploy(t, e)
		fix3ProvisionBlocked(t, e, body, `cert binding "web_cert"`, "config-file materialization failed", calls)
	})
	t.Run("the env file", func(t *testing.T) {
		calls := lcDocker(t, "")
		e, wd := lcEnv(t, false)
		old := composeWriteFault
		var once sync.Once
		// A container makes .env a directory after the check before the stop step, while the compose file is written.
		composeWriteFault = func(slug, _ string) error {
			if slug == "shop" {
				once.Do(func() { _ = os.MkdirAll(filepath.Join(wd, ".env"), 0o755) })
			}
			return nil
		}
		t.Cleanup(func() { composeWriteFault = old })
		body := fix3ProvisionDeploy(t, e)
		fix3ProvisionBlocked(t, e, body, ".env in the app directory is not a regular file", "env file refused", calls)
	})
}

const fix3NotListed = "this host runs more containers than Mooring lists (500), so the copies of this service can't all be seen; nothing was changed"

// fix3Snapshot serves the app "shop" with svcs, the list capped (Truncated) when truncated is set.
func fix3Snapshot(wd string, truncated bool, svcs ...monitor.ServiceStatus) func() *monitor.Snapshot {
	return func() *monitor.Snapshot {
		app := monitor.App{Project: "shop", WorkingDir: wd, ConfigFiles: []string{lcComposeFile(wd)}, Services: svcs}
		return &monitor.Snapshot{At: time.Now(), DockerOK: true, Truncated: truncated, Apps: []monitor.App{app}}
	}
}

// fix3CopyStop posts "Stop this copy" for copy of api and returns the answer.
func fix3CopyStop(e *testEnv, copyID string) (int, string) {
	w := httptest.NewRecorder()
	e.srv.runLifecycle(w, httptest.NewRequest(http.MethodPost, "/apps/shop/services/api/stop?copy="+copyID, nil), "shop", "api", "stop")
	return w.Code, w.Body.String()
}

// fix3NothingChanged fails the test when a copy stop queued a removal, ran docker, held a service or wrote an audit
// entry.
func fix3NothingChanged(t *testing.T, e *testEnv, stopped *[]string, calls func() []string) {
	t.Helper()
	if len(*stopped) != 0 || len(calls()) != 0 || len(lcHeld(t, e)) != 0 {
		t.Errorf("something changed: removals %q, docker calls %q, holds %v", *stopped, calls(), lcHeld(t, e))
	}
	for _, a := range []string{"lifecycle_stop_replica", "lifecycle_stop"} {
		if rows := secAuditRows(t, e, a); len(rows) != 0 {
			t.Errorf("%s audit entries %+v", a, rows)
		}
	}
}

// While the container list is capped (more than 500 containers), "Stop this copy" and ±1 replica answer 409 and
// change nothing: no removal or nudge is queued, no docker call runs, no audit entry is written. The cap is
// checked before whether the copy still runs.
func TestFix3CopyActionsRefusedOnACappedContainerList(t *testing.T) {
	both := []monitor.ServiceStatus{
		{Service: "api", ContainerID: lcAPI1, State: "running"},
		{Service: "api", ContainerID: lcAPI2, State: "running"},
	}
	for _, c := range []struct{ name, copyID string }{{"a running copy", lcAPI2}, {"a copy the list doesn't show", lcWorker}} {
		t.Run("stop this copy: "+c.name, func(t *testing.T) {
			calls := lcDocker(t, "")
			e, wd := lcEnv(t, false)
			var stopped []string
			e.srv.replicaStopper = func(_, _, id string) { stopped = append(stopped, id) }
			e.srv.snapFn = fix3Snapshot(wd, true, both...)
			if code, body := fix3CopyStop(e, c.copyID); code != http.StatusConflict || strings.TrimSpace(body) != fix3NotListed {
				t.Fatalf("status %d body %q, want 409 %q", code, body, fix3NotListed)
			}
			fix3NothingChanged(t, e, &stopped, calls)
		})
	}
	for _, dir := range []string{"up", "down"} {
		t.Run("replica "+dir, func(t *testing.T) {
			e, wd := lcEnv(t, false)
			e.srv.scaling = scale.NewStore(e.srv.db)
			if err := e.srv.scaling.SavePolicy(context.Background(), scale.Key{App: "shop", Service: "api"}, enabledTestPolicy()); err != nil {
				t.Fatal(err)
			}
			var nudged []int
			e.srv.SetReplicaNudger(func(_, _ string, d int) { nudged = append(nudged, d) })
			e.srv.snapFn = fix3Snapshot(wd, true, both...)
			if code, body := fix2Nudge(e, "api", dir); code != http.StatusConflict || strings.TrimSpace(body) != fix3NotListed {
				t.Fatalf("status %d body %q, want 409 %q", code, body, fix3NotListed)
			}
			if len(nudged) != 0 {
				t.Fatalf("nudges queued: %v", nudged)
			}
			if rows := secAuditRows(t, e, "scale_nudge_"+dir); len(rows) != 0 {
				t.Fatalf("audit entries %+v", rows)
			}
			// A complete list takes the nudge.
			e.srv.snapFn = fix3Snapshot(wd, false, both...)
			if code, _ := fix2Nudge(e, "api", dir); code != http.StatusSeeOther || len(nudged) != 1 {
				t.Fatalf("with a complete list: %d, nudges %v", code, nudged)
			}
		})
	}
}

// "Stop this copy" on a copy that is not a running copy of the service (gone from the list, or stopped) answers 409
// and changes nothing. On the last running copy it stops the whole service, which holds it, as before; with more
// than one running copy it queues the removal of that copy.
func TestFix3StopThisCopyOfACopyNoLongerRunning(t *testing.T) {
	const gone = "this copy is no longer running; reload the page"
	for _, c := range []struct {
		name   string
		copyID string
		svcs   []monitor.ServiceStatus
	}{
		{"not in the list", lcWorker, []monitor.ServiceStatus{
			{Service: "api", ContainerID: lcAPI1, State: "running"},
			{Service: "api", ContainerID: lcAPI2, State: "running"},
		}},
		{"stopped", lcAPI2, []monitor.ServiceStatus{
			{Service: "api", ContainerID: lcAPI1, State: "running"},
			{Service: "api", ContainerID: lcAPI2, State: "exited"},
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := lcDocker(t, "")
			e, wd := lcEnv(t, false)
			var stopped []string
			e.srv.replicaStopper = func(_, _, id string) { stopped = append(stopped, id) }
			e.srv.snapFn = fix3Snapshot(wd, false, c.svcs...)
			if code, body := fix3CopyStop(e, c.copyID); code != http.StatusConflict || strings.TrimSpace(body) != gone {
				t.Fatalf("status %d body %q, want 409 %q", code, body, gone)
			}
			fix3NothingChanged(t, e, &stopped, calls)
		})
	}
	t.Run("the last running copy", func(t *testing.T) {
		calls := lcDocker(t, "")
		e, wd := lcEnv(t, false)
		var stopped []string
		e.srv.replicaStopper = func(_, _, id string) { stopped = append(stopped, id) }
		e.srv.snapFn = fix3Snapshot(wd, false,
			monitor.ServiceStatus{Service: "api", ContainerID: lcAPI1, State: "running"},
			monitor.ServiceStatus{Service: "api", ContainerID: lcAPI2, State: "exited"})
		code, body := fix3CopyStop(e, lcAPI1)
		if code != http.StatusOK || fix3Last(body) != "[done]" || len(stopped) != 0 {
			t.Fatalf("status %d removals %q:\n%s", code, stopped, body)
		}
		if got := calls(); len(got) != 1 || !strings.HasSuffix(got[0], " stop -- api") {
			t.Fatalf("docker calls %q, want the service's stop", got)
		}
		if held := lcHeld(t, e); !held[selfheal.Key{App: "shop", Service: "api"}] {
			t.Fatalf("the service is not held: %v", held)
		}
	})
	t.Run("one of several running copies", func(t *testing.T) {
		calls := lcDocker(t, "")
		e, wd := lcEnv(t, false)
		var stopped []string
		e.srv.replicaStopper = func(_, _, id string) { stopped = append(stopped, id) }
		e.srv.snapFn = fix3Snapshot(wd, false,
			monitor.ServiceStatus{Service: "api", ContainerID: lcAPI1, State: "running"},
			monitor.ServiceStatus{Service: "api", ContainerID: lcAPI2, State: "running"})
		code, body := fix3CopyStop(e, lcAPI2)
		if code != http.StatusOK || !strings.HasPrefix(body, "Stopping this copy of api") || len(stopped) != 1 || stopped[0] != lcAPI2 {
			t.Fatalf("status %d removals %q body %q", code, stopped, body)
		}
		if len(calls()) != 0 || len(lcHeld(t, e)) != 0 {
			t.Fatalf("docker calls %q, holds %v", calls(), lcHeld(t, e))
		}
		if rows := secAuditRows(t, e, "lifecycle_stop_replica"); len(rows) != 1 || rows[0].Outcome != string(audit.OK) {
			t.Fatalf("audit entries %+v", rows)
		}
	})
}

// An operator action's deploy record is closed before its client has read the action's output: with the client
// reading nothing from docker's first line on, the record is written all the same.
func TestFix3LifecycleRecordClosedBeforeASlowClientReadTheOutput(t *testing.T) {
	for _, c := range []struct{ name, action, query string }{
		{"stop", "stop", ""},
		{"restart, all at once", "restart", "now=1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			setStreamKeepalive(t, time.Hour)
			calls := lcDocker(t, "case \"$*\" in *' "+c.action+"'*) echo STALL ;; esac\n")
			e, wd := lcEnv(t, false)
			e.srv.snapFn = lcSlotSnapshot(calls, wd)
			path := "/apps/shop/" + c.action
			if c.query != "" {
				path += "?" + c.query
			}
			body := stallRun(t, e.srv.runner.Semaphore(), "STALL", func(w http.ResponseWriter) {
				e.srv.runLifecycle(w, httptest.NewRequest(http.MethodPost, path, nil), "shop", "", c.action)
			}, func() string {
				var finished int64
				var outcome string
				if err := e.srv.db.QueryRow(`SELECT finished_at, outcome FROM deploys ORDER BY id DESC LIMIT 1`).Scan(&finished, &outcome); err != nil {
					return "no deploy record: " + err.Error()
				}
				if finished == 0 || outcome != "ok" {
					return fmt.Sprintf("the deploy record is still open (finished_at %d, outcome %q)", finished, outcome)
				}
				return ""
			})
			if last := fix3Last(body); last != "[done]" {
				t.Fatalf("last line %q:\n%s", last, body)
			}
		})
	}
}
