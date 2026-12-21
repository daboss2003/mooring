package web

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/secret"
)

// waitSlotWaiter returns once a goroutine waits for the docker slot with fn on its stack (a function name as a
// goroutine dump shows it): past every check made before that wait.
func waitSlotWaiter(t *testing.T, fn string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		buf := make([]byte, 8<<20)
		buf = buf[:runtime.Stack(buf, true)]
		for _, g := range strings.Split(string(buf), "\n\n") {
			if strings.Contains(g, "dockerexec.(*Semaphore).Acquire") && strings.Contains(g, fn) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("nothing waits for the docker slot in %s", fn)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

type lcResult struct {
	code int
	body string
}

// lcStart runs one lifecycle action on the app "shop" in the background; the channel gets its answer.
func lcStart(e *testEnv, service, action, query string) <-chan lcResult {
	done := make(chan lcResult, 1)
	go func() {
		code, body := lcDoCode(e, service, action, query)
		done <- lcResult{code, body}
	}()
	return done
}

// lcWait waits at most d for an answer of lcStart.
func lcWait(t *testing.T, done <-chan lcResult, d time.Duration, what string) lcResult {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(d):
		t.Fatalf("%s: no answer within %s", what, d)
		return lcResult{}
	}
}

// lcSlotSnapshot is the app "shop" with two copies of api (one stopped), so the per-copy actions apply.
func lcSlotSnapshot(calls func() []string, wd string) func() *monitor.Snapshot {
	return lcSnapshots(calls, wd, []monitor.ServiceStatus{
		{Service: "store", ContainerID: lcStore, State: "running"},
		{Service: "api", ContainerID: lcAPI1, State: "running"},
		{Service: "api", ContainerID: lcAPI2, State: "exited"},
		{Service: "worker", ContainerID: lcWorker, State: "running"},
	})
}

// The round 8 re-audit's L1: runLifecycle refuses an action while a deploy of the app runs, but an action that
// passed that check can then wait for the docker slot (another app's long action holds it) while a deploy of the
// app begins. Once it has the slot it asks again, before its docker call: a deploy that began meanwhile refuses
// it there, paced or all at once, per copy or not, and it makes no docker call. Once the deploy ended, the same
// action runs.
func TestLifecycleChecksForADeployAgainOnceItHasTheSlot(t *testing.T) {
	blocked := func(action string) string { return "[failed: " + actionBlocked(action, deployRunningReason) + "]" }
	notStarted := "not started: " + deployRunningReason
	for _, c := range []struct {
		name, service, action, query string
		waitIn                       string // where the action waits for the slot
		want                         string
	}{
		{"app restart, paced", "", "restart", "", "(*rolloutRun).acquireSlot", "[failed: store: " + notStarted + "; api: " + notStarted + "; worker: " + notStarted + "]"},
		{"app restart, all at once", "", "restart", "now=1", "(*Server).lifecycleSlot", blocked("restart")},
		{"app redeploy, all at once", "", "redeploy", "now=1", "(*Server).lifecycleSlot", blocked("redeploy")},
		{"service start, all at once", "api", "start", "now=1", "(*Server).lifecycleSlot", blocked("start")},
		{"copy restart, paced", "api", "restart", "copy=" + lcAPI1, "(*rolloutRun).acquireSlot", "[failed: api: " + notStarted + "]"},
		{"copy start, all at once", "api", "start", "copy=" + lcAPI2 + "&now=1", "(*Server).lifecycleSlot", blocked("start")},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := lcDocker(t, "")
			e, wd := lcEnv(t, true)
			e.srv.snapFn = lcSlotSnapshot(calls, wd)
			sem := e.srv.runner.Semaphore()
			if err := sem.Acquire(context.Background()); err != nil {
				t.Fatal(err)
			}
			done := lcStart(e, c.service, c.action, c.query)
			waitSlotWaiter(t, c.waitIn)
			ms := markDeployOf(t, e, "shop") // the deploy's stop step, while the action waits for the slot
			sem.Release()
			r := lcWait(t, done, 30*time.Second, "the action")
			if r.code != http.StatusOK || !strings.Contains(r.body, c.want) {
				t.Fatalf("%d %q\nwant %q", r.code, r.body, c.want)
			}
			if got := calls(); len(got) != 0 {
				t.Fatalf("the refused action made a docker call: %q", got)
			}
			e.srv.finishMountStops(ms, false, func(string) {})
			if code, body := lcDoCode(e, c.service, c.action, c.query); code != http.StatusOK || !strings.Contains(body, "[done") || len(calls()) == 0 {
				t.Fatalf("after the deploy the action runs: %d %q %q", code, body, calls())
			}
		})
	}
}

// The round 8 re-audit's L5: an app delete marks the app from before its `down --volumes` to its end. Every
// start, restart and redeploy of the app is refused at once meanwhile (409, "this app is being deleted"), and a
// paced restart that passed runLifecycle's check before the delete began, and was waiting for the docker slot,
// is refused once it has the slot: nothing starts containers of the app, or creates its volumes, around the
// delete's `down`. The mark ends with the delete.
func TestAppDeleteRefusesLifecycleActionsUntilItEnds(t *testing.T) {
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, true)
	e.srv.snapFn = lcSlotSnapshot(calls, wd)
	sem := e.srv.runner.Semaphore()
	if err := sem.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	restart := lcStart(e, "", "restart", "")
	waitSlotWaiter(t, "(*rolloutRun).acquireSlot")
	type delResult struct {
		gateErr error
		errs    []error
	}
	deleted := make(chan delResult, 1)
	go func() {
		gateErr, errs := e.srv.teardownApp(context.Background(), "shop")
		deleted <- delResult{gateErr, errs}
	}()
	waitSlotWaiter(t, "(*Server).teardownApp")

	for _, c := range []struct{ service, action, query string }{
		{"", "start", ""}, {"", "restart", ""}, {"", "redeploy", ""},
		{"", "start", "now=1"}, {"", "restart", "now=1"}, {"", "redeploy", "now=1"},
		{"api", "start", ""}, {"api", "redeploy", "now=1"},
		{"api", "restart", "copy=" + lcAPI1}, {"api", "start", "copy=" + lcAPI2 + "&now=1"},
	} {
		r := lcWait(t, lcStart(e, c.service, c.action, c.query), 5*time.Second, fmt.Sprintf("%+v during the delete", c))
		if want := actionBlocked(c.action, appDeletingReason) + "\n"; r.code != http.StatusConflict || r.body != want {
			t.Fatalf("%+v during the delete: %d %q, want 409 %q", c, r.code, r.body, want)
		}
	}

	sem.Release()
	r := lcWait(t, restart, 30*time.Second, "the waiting restart")
	if want := "not started: " + appDeletingReason; r.code != http.StatusOK || !strings.Contains(r.body, want) {
		t.Fatalf("the restart that waited for the slot: %d %q, want %q", r.code, r.body, want)
	}
	var d delResult
	select {
	case d = <-deleted:
	case <-time.After(30 * time.Second):
		t.Fatal("the delete never ended")
	}
	if d.gateErr != nil || len(d.errs) != 0 {
		t.Fatalf("delete: %v %v", d.gateErr, d.errs)
	}
	if got := calls(); len(got) != 1 || !strings.HasSuffix(got[0], " down --volumes --remove-orphans") {
		t.Fatalf("docker calls = %q, want only the delete's down", got)
	}
	if e.srv.lifecycleBlock("shop") != "" {
		t.Fatal("the delete's mark must end with it")
	}
}

// The delete's mark ends however the delete ends: a `down` that failed (nothing deleted) leaves no mark, and the
// app's actions run again; a delete that couldn't have the git-deploy gate never set one.
func TestAppDeleteMarkEndsWhenTheDeleteFails(t *testing.T) {
	calls := lcDocker(t, lcFailOn(" down "))
	e, wd := lcEnv(t, false)
	e.srv.snapFn = lcSlotSnapshot(calls, wd)
	if gateErr, _ := e.srv.teardownApp(context.Background(), "shop"); gateErr == nil {
		t.Fatal("the test's premise: the down fails")
	}
	if e.srv.deleteRunning("shop") {
		t.Fatal("a failed delete left its mark")
	}
	if code, body := lcDoCode(e, "", "restart", "now=1"); code != http.StatusOK || !strings.Contains(body, "[done]") {
		t.Fatalf("after a failed delete the app's actions run: %d %q", code, body)
	}

	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("gate")
	}
	defer e.srv.gitDeploy.Release()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if gateErr, _ := e.srv.teardownApp(ctx, "shop"); gateErr == nil {
		t.Fatal("the test's premise: the gate is busy")
	}
	if e.srv.deleteRunning("shop") {
		t.Fatal("a delete that never began left a mark")
	}
}

// Review mode (compose_validation.mode: review) waives the validator's findings for an operator's start,
// restart and redeploy (a warning, and the action runs), but not the fill and work limits (Violation.Hard): an
// action whose compose file is over one is refused with the finding, never with the review-mode warning, and
// makes no docker call.
func TestLifecycleInReviewModeIsRefusedOverTheFillLimit(t *testing.T) {
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, false)
	e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}})
	e.srv.cfg.ComposeValidation.Mode = "review"
	if _, err := e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "BIG", Value: secret.New(strings.Repeat("x", 1<<20))}}, "op"); err != nil {
		t.Fatal(err)
	}
	var env strings.Builder
	for i := range 17 { // 17 MiB once filled in: over the 16 MiB fill limit
		fmt.Fprintf(&env, "      A%d: ${BIG}\n", i)
	}
	if err := e.srv.writeComposeFile("shop", []byte("services:\n  api:\n    image: nginx:1.27\n    environment:\n"+env.String())); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ action, query string }{{"start", "now=1"}, {"restart", "now=1"}, {"redeploy", "now=1"}, {"restart", ""}} {
		code, body := lcDoCode(e, "api", c.action, c.query)
		if code != http.StatusUnprocessableEntity || !strings.HasPrefix(body, c.action+" blocked by the compose validator:\n  - ") ||
			!strings.Contains(body, "more than 16 MiB together once their variables are filled in") || strings.Contains(strings.ToLower(body), "review mode") {
			t.Fatalf("%+v over the fill limit in review mode: %d %q", c, code, body)
		}
	}
	if got := calls(); len(got) != 0 {
		t.Fatalf("a refused action made a docker call: %q", got)
	}

	// A finding review mode waives: a warning, and the action runs.
	if err := e.srv.writeComposeFile("shop", []byte("services:\n  api:\n    image: nginx:1.27\n    privileged: true\n")); err != nil {
		t.Fatal(err)
	}
	if !e.srv.validateAppCompose("shop", e.srv.composeEnv(&monitor.App{Project: "shop", WorkingDir: wd})).Refused(false) {
		t.Fatal("the test's premise: privileged: true is a validator finding")
	}
	code, body := lcDoCode(e, "api", "restart", "now=1")
	if code != http.StatusOK || !strings.Contains(body, "WARNING (review mode): compose has 1 validator finding(s); proceeding.") || !strings.Contains(body, "[done]") {
		t.Fatalf("a waived finding: %d %q", code, body)
	}
}
