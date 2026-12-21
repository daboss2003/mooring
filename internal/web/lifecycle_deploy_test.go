package web

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/startgate"
)

// lcDoCode is lcDo with the response's status code.
func lcDoCode(e *testEnv, service, action, query string) (int, string) {
	path := "/apps/shop/" + action
	if service != "" {
		path = "/apps/shop/services/" + service + "/" + action
	}
	if query != "" {
		path += "?" + query
	}
	w := httptest.NewRecorder()
	e.srv.runLifecycle(w, httptest.NewRequest(http.MethodPost, path, nil), "shop", service, action)
	return w.Code, w.Body.String()
}

// deployRefusal is what an operator's start, restart or redeploy answers while a deploy of the app runs.
func deployRefusal(action string) string {
	return action + " blocked: a deploy of this app is running; try again when it ends\n"
}

// markDeployOf puts slug where a deploy's stop step puts it (the deploy's first step that changes anything)
// and returns the record whose finishMountStops ends it.
func markDeployOf(t *testing.T, e *testEnv, slug string) *mountStops {
	t.Helper()
	ms := &mountStops{slug: slug}
	if err := e.srv.stopMountConflicts(context.Background(), ms, nil, func(string) {}); err != nil {
		t.Fatal(err)
	}
	return ms
}

// While a deploy of the app runs (from its stop step to its end), every operator action that starts containers
// is refused with 409, before any docker call: app and service starts, restarts and redeploys, paced or all at
// once, and the per-copy starts and restarts of a scaled service. A stop works. A deploy of another app
// refuses nothing, and once the deploy ends the actions work again.
func TestLifecycleRefusedWhileADeployOfTheAppRuns(t *testing.T) {
	cases := []struct{ service, action, query string }{
		{"", "start", ""}, {"", "restart", ""}, {"", "redeploy", ""},
		{"", "start", "now=1"}, {"", "restart", "now=1"}, {"", "redeploy", "now=1"},
		{"api", "start", ""}, {"api", "restart", ""}, {"api", "redeploy", ""},
		{"api", "restart", "copy=" + lcAPI1}, {"api", "start", "copy=" + lcAPI2},
		{"api", "restart", "copy=" + lcAPI1 + "&now=1"}, {"api", "start", "copy=" + lcAPI2 + "&now=1"},
	}
	for _, paced := range []bool{false, true} {
		t.Run(map[bool]string{false: "all at once", true: "paced"}[paced], func(t *testing.T) {
			testLifecycleRefusedWhileADeployRuns(t, paced, cases)
		})
	}
}

func testLifecycleRefusedWhileADeployRuns(t *testing.T, paced bool, cases []struct{ service, action, query string }) {
	{
		calls := lcDocker(t, "")
		e, wd := lcEnv(t, paced)
		e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{
			{Service: "store", ContainerID: lcStore, State: "running"},
			{Service: "api", ContainerID: lcAPI1, State: "running"},
			{Service: "api", ContainerID: lcAPI2, State: "exited"},
			{Service: "worker", ContainerID: lcWorker, State: "running"},
		})
		ms := markDeployOf(t, e, "shop")
		for _, c := range cases {
			code, body := lcDoCode(e, c.service, c.action, c.query)
			if code != http.StatusConflict || body != deployRefusal(c.action) {
				t.Fatalf("paced %v, %+v: %d %q", paced, c, code, body)
			}
		}
		if got := calls(); len(got) != 0 {
			t.Fatalf("paced %v: a refused action makes no docker call: %q", paced, got)
		}
		// A stop is never refused.
		if code, body := lcDoCode(e, "", "stop", ""); code != http.StatusOK || !strings.Contains(body, "[done]") || len(calls()) != 1 || !strings.HasSuffix(calls()[0], " stop") {
			t.Fatalf("paced %v: the stop must run: %d %q %q", paced, code, body, calls())
		}
		// Another app's deploy refuses nothing of this app's.
		e.srv.finishMountStops(ms, false, func(string) {})
		other := markDeployOf(t, e, "blog")
		if code, body := lcDoCode(e, "", "restart", "now=1"); code != http.StatusOK || !strings.Contains(body, "[done]") {
			t.Fatalf("paced %v: a deploy of another app must not refuse it: %d %q", paced, code, body)
		}
		e.srv.finishMountStops(other, false, func(string) {})
		if e.srv.deployRunning("shop") || e.srv.deployRunning("blog") {
			t.Fatal("the marks must end with the deploys")
		}
	}
}

// The mark is the deploy's own: a real deploy refuses an operator restart from its stop step (here: as it
// extracts the new release, the app's previous compose file still in place) until it ends, whatever the
// outcome, and a restart after it runs.
func TestDeployRefusesAnOperatorRestartUntilItEnds(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "deploy succeeds", true: "deploy fails"}[fail], func(t *testing.T) {
			web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
			m := newMountDeploy(t, web)
			web.Mounts = []fakeMount{m.bind("cache", true)}
			m.e.srv.snapFn = func() *monitor.Snapshot {
				return &monitor.Snapshot{At: time.Now(), DockerOK: true, Apps: []monitor.App{{Project: "shop",
					Services: []monitor.ServiceStatus{{Service: "web", ContainerID: webID, State: "running"}}}}}
			}
			// The app as an earlier deploy left it: its compose file in place.
			if err := m.e.srv.writeComposeFile("shop", []byte("services:\n  web:\n    image: alpine:3\n")); err != nil {
				t.Fatal(err)
			}
			if fail {
				// A link where the checkout writes a file: the extraction fails.
				if err := os.Symlink("/nonexistent", filepath.Join(m.rd, "mooring.yaml")); err != nil {
					t.Fatal(err)
				}
			}
			var mu sync.Mutex
			var during []string
			m.probe = func(l string) {
				if strings.HasPrefix(l, "extracting ") {
					code, body := lcDoCode(m.e, "", "restart", "now=1")
					mu.Lock()
					during = append(during, http.StatusText(code)+": "+body)
					mu.Unlock()
				}
			}
			err := m.deploy(t, mountReleaseYAML("          - {source: data, target: /data}\n"))
			if (err != nil) != fail {
				t.Fatalf("deploy: %v\n%s", err, m.output())
			}
			mu.Lock()
			defer mu.Unlock()
			if want := http.StatusText(http.StatusConflict) + ": " + deployRefusal("restart"); len(during) != 1 || during[0] != want {
				t.Fatalf("during the deploy: %q, want %q\n%s", during, want, m.output())
			}
			if m.index(" restart", true) >= 0 {
				t.Fatalf("the refused restart made a docker call:\n%s", strings.Join(m.docker.calls(), "\n"))
			}
			if m.e.srv.deployRunning("shop") {
				t.Fatal("the mark must end with the deploy")
			}
			code, body := lcDoCode(m.e, "", "restart", "now=1")
			if code != http.StatusOK || !strings.Contains(body, "[done]") || m.index(" restart", true) < 0 {
				t.Fatalf("after the deploy the restart runs: %d %q\n%s", code, body, strings.Join(m.docker.calls(), "\n"))
			}
		})
	}
}

// A paced operator action checks again before each step: a deploy of the app that begins while it runs stops
// it there, and the services left are reported as not started, with the reason.
func TestPacedLifecycleStopsWhenADeployOfTheAppBegins(t *testing.T) {
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, true)
	snaps := lcSnapshots(calls, wd, []monitor.ServiceStatus{
		{Service: "store", ContainerID: lcStore, State: "running"},
		{Service: "api", ContainerID: lcAPI1, State: "running"},
		{Service: "worker", ContainerID: lcWorker, State: "running"},
	})
	var ms *mountStops
	e.srv.snapFn = func() *monitor.Snapshot {
		if ms == nil && len(calls()) > 0 {
			ms = markDeployOf(t, e, "shop") // the deploy's stop step, right after the first step's docker call
		}
		return snaps()
	}
	code, body := lcDoCode(e, "", "restart", "")
	if got := calls(); len(got) != 1 || got[0] != "restart -- "+lcStore {
		t.Fatalf("only the first step runs: %q\n%s", got, body)
	}
	for _, want := range []string{"⚠ api: not started: a deploy of this app is running; try again when it ends", "⚠ worker: not started: a deploy of this app is running; try again when it ends"} {
		if code != http.StatusOK || !strings.Contains(body, want) {
			t.Fatalf("output lacks %q (%d):\n%s", want, code, body)
		}
	}
	e.srv.finishMountStops(ms, false, func(string) {})
	// Nothing started at all (the deploy began before the first step): the action failed.
	ms = nil
	e.srv.snapFn = snaps
	ms = markDeployOf(t, e, "shop")
	defer e.srv.finishMountStops(ms, false, func(string) {})
	w := httptest.NewRecorder()
	e.srv.pacedCopyAction(context.Background(), lifecycleReq{project: "shop", service: "api", action: "restart", actor: "op"}, e.srv.currentDef("shop"), lcAPI1,
		func(l string) { _, _ = w.WriteString(l + "\n") })
	if got := w.Body.String(); !strings.Contains(got, "[failed: api: not started: a deploy of this app is running; try again when it ends]") || len(calls()) != 1 {
		t.Fatalf("a copy action the deploy cut off fails, with the reason:\n%s\n%q", got, calls())
	}
}

// An app whose record says it can't be started (its .env refused) gets its record checked again after an
// operator's start, restart or redeploy that worked, paced or not: fixed meanwhile, the notice goes. While the
// deploy gate is busy the record is left for the deploy to refresh, and a log line says so; a failed action
// leaves the record alone.
func TestLifecycleChecksTheAppRulesRecordAgain(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		action, query string
		paced         bool
	}{
		{"start", "", false}, {"restart", "", false}, {"redeploy", "", false},
		{"start", "", true}, {"restart", "", true},
	} {
		t.Run(tc.action+map[bool]string{false: "", true: " paced"}[tc.paced], func(t *testing.T) {
			calls := lcDocker(t, "")
			e, logs := rulesEnv(t, repoMooringYAML)
			if tc.paced {
				e.srv.startGate = startgate.New(startgate.DefaultConfig(2))
			}
			wd := e.srv.appRunDir("shop")
			if err := os.MkdirAll(wd, 0o700); err != nil {
				t.Fatal(err)
			}
			refusedDotEnvs["a link"].plant(t, wd)
			e.srv.MigrateComposeFiles(ctx)
			if rec := readRules(t, e); !rec.DotEnvRefused() {
				t.Fatalf("the test's premise: a refused .env is recorded: %+v", rec)
			}
			e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "web", ContainerID: lcStore, State: "running"}})
			// Refused (the .env is still a link): the record stays.
			if code, body := lcDoCode(e, "", tc.action, tc.query); code != http.StatusConflict || !strings.Contains(body, ".env in the app directory is a symbolic link") {
				t.Fatalf("with the .env refused: %d %q", code, body)
			}
			if rulesRecordGone(t, e) {
				t.Fatal("a refused action leaves the record")
			}
			if err := os.Remove(filepath.Join(wd, ".env")); err != nil {
				t.Fatal(err)
			}
			// The deploy gate is busy: the record is left, with a log line.
			if !e.srv.gitDeploy.TryAcquire() {
				t.Fatal("gate")
			}
			if code, body := lcDoCode(e, "", tc.action, tc.query); code != http.StatusOK || !strings.Contains(body, "[done") {
				t.Fatalf("%s: %d %q", tc.action, code, body)
			}
			e.srv.gitDeploy.Release()
			if rulesRecordGone(t, e) {
				t.Fatal("while the deploy gate is busy the record is left for the deploy")
			}
			if !strings.Contains(logs.String(), "the record of what keeps the app from running was not checked again") {
				t.Fatalf("a log line must say it:\n%s", logs)
			}
			// The gate free: the record goes.
			if code, body := lcDoCode(e, "", tc.action, tc.query); code != http.StatusOK || !strings.Contains(body, "[done") {
				t.Fatalf("%s: %d %q", tc.action, code, body)
			}
			if !rulesRecordGone(t, e) {
				t.Fatalf("after a %s that worked the fixed app's record goes: %+v", tc.action, readRules(t, e))
			}
		})
	}
}

// A record that says the app can be started (next_deploy) isn't checked again after a start: nothing a start
// shows changes it. A deploy refreshes it.
func TestLifecycleLeavesANextDeployRecord(t *testing.T) {
	ctx := context.Background()
	calls := lcDocker(t, "")
	e, _ := rulesEnv(t, setupDockerignoreYAML)
	e.srv.MigrateComposeFiles(ctx)
	rec := readRules(t, e)
	if rec.Kind != AppRulesNextDeploy {
		t.Fatalf("the test's premise: %+v", rec)
	}
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, nil))
	e.srv.snapFn = lcSnapshots(calls, e.srv.appRunDir("shop"), []monitor.ServiceStatus{{Service: "web", ContainerID: lcStore, State: "running"}})
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("gate")
	}
	defer e.srv.gitDeploy.Release()
	if code, body := lcDoCode(e, "", "start", ""); code != http.StatusOK || !strings.Contains(body, "[done]") {
		t.Fatalf("start: %d %q", code, body)
	}
	if again := readRules(t, e); again.CheckedAt != rec.CheckedAt || strings.Contains(logs.String(), "not checked again") {
		t.Fatalf("a next_deploy record is left as it is: %+v\n%s", again, logs.String())
	}
}
