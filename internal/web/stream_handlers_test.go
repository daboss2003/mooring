package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/docker"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/sandbox"
)

// keepaliveMark is the start of a line stream's keepalive line (keepaliveLine).
const keepaliveMark = "… still working ("

// setStreamKeepalive sets streamKeepalive to d for the test.
func setStreamKeepalive(t *testing.T, d time.Duration) {
	t.Helper()
	old := streamKeepalive
	streamKeepalive = d
	t.Cleanup(func() { streamKeepalive = old })
}

// runAsync runs h on a goroutine; the channel is closed once h has returned.
func runAsync(h func()) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		h()
	}()
	return done
}

// waitClosed waits at most d for done.
func waitClosed(t *testing.T, done <-chan struct{}, d time.Duration, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s: not done within %s", what, d)
	}
}

// holdSlot takes sem for the test; the returned func gives it back (once).
func holdSlot(t *testing.T, sem *dockerexec.Semaphore) (release func()) {
	t.Helper()
	if err := sem.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	released := false
	release = func() {
		if !released {
			released = true
			sem.Release()
		}
	}
	t.Cleanup(release)
	return release
}

// keepaliveBefore fails the test unless body has a keepalive line before the first end.
func keepaliveBefore(t *testing.T, body, end string) {
	t.Helper()
	keep, at := strings.Index(body, keepaliveMark), strings.Index(body, end)
	if keep < 0 || at < 0 || keep > at {
		t.Fatalf("want a keepalive line before %q:\n%s", end, body)
	}
}

// Every lifecycle path writes a keepalive while it waits for the docker slot: all at once, paced, per copy
// (paced and not), and a stop.
func TestLifecycleKeepaliveWhileWaitingForTheSlot(t *testing.T) {
	for _, c := range []struct {
		name, service, action, query string
		waitIn                       string // where the action waits for the slot
	}{
		{"compose restart", "", "restart", "now=1", "(*Server).lifecycleSlot"},
		{"service start", "api", "start", "now=1", "(*Server).lifecycleSlot"},
		{"redeploy", "", "redeploy", "now=1", "(*Server).lifecycleSlot"},
		{"stop", "", "stop", "", "(*Server).runLifecycle"},
		{"copy restart, paced", "api", "restart", "copy=" + lcAPI2, "(*rolloutRun).acquireSlot"},
		{"copy restart, all at once", "api", "restart", "copy=" + lcAPI2 + "&now=1", "(*Server).lifecycleSlot"},
		{"paced restart", "", "restart", "", "(*rolloutRun).acquireSlot"},
	} {
		t.Run(c.name, func(t *testing.T) {
			setStreamKeepalive(t, 20*time.Millisecond)
			calls := lcDocker(t, "")
			e, wd := lcEnv(t, true)
			e.srv.snapFn = lcSlotSnapshot(calls, wd)
			release := holdSlot(t, e.srv.runner.Semaphore())
			done := lcStart(e, c.service, c.action, c.query)
			waitSlotWaiter(t, c.waitIn)
			time.Sleep(100 * time.Millisecond)
			release()
			r := lcWait(t, done, 30*time.Second, "the action")
			if r.code != http.StatusOK {
				t.Fatalf("%d %q", r.code, r.body)
			}
			keepaliveBefore(t, r.body, "[done")
		})
	}
}

// The records and the audit entry written after a lifecycle action are written when the client left during it.
func TestLifecycleRecordsAfterTheClientLeft(t *testing.T) {
	for _, c := range []struct {
		name, service, query, audit string
		deployRecord                bool
	}{
		{"app restart", "", "now=1", "lifecycle_restart", true},
		{"copy restart", "api", "copy=" + lcAPI2 + "&now=1", "lifecycle_restart_copy", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := lcDocker(t, "sleep 0.2\n")
			e, wd := lcEnv(t, true)
			e.srv.snapFn = lcSlotSnapshot(calls, wd)
			path := "/apps/shop/restart?" + c.query
			if c.service != "" {
				path = "/apps/shop/services/" + c.service + "/restart?" + c.query
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			time.AfterFunc(50*time.Millisecond, cancel)
			w := httptest.NewRecorder()
			e.srv.runLifecycle(w, httptest.NewRequest(http.MethodPost, path, nil).WithContext(ctx), "shop", c.service, "restart")
			if ctx.Err() == nil {
				t.Fatal("the action ended before the client left")
			}
			if !strings.Contains(w.Body.String(), "[done]") || len(calls()) != 1 {
				t.Fatalf("calls %q body:\n%s", calls(), w.Body.String())
			}
			if rows := secAuditRows(t, e, c.audit); len(rows) != 1 || rows[0].Outcome != string(audit.OK) {
				t.Fatalf("audit rows %s: %+v", c.audit, rows)
			}
			if !c.deployRecord {
				return
			}
			var finished int64
			var outcome string
			if err := e.srv.db.QueryRow(`SELECT finished_at, outcome FROM deploys ORDER BY id DESC LIMIT 1`).Scan(&finished, &outcome); err != nil {
				t.Fatal(err)
			}
			if finished == 0 || outcome != "ok" {
				t.Fatalf("deploy record: finished_at %d outcome %q", finished, outcome)
			}
		})
	}
}

// reclaimEnv is a server whose write plane runs the fake docker CLI (lcDocker with extra).
func reclaimEnv(t *testing.T, extra string) *testEnv {
	t.Helper()
	lcDocker(t, extra)
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	return e
}

func reclaimRequest(ctx context.Context) *http.Request {
	return httptest.NewRequest(http.MethodPost, "/server/reclaim-disk", nil).WithContext(ctx)
}

// Disk reclaim writes a keepalive while it waits for the docker slot.
func TestReclaimDiskKeepalive(t *testing.T) {
	setStreamKeepalive(t, 20*time.Millisecond)
	e := reclaimEnv(t, "")
	release := holdSlot(t, e.srv.runner.Semaphore())
	w := httptest.NewRecorder()
	done := runAsync(func() { e.srv.handleReclaimDisk(w, reclaimRequest(context.Background())) })
	waitSlotWaiter(t, "(*Server).handleReclaimDisk")
	time.Sleep(100 * time.Millisecond)
	release()
	waitClosed(t, done, 30*time.Second, "reclaim")
	keepaliveBefore(t, w.Body.String(), "[done]")
}

// Disk reclaim runs to its end when the client leaves during it, and is audited.
func TestReclaimDiskOutlivesTheRequest(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "pruned")
	e := reclaimEnv(t, "case \"$1 $2\" in 'image prune') sleep 0.3; touch '"+marker+"' ;; esac\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(50*time.Millisecond, cancel)
	w := httptest.NewRecorder()
	e.srv.handleReclaimDisk(w, reclaimRequest(ctx))
	if ctx.Err() == nil {
		t.Fatal("the reclaim ended before the client left")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the prune was stopped: %v\n%s", err, w.Body.String())
	}
	if rows := secAuditRows(t, e, "disk_reclaim"); len(rows) != 1 || rows[0].Outcome != string(audit.OK) {
		t.Fatalf("audit rows: %+v\n%s", rows, w.Body.String())
	}
}

// The legacy provision deploy writes a keepalive while it waits for the docker slot, and runs to its end (up,
// record, audit) when the client leaves during that wait.
func TestProvisionDeployKeepaliveAndOutlivesTheRequest(t *testing.T) {
	setStreamKeepalive(t, 20*time.Millisecond)
	marker := filepath.Join(t.TempDir(), "up")
	lcDocker(t, "case \"$*\" in *' up -d --remove-orphans'*) sleep 0.3; touch '"+marker+"' ;; esac\n")
	e, _ := lcEnv(t, false)
	if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
		t.Fatal(err)
	}
	release := holdSlot(t, e.srv.runner.Semaphore())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequest(http.MethodPost, "/apps/shop/provision-deploy", nil).WithContext(ctx)
	r.SetPathValue("project", "shop")
	w := httptest.NewRecorder()
	done := runAsync(func() { e.srv.handleProvisionDeploy(w, r) })
	waitSlotWaiter(t, "(*Server).handleProvisionDeploy")
	time.Sleep(100 * time.Millisecond)
	cancel() // the client leaves while the deploy waits for the slot
	release()
	waitClosed(t, done, 30*time.Second, "provision deploy")
	body := w.Body.String()
	keepaliveBefore(t, body, "[done]")
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the up did not run to its end: %v\n%s", err, body)
	}
	if rows := secAuditRows(t, e, "provision_deploy"); len(rows) != 1 || rows[0].Outcome != string(audit.OK) {
		t.Fatalf("audit rows: %+v\n%s", rows, body)
	}
	var outcome string
	if err := e.srv.db.QueryRow(`SELECT outcome FROM deploys ORDER BY id DESC LIMIT 1`).Scan(&outcome); err != nil || outcome != "ok" {
		t.Fatalf("deploy record: %q %v", outcome, err)
	}
}

// setupRunEnv is a server with setup scripts on, a stored script for "shop", a docker slot and a sandbox seam
// whose self-test passes and whose run is run. It returns the form of a confirmed run.
func setupRunEnv(t *testing.T, run func(context.Context) (sandbox.RunResult, error)) (*testEnv, url.Values) {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.cfg.Setup.Enabled = true
	e.srv.dockerSem = dockerexec.NewSemaphore()
	ss := sandbox.ScriptSet{Script: "echo hi", Trigger: "on_demand"}
	if err := e.srv.setupStore.Save(context.Background(), "shop", ss, false); err != nil {
		t.Fatal(err)
	}
	stored, ok, err := e.srv.setupStore.Get("shop")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := os.MkdirAll(e.srv.appRunDir("shop"), 0o700); err != nil {
		t.Fatal(err)
	}
	old := setupSandbox
	t.Cleanup(func() { setupSandbox = old })
	setupSandbox.Available = func() (bool, string) { return true, "" }
	setupSandbox.SelfTest = func(context.Context, sandbox.Config) error { return nil }
	setupSandbox.Run = func(ctx context.Context, _ sandbox.Config, _ sandbox.ScriptSet, _ string) (sandbox.RunResult, error) {
		return run(ctx)
	}
	tok := e.srv.setupConfirm.mint("shop", stored.Checksum(e.srv.setupLimits()))
	return e, url.Values{"confirm_token": {tok}, "confirm_app_id": {"shop"}}
}

func setupRunRequest(ctx context.Context, form url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/apps/shop/setup/run", strings.NewReader(form.Encode())).WithContext(ctx)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("project", "shop")
	return r
}

func setupRunOutcomes(t *testing.T, e *testEnv) []string {
	t.Helper()
	rows, err := e.srv.db.Query(`SELECT outcome FROM setup_runs WHERE slug = 'shop' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var o string
		if err := rows.Scan(&o); err != nil {
			t.Fatal(err)
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// A setup run writes a keepalive while it waits for the docker slot, and runs to its end (the script on a live
// context, the record, the audit) when the client leaves during that wait.
func TestSetupRunKeepaliveAndOutlivesTheRequest(t *testing.T) {
	setStreamKeepalive(t, 20*time.Millisecond)
	runErr := make(chan error, 1)
	e, form := setupRunEnv(t, func(ctx context.Context) (sandbox.RunResult, error) {
		time.Sleep(150 * time.Millisecond)
		runErr <- ctx.Err()
		return sandbox.RunResult{Output: "ran"}, nil
	})
	release := holdSlot(t, e.srv.dockerSem)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := httptest.NewRecorder()
	done := runAsync(func() { e.srv.handleSetupRun(w, setupRunRequest(ctx, form)) })
	waitSlotWaiter(t, "(*Server).handleSetupRun")
	time.Sleep(100 * time.Millisecond)
	cancel() // the client leaves while the run waits for the slot
	release()
	waitClosed(t, done, 30*time.Second, "setup run")
	body := w.Body.String()
	keepaliveBefore(t, body, "[done]")
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("the script ran on a context that ended with the request: %v", err)
		}
	default:
		t.Fatalf("the script did not run:\n%s", body)
	}
	if rows := secAuditRows(t, e, "setup_run"); len(rows) != 1 || rows[0].Outcome != string(audit.OK) {
		t.Fatalf("audit rows: %+v\n%s", rows, body)
	}
	if got := setupRunOutcomes(t, e); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("run records %q", got)
	}
}

// A setup run waits for the docker slot at most setupSlotWait, then is refused: a line, a blocked run record and
// a denied audit entry.
func TestSetupRunSlotWaitIsBounded(t *testing.T) {
	old := setupSlotWait
	setupSlotWait = 50 * time.Millisecond
	t.Cleanup(func() { setupSlotWait = old })
	ran := false
	e, form := setupRunEnv(t, func(context.Context) (sandbox.RunResult, error) {
		ran = true
		return sandbox.RunResult{}, nil
	})
	holdSlot(t, e.srv.dockerSem)
	w := httptest.NewRecorder()
	done := runAsync(func() { e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form)) })
	waitClosed(t, done, 10*time.Second, "setup run")
	body := w.Body.String()
	if !strings.Contains(body, "[blocked: ") || ran {
		t.Fatalf("ran %v:\n%s", ran, body)
	}
	if rows := secAuditRows(t, e, "setup_run"); len(rows) != 1 || rows[0].Outcome != string(audit.Deny) {
		t.Fatalf("audit rows: %+v", rows)
	}
	if got := setupRunOutcomes(t, e); len(got) != 1 || got[0] != "blocked" {
		t.Fatalf("run records %q", got)
	}
}

// The live log stream sends a `: ping` comment while the container writes nothing, never as data.
func TestServiceLogsPing(t *testing.T) {
	setStreamKeepalive(t, 20*time.Millisecond)
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/containers/"+lcAPI1+"/logs") {
			http.NotFound(w, r)
			return
		}
		fl := w.(http.Flusher)
		_, _ = io.WriteString(w, "first line\n") // a TTY container's stream: plain lines
		fl.Flush()
		select {
		case <-time.After(100 * time.Millisecond):
		case <-r.Context().Done():
		}
		_, _ = io.WriteString(w, "last line\n")
	}))
	t.Cleanup(engine.Close)
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.docker = docker.New(strings.TrimPrefix(engine.URL, "http://"))
	e.srv.snapFn = func() *monitor.Snapshot {
		return &monitor.Snapshot{At: time.Now(), DockerOK: true, Apps: []monitor.App{{Project: "shop",
			Services: []monitor.ServiceStatus{{Service: "web", ContainerID: lcAPI1, State: "running"}}}}}
	}
	r := httptest.NewRequest(http.MethodGet, "/apps/shop/services/web/logs", nil)
	r.SetPathValue("project", "shop")
	r.SetPathValue("service", "web")
	w := httptest.NewRecorder()
	e.srv.handleServiceLogs(w, r)
	body := w.Body.String()
	first, ping, last := strings.Index(body, "data: first line\n\n"), strings.Index(body, "\n\n"+pingText), strings.Index(body, "data: last line\n\n")
	if first < 0 || ping < first || last < ping {
		t.Fatalf("want a ping between the two lines:\n%q", body)
	}
	if strings.Contains(body, "data: "+pingText) || strings.Contains(body, "still working") {
		t.Fatalf("a ping went out as data or as a line stream's keepalive:\n%q", body)
	}
	if ct := w.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
}

// pingText is an event stream's keepalive, as the page's EventSource receives it.
const pingText = ": ping\n\n"
