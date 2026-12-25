package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/sandbox"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// lcSlowRun runs one lifecycle action of the app "shop" for a slow client (each write takes delay) and returns
// the body.
func lcSlowRun(e *testEnv, service, action, query string, delay time.Duration) string {
	f := newFakeStream()
	f.delay = delay
	path := "/apps/shop/" + action
	if service != "" {
		path = "/apps/shop/services/" + service + "/" + action
	}
	if query != "" {
		path += "?" + query
	}
	e.srv.runLifecycle(f, httptest.NewRequest(http.MethodPost, path, nil), "shop", service, action)
	return f.body()
}

// An operator action's audit entry is written when its client is slow to take the output: the entry's bound
// (lifecycleAfterWait) starts once the result line is out. Writing the queued docker output to a slow client,
// then the result line, may take longer than that bound. Every path: all at once, a stop, paced (worked, or
// every step failed), and per copy (paced, all at once).
func TestLifecycleAuditWrittenForASlowClient(t *testing.T) {
	for _, c := range []struct {
		name, service, action, query, audit string
		paced, fail                         bool
		want                                audit.Outcome
		verdict                             string
	}{
		{"app restart, all at once", "", "restart", "now=1", "lifecycle_restart", false, false, audit.OK, "[done]"},
		{"app stop", "", "stop", "", "lifecycle_stop", false, false, audit.OK, "[done]"},
		{"app restart, paced", "", "restart", "", "lifecycle_restart", true, false, audit.OK, "[done]"},
		{"app restart, paced, every step failed", "", "restart", "", "lifecycle_restart", true, true, audit.Error, "[failed: "},
		{"copy restart, paced", "api", "restart", "copy=" + lcAPI2, "lifecycle_restart_copy", true, false, audit.OK, "[done]"},
		{"copy restart, all at once", "api", "restart", "copy=" + lcAPI2 + "&now=1", "lifecycle_restart_copy", false, false, audit.OK, "[done]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			setStreamKeepalive(t, time.Hour)
			setLifecycleAfterWait(t, 700*time.Millisecond)
			prints := "seq 1 200"
			if c.fail {
				prints += "; exit 1"
			}
			calls := lcDocker(t, "case \"$*\" in *restart*|*stop*) "+prints+" ;; esac\n")
			e, wd := lcEnv(t, c.paced)
			e.srv.snapFn = lcSlotSnapshot(calls, wd)
			start := time.Now()
			body := lcSlowRun(e, c.service, c.action, c.query, 10*time.Millisecond)
			if took := time.Since(start); took < 2*lifecycleAfterWait {
				t.Fatalf("premise: the slow client took %s, not more than twice the records' bound (%s)", took, lifecycleAfterWait)
			}
			lines := bodyLines(body)
			if last := lines[len(lines)-1]; !strings.HasPrefix(last, c.verdict) {
				t.Fatalf("last line %q, want %q", last, c.verdict)
			}
			if rows := secAuditRows(t, e, c.audit); len(rows) != 1 || rows[0].Outcome != string(c.want) {
				t.Fatalf("the action ended (%q) but its audit entry %s is %+v, want one %s", lines[len(lines)-1], c.audit, rows, c.want)
			}
		})
	}
}

// An action refused once it has the docker slot (a deploy of the app began while it waited) is audited when the
// client is slow: the entry's bound starts after the refusal line.
func TestLifecycleRefusedWithTheSlotAuditedForASlowClient(t *testing.T) {
	setStreamKeepalive(t, time.Hour)
	setLifecycleAfterWait(t, 300*time.Millisecond)
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, false)
	e.srv.snapFn = lcSlotSnapshot(calls, wd)
	release := holdSlot(t, e.srv.runner.Semaphore())
	var body string
	done := runAsync(func() { body = lcSlowRun(e, "", "restart", "now=1", 500*time.Millisecond) })
	waitSlotWaiter(t, "(*Server).lifecycleSlot")
	ms := markDeployOf(t, e, "shop")
	t.Cleanup(func() { e.srv.finishMountStops(ms, false, func(string) {}) })
	release()
	waitClosed(t, done, 30*time.Second, "the action")
	lines := bodyLines(body)
	if want := "[failed: " + actionBlocked("restart", deployRunningReason) + "]"; lines[len(lines)-1] != want {
		t.Fatalf("last line %q, want %q:\n%s", lines[len(lines)-1], want, body)
	}
	if rows := secAuditRows(t, e, "lifecycle_restart"); len(rows) != 1 || rows[0].Outcome != string(audit.Deny) {
		t.Fatalf("the refusal's audit entry: %+v", rows)
	}
	if got := lcLastDeployOutcome(t, e); got != "error" {
		t.Fatalf("deploy record %q", got)
	}
}

// Disk reclaim's own line about a failed build-cache prune is never dropped: with the client not reading while
// docker prints more lines than the queue holds, it comes after them (and after the count of the lines dropped),
// right before the result.
func TestReclaimDiskBuildCacheFailureLineNeverDropped(t *testing.T) {
	e := reclaimEnv(t, "case \"$*\" in *'builder prune -a'*) echo STALL; echo after; seq 1 "+strconv.Itoa(lineQueueLen+100)+"; exit 1 ;; esac\n")
	body := runStalled(t, e.srv.runner.Semaphore(), func(w http.ResponseWriter) { e.srv.handleReclaimDisk(w, reclaimRequest(context.Background())) })
	if !regexp.MustCompile(`(?m)^… [0-9]+ lines? not shown here …$`).MatchString(body) {
		t.Fatalf("premise: the queue was full at some point:\n%s", body)
	}
	lines := bodyLines(body)
	n := len(lines)
	if n < 3 || lines[n-1] != "[done] reload the page to see updated disk usage" || lines[n-2] != "" || !strings.HasPrefix(lines[n-3], "build-cache prune skipped: ") {
		t.Fatalf("want the build-cache prune's failure, an empty line and the result last:\n%s", strings.Join(lines[max(0, n-5):], "\n"))
	}
	if rows := secAuditRows(t, e, "disk_reclaim"); len(rows) != 1 || rows[0].Outcome != string(audit.OK) {
		t.Fatalf("audit rows: %+v", rows)
	}
}

// stallRun runs h with a client that stops reading at the first write holding stall. While that write waits, the
// docker slot is free within 3 s (nothing that holds it waits for the client), and then ready (when set) reports
// "" within 3 s. Then the client reads on; stallRun returns the body once h has returned.
func stallRun(t *testing.T, sem *dockerexec.Semaphore, stall string, h func(w http.ResponseWriter), ready func() string) string {
	t.Helper()
	w := newStalledClient(stall)
	done := runAsync(func() { h(w) })
	t.Cleanup(func() {
		w.open()
		<-done
	})
	select {
	case <-w.stalled:
	case <-time.After(10 * time.Second):
		t.Fatalf("no write held %q:\n%s", stall, w.String())
	}
	deadline := time.Now().Add(3 * time.Second)
	for !sem.TryAcquire() {
		if time.Now().After(deadline) {
			t.Fatalf("the docker slot was still held 3s after the client stopped reading at %q:\n%s", stall, w.String())
		}
		time.Sleep(2 * time.Millisecond)
	}
	sem.Release()
	if ready != nil {
		for why := ready(); why != ""; why = ready() {
			if time.Now().After(deadline) {
				t.Fatalf("while the client read nothing from %q on: %s\n%s", stall, why, w.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	w.open()
	waitClosed(t, done, 30*time.Second, "the handler")
	return w.String()
}

// A stop's hold and its docker call never wait for the client: its first lines (the compose call, and for an app
// without a compose file the line that says so) go through the queue, so with the client reading nothing the
// service is held and stopped all the same. The lines come in order, the result last.
func TestLifecycleStopHeldAndRunWhileTheClientReadsNothing(t *testing.T) {
	for _, c := range []struct {
		name, service, stall string
		noCompose            bool
	}{
		{"app stop", "", "$ docker compose stop\n", false},
		{"service stop", "api", "$ docker compose stop -- api\n", false},
		{"app stop without a compose file", "", "this app has no compose file", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			setStreamKeepalive(t, time.Hour)
			calls := lcDocker(t, "")
			e, wd := lcEnv(t, false)
			e.srv.snapFn = lcSlotSnapshot(calls, wd)
			if c.noCompose {
				if err := os.Remove(lcComposeFile(wd)); err != nil {
					t.Fatal(err)
				}
			}
			path := "/apps/shop/stop"
			if c.service != "" {
				path = "/apps/shop/services/" + c.service + "/stop"
			}
			body := stallRun(t, e.srv.runner.Semaphore(), c.stall, func(w http.ResponseWriter) {
				e.srv.runLifecycle(w, httptest.NewRequest(http.MethodPost, path, nil), "shop", c.service, "stop")
			}, func() string {
				held := lcHeld(t, e)
				if c.service != "" && !held[selfheal.Key{App: "shop", Service: c.service}] || len(held) == 0 {
					return "the service is not held"
				}
				for _, call := range calls() {
					if strings.Contains(call, " stop") {
						return ""
					}
				}
				return "no docker stop call"
			})
			lines := bodyLines(body)
			cmd := "$ docker compose stop" + serviceSuffix(c.service)
			at := -1
			for i, l := range lines {
				if l == cmd {
					at = i
				}
			}
			if at < 0 || lines[len(lines)-1] != "[done]" || (c.noCompose && (at == 0 || !strings.HasPrefix(lines[at-1], "this app has no compose file"))) {
				t.Fatalf("want the lines in order and [done] last:\n%s", body)
			}
			if rows := secAuditRows(t, e, "lifecycle_stop"); len(rows) != 1 || rows[0].Outcome != string(audit.OK) {
				t.Fatalf("audit rows: %+v", rows)
			}
		})
	}
}

// fix2SetupEnv is setupRunEnv with a stored script set that produces produces, and a sandbox run that gets the
// scratch dir.
func fix2SetupEnv(t *testing.T, produces []string, run func(ctx context.Context, scratch string) (sandbox.RunResult, error)) (*testEnv, url.Values) {
	t.Helper()
	e, _ := setupRunEnv(t, func(context.Context) (sandbox.RunResult, error) { return sandbox.RunResult{}, nil })
	if err := e.srv.setupStore.Save(context.Background(), "shop", sandbox.ScriptSet{Script: "echo hi", Trigger: "on_demand", Produces: produces}, false); err != nil {
		t.Fatal(err)
	}
	stored, ok, err := e.srv.setupStore.Get("shop")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	setupSandbox.Run = func(ctx context.Context, _ sandbox.Config, _ sandbox.ScriptSet, scratch string) (sandbox.RunResult, error) {
		return run(ctx, scratch)
	}
	tok := e.srv.setupConfirm.mint("shop", stored.Checksum(e.srv.setupLimits()))
	return e, url.Values{"confirm_token": {tok}, "confirm_app_id": {"shop"}}
}

// A setup run never waits for the client while it holds the docker slot: every line it writes meanwhile goes
// through a queue, and its result line is written once the slot is given back and the queue is written. With
// the client reading nothing from any of its lines on, the slot is free; the result comes last, and the run's
// record and audit entry are written.
func TestSetupRunNeverWaitsForTheClientWithTheSlot(t *testing.T) {
	for _, c := range []struct {
		name, stall string
		produces    []string
		selfTest    error
		res         sandbox.RunResult
		runErr      error
		result      string
		record      string
		audit       audit.Outcome // "" when the path writes none
	}{
		{"self-test line", "$ verifying sandbox posture", nil, nil, sandbox.RunResult{Output: "ran"}, nil, "[done]", "ok", audit.OK},
		{"script output", "--- script output ---", nil, nil, sandbox.RunResult{Output: "ran"}, nil, "[done]", "ok", audit.OK},
		{"done", "[done]", nil, nil, sandbox.RunResult{Output: "ran"}, nil, "[done]", "ok", audit.OK},
		{"failed", "[failed: ", nil, nil, sandbox.RunResult{}, errBoom, "[failed: boom]", "error", audit.Error},
		{"script exited", "[script exited 3]", nil, nil, sandbox.RunResult{ExitCode: 3}, nil, "[script exited 3]", "error", audit.Error},
		{"self-test failed", "[blocked: sandbox self-test failed", nil, errBoom, sandbox.RunResult{}, nil, "[blocked: sandbox self-test failed: boom]", "blocked", audit.Deny},
		{"capture rejected", "[capture rejected: ", []string{"file:out.txt"}, nil, sandbox.RunResult{}, nil, "[capture rejected: ", "error", audit.Error},
	} {
		t.Run(c.name, func(t *testing.T) {
			setStreamKeepalive(t, time.Hour)
			e, form := fix2SetupEnv(t, c.produces, func(context.Context, string) (sandbox.RunResult, error) { return c.res, c.runErr })
			setupSandbox.SelfTest = func(context.Context, sandbox.Config) error { return c.selfTest }
			body := stallRun(t, e.srv.dockerSem, c.stall, func(w http.ResponseWriter) {
				e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form))
			}, nil)
			lines := bodyLines(body)
			if last := lines[len(lines)-1]; !strings.HasPrefix(last, c.result) {
				t.Fatalf("last line %q, want %q:\n%s", last, c.result, body)
			}
			if got := setupRunOutcomes(t, e); len(got) != 1 || got[0] != c.record {
				t.Fatalf("run records %q, want [%s]", got, c.record)
			}
			rows := secAuditRows(t, e, "setup_run")
			if c.audit == "" && len(rows) != 0 || c.audit != "" && (len(rows) != 1 || rows[0].Outcome != string(c.audit)) {
				t.Fatalf("audit rows %+v, want %q", rows, c.audit)
			}
		})
	}
}

// errBoom is a failure of the setup sandbox's seam.
var errBoom = errors.New("boom")

// fix2CaptureEnv is a setup run of a script that produces env:TOKEN, whose run takes the database (hold) once it
// wrote the value: the database is busy from the capture on.
func fix2CaptureEnv(t *testing.T, hold *dbHold) (*testEnv, url.Values) {
	t.Helper()
	var e *testEnv
	e, form := fix2SetupEnv(t, []string{"env:TOKEN"}, func(_ context.Context, scratch string) (sandbox.RunResult, error) {
		if err := os.WriteFile(filepath.Join(scratch, ".mooring.env"), []byte("TOKEN=abc123\n"), 0o600); err != nil {
			return sandbox.RunResult{}, err
		}
		hold.take(t, e.srv.db.DB)
		return sandbox.RunResult{Output: "ran"}, nil
	})
	return e, form
}

// fix2CaptureNotSaved fails the test unless the run ended with the line that says the captured values were not
// saved, and saved none.
func fix2CaptureNotSaved(t *testing.T, e *testEnv, body string) {
	t.Helper()
	lines := bodyLines(body)
	if want := "[capture rejected: persist captured env: the database stayed busy for " + lifecycleAfterWait.String() + "; nothing was saved]"; lines[len(lines)-1] != want || strings.Contains(body, "[done]") {
		t.Fatalf("want %q last and no [done]:\n%s", want, body)
	}
	if _, ok, err := e.srv.envStore.Get("shop", "TOKEN"); err != nil || ok {
		t.Fatalf("the captured value was saved (%v, %v)", ok, err)
	}
	if got := setupRunOutcomes(t, e); len(got) != 1 || got[0] == "ok" {
		t.Fatalf("run records %q", got)
	}
}

// A setup run saves the env values it captured on a context bounded by lifecycleAfterWait: with the database busy
// for longer, the run ends and fails, says the values were not saved, and saved nothing. The capture runs after
// the run gave the docker slot back: while it waits for the database, the slot is free.
func TestSetupCaptureWaitsForTheDatabaseAtMostItsBound(t *testing.T) {
	t.Run("the save", func(t *testing.T) {
		setLifecycleAfterWait(t, 200*time.Millisecond)
		var hold dbHold
		e, form := fix2CaptureEnv(t, &hold)
		// A count of the versions to keep that doesn't read the database: the production count (EnvKeepVersions)
		// is TestSetupCaptureWithTheProductionKeepCountGivesUpAtItsBound's.
		e.srv.envStore.SetKeepVersions(func(context.Context, string) int { return envstore.KeepVersions })
		w := newStalledClient("\x00never")
		done := runAsync(func() { e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form)) })
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			hold.end()
			<-done
			t.Fatalf("the capture still waited for the database 5s after its bound of %s:\n%s", lifecycleAfterWait, w.String())
		}
		hold.end()
		fix2CaptureNotSaved(t, e, w.String())
	})
	t.Run("the slot is free meanwhile", func(t *testing.T) {
		setLifecycleAfterWait(t, 200*time.Millisecond)
		var hold dbHold
		e, form := fix2CaptureEnv(t, &hold)
		w := newStalledClient("\x00never")
		done := runAsync(func() { e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form)) })
		t.Cleanup(func() {
			hold.end()
			<-done
		})
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			hold.mu.Lock()
			held := hold.release != nil
			hold.mu.Unlock()
			if held && e.srv.dockerSem.TryAcquire() {
				e.srv.dockerSem.Release()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("held %v: the docker slot was not free 5s after the capture began to wait for the database:\n%s", held, w.String())
			}
		}
		time.Sleep(3 * lifecycleAfterWait) // the database stays busy past the save's bound
		hold.end()
		waitClosed(t, done, 30*time.Second, "the setup run")
		fix2CaptureNotSaved(t, e, w.String())
	})
}

// The legacy provision deploy's lines about the containers its stop step stopped never wait for the client while
// the docker slot is held: the stop step's lines go through the deploy's queue, and its end's lines (started
// again, removed) are written once the end gave the slot back.
func TestProvisionDeployMountLinesNeverWaitForTheClientWithTheSlot(t *testing.T) {
	for _, c := range []struct {
		name, stall string
		failUp      bool
		verdict     string
		audit       audit.Outcome
	}{
		{"the stop step", "stopped shop-web-1 before writing the new release", false, "[done]", audit.OK},
		{"the end, after a failed up", "removed shop-web-1: it was stopped before writing the new release", true, "[failed: ", audit.Error},
	} {
		t.Run(c.name, func(t *testing.T) {
			setStreamKeepalive(t, time.Hour)
			web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
			m := newMountDeploy(t, web)
			web.Mounts = []fakeMount{m.bind("data", true)}
			if c.failUp {
				m.docker.failUp(t, "all")
			}
			if err := m.e.srv.provStore.Save(context.Background(), provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
				SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27","volumes":[{"source":"data/sub","target":"/sub"}]}]}`}); err != nil {
				t.Fatal(err)
			}
			body := stallRun(t, m.e.srv.runner.Semaphore(), c.stall, func(w http.ResponseWriter) {
				r := httptest.NewRequest(http.MethodPost, "/apps/shop/provision-deploy", nil)
				r.SetPathValue("project", "shop")
				m.e.srv.handleProvisionDeploy(w, r)
			}, nil)
			stalled, verdict := -1, -1
			for i, l := range bodyLines(body) {
				switch {
				case strings.HasPrefix(l, c.stall):
					stalled = i
				case strings.HasPrefix(l, c.verdict):
					verdict = i
				}
			}
			if stalled < 0 || verdict < 0 || (c.failUp != (stalled > verdict)) {
				t.Fatalf("want %q and %q in order:\n%s", c.stall, c.verdict, body)
			}
			if rows := secAuditRows(t, m.e, "provision_deploy"); len(rows) != 1 || rows[0].Outcome != string(c.audit) {
				t.Fatalf("audit rows: %+v", rows)
			}
		})
	}
}
