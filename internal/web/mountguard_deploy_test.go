package web

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/selfheal"
	"github.com/daboss2003/mooring/internal/startgate"
)

// mountDeploy is the app "shop" deployed by deployRepoApp against the fake docker CLI (fakeDockerScript, with
// a `stop` that records whether the run dir already held the new release) and a fake read plane whose
// container states follow the CLI's stops and starts. The runner carries the server's start guard.
type mountDeploy struct {
	e      *testEnv
	docker *fakeDocker
	engine *fakeEngine
	rd     string
	cfg    gitstore.Config
	sha    string

	mu    sync.Mutex
	lines []string
	// probe, when set, sees each deploy-log line as the deploy writes it (before it is recorded).
	probe func(string)
}

func newMountDeploy(t *testing.T, ctrs ...*fakeCtr) *mountDeploy {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	m := &mountDeploy{e: e, rd: filepath.Clean(e.srv.appRunDir("shop"))}
	dir := t.TempDir()
	// At each stop: "clean" while nothing of the new release is in the run dir yet, else "written".
	stopProbe := "case \"$1\" in\nstop)\n\tif [ -e '" + m.rd + "/mooring.yaml' ] || [ -e '" + m.rd + "/data/sub' ] || [ -e '" + m.rd + "/data/new' ]; then echo written >> \"$d/stop-saw\"; else echo clean >> \"$d/stop-saw\"; fi ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte("#!/bin/sh\nd='"+dir+"'\n"+stopProbe+fakeDockerScript), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"hashes", "images"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	m.docker = &fakeDocker{dir: dir}
	m.engine = newFakeEngine(t, ctrs...)
	m.engine.calls = m.docker.calls
	e.srv.docker = m.engine.client()
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	e.srv.runner.SetStartGuard(e.srv.StartGuard)
	if err := os.MkdirAll(filepath.Join(m.rd, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	return m
}

func (m *mountDeploy) bind(rel string, rw bool) fakeMount {
	return fakeMount{Type: "bind", Source: filepath.Join(m.rd, rel), RW: rw}
}

func (m *mountDeploy) deploy(t *testing.T, mooringYAML string) error {
	t.Helper()
	_, err := m.deployWith(t, mooringYAML, true)
	return err
}

// deployWith deploys mooringYAML all at once, or paced (one service at a time) when atOnce is false.
func (m *mountDeploy) deployWith(t *testing.T, mooringYAML string, atOnce bool) ([]rolloutProblem, error) {
	t.Helper()
	return m.deployCtx(t, context.Background(), mooringYAML, atOnce)
}

// deployCtx is deployWith on ctx.
func (m *mountDeploy) deployCtx(t *testing.T, ctx context.Context, mooringYAML string, atOnce bool) ([]rolloutProblem, error) {
	t.Helper()
	m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), mooringYAML)
	m.cfg = configureRepo(t, m.e, "shop", m.sha)
	return m.e.srv.deployRepoApp(ctx, m.cfg, m.sha, "manual", "operator", false, atOnce, m.onLine)
}

// onLine is the deploy-log callback of m's deploys.
func (m *mountDeploy) onLine(l string) {
	if m.probe != nil {
		m.probe(l)
	}
	m.mu.Lock()
	m.lines = append(m.lines, l)
	m.mu.Unlock()
}

// leaseHolders is the number of holders of the app's expected_down lease.
func (m *mountDeploy) leaseHolders() int {
	m.e.srv.leaseMu.Lock()
	defer m.e.srv.leaseMu.Unlock()
	return m.e.srv.leaseHolders["shop"]
}

// paced makes the server's deploys paced, with tiny settle limits so no wait holds a test up.
func (m *mountDeploy) paced() {
	s := m.e.srv
	s.selfHeal = selfheal.NewStore(s.db)
	s.startGate = startgate.New(startgate.DefaultConfig(1))
	sg := &s.cfg.Server.StartGate
	sg.MaxSettle, sg.ServiceSettle = config.Duration(10*time.Millisecond), config.Duration(50*time.Millisecond)
	sg.DeployWait, sg.RolloutBudget = rolloutDur(10*time.Millisecond), config.Duration(time.Second)
}

// failCall makes the fake CLI fail every call whose argv is exactly argv, without recording it as made (so the
// read plane's containers don't change); each attempt is appended to <dir>/failed.
func (m *mountDeploy) failCall(t *testing.T, argv string) {
	t.Helper()
	script := filepath.Join(m.docker.dir, "docker")
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	fail := "case \"$*\" in '" + argv + "') echo \"$*\" >> \"$d/failed\"; echo 'Error response from daemon: cannot do that' >&2; exit 1 ;; esac\n"
	patched := strings.Replace(string(body), "case \"$1\" in\n", fail+"case \"$1\" in\n", 1)
	if err := os.WriteFile(script, []byte(patched), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (m *mountDeploy) failedCalls() string {
	b, _ := os.ReadFile(filepath.Join(m.docker.dir, "failed"))
	return strings.TrimSpace(string(b))
}

func (m *mountDeploy) output() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.lines, "\n")
}

// index returns the position of the first call with prefix (or containing it, when contains), or -1.
func (m *mountDeploy) index(prefix string, contains bool) int {
	for i, c := range m.docker.calls() {
		if (contains && strings.Contains(c, prefix)) || (!contains && strings.HasPrefix(c, prefix)) {
			return i
		}
	}
	return -1
}

func (m *mountDeploy) stopSaw() string {
	b, _ := os.ReadFile(filepath.Join(m.docker.dir, "stop-saw"))
	return strings.TrimSpace(string(b))
}

func mountReleaseYAML(volumes string) string {
	return "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n  compose:\n    source: generated\n    services:\n" +
		"      web:\n        image: alpine:3\n        volumes:\n" + volumes
}

// Release 1's web runs with data writable; release 2 binds data/sub. The deploy stops web before it writes
// anything into the run dir, says why, and then starts the new release (the start guard lets the up through).
func TestDeployStopsALiveWriterOfAnOuterBind(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	other := &fakeCtr{ID: otherID, Name: "shop-cache-1", Project: "shop", Service: "cache", State: "running"}
	m := newMountDeploy(t, web, other)
	web.Mounts = []fakeMount{m.bind("data", true)}
	other.Mounts = []fakeMount{m.bind("cache", true)}
	if err := m.deploy(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n")); err != nil {
		t.Fatalf("deploy: %v\n%s", err, m.output())
	}
	stop, up := m.index("stop -- "+webID, false), m.index(" up -d --remove-orphans", true)
	if stop < 0 || up < 0 || stop > up {
		t.Fatalf("web must be stopped before the up (stop %d, up %d):\n%s", stop, up, strings.Join(m.docker.calls(), "\n"))
	}
	if got := m.stopSaw(); got != "clean" {
		t.Fatalf("the stop must come before the deploy writes the run dir, saw %q", got)
	}
	if m.index("stop -- "+otherID, false) >= 0 {
		t.Error("a container that mounts nothing in conflict keeps running")
	}
	if m.index("start ", false) >= 0 {
		t.Errorf("nothing is started again after a successful deploy:\n%s", strings.Join(m.docker.calls(), "\n"))
	}
	want := "stopped shop-web-1 before writing the new release: it can write data, which contains data/sub that this release mounts (started again if the deploy ends before the new release starts, else replaced or removed)"
	out := m.output()
	if !strings.Contains(out, want) || strings.Index(out, want) > strings.Index(out, "extracting ") {
		t.Fatalf("deploy log must say %q before the extraction:\n%s", want, out)
	}
	// The fake compose replaced nothing: the stopped container is removed once the new release runs.
	if rm := m.index("rm -f -- "+webID, false); rm < up {
		t.Fatalf("the stopped container must be removed after the up (rm %d, up %d):\n%s", rm, up, strings.Join(m.docker.calls(), "\n"))
	}
	if m.index("rm -f -- "+otherID, false) >= 0 {
		t.Error("a container the deploy did not stop is left alone")
	}
	if want := "removed shop-web-1: it was stopped before writing the new release, and this release replaces it"; !strings.Contains(out, want) {
		t.Fatalf("deploy log lacks %q:\n%s", want, out)
	}
}

// The audit's scenario: release 1's worker binds data/sub with restart: always; release 2's web binds data and
// its worker can't be created. The paced deploy stops the worker, starts web, the worker's replacement fails, and
// the deploy ends "with problems". The stopped worker must not stay behind (Docker would start it again at its
// next start, mounting whatever web put at data/sub): the deploy removes it and says so.
func TestPacedDeployRemovesAStoppedContainerItCouldNotReplace(t *testing.T) {
	worker := &fakeCtr{ID: workerID, Name: "shop-worker-1", Project: "shop", Service: "worker", State: "running", Restart: "always"}
	m := newMountDeploy(t, worker)
	worker.Mounts = []fakeMount{m.bind("data/sub", true)}
	m.paced()
	m.docker.failUp(t, "worker") // Docker refuses the new worker at create: compose leaves the old one stopped
	problems, err := m.deployWith(t, mountReleaseYAML("          - {source: data, target: /data}\n")+
		"      worker:\n        image: alpine:3\n        restart: always\n        mem_limit: 1m\n", false)
	if err != nil {
		t.Fatalf("one service failing to start doesn't fail the deploy: %v\n%s", err, m.output())
	}
	if len(problems) == 0 || !strings.Contains(m.output(), "worker: start failed") {
		t.Fatalf("problems %+v\n%s", problems, m.output())
	}
	calls := strings.Join(m.docker.calls(), "\n")
	stop, upWeb, upWorker, rm := m.index("stop -- "+workerID, false), m.index("-- web", true), m.index("-- worker", true), m.index("rm -f -- "+workerID, false)
	if stop < 0 || upWeb < stop || upWorker < 0 || rm < upWorker {
		t.Fatalf("want stop worker, up web, up worker (failed), then rm worker; got stop %d up web %d up worker %d rm %d:\n%s", stop, upWeb, upWorker, rm, calls)
	}
	if m.index("start -- "+workerID, false) >= 0 {
		t.Fatalf("the worker must not be started again once web runs:\n%s", calls)
	}
	if want := "removed shop-worker-1: it was stopped before writing the new release, and this release replaces it"; !strings.Contains(m.output(), want) {
		t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
	}
	if list, err := m.e.srv.docker.ListContainers(context.Background(), true); err != nil || len(list) != 0 {
		t.Fatalf("the worker is gone: %+v %v", list, err)
	}
	if m.e.srv.heldDownByDeploy("shop", workerID) {
		t.Error("the deploy's record of what it stopped must end with the deploy")
	}
}

// A removal that fails is a line, and the container stays counted as live by its restart policy: the next
// start that conflicts with it is refused.
func TestDeployRemovalFailureLeavesItCountedAsLive(t *testing.T) {
	worker := &fakeCtr{ID: workerID, Name: "shop-worker-1", Project: "shop", Service: "worker", State: "running", Restart: "on-failure"}
	m := newMountDeploy(t, worker)
	worker.Mounts = []fakeMount{m.bind("data/sub", false)}
	m.failCall(t, "rm -f -- "+workerID)
	if err := m.deploy(t, mountReleaseYAML("          - {source: data, target: /data}\n")); err != nil {
		t.Fatalf("deploy: %v\n%s", err, m.output())
	}
	if m.failedCalls() != "rm -f -- "+workerID {
		t.Fatalf("the removal must have been tried once: %q", m.failedCalls())
	}
	if want := "shop-worker-1 was not removed and stays stopped: docker rm: exit status 1"; !strings.Contains(m.output(), want) {
		t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
	}
	j, err := m.e.srv.composeTarget("shop")
	if err != nil {
		t.Fatal(err)
	}
	j.Action = []string{"up", "-d"}
	guardErr(t, m.e.srv.StartGuard(context.Background(), dockerexec.StartRequest{Job: &j}),
		"that container shop-worker-1 of this app mounts; shop-worker-1 is stopped, but Docker starts it again by itself (restart policy on-failure)")
}

// The removal re-reads each container with the slot held: one whose inspect no longer shows this app's
// project label is left alone, with a line.
func TestRemoveMountStopsChecksTheLabelOnTheInspect(t *testing.T) {
	worker := &fakeCtr{ID: workerID, Name: "shop-worker-1", Project: "shop", Service: "worker", State: "exited", InspectProject: "other"}
	m := newMountDeploy(t, worker)
	var lines []string
	m.e.srv.finishMountStops(&mountStops{slug: "shop", stopped: []mountUser{{id: workerID, name: "shop-worker-1"}}, started: true}, false,
		func(l string) { lines = append(lines, l) })
	if want := "shop-worker-1 was not removed: its inspect no longer shows a container of this app"; strings.Join(lines, "\n") != want {
		t.Fatalf("lines %q, want %q", lines, want)
	}
	if m.index("rm ", false) >= 0 {
		t.Fatalf("nothing may be removed: %q", m.docker.calls())
	}
}

// When a deploy ends before the new release started, its hold on what it stopped ends first: each start again
// is judged as any start outside a deploy, the other stopped containers counted live by their restart policy.
// Two running containers whose binds nest (made before v0.35.0) both conflicting with the new release then
// stay stopped: each would start next to one Docker can start again by itself.
func TestDeployEndingEarlyStartsAgainWithoutItsHold(t *testing.T) {
	a := &fakeCtr{ID: webID, Name: "shop-a-1", Project: "shop", Service: "a", State: "running", Restart: "always"}
	b := &fakeCtr{ID: workerID, Name: "shop-b-1", Project: "shop", Service: "b", State: "running", Restart: "always"}
	m := newMountDeploy(t, a, b)
	a.Mounts = []fakeMount{m.bind("data", true)}
	b.Mounts = []fakeMount{m.bind("data/sub", true)}
	if err := os.Symlink("/nonexistent", filepath.Join(m.rd, "mooring.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := m.deploy(t, mountReleaseYAML("          - {source: data/sub/deep, target: /deep}\n")); err == nil {
		t.Fatal("the checkout must fail")
	}
	if m.index("stop -- "+webID, false) < 0 || m.index("stop -- "+workerID, false) < 0 || m.index("start ", false) >= 0 {
		t.Fatalf("both are stopped and neither is started again:\n%s", strings.Join(m.docker.calls(), "\n"))
	}
	for _, want := range []string{
		"shop-a-1 stays stopped: not started: container shop-a-1 would be able to write data, which contains data/sub that container shop-b-1 of this app mounts; shop-b-1 is stopped, but Docker starts it again by itself (restart policy always)",
		"shop-b-1 stays stopped: not started: container shop-a-1 of this app is stopped, but Docker starts it again by itself (restart policy always), and it can write data",
	} {
		if !strings.Contains(m.output(), want) {
			t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
		}
	}
}

// A container the deploy finds stopped but with a restart policy conflicts like a running one: it isn't
// stopped again, doesn't block the deploy's own start, is removed once the new release started, and is left as
// it was when the deploy ends before that.
func TestDeployHandlesAStoppedContainerWithARestartPolicy(t *testing.T) {
	const line = "shop-worker-1 is stopped, but Docker starts it again by itself (restart policy always): it mounts data/sub, inside data that this release can write (removed once the new release has started)"
	t.Run("deploy succeeds", func(t *testing.T) {
		worker := &fakeCtr{ID: workerID, Name: "shop-worker-1", Project: "shop", Service: "worker", State: "exited", Restart: "always"}
		m := newMountDeploy(t, worker)
		worker.Mounts = []fakeMount{m.bind("data/sub", false)}
		if err := m.deploy(t, mountReleaseYAML("          - {source: data, target: /data}\n")); err != nil {
			t.Fatalf("deploy: %v\n%s", err, m.output())
		}
		if m.index("stop ", false) >= 0 || m.index("start ", false) >= 0 {
			t.Fatalf("a stopped container is neither stopped nor started:\n%s", strings.Join(m.docker.calls(), "\n"))
		}
		up, rm := m.index(" up -d --remove-orphans", true), m.index("rm -f -- "+workerID, false)
		if up < 0 || rm < up {
			t.Fatalf("the up runs, then the worker is removed (up %d, rm %d):\n%s", up, rm, strings.Join(m.docker.calls(), "\n"))
		}
		for _, want := range []string{line, "removed shop-worker-1: it was stopped before writing the new release, and this release replaces it"} {
			if !strings.Contains(m.output(), want) {
				t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
			}
		}
	})
	t.Run("deploy ends before the start", func(t *testing.T) {
		worker := &fakeCtr{ID: workerID, Name: "shop-worker-1", Project: "shop", Service: "worker", State: "exited", Restart: "always"}
		m := newMountDeploy(t, worker)
		worker.Mounts = []fakeMount{m.bind("data/sub", false)}
		if err := os.Symlink("/nonexistent", filepath.Join(m.rd, "mooring.yaml")); err != nil {
			t.Fatal(err)
		}
		if err := m.deploy(t, mountReleaseYAML("          - {source: data, target: /data}\n")); err == nil {
			t.Fatal("the checkout must fail")
		}
		if m.index("stop ", false) >= 0 || m.index("start ", false) >= 0 || m.index("rm ", false) >= 0 {
			t.Fatalf("the worker is neither stopped, started nor removed: %q", m.docker.calls())
		}
		if want := "shop-worker-1 was left as it was (stopped): the deploy ended before it started the new release"; !strings.Contains(m.output(), line) || !strings.Contains(m.output(), want) {
			t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
		}
		if m.e.srv.heldDownByDeploy("shop", workerID) {
			t.Error("the deploy's record of what it stopped must end with the deploy")
		}
	})
}

// The reverse direction: release 2 can write data while release 1's worker still mounts data/sub.
func TestDeployStopsALiveContainerInsideANewWritableBind(t *testing.T) {
	worker := &fakeCtr{ID: workerID, Name: "shop-worker-1", Project: "shop", Service: "worker", State: "running"}
	m := newMountDeploy(t, worker)
	worker.Mounts = []fakeMount{m.bind("data/sub", false)}
	if err := m.deploy(t, mountReleaseYAML("          - {source: data, target: /data}\n")); err != nil {
		t.Fatalf("deploy: %v\n%s", err, m.output())
	}
	stop, up := m.index("stop -- "+workerID, false), m.index(" up -d --remove-orphans", true)
	if stop < 0 || up < 0 || stop > up || m.stopSaw() != "clean" {
		t.Fatalf("worker must be stopped before anything is written (stop %d, up %d, saw %q):\n%s", stop, up, m.stopSaw(), strings.Join(m.docker.calls(), "\n"))
	}
	if want := "stopped shop-worker-1 before writing the new release: it mounts data/sub, inside data that this release can write (started again if the deploy ends before the new release starts, else replaced or removed)"; !strings.Contains(m.output(), want) {
		t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
	}
}

// A deploy that fails before it starts anything of the new release starts the stopped containers again,
// through the start guard.
func TestDeployFailingBeforeTheStartRestartsWhatItStopped(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	m := newMountDeploy(t, web)
	web.Mounts = []fakeMount{m.bind("data", true)}
	// A link where the checkout writes a file: the extraction fails.
	if err := os.Symlink("/nonexistent", filepath.Join(m.rd, "mooring.yaml")); err != nil {
		t.Fatal(err)
	}
	err := m.deploy(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n"))
	if err == nil || !strings.Contains(err.Error(), "checkout") {
		t.Fatalf("want the checkout to fail, got %v\n%s", err, m.output())
	}
	stop, start := m.index("stop -- "+webID, false), m.index("start -- "+webID, false)
	if stop < 0 || start < stop || m.index(" up ", true) >= 0 || m.index("rm ", false) >= 0 {
		t.Fatalf("web must be stopped, then started again, and nothing brought up:\n%s", strings.Join(m.docker.calls(), "\n"))
	}
	if want := "started shop-web-1 again: the deploy ended before it started the new release"; !strings.Contains(m.output(), want) {
		t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
	}
}

// Once the deploy has asked compose to start the new release, a stopped container is never started again: a
// failed up leaves it stopped, and the deploy removes it (the new release may already write around it).
func TestDeployFailingAfterTheStartRemovesWhatItStopped(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	m := newMountDeploy(t, web)
	web.Mounts = []fakeMount{m.bind("data", true)}
	m.docker.failUp(t, "all")
	if err := m.deploy(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n")); err == nil || !strings.Contains(err.Error(), "up failed") {
		t.Fatalf("want the up to fail, got %v", err)
	}
	if m.index("stop -- "+webID, false) < 0 || m.index("start ", false) >= 0 || m.index("rm -f -- "+webID, false) < m.index(" up ", true) {
		t.Fatalf("web is stopped, not started again, and removed after the up:\n%s", strings.Join(m.docker.calls(), "\n"))
	}
	if want := "removed shop-web-1: it was stopped before writing the new release, and the deploy had started the new release when it failed"; !strings.Contains(m.output(), want) {
		t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
	}
}

// Without a conflict nothing is stopped; a container that can't be stopped fails the deploy before it writes
// anything, and what it stopped by then is started again.
func TestDeployMountStopEdges(t *testing.T) {
	t.Run("no conflict", func(t *testing.T) {
		web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
		m := newMountDeploy(t, web)
		web.Mounts = []fakeMount{m.bind("data", true)}
		if err := m.deploy(t, mountReleaseYAML("          - {source: data, target: /data}\n")); err != nil {
			t.Fatalf("deploy: %v\n%s", err, m.output())
		}
		if m.index("stop ", false) >= 0 || strings.Contains(m.output(), "before writing the new release") {
			t.Fatalf("equal sources: nothing to stop:\n%s", strings.Join(m.docker.calls(), "\n"))
		}
	})
	t.Run("read plane fails", func(t *testing.T) {
		web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
		m := newMountDeploy(t, web)
		m.engine.failInspect = true
		err := m.deploy(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n"))
		if err == nil || !strings.Contains(err.Error(), "could not read this app's containers") {
			t.Fatalf("want the deploy refused, got %v", err)
		}
		if _, statErr := os.Lstat(filepath.Join(m.rd, "mooring.yaml")); statErr == nil {
			t.Fatal("nothing may be extracted when the containers can't be read")
		}
		if cfg, _, _ := m.e.srv.gitStore.Get(context.Background(), "shop"); cfg.UpdateState != "update_blocked" {
			t.Fatalf("state %q", cfg.UpdateState)
		}
	})
	t.Run("a stop fails", func(t *testing.T) {
		a := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
		b := &fakeCtr{ID: workerID, Name: "shop-zz-1", Project: "shop", Service: "zz", State: "running"}
		m := newMountDeploy(t, a, b)
		a.Mounts = []fakeMount{m.bind("data", true)}
		b.Mounts = []fakeMount{m.bind("data", true)}
		// The second stop fails.
		script := filepath.Join(m.docker.dir, "docker")
		body, _ := os.ReadFile(script)
		patched := strings.Replace(string(body), "stop)\n", "stop)\n\tcase \"$*\" in *"+workerID+"*) echo 'cannot stop' >&2; exit 1 ;; esac\n", 1)
		if err := os.WriteFile(script, []byte(patched), 0o755); err != nil {
			t.Fatal(err)
		}
		err := m.deploy(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n"))
		if err == nil || !strings.Contains(err.Error(), "could not stop shop-zz-1") {
			t.Fatalf("want the deploy refused, got %v\n%s", err, m.output())
		}
		if m.index("start -- "+webID, false) < 0 || m.index(" up ", true) >= 0 {
			t.Fatalf("the container stopped first is started again, nothing comes up:\n%s", strings.Join(m.docker.calls(), "\n"))
		}
		if _, statErr := os.Lstat(filepath.Join(m.rd, "mooring.yaml")); statErr == nil {
			t.Fatal("nothing may be extracted after a failed stop")
		}
	})
}

// The stop step is the deploy's: once the deploy holds the docker slot nothing else of Mooring's starts a
// container, and the stop takes the app's expected_down lease so self-heal and the autoscaler leave it alone.
func TestDeployMountStopHoldsTheLease(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	m := newMountDeploy(t, web)
	m.e.srv.selfHeal = selfheal.NewStore(m.e.srv.db)
	web.Mounts = []fakeMount{m.bind("data", true)}
	var seen []string
	ms := &mountStops{slug: "shop"}
	err := m.e.srv.stopMountConflicts(context.Background(), ms, []byte(nestedReleaseCompose), func(l string) { seen = append(seen, l) })
	if err != nil || len(ms.stopped) != 1 {
		t.Fatalf("stop: %v %+v", err, ms)
	}
	m.e.srv.leaseMu.Lock()
	held := m.e.srv.leaseHolders["shop"]
	m.e.srv.leaseMu.Unlock()
	if held != 1 {
		t.Fatalf("lease holders = %d, want 1 while the stop is in force", held)
	}
	// While the deploy holds web down, the new release's start isn't refused over it; once web runs again
	// (Docker itself restarted it), it is live like any other container.
	web.Restart = "always"
	if err := m.e.srv.writeComposeFile("shop", []byte(nestedReleaseCompose)); err != nil {
		t.Fatal(err)
	}
	j, err := m.e.srv.composeTarget("shop")
	if err != nil {
		t.Fatal(err)
	}
	j.Action = []string{"up", "-d"}
	if err := m.e.srv.StartGuard(context.Background(), dockerexec.StartRequest{Job: &j}); err != nil {
		t.Fatalf("the deploy's own start: %v", err)
	}
	f, err := os.OpenFile(filepath.Join(m.docker.dir, "calls.log"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("start -- " + webID + "\n")
	_ = f.Close()
	guardErr(t, m.e.srv.StartGuard(context.Background(), dockerexec.StartRequest{Job: &j}), "container shop-web-1 of this app can write data")
	m.e.srv.finishMountStops(ms, true, func(l string) { seen = append(seen, l) })
	m.e.srv.leaseMu.Lock()
	held = m.e.srv.leaseHolders["shop"]
	m.e.srv.leaseMu.Unlock()
	if held != 0 {
		t.Fatalf("the lease must be given up at the end, holders = %d", held)
	}
	if !slices.Contains(seen, "shop-web-1 was not started again: it is running already") {
		t.Fatalf("lines: %q", seen)
	}
}
