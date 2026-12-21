package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// depReleaseYAML: the new web binds other and depends on db, which binds data/sub; web runs the release job.
const depReleaseYAML = "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n  compose:\n    source: generated\n    services:\n" +
	"      web:\n        image: alpine:3\n        volumes:\n          - {source: other, target: /other}\n        depends_on: [db]\n" +
	"      db:\n        image: postgres:16\n        volumes:\n          - {source: data/sub, target: /var/lib/db}\n" +
	"  release:\n    service: web\n    command: [/migrate]\n"

// The re-audit's scenario: release 1's web can write data (restart: always); release 2's db binds data/sub and is
// a dependency of the release job, which fails. The deploy started db (the job's dependency) past the web it had
// stopped or found dormant; web can't start again next to db, and left stopped with its restart policy Docker
// would start it by itself at its next start, next to db. The deploy removes it, and its lines say what ran.
func TestFailedReleaseRemovesWhatCantStartAgainNextToItsDependency(t *testing.T) {
	for _, tc := range []struct{ name, state string }{{"running before the deploy", "running"}, {"stopped with a restart policy", "exited"}} {
		t.Run(tc.name, func(t *testing.T) {
			web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: tc.state, Restart: "always"}
			db := &fakeCtr{ID: workerID, Name: "shop-db-1", Project: "shop", Service: "db", AppearsOn: " up -d --no-deps --no-build --wait "}
			m := newMountDeploy(t, web, db)
			web.Mounts = []fakeMount{m.bind("data", true)}
			db.Mounts = []fakeMount{m.bind("data/sub", true)}
			// The container view the release reads: db has no running container, so the job's up starts it.
			m.e.srv.snapFn = func() *monitor.Snapshot {
				return &monitor.Snapshot{At: time.Now(), DockerOK: true, Apps: []monitor.App{{Project: "shop"}}}
			}
			m.failReleaseRuns(t)
			err := m.deploy(t, depReleaseYAML)
			if err == nil || !strings.Contains(err.Error(), "release job failed") {
				t.Fatalf("want the release job to fail the deploy, got %v\n%s", err, m.output())
			}
			calls := strings.Join(m.docker.calls(), "\n")
			depsUp, run, rm := m.index(" up -d --no-deps --no-build --wait ", true), m.index(" run --rm --no-deps -T -- web /migrate", true), m.index("rm -f -- "+webID, false)
			if depsUp < 0 || run < depsUp || rm < run {
				t.Fatalf("want db started, the job run, then web removed (deps %d, run %d, rm %d):\n%s", depsUp, run, rm, calls)
			}
			if startCall(m, webID) >= 0 || m.index("rm -f -- "+workerID, false) >= 0 {
				t.Fatalf("web is never started again and db is left running:\n%s", calls)
			}
			out := m.output()
			for _, want := range []string{
				"release: the deploy stopped before replacing any service; db, which it started for the job, runs the new version; the previous release keeps running",
				"removed shop-web-1 rather than leave it stopped: it can write data, which contains data/sub that container shop-db-1 of this app mounts; the deploy ended before it started the new release, except db, which it started for the release job",
			} {
				if !strings.Contains(out, want) {
					t.Fatalf("deploy log lacks %q:\n%s", want, out)
				}
			}
			for _, wrong := range []string{"stays stopped", "left as it was", "started shop-web-1 again"} {
				if strings.Contains(out, wrong) {
					t.Fatalf("deploy log says %q:\n%s", wrong, out)
				}
			}
			if tc.state == "running" && !strings.Contains(out, "except the containers the deploy stopped before writing the new release (shop-web-1): the lines below say what happened to each") {
				t.Fatalf("the release line must name what the deploy stopped:\n%s", out)
			}
			if m.e.srv.heldDownByDeploy("shop", webID) {
				t.Error("the deploy's hold must end with the deploy")
			}
		})
	}
}

// When a deploy ends before the new release's own services started, each container it stopped or found dormant
// and still isn't running is judged as the start guard would judge its start, against the app's containers that
// run (or that Docker starts by itself and the deploy didn't hold down): one that conflicts, or whose bind source
// runs through a link, is removed; one that only conflicts with another of the deploy's own stopped containers is
// left stopped, as is one with no problem. One line each.
func TestFinishMountStopsRemovesWhatMayNotStartAgain(t *testing.T) {
	cases := []struct {
		name  string
		setup func(m *mountDeploy) (*mountStops, []*fakeCtr)
		want  string
		rm    bool
	}{
		{"next to a container that runs (an operator's start during the deploy)", func(m *mountDeploy) (*mountStops, []*fakeCtr) {
			v := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "exited", Restart: "always", Mounts: []fakeMount{m.bind("data/sub", false)}}
			x := &fakeCtr{ID: otherID, Name: "shop-x-1", Project: "shop", Service: "x", State: "running", Mounts: []fakeMount{m.bind("data", true)}}
			return &mountStops{slug: "shop", dormant: []mountUser{{id: webID, name: "shop-web-1"}}}, []*fakeCtr{v, x}
		}, "removed shop-web-1 rather than leave it stopped: container shop-x-1 of this app can write data, which contains data/sub that it mounts; the deploy ended before it started the new release", true},
		{"next to a container that Docker starts by itself", func(m *mountDeploy) (*mountStops, []*fakeCtr) {
			v := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "exited", Restart: "always", Mounts: []fakeMount{m.bind("data", true)}}
			x := &fakeCtr{ID: otherID, Name: "shop-x-1", Project: "shop", Service: "x", State: "created", Restart: "on-failure", Mounts: []fakeMount{m.bind("data/sub", false)}}
			return &mountStops{slug: "shop", dormant: []mountUser{{id: webID, name: "shop-web-1"}}}, []*fakeCtr{v, x}
		}, "removed shop-web-1 rather than leave it stopped: it can write data, which contains data/sub that container shop-x-1 of this app mounts; the deploy ended before it started the new release", true},
		{"only next to another container the deploy stopped", func(m *mountDeploy) (*mountStops, []*fakeCtr) {
			v := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "exited", Restart: "always", Mounts: []fakeMount{m.bind("data", true)}}
			x := &fakeCtr{ID: otherID, Name: "shop-x-1", Project: "shop", Service: "x", State: "exited", Restart: "always", Mounts: []fakeMount{m.bind("data/sub", false)}}
			return &mountStops{slug: "shop", dormant: []mountUser{{id: webID, name: "shop-web-1"}, {id: otherID, name: "shop-x-1"}}}, []*fakeCtr{v, x}
		}, "shop-web-1 was left as it was (stopped): the deploy ended before it started the new release\nshop-x-1 was left as it was (stopped): the deploy ended before it started the new release", false},
		{"a bind source through a link", func(m *mountDeploy) (*mountStops, []*fakeCtr) {
			if err := os.MkdirAll(filepath.Join(m.rd, "data"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/", filepath.Join(m.rd, "data", "sub")); err != nil {
				t.Fatal(err)
			}
			v := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "exited", Restart: "always", Mounts: []fakeMount{m.bind("data/sub", false)}}
			return &mountStops{slug: "shop", dormant: []mountUser{{id: webID, name: "shop-web-1"}}}, []*fakeCtr{v}
		}, "removed shop-web-1 rather than leave it stopped: the bind source data/sub of this app is a symbolic link; the deploy ended before it started the new release", true},
		{"binds of its own inside each other", func(m *mountDeploy) (*mountStops, []*fakeCtr) {
			v := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "exited", Restart: "always", Mounts: []fakeMount{m.bind("data", true), m.bind("data/sub", false)}}
			return &mountStops{slug: "shop", dormant: []mountUser{{id: webID, name: "shop-web-1"}}}, []*fakeCtr{v}
		}, "removed shop-web-1 rather than leave it stopped: it can write data, which contains data/sub that it mounts too; the deploy ended before it started the new release", true},
		{"no problem", func(m *mountDeploy) (*mountStops, []*fakeCtr) {
			v := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "exited", Restart: "always", Mounts: []fakeMount{m.bind("data", true)}}
			x := &fakeCtr{ID: otherID, Name: "shop-x-1", Project: "shop", Service: "x", State: "running", Mounts: []fakeMount{m.bind("cache", true)}}
			return &mountStops{slug: "shop", dormant: []mountUser{{id: webID, name: "shop-web-1"}}}, []*fakeCtr{v, x}
		}, "shop-web-1 was left as it was (stopped): the deploy ended before it started the new release", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMountDeploy(t)
			ms, ctrs := tc.setup(m)
			m.engine.ctrs = ctrs
			var lines []string
			m.e.srv.finishMountStops(ms, true, func(l string) { lines = append(lines, l) })
			if got := strings.Join(lines, "\n"); got != tc.want {
				t.Fatalf("lines:\n%s\nwant:\n%s", got, tc.want)
			}
			if rm := m.index("rm -f -- "+webID, false) >= 0; rm != tc.rm {
				t.Fatalf("removed = %v, want %v: %q", rm, tc.rm, m.docker.calls())
			}
			if m.index("rm -f -- "+otherID, false) >= 0 || m.index("start ", false) >= 0 {
				t.Fatalf("nothing else may be removed or started: %q", m.docker.calls())
			}
		})
	}
}

// The expected_down lease is held from before the deploy writes the new compose file until the deploy ends
// (whether or not anything was stopped), so self-heal and the autoscaler never run a compose file the deploy
// hasn't started, and is given up on every way out.
func TestDeployHoldsTheLeaseWhileTheNewComposeIsInPlace(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "deploy succeeds"
		if fail {
			name = "deploy fails after writing the compose file"
		}
		t.Run(name, func(t *testing.T) {
			m := newMountDeploy(t)
			m.e.srv.selfHeal = selfheal.NewStore(m.e.srv.db)
			// A compose file an earlier version left in the run dir: removing it is the deploy's first line after it
			// wrote the new compose file.
			if err := os.WriteFile(filepath.Join(m.rd, "docker-compose.yml"), []byte("services: {}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			bind := "data/sub"
			if fail {
				// A file where the release's bind directory needs a directory: the deploy fails creating the bind
				// directory, after it wrote the compose file.
				if err := os.WriteFile(filepath.Join(m.rd, "data", "file"), nil, 0o644); err != nil {
					t.Fatal(err)
				}
				bind = "data/file/sub"
			}
			var mu sync.Mutex
			probes := map[string]bool{}
			m.probe = func(l string) {
				for _, at := range []string{"removed the old docker-compose.yml", "removed the compose file this deploy wrote", "$ docker compose up"} {
					if strings.HasPrefix(l, at) {
						leased, err := m.e.srv.appLeased("shop")
						mu.Lock()
						probes[at] = leased && err == nil
						mu.Unlock()
					}
				}
			}
			err := m.deploy(t, mountReleaseYAML("          - {source: "+bind+", target: /sub}\n"))
			if (err != nil) != fail || (fail && !strings.Contains(err.Error(), "data/file/sub")) {
				t.Fatalf("deploy: %v\n%s", err, m.output())
			}
			mu.Lock()
			defer mu.Unlock()
			wantAt := []string{"removed the old docker-compose.yml", "$ docker compose up"}
			if fail {
				wantAt = []string{"removed the old docker-compose.yml", "removed the compose file this deploy wrote"}
			}
			for _, at := range wantAt {
				if leased, seen := probes[at]; !seen || !leased {
					t.Fatalf("at %q the app must hold the lease (seen %v, leased %v):\n%s", at, seen, leased, m.output())
				}
			}
			if leased, err := m.e.srv.appLeased("shop"); err != nil || leased || m.leaseHolders() != 0 {
				t.Fatalf("the lease must be given up when the deploy ends: leased %v, holders %d, %v", leased, m.leaseHolders(), err)
			}
		})
	}
}

// A paced rollout cut off (the deploy's deadline) before any step ran started nothing of the new release: it is
// handled as one where every step failed — the containers the deploy stopped are started again and the compose
// file it replaced is put back.
func TestPacedDeployCutOffBeforeAnyStepStartsWhatItStopped(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	m := newMountDeploy(t, web)
	web.Mounts = []fakeMount{m.bind("data", true)}
	m.paced()
	// The rollout's first docker call compares the running services with the release (compose config --hash): it
	// waits there until the test has cancelled the deploy.
	script := filepath.Join(m.docker.dir, "docker")
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	wait := "case \"$*\" in *\"config --hash=*\"*) printf '%s\\n' \"$*\" >> \"$d/calls.log\"; while [ ! -f \"$d/go\" ]; do sleep 0.02; done; exit 1 ;; esac\n"
	patched := strings.Replace(string(body), "case \"$1\" in\n", wait+"case \"$1\" in\n", 1)
	if err := os.WriteFile(script, []byte(patched), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for m.index("config --hash=*", true) < 0 {
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		_ = os.WriteFile(filepath.Join(m.docker.dir, "go"), nil, 0o644)
	}()
	_, err = m.deployCtx(t, ctx, mountReleaseYAML("          - {source: data/sub, target: /sub}\n"), false)
	if err == nil || !strings.Contains(err.Error(), "the deploy stopped before any service was started") {
		t.Fatalf("want the deploy cut off before the rollout's first step, got %v\n%s", err, m.output())
	}
	calls := strings.Join(m.docker.calls(), "\n")
	if m.index(" up ", true) >= 0 || startCall(m, webID) < m.index("stop -- "+webID, false) || m.index("rm -f -- "+webID, false) >= 0 {
		t.Fatalf("web is stopped, nothing comes up, and web is started again (never removed):\n%s", calls)
	}
	out := m.output()
	for _, want := range []string{"started shop-web-1 again: the deploy ended before it started the new release", "removed the compose file this deploy wrote: the app had none before it"} {
		if !strings.Contains(out, want) {
			t.Fatalf("deploy log lacks %q:\n%s", want, out)
		}
	}
}

// A paced rollout cut off after a step ran started the new release (that step's up may have created or started
// containers): what the deploy stopped is removed, never started again. It pins the count of the rollout's
// steps the "nothing started" decision reads.
func TestPacedDeployCutOffAfterAStepRanCountsAsStarted(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	m := newMountDeploy(t, web)
	web.Mounts = []fakeMount{m.bind("data", true)}
	m.paced()
	script := filepath.Join(m.docker.dir, "docker")
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	wait := "case \"$*\" in *\" up \"*\" -- zz\") printf '%s\\n' \"$*\" >> \"$d/calls.log\"; while [ ! -f \"$d/go\" ]; do sleep 0.02; done; exit 1 ;; esac\n"
	if err := os.WriteFile(script, []byte(strings.Replace(string(body), "case \"$1\" in\n", wait+"case \"$1\" in\n", 1)), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for m.index(" -- zz", true) < 0 {
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		_ = os.WriteFile(filepath.Join(m.docker.dir, "go"), nil, 0o644)
	}()
	_, err = m.deployCtx(t, ctx, mountReleaseYAML("          - {source: data/sub, target: /sub}\n")+"      zz:\n        image: alpine:3\n", false)
	if err == nil || !strings.Contains(err.Error(), "the deploy stopped before every service was started") {
		t.Fatalf("want the rollout cut off after its first step, got %v\n%s", err, m.output())
	}
	calls := strings.Join(m.docker.calls(), "\n")
	if m.index(" -- web", true) < 0 || startCall(m, webID) >= 0 || m.index("rm -f -- "+webID, false) < m.index(" -- web", true) {
		t.Fatalf("web's step runs, then the stopped web is removed, never started again:\n%s\n%s", calls, m.output())
	}
}

// A panic in the stop step, after it stopped a container, still ends the deploy's hold and gives up the stop's
// lease, and the container is started again.
func TestPanicInTheStopStepEndsItsHoldAndLease(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	m := newMountDeploy(t, web)
	m.e.srv.selfHeal = selfheal.NewStore(m.e.srv.db)
	web.Mounts = []fakeMount{m.bind("data", true)}
	m.probe = func(l string) {
		if strings.HasPrefix(l, "stopped shop-web-1 before writing the new release") {
			panic("injected in the stop step")
		}
	}
	if err := m.deploy(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n")); !errors.Is(err, errDeployPanic) {
		t.Fatalf("err = %v, want errDeployPanic\n%s", err, m.output())
	}
	if m.e.srv.heldDownByDeploy("shop", webID) {
		t.Fatal("the deploy's hold on web must end with the deploy")
	}
	if n := m.leaseHolders(); n != 0 {
		t.Fatalf("the lease must be given up, holders = %d", n)
	}
	if startCall(m, webID) < 0 || !strings.Contains(m.output(), "started shop-web-1 again") {
		t.Fatalf("web must be started again:\n%s\n%s", strings.Join(m.docker.calls(), "\n"), m.output())
	}
}

// A deploy that panics after it started the new release is a failed deploy for the lines about what it
// stopped too.
func TestPanicAfterTheStartIsAFailureForTheMountStops(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	m := newMountDeploy(t, web)
	web.Mounts = []fakeMount{m.bind("data", true)}
	m.probe = func(l string) {
		if strings.HasPrefix(l, "deployed ") {
			panic("injected after the start")
		}
	}
	if err := m.deploy(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n")); !errors.Is(err, errDeployPanic) {
		t.Fatalf("err = %v, want errDeployPanic\n%s", err, m.output())
	}
	if want := "removed shop-web-1: it was stopped before writing the new release, and the deploy had started the new release when it failed"; !strings.Contains(m.output(), want) {
		t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
	}
}

// When the whole-project up fails with a name conflict and its retry (after the reap) is refused by the start
// guard, the first up may have created or started containers: the deploy counts the new release as started, so
// what it stopped is removed, never started again next to it.
func TestDeployUpRetryRefusedCountsAsStarted(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	holder := &fakeCtr{ID: otherID, Name: "shop-web-2", Project: "shop", Service: "web", State: "exited"}
	m := newMountDeploy(t, web, holder)
	web.Mounts = []fakeMount{m.bind("data", true)}
	script := filepath.Join(m.docker.dir, "docker")
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	conflict := "case \"$*\" in *\" up -d --remove-orphans \"*) if [ ! -f \"$d/conflicted\" ]; then : > \"$d/conflicted\"; printf '%s\\n' \"$*\" >> \"$d/calls.log\"; " +
		"echo 'Error response from daemon: Conflict. The container name \"/shop-web-2\" is already in use by container \"" + otherID + "\".' >&2; exit 1; fi ;; esac\n"
	if err := os.WriteFile(script, []byte(strings.Replace(string(body), "case \"$1\" in\n", conflict+"case \"$1\" in\n", 1)), 0o755); err != nil {
		t.Fatal(err)
	}
	ups := 0
	m.e.srv.runner.SetStartGuard(func(ctx context.Context, req dockerexec.StartRequest) error {
		if req.Job != nil && len(req.Job.Action) > 0 && req.Job.Action[0] == "up" {
			if ups++; ups == 2 {
				return &StartRefusal{Msg: "not started: refused for the test"}
			}
		}
		return m.e.srv.StartGuard(ctx, req)
	})
	if err := m.deploy(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n")); err == nil || !strings.Contains(err.Error(), "refused for the test") {
		t.Fatalf("want the retry refused, got %v\n%s", err, m.output())
	}
	calls := strings.Join(m.docker.calls(), "\n")
	if m.index("rm -f -- "+otherID, false) < 0 {
		t.Fatalf("the name holder must have been reaped (the retry ran):\n%s", calls)
	}
	if startCall(m, webID) >= 0 || m.index("rm -f -- "+webID, false) < 0 {
		t.Fatalf("web must be removed, not started again:\n%s\n%s", calls, m.output())
	}
	if want := "removed shop-web-1: it was stopped before writing the new release, and the deploy had started the new release when it failed"; !strings.Contains(m.output(), want) {
		t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
	}
}

// lineWriter is an http.ResponseWriter that hands each written line to probe.
type lineWriter struct {
	*httptest.ResponseRecorder
	probe func(string)
}

func (w lineWriter) Write(b []byte) (int, error) {
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		w.probe(l)
	}
	return w.ResponseRecorder.Write(b)
}

// provisionDeploy runs the legacy provision deploy of "shop" (spec: one nginx service binding data/sub), each
// output line going to probe; it returns the output.
func (m *mountDeploy) provisionDeploy(t *testing.T, probe func(string)) string {
	t.Helper()
	if err := m.e.srv.provStore.Save(context.Background(), provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27","volumes":[{"source":"data/sub","target":"/sub"}]}]}`}); err != nil {
		t.Fatal(err)
	}
	if probe == nil {
		probe = func(string) {}
	}
	w := lineWriter{ResponseRecorder: httptest.NewRecorder(), probe: probe}
	r := httptest.NewRequest(http.MethodPost, "/apps/shop/provision-deploy", nil)
	r.SetPathValue("project", "shop")
	m.e.srv.handleProvisionDeploy(w, r)
	return w.Body.String()
}

// The legacy provision deploy holds the app's lease from before it writes the compose file (with nothing to
// stop, too), and gives it up at the end.
func TestProvisionDeployHoldsTheLeaseOnceTheComposeIsWritten(t *testing.T) {
	m := newMountDeploy(t)
	m.e.srv.selfHeal = selfheal.NewStore(m.e.srv.db)
	leasedAtUp := false
	out := m.provisionDeploy(t, func(l string) {
		if strings.HasPrefix(l, "$ docker compose up") {
			leasedAtUp, _ = m.e.srv.appLeased("shop")
		}
	})
	if !strings.Contains(out, "[done]") {
		t.Fatalf("provision deploy:\n%s", out)
	}
	if !leasedAtUp {
		t.Fatalf("the lease must be held once the compose file is written:\n%s", out)
	}
	if n := m.leaseHolders(); n != 0 {
		t.Fatalf("the lease must be given up, holders = %d", n)
	}
}

// An up of the legacy provision deploy that the start guard refused started nothing: the containers the deploy
// stopped are started again, never removed.
func TestProvisionDeployGuardRefusedUpStartsWhatItStopped(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	m := newMountDeploy(t, web)
	web.Mounts = []fakeMount{m.bind("data", true)}
	m.e.srv.runner.SetStartGuard(func(ctx context.Context, req dockerexec.StartRequest) error {
		if req.Job != nil && len(req.Job.Action) > 0 && req.Job.Action[0] == "up" {
			return &StartRefusal{Msg: "not started: refused for the test"}
		}
		return m.e.srv.StartGuard(ctx, req)
	})
	out := m.provisionDeploy(t, nil)
	if !strings.Contains(out, "refused for the test") {
		t.Fatalf("want the up refused:\n%s", out)
	}
	if startCall(m, webID) < m.index("stop -- "+webID, false) || m.index("rm -f -- "+webID, false) >= 0 {
		t.Fatalf("web is stopped, then started again, never removed:\n%s\n%s", strings.Join(m.docker.calls(), "\n"), out)
	}
	if want := "started shop-web-1 again: the deploy ended before it started the new release"; !strings.Contains(out, want) {
		t.Fatalf("output lacks %q:\n%s", want, out)
	}
}
