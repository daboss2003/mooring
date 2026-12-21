package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/docker"
	"github.com/daboss2003/mooring/internal/dockerexec"
)

// fakeEngine is the read plane (the socket-proxy's Engine API) for the mount guard: a container list and
// per-container inspects. A container's state follows the fake docker CLI's calls when calls is set
// (`stop -- <id>` exits it, `start|restart -- <id>` runs it, `rm -f -- <id>` removes it).
type fakeEngine struct {
	mu          sync.Mutex
	ctrs        []*fakeCtr
	calls       func() []string
	failInspect bool
	failList    bool
	srv         *httptest.Server
}

type fakeCtr struct {
	ID, Name, Project, Service, State string
	OneOff                            bool
	Mounts                            []fakeMount
	InspectProject                    string // the project label the inspect shows, when it differs from the list's
	Restart                           string // the restart policy the inspect shows ("" = none)
	// AppearsOn, when set, makes the container exist only from the first CLI call containing it on (that call
	// created and started it: it is running); before, the engine neither lists nor inspects it.
	AppearsOn string
}

// fakeRemoved is the state of a container a `rm -f` removed: the engine no longer lists or inspects it.
const fakeRemoved = "removed"

type fakeMount struct {
	Type, Source string
	RW           bool
}

func newFakeEngine(t *testing.T, ctrs ...*fakeCtr) *fakeEngine {
	t.Helper()
	e := &fakeEngine{ctrs: ctrs}
	e.srv = httptest.NewServer(http.HandlerFunc(e.serve))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *fakeEngine) client() *docker.Client {
	return docker.New(strings.TrimPrefix(e.srv.URL, "http://"))
}

// state is c's state after the CLI calls so far.
func (e *fakeEngine) state(c *fakeCtr) string {
	st := c.State
	if c.AppearsOn != "" {
		st = fakeRemoved
	}
	if e.calls == nil {
		return st
	}
	appeared := c.AppearsOn == ""
	for _, call := range e.calls() {
		if !appeared {
			if strings.Contains(call, c.AppearsOn) {
				appeared, st = true, "running"
			}
			continue
		}
		f := strings.Fields(call)
		if len(f) < 2 {
			continue
		}
		args := f[1:]
		if len(args) > 0 && (args[0] == "--" || (f[0] == "rm" && args[0] == "-f")) {
			args = args[1:]
		}
		for _, id := range args {
			if id != c.ID || st == fakeRemoved {
				continue
			}
			switch f[0] {
			case "stop":
				st = "exited"
			case "start", "restart":
				st = "running"
			case "rm":
				st = fakeRemoved
			}
		}
	}
	return st
}

func (e *fakeEngine) serve(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	labels := func(c *fakeCtr) map[string]string {
		l := map[string]string{docker.LabelProject: c.Project, docker.LabelService: c.Service}
		if c.OneOff {
			l[docker.LabelOneOff] = "True"
		}
		return l
	}
	switch {
	case r.URL.Path == "/info":
		_ = json.NewEncoder(w).Encode(map[string]string{"ID": "daemon-1"})
	case r.URL.Path == "/containers/json":
		if e.failList {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		var out []map[string]any
		for _, c := range e.ctrs {
			if st := e.state(c); st != fakeRemoved {
				out = append(out, map[string]any{"Id": c.ID, "Names": []string{"/" + c.Name}, "State": st, "Labels": labels(c)})
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	case strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
		if e.failInspect {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		for _, c := range e.ctrs {
			if c.ID == id || (len(id) >= 12 && strings.HasPrefix(c.ID, id)) {
				if e.state(c) == fakeRemoved {
					break
				}
				var mounts []map[string]any
				for _, m := range c.Mounts {
					mounts = append(mounts, map[string]any{"Type": m.Type, "Source": m.Source, "Destination": "/x", "RW": m.RW})
				}
				l := labels(c)
				if c.InspectProject != "" {
					l[docker.LabelProject] = c.InspectProject
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"Id": c.ID, "Name": "/" + c.Name,
					"State": map[string]any{"Status": e.state(c)}, "Config": map[string]any{"Labels": l}, "Mounts": mounts,
					"HostConfig": map[string]any{"RestartPolicy": map[string]any{"Name": c.Restart}}})
				return
			}
		}
		http.NotFound(w, r)
	default:
		http.NotFound(w, r)
	}
}

var (
	webID    = strings.Repeat("a1", 32)
	workerID = strings.Repeat("b2", 32)
	otherID  = strings.Repeat("c3", 32)
)

// guardEnv is a server with the app "shop", its compose file, and a fake read plane.
type guardEnv struct {
	e      *testEnv
	engine *fakeEngine
	rd     string
}

func newGuardEnv(t *testing.T, composeYAML string, ctrs ...*fakeCtr) *guardEnv {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	g := &guardEnv{e: e, engine: newFakeEngine(t, ctrs...), rd: filepath.Clean(e.srv.appRunDir("shop"))}
	e.srv.docker = g.engine.client()
	if err := os.MkdirAll(filepath.Join(g.rd, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if composeYAML != "" {
		if err := e.srv.writeComposeFile("shop", []byte(composeYAML)); err != nil {
			t.Fatal(err)
		}
	}
	return g
}

func (g *guardEnv) job(t *testing.T, action ...string) dockerexec.Job {
	t.Helper()
	j, err := g.e.srv.composeTarget("shop")
	if err != nil {
		t.Fatal(err)
	}
	j.Action = action
	return j
}

func (g *guardEnv) bind(rel string, rw bool) fakeMount {
	return fakeMount{Type: "bind", Source: filepath.Join(g.rd, rel), RW: rw}
}

const nestedReleaseCompose = "services:\n  worker:\n    image: alpine\n    volumes:\n      - ./data/sub:/sub\n"

func guardErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("want a refusal containing %q, got %v", want, err)
	}
}

// A compose start is refused while a live container of the app can write a directory holding one of the
// compose file's bind sources, and allowed once that container is stopped.
func TestStartGuardComposeJob(t *testing.T) {
	ctx := context.Background()
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	g := newGuardEnv(t, nestedReleaseCompose, web)
	web.Mounts = []fakeMount{g.bind("data", true)}
	err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, "up", "-d"))})
	guardErr(t, err, "not started: container shop-web-1 of this app can write data, which contains data/sub that service worker mounts")
	for _, st := range []string{"restarting", "paused"} {
		web.State = st
		guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, "run", "--rm", "--no-deps"))}), "can write data")
	}
	for _, st := range []string{"exited", "created", "dead"} {
		web.State = st
		if err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, "up", "-d"))}); err != nil {
			t.Fatalf("a %s container runs nothing: %v", st, err)
		}
	}
	// Another app's container is not this app's business.
	web.State, web.Project = "running", "other"
	if err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, "up", "-d"))}); err != nil {
		t.Fatalf("another app's container: %v", err)
	}
	// A live container of the app inside what the file can write.
	web.Project = "shop"
	web.Mounts = []fakeMount{g.bind("data/sub/deeper", false)}
	if err := g.e.srv.writeComposeFile("shop", []byte("services:\n  web:\n    image: alpine\n    volumes: [\"./data:/data\"]\n")); err != nil {
		t.Fatal(err)
	}
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, "up", "-d"))}),
		"not started: service web would be able to write data, which contains data/sub/deeper that container shop-web-1 of this app mounts")
}

func ptr[T any](v T) *T { return &v }

// The guard refuses what it can't check for an app (another compose file or directory, no read plane, a
// failing inspect) and leaves Mooring's own projects and non-app names alone.
func TestStartGuardFailsClosedForApps(t *testing.T) {
	ctx := context.Background()
	g := newGuardEnv(t, nestedReleaseCompose)
	j := g.job(t, "up", "-d")
	other := j
	other.ConfigFiles = []string{filepath.Join(g.rd, "docker-compose.yml")}
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &other}), "does not use this app's compose file")
	other = j
	other.Dir = "/tmp"
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &other}), "does not use this app's compose file")
	other = j
	other.ConfigFiles = append(other.ConfigFiles, "/tmp/override.yml")
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &other}), "does not use this app's compose file")

	g.engine.failList = true
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}), "this app's containers can't be checked")
	g.engine.failList = false
	g.engine.ctrs = []*fakeCtr{{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}}
	g.engine.failInspect = true
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}), "this app's containers can't be checked")
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{webID}, Verb: "start"}), "not started")
	g.engine.failInspect = false

	saved := g.e.srv.docker
	g.e.srv.docker = nil
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}), "can't be checked")
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{webID}, Verb: "restart"}), "read plane")
	g.e.srv.docker = saved

	// Mooring's own projects and names that aren't app slugs are not judged.
	g.e.srv.cfg.ProtectedProjects = append(g.e.srv.cfg.ProtectedProjects, "mooring-ntfy")
	for _, p := range []string{"mooring-ntfy", "Not_A_Slug", "x"} {
		if err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &dockerexec.Job{Project: p, Action: []string{"up", "-d"}}}); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	// No compose file: nothing to check against.
	if err := os.Remove(j.ConfigFiles[0]); err != nil {
		t.Fatal(err)
	}
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}), "not started")
	// Ids that aren't container ids.
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{"--help"}, Verb: "start"}), "is not a container id")
}

// A start or restart by id judges those containers' own binds against the other live containers of the
// app; the containers being started are not part of the live set.
func TestStartGuardByID(t *testing.T) {
	ctx := context.Background()
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "exited"}
	worker := &fakeCtr{ID: workerID, Name: "shop-worker-1", Project: "shop", Service: "worker", State: "running"}
	g := newGuardEnv(t, "", web, worker)
	web.Mounts = []fakeMount{g.bind("data", true)}
	worker.Mounts = []fakeMount{g.bind("data/sub", false)}

	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{webID}, Verb: "start"}),
		"not started: container shop-web-1 would be able to write data, which contains data/sub that container shop-worker-1 of this app mounts")
	// Restarting the live worker while web (writable data) runs.
	web.State = "running"
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{workerID}, Verb: "restart"}),
		"not started: container shop-web-1 of this app can write data, which contains data/sub that container shop-worker-1 mounts")
	// Restarting a live container on its own: it is the one being started, not a live writer.
	worker.State = "exited"
	if err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{webID}, Verb: "restart"}); err != nil {
		t.Fatalf("restarting web alone: %v", err)
	}
	// Both started together: they hold nested binds between themselves.
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{webID, workerID}, Verb: "start"}), "can write data, which contains data/sub")
	// A container of no app, and a protected project's.
	g.engine.ctrs = append(g.engine.ctrs, &fakeCtr{ID: otherID, Name: "stray", State: "exited"})
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{otherID}, Verb: "start"}), "belongs to no app")
	g.engine.ctrs[2].Project = "mooring-socket-proxy"
	g.e.srv.cfg.ProtectedProjects = append(g.e.srv.cfg.ProtectedProjects, "mooring-socket-proxy")
	g.engine.ctrs[2].Mounts = []fakeMount{{Type: "bind", Source: "/", RW: true}}
	if err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{otherID}, Verb: "start"}); err != nil {
		t.Fatalf("a protected project is not judged: %v", err)
	}
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{strings.Repeat("d4", 32)}, Verb: "start"}), "does not exist")
}

// compose start/restart and up --no-recreate start existing containers as they are: their own binds count,
// not only the file's. A plain up recreates a container whose definition changed.
func TestStartGuardExistingContainers(t *testing.T) {
	ctx := context.Background()
	stale := &fakeCtr{ID: workerID, Name: "shop-worker-1", Project: "shop", Service: "worker", State: "exited"}
	g := newGuardEnv(t, "services:\n  web:\n    image: alpine\n    volumes: [\"./data:/data\"]\n  worker:\n    image: alpine\n", stale)
	stale.Mounts = []fakeMount{g.bind("data/sub", false)}
	for _, a := range [][]string{{"start"}, {"restart"}, {"up", "-d", "--no-recreate"}, {"run", "--rm"}, {"scale", "worker=2"}} {
		guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, a...))}), "service web can write data, which contains data/sub that container shop-worker-1 mounts")
	}
	for _, a := range [][]string{{"up", "-d"}, {"up", "-d", "--force-recreate"}, {"run", "--rm", "--no-deps"}} {
		if err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, a...))}); err != nil {
			t.Errorf("%v: %v", a, err)
		}
	}
	// Scoped to another service, the stale worker isn't started; up --no-recreate without --no-deps starts
	// the dependencies as they are too.
	j := g.job(t, "start")
	j.Service = "web"
	if err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}); err != nil {
		t.Errorf("start -- web: %v", err)
	}
	j = g.job(t, "up", "-d", "--no-deps", "--no-recreate")
	j.Service = "web"
	if err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}); err != nil {
		t.Errorf("up --no-deps --no-recreate -- web: %v", err)
	}
	j.Action = []string{"up", "-d", "--no-recreate"}
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}), "container shop-worker-1 mounts")
	// A one-off is never started again by compose.
	stale.OneOff = true
	if err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, "start"))}); err != nil {
		t.Errorf("a one-off: %v", err)
	}
	// compose restart restarts the live ones too: a live writable data container restarting next to a file
	// that mounts data/sub would get there before the file's container starts.
	stale.OneOff, stale.State, stale.Mounts = false, "running", []fakeMount{g.bind("data", true)}
	if err := g.e.srv.writeComposeFile("shop", []byte(nestedReleaseCompose)); err != nil {
		t.Fatal(err)
	}
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, "restart"))}), "can write data, which contains data/sub")
}

// A stopped container with a restart policy counts as live: Docker starts it again by itself (`always` at
// the daemon's next start, `on-failure` after the nonzero exit a stop gives), without Mooring's check.
func TestStartGuardCountsRestartPolicies(t *testing.T) {
	ctx := context.Background()
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "exited"}
	g := newGuardEnv(t, nestedReleaseCompose, web)
	web.Mounts = []fakeMount{g.bind("data", true)}
	for _, st := range []string{"exited", "created"} {
		for _, policy := range []string{"always", "unless-stopped", "on-failure"} {
			web.State, web.Restart = st, policy
			guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, "up", "-d"))}),
				"not started: container shop-web-1 of this app is stopped, but Docker starts it again by itself (restart policy "+policy+"), and it can write data, which contains data/sub that service worker mounts; deploy the app again (a deploy removes such containers once the new release has started) or remove shop-web-1")
		}
	}
	for _, policy := range []string{"", "no"} {
		web.State, web.Restart = "exited", policy
		if err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, "up", "-d"))}); err != nil {
			t.Errorf("restart policy %q: a stopped container stays stopped: %v", policy, err)
		}
	}
	web.State, web.Restart = "dead", "always"
	if err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, "up", "-d"))}); err != nil {
		t.Errorf("a dead container can't be started: %v", err)
	}
	// The reverse direction, by id: the stopped inner container comes back by itself under a live writer.
	worker := &fakeCtr{ID: workerID, Name: "shop-worker-1", Project: "shop", Service: "worker", State: "exited", Restart: "always",
		Mounts: []fakeMount{g.bind("data/sub", true)}}
	web.State, web.Restart = "exited", ""
	g.engine.ctrs = []*fakeCtr{web, worker}
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{webID}, Verb: "start"}),
		"not started: container shop-web-1 would be able to write data, which contains data/sub that container shop-worker-1 of this app mounts; shop-worker-1 is stopped, but Docker starts it again by itself (restart policy always); deploy the app again (a deploy removes such containers once the new release has started) or remove shop-worker-1")
	// compose start starts the stopped worker itself: it is judged as being started (against the live web), not
	// as live (two live containers are not judged against each other).
	if err := g.e.srv.writeComposeFile("shop", []byte("services:\n  worker:\n    image: alpine\n")); err != nil {
		t.Fatal(err)
	}
	web.State = "running"
	j := g.job(t, "start")
	j.Service = "worker"
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}),
		"not started: container shop-web-1 of this app can write data, which contains data/sub that container shop-worker-1 mounts")
}

// compose start, up --no-recreate and run (without --no-deps) also start the named service's dependencies as
// they are: their existing containers are judged too, through the whole depends_on chain; restart and the
// --no-deps forms don't.
func TestStartGuardStartPullsInDependencies(t *testing.T) {
	ctx := context.Background()
	stale := &fakeCtr{ID: workerID, Name: "shop-db-1", Project: "shop", Service: "db", State: "exited"}
	other := &fakeCtr{ID: otherID, Name: "shop-lone-1", Project: "shop", Service: "lone", State: "exited"}
	file := "services:\n  web:\n    image: alpine\n    volumes: [\"./data:/data\"]\n    depends_on: [api]\n" +
		"  api:\n    image: alpine\n    depends_on:\n      db: {condition: service_started}\n  db:\n    image: alpine\n  lone:\n    image: alpine\n"
	g := newGuardEnv(t, file, stale, other)
	stale.Mounts = []fakeMount{g.bind("data/sub", false)}
	scoped := func(svc string, action ...string) dockerexec.Job {
		j := g.job(t, action...)
		j.Service = svc
		return j
	}
	const want = "service web can write data, which contains data/sub that container shop-db-1 mounts"
	for _, j := range []dockerexec.Job{
		scoped("web", "start"),
		scoped("api", "start"),
		scoped("db", "start"),
		scoped("web", "up", "-d", "--no-recreate"),
		scoped("web", "run", "--rm"),
		scoped("", "up", "-d", "--no-recreate", "--", "web"), // the service after "--" in the action
	} {
		guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}), want)
	}
	for _, j := range []dockerexec.Job{
		scoped("web", "restart"),
		scoped("web", "up", "-d", "--no-deps", "--no-recreate"),
		scoped("web", "run", "--rm", "--no-deps"),
		scoped("web", "up", "-d"),
		scoped("lone", "start"),
	} {
		if err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}); err != nil {
			t.Errorf("%v -- %s: db is not started: %v", j.Action, j.Service, err)
		}
	}
	// A dependency that restarts its dependents (hand-written files only): every container counts.
	stale.Service, stale.Name = "lone", "shop-lone-2"
	if err := g.e.srv.writeComposeFile("shop", []byte(file+"  extra:\n    image: alpine\n    depends_on:\n      lone: {restart: true}\n")); err != nil {
		t.Fatal(err)
	}
	j := scoped("web", "start")
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}), "contains data/sub that container shop-lone-2 mounts")
	// A dependency graph that can't be read refuses the start.
	if err := g.e.srv.writeComposeFile("shop", []byte("services:\n  web:\n    image: alpine\n    depends_on: \"${X}\"\n")); err != nil {
		t.Fatal(err)
	}
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}), "not started: the dependencies of this app's compose file can't be checked")
}

// Every refusal is a *StartRefusal; Unavailable says the app's containers couldn't be read, as opposed to
// something the app has to resolve.
func TestStartGuardRefusalKinds(t *testing.T) {
	ctx := context.Background()
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	g := newGuardEnv(t, nestedReleaseCompose, web)
	web.Mounts = []fakeMount{g.bind("data", true)}
	kind := func(name string, err error, unavailable bool) {
		t.Helper()
		var r *StartRefusal
		if !errors.As(err, &r) || r.Unavailable != unavailable || r.Msg != err.Error() || !strings.HasPrefix(r.Msg, "not started: ") {
			t.Errorf("%s: want a *StartRefusal (unavailable %v), got %T %v", name, unavailable, err, err)
		}
	}
	j := g.job(t, "up", "-d")
	kind("conflict", g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}), false)
	web.Mounts = nil
	if err := os.Symlink("/", filepath.Join(g.rd, "data", "sub")); err != nil {
		t.Fatal(err)
	}
	kind("link", g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}), false)
	other := j
	other.Dir = "/tmp"
	kind("another compose file", g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &other}), false)
	kind("not an id", g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{"--help"}, Verb: "start"}), false)
	kind("gone", g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{strings.Repeat("d4", 32)}, Verb: "start"}), false)
	g.engine.ctrs = append(g.engine.ctrs, &fakeCtr{ID: otherID, Name: "stray", State: "exited"})
	kind("no app", g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{otherID}, Verb: "start"}), false)
	g.engine.failList = true
	kind("list fails", g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}), true)
	g.engine.failList, g.engine.failInspect = false, true
	kind("inspect fails", g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}), true)
	kind("inspect fails by id", g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{webID}, Verb: "start"}), true)
	g.engine.failInspect = false
	g.e.srv.docker = nil
	kind("no read plane", g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: &j}), true)
	kind("no read plane by id", g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{webID}, Verb: "start"}), true)
	// Through the runner, the caller gets the refusal itself.
	g.e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	g.e.srv.runner.SetStartGuard(g.e.srv.StartGuard)
	kind("through Run", g.e.srv.runner.Run(ctx, j, nil), true)
	kind("through StartContainers", g.e.srv.runner.StartContainers(ctx, []string{webID}, nil), true)
}

// Until the server exists, the runner's guard lets Mooring's own projects through and refuses every app start.
func TestStartGuardUntilReady(t *testing.T) {
	cfg := &config.Config{ProtectedProjects: []string{"mooring-socket-proxy"}}
	for _, p := range []string{"mooring-socket-proxy", "Not_A_Slug"} {
		if err := StartGuardUntilReady(cfg, dockerexec.StartRequest{Job: &dockerexec.Job{Project: p, Action: []string{"up", "-d"}}}); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, req := range []dockerexec.StartRequest{
		{Job: &dockerexec.Job{Project: "shop", Action: []string{"up", "-d"}}},
		{IDs: []string{webID}, Verb: "start"},
	} {
		var r *StartRefusal
		if err := StartGuardUntilReady(cfg, req); !errors.As(err, &r) || !r.Unavailable {
			t.Errorf("%+v: want an unavailable refusal, got %v", req, err)
		}
	}
}

// A bind source under the run dir that runs through a symlink is refused at every start.
func TestStartGuardRefusesLinkedSources(t *testing.T) {
	ctx := context.Background()
	g := newGuardEnv(t, nestedReleaseCompose)
	if err := os.Symlink("/", filepath.Join(g.rd, "data", "sub")); err != nil {
		t.Fatal(err)
	}
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, "up", "-d"))}), "not started: the bind source data/sub of this app is a symbolic link")
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "exited", Mounts: []fakeMount{g.bind("data/sub", false)}}
	g.engine.ctrs = []*fakeCtr{web}
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{IDs: []string{webID}, Verb: "start"}), "is a symbolic link")
}

// Review mode lets a compose file through the validator, never past the guard.
func TestStartGuardNotWaivedByReviewMode(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	g := newGuardEnv(t, nestedReleaseCompose, web)
	web.Mounts = []fakeMount{g.bind("data", true)}
	g.e.srv.cfg.ComposeValidation.Mode = "review"
	guardErr(t, g.e.srv.StartGuard(context.Background(), dockerexec.StartRequest{Job: ptr(g.job(t, "up", "-d"))}), "can write data")
}

// Wired into a real runner, a refusal executes nothing.
func TestStartGuardThroughTheRunner(t *testing.T) {
	d := newFakeDocker(t, nil, nil)
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	g := newGuardEnv(t, nestedReleaseCompose, web)
	web.Mounts = []fakeMount{g.bind("data", true)}
	g.e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	g.e.srv.runner.SetStartGuard(g.e.srv.StartGuard)
	if err := g.e.srv.runner.Run(context.Background(), g.job(t, "up", "-d"), nil); err == nil || !strings.Contains(err.Error(), "can write data") {
		t.Fatalf("up: %v", err)
	}
	if err := g.e.srv.runner.Run(context.Background(), g.job(t, "ps", "-q"), nil); err != nil {
		t.Fatalf("ps is not a start: %v", err)
	}
	if got := d.calls(); len(got) != 1 || !strings.Contains(got[0], " ps -q") {
		t.Fatalf("only the ps may have run: %q", got)
	}
}
