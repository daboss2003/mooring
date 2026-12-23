package web

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/startgate"
)

// releaseNoJobYAML is releaseYAML without its release job.
func releaseNoJobYAML(t *testing.T) string {
	t.Helper()
	y := strings.Replace(releaseYAML, "  release:\n    service: api\n    command: [/app/migrate, --rm, -x]\n", "", 1)
	if y == releaseYAML {
		t.Fatal("test setup: the release block must be removed")
	}
	return y
}

// blockedPrevYAML is a deployed release whose compose breaks a rule (the run dir itself as a bind source):
// the app has no compose file and a blocked record.
var blockedPrevYAML = strings.Replace(releasePrevYAML, "image: redis:7", "image: redis:7\n        volumes: [{source: ., target: /srv}]", 1)

const blockedPrevSha = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"

// blockOn makes blockedPrevYAML the deployed release of p's app the way a start of this version finds it:
// no compose file, a blocked record.
func blockOn(t *testing.T, p *pacedDeployEnv) {
	t.Helper()
	ctx := context.Background()
	p.recordVersion(t, blockedPrevYAML, blockedPrevSha)
	p.e.srv.gitStore.SetDeployed(ctx, "shop", blockedPrevSha)
	if err := os.Remove(appComposeFile(p.e.srv, "shop")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	p.e.srv.MigrateComposeFiles(ctx)
	if _, err := os.Lstat(appComposeFile(p.e.srv, "shop")); !os.IsNotExist(err) {
		t.Fatalf("test setup: the blocked app must have no compose file: %v", err)
	}
	if rec, ok := p.e.srv.readAppRules("shop"); !ok || rec.Kind != AppRulesBlocked {
		t.Fatalf("test setup: want a blocked record, got %+v %v", rec, ok)
	}
}

// A deploy of a fix for a blocked app that fails before it starts anything leaves the app as it was: no
// compose file (none was there), and still blocked. It never leaves the new, never-deployed compose file
// for restarts, scaling, self-healing, scheduled tasks or certificate renewals to run.
func TestFailedFixDeployOfABlockedAppLeavesNoComposeFile(t *testing.T) {
	for _, withJob := range []bool{false, true} {
		name := "no release job"
		if withJob {
			name = "release job"
		}
		t.Run(name, func(t *testing.T) {
			y := releaseNoJobYAML(t)
			if withJob {
				y = releaseYAML
			}
			p := newReleaseEnv(t, y, releaseInitial())
			blockOn(t, p)
			p.touch(t, "build-fail", "worker")
			if _, err := p.deploy(false); err == nil || !strings.Contains(err.Error(), "docker compose build failed") {
				t.Fatalf("want the build to fail the deploy, got %v\n%s", err, p.output())
			}
			if _, err := os.Lstat(appComposeFile(p.e.srv, "shop")); !os.IsNotExist(err) {
				b, _ := os.ReadFile(appComposeFile(p.e.srv, "shop"))
				t.Fatalf("the app had no compose file before the deploy; it must have none after it (%v):\n%s\n%s", err, b, p.output())
			}
			want := "removed the compose file this deploy wrote: the app had none before it"
			if withJob {
				want = "release: " + want
			}
			if !strings.Contains(p.output(), want) {
				t.Errorf("deploy log lacks %q:\n%s", want, p.output())
			}
			if rec, ok := p.e.srv.readAppRules("shop"); !ok || rec.Kind != AppRulesBlocked {
				t.Fatalf("the app stays blocked, record = %+v %v", rec, ok)
			}
		})
	}
}

// When the deploy fails after the new release's services started, the compose file stays the new one (it
// is what runs), and the record speaks of the deployed version only: a deploy of that commit is refused, a
// deploy of a commit that fixes it clears it.
func TestDeployFailingAfterTheStartKeepsTheNewComposeAndTheRecordStaysTrue(t *testing.T) {
	p := newReleaseEnv(t, releaseNoJobYAML(t), releaseInitial())
	blockOn(t, p)
	p.docker.failUp(t, "all")
	if _, err := p.deploy(true); err == nil || !strings.Contains(err.Error(), "up failed") {
		t.Fatalf("want the up to fail, got %v\n%s", err, p.output())
	}
	b, err := os.ReadFile(appComposeFile(p.e.srv, "shop"))
	if err != nil || !strings.Contains(string(b), "MOORING_COMMIT="+p.sha) {
		t.Fatalf("the compose file of what was started must stay (%v):\n%s", err, b)
	}
	rec, ok := p.e.srv.readAppRules("shop")
	if !ok || rec.Kind != AppRulesNextDeploy || rec.Commit != blockedPrevSha {
		t.Fatalf("record = %+v %v, want next_deploy about the deployed commit", rec, ok)
	}
	v := p.e.srv.appRulesView("shop")
	if v == nil || v.Commit != shortSha(blockedPrevSha) {
		t.Fatalf("view = %+v", v)
	}
}

// A deploy that fails before it starts anything puts back exactly the compose file that was there, never one
// generated again from the deployed definition.
func TestFailedDeployPutsBackTheExactFile(t *testing.T) {
	p := newReleaseEnv(t, releaseNoJobYAML(t), releaseInitial())
	prev := p.recordVersion(t, releasePrevYAML, blockedPrevSha)
	before := composeOf(t, prev, blockedPrevSha) + "# the file as the last deploy wrote it\n"
	p.plantCompose(t, before)
	p.touch(t, "build-fail", "worker")
	if _, err := p.deploy(false); err == nil {
		t.Fatal("want the build to fail the deploy")
	}
	if got := p.runDirCompose(t); got != before {
		t.Fatalf("the file that was there must be back byte for byte:\n%s\nwant:\n%s", got, before)
	}
	if !strings.Contains(p.output(), "put back the app's compose file as it was before this deploy") {
		t.Errorf("deploy log:\n%s", p.output())
	}
}

// Every write of an app's compose file holds the docker slot, so a start whose guard read one file can't
// exec compose on another. A caller that holds the slot already uses the Held variant.
func TestComposeFileWritesHoldTheDockerSlot(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	sem := e.srv.runner.Semaphore()
	path := appComposeFile(e.srv, "shop")
	waitsForTheSlot := func(t *testing.T, what string, write func() error, done func() bool) {
		t.Helper()
		if err := sem.Acquire(context.Background()); err != nil {
			t.Fatal(err)
		}
		errc := make(chan error, 1)
		go func() { errc <- write() }()
		select {
		case err := <-errc:
			sem.Release()
			t.Fatalf("%s ran while the docker slot was held (%v)", what, err)
		case <-time.After(300 * time.Millisecond):
		}
		if done() {
			sem.Release()
			t.Fatalf("%s changed the file while the docker slot was held", what)
		}
		sem.Release()
		select {
		case err := <-errc:
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s never ran after the slot was freed", what)
		}
		if !done() {
			t.Fatalf("%s did nothing", what)
		}
	}
	waitsForTheSlot(t, "writeComposeFile", func() error { return e.srv.writeComposeFile("shop", []byte("services: {}\n")) },
		func() bool { b, err := os.ReadFile(path); return err == nil && string(b) == "services: {}\n" })
	var snap *composeSnapshot
	waitsForTheSlot(t, "replaceComposeFile", func() error {
		var err error
		snap, err = e.srv.replaceComposeFile(context.Background(), "shop", []byte("services: {new: {image: x}}\n"))
		return err
	}, func() bool { b, _ := os.ReadFile(path); return strings.Contains(string(b), "new") })
	if snap == nil || !snap.had || string(snap.data) != "services: {}\n" {
		t.Fatalf("snapshot = %+v", snap)
	}
	var lines []string
	waitsForTheSlot(t, "putBackCompose", func() error {
		e.srv.putBackCompose(context.Background(), snap, "", func(l string) { lines = append(lines, l) })
		return nil
	}, func() bool { b, _ := os.ReadFile(path); return string(b) == "services: {}\n" })
	none := &composeSnapshot{slug: "shop"}
	waitsForTheSlot(t, "putBackCompose (no file before)", func() error {
		e.srv.putBackCompose(context.Background(), none, "", func(l string) { lines = append(lines, l) })
		return nil
	}, func() bool { _, err := os.Lstat(path); return os.IsNotExist(err) })

	// Held: the caller has the slot.
	if err := sem.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.writeComposeFileHeld("shop", []byte("services: {}\n")); err != nil {
		t.Fatal(err)
	}
	e.srv.putBackComposeHeld(none, "", func(string) {})
	sem.Release()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("the held put-back must remove the file: %v", err)
	}
}

// A put-back that can't write back the file it replaced (a full disk, a docker slot that stays busy) removes
// the never-deployed file instead: an unlink works on a full disk and needs no slot, and every compose call
// for the app but a stop then fails closed with the no-compose-file message instead of running a release that
// never ran.
func TestFailedPutBackRemovesTheNewComposeFile(t *testing.T) {
	const old, fresh = "services: {old: {image: x}}\n", "services: {new: {image: x}}\n"
	setup := func(t *testing.T) (*testEnv, *composeSnapshot) {
		t.Helper()
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
		if err := e.srv.writeComposeFile("shop", []byte(old)); err != nil {
			t.Fatal(err)
		}
		snap, err := e.srv.replaceComposeFile(context.Background(), "shop", []byte(fresh))
		if err != nil || !snap.had {
			t.Fatalf("replace: %+v %v", snap, err)
		}
		return e, snap
	}
	failClosed := func(t *testing.T, e *testEnv, lines []string, want string) {
		t.Helper()
		if _, err := os.Lstat(appComposeFile(e.srv, "shop")); !os.IsNotExist(err) {
			b, _ := os.ReadFile(appComposeFile(e.srv, "shop"))
			t.Fatalf("the never-deployed file must be gone (%v):\n%s", err, b)
		}
		if _, err := e.srv.readComposeFile("shop"); !errors.Is(err, errNoComposeFile) {
			t.Fatalf("a compose call must fail closed, got %v", err)
		}
		if got := strings.Join(lines, "\n"); got != want {
			t.Fatalf("lines:\n%s\nwant:\n%s", got, want)
		}
	}
	t.Run("the write fails", func(t *testing.T) {
		e, snap := setup(t)
		composeWriteFault = func(slug, name string) error {
			if name == composeFileName {
				return errors.New("no space left on device")
			}
			return nil
		}
		t.Cleanup(func() { composeWriteFault = nil })
		var lines []string
		e.srv.putBackCompose(context.Background(), snap, "", func(l string) { lines = append(lines, l) })
		failClosed(t, e, lines, "warning: could not put back the app's compose file as it was before this deploy (no space left on device); "+
			"removed the compose file this deploy wrote instead: every compose call for the app but a stop fails until a deploy writes it again")
	})
	t.Run("the docker slot stays busy", func(t *testing.T) {
		e, snap := setup(t)
		saved := composeSlotWait
		composeSlotWait = 50 * time.Millisecond
		t.Cleanup(func() { composeSlotWait = saved })
		sem := e.srv.runner.Semaphore()
		if err := sem.Acquire(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer sem.Release()
		var lines []string
		e.srv.putBackCompose(context.Background(), snap, "", func(l string) { lines = append(lines, l) })
		failClosed(t, e, lines, "warning: the app's compose file was not put back as it was before this deploy (waiting for the docker slot to change the compose file: context deadline exceeded); "+
			"removed the compose file this deploy wrote instead: every compose call for the app but a stop fails until a deploy writes it again")
	})
	t.Run("a release job's put-back can't get the docker slot", func(t *testing.T) {
		e, snap := setup(t)
		saved := releaseRestoreSlotWait
		releaseRestoreSlotWait = 50 * time.Millisecond
		t.Cleanup(func() { releaseRestoreSlotWait = saved })
		sem := e.srv.runner.Semaphore()
		if err := sem.Acquire(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer sem.Release()
		var lines []string
		e.srv.restoreRelease(context.Background(), releaseRun{slug: "shop", compose: snap, prev: &releasePrev{}}, false, func(l string) { lines = append(lines, l) })
		failClosed(t, e, lines, "release: warning: the docker slot stayed busy for 50ms; the previous images were not put back (their mooring-previous tags are kept)\n"+
			"release: warning: the app's compose file was not put back as it was before this deploy (the docker slot stayed busy for 50ms); "+
			"removed the compose file this deploy wrote instead: every compose call for the app but a stop fails until a deploy writes it again")
	})
	t.Run("no file before, the docker slot stays busy", func(t *testing.T) {
		e, _ := setup(t)
		saved := composeSlotWait
		composeSlotWait = 50 * time.Millisecond
		t.Cleanup(func() { composeSlotWait = saved })
		sem := e.srv.runner.Semaphore()
		if err := sem.Acquire(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer sem.Release()
		var lines []string
		e.srv.putBackCompose(context.Background(), &composeSnapshot{slug: "shop"}, "", func(l string) { lines = append(lines, l) })
		failClosed(t, e, lines, "removed the compose file this deploy wrote: the app had none before it")
	})
}

// The unpaced up refused by the start guard started nothing of the new release: the containers the deploy
// stopped are started again, and the compose file that was there is put back.
func TestDeployUpRefusedByTheStartGuardRestartsWhatItStopped(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	m := newMountDeploy(t, web)
	web.Mounts = []fakeMount{m.bind("data", true)}
	before := "services:\n  web:\n    image: alpine:3\n    volumes: [./data:/data]\n"
	if err := m.e.srv.writeComposeFile("shop", []byte(before)); err != nil {
		t.Fatal(err)
	}
	m.e.srv.runner.SetStartGuard(func(ctx context.Context, req dockerexec.StartRequest) error {
		if req.Job != nil && len(req.Job.Action) > 0 && req.Job.Action[0] == "up" {
			return &StartRefusal{Msg: "start refused for the test"}
		}
		return m.e.srv.StartGuard(ctx, req)
	})
	err := m.deploy(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n"))
	if err == nil || !strings.Contains(err.Error(), "start refused for the test") {
		t.Fatalf("want the up refused, got %v\n%s", err, m.output())
	}
	stop, start := m.index("stop -- "+webID, false), startCall(m, webID)
	if stop < 0 || start < stop {
		t.Fatalf("web must be stopped, then started again:\n%s\n%s", strings.Join(m.docker.calls(), "\n"), m.output())
	}
	if want := "started shop-web-1 again: the deploy ended before it started the new release"; !strings.Contains(m.output(), want) {
		t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
	}
	if b, _ := os.ReadFile(appComposeFile(m.e.srv, "shop")); string(b) != before {
		t.Fatalf("the compose file that was there must be back:\n%s", b)
	}
}

// A paced rollout whose every step failed started nothing of the new release: the containers the deploy
// stopped are started again.
func TestDeployRolloutWithEveryStepFailedRestartsWhatItStopped(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	m := newMountDeploy(t, web)
	web.Mounts = []fakeMount{m.bind("data", true)}
	m.e.srv.startGate = startgate.New(startgate.DefaultConfig(1))
	sg := &m.e.srv.cfg.Server.StartGate
	sg.MaxSettle, sg.ServiceSettle = config.Duration(10*time.Millisecond), config.Duration(50*time.Millisecond)
	sg.DeployWait, sg.RolloutBudget = rolloutDur(10*time.Millisecond), config.Duration(time.Second)
	m.docker.failUp(t, "all")
	// The container view lists web's own container only, as the read plane does: the failed start left none of
	// the new release.
	m.e.srv.snapFn = func() *monitor.Snapshot {
		return &monitor.Snapshot{At: time.Now(), DockerOK: true, Apps: []monitor.App{{Project: "shop",
			Services: []monitor.ServiceStatus{{Service: "web", ContainerID: webID, State: "exited", Inspected: true}}}}}
	}
	m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), mountReleaseYAML("          - {source: data/sub, target: /sub}\n"))
	m.cfg = configureRepo(t, m.e, "shop", m.sha)
	_, err := m.e.srv.deployRepoApp(context.Background(), m.cfg, m.sha, "manual", "operator", false, false, func(l string) {
		m.mu.Lock()
		m.lines = append(m.lines, l)
		m.mu.Unlock()
	})
	if err == nil || !strings.Contains(err.Error(), "up failed") {
		t.Fatalf("want the rollout to fail, got %v\n%s", err, m.output())
	}
	if start := startCall(m, webID); start < m.index("stop -- "+webID, false) || start < 0 {
		t.Fatalf("web must be started again:\n%s\n%s", strings.Join(m.docker.calls(), "\n"), m.output())
	}
	if want := "started shop-web-1 again"; !strings.Contains(m.output(), want) {
		t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
	}
}

// startCall is the index of the first `docker start` of id (with or without "--"), or -1.
func startCall(m *mountDeploy, id string) int {
	for i, c := range m.docker.calls() {
		if strings.HasPrefix(c, "start ") && strings.Contains(c, id) {
			return i
		}
	}
	return -1
}

// panicOnMsg is a log handler that panics on one message (the seam for a panic in the record update).
type panicOnMsg struct {
	slog.Handler
	msg string
}

func (h panicOnMsg) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.msg {
		panic("injected at: " + r.Message)
	}
	return h.Handler.Handle(ctx, r)
}

// The record update after a deploy runs after the deploy's own recover: a deploy that panicked leaves the
// record alone (the database may be busy), and a panic in the update after a good deploy is logged and
// never turns that deploy into a failure.
func TestDeployRecordUpdateAndPanics(t *testing.T) {
	t.Run("the deploy panicked", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
		sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), repoMooringYAML)
		cfg := configureRepo(t, e, "shop", sha)
		stale := &AppRules{Version: appRulesVersion, Kind: AppRulesBlocked, Source: "git", File: "mooring.yaml",
			CheckedAt: time.Now().UTC().Format(time.RFC3339), Problems: []RuleProblem{{Rule: "a rule"}}}
		if err := e.srv.writeAppRules("shop", stale); err != nil {
			t.Fatal(err)
		}
		_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(l string) {
			if strings.HasPrefix(l, "$ docker compose up") {
				panic("boom")
			}
		})
		if !errors.Is(err, errDeployPanic) {
			t.Fatalf("err = %v, want errDeployPanic", err)
		}
		if _, ok := e.srv.readAppRules("shop"); !ok {
			t.Fatal("after a panic the record update is skipped; the record was changed")
		}
	})
	t.Run("the update panicked", func(t *testing.T) {
		m := newMountDeploy(t)
		m.e.srv.defStore = definition.NewStore(m.e.srv.db, make([]byte, 32))
		// A directory where the record goes: removing it fails, and the warning about that panics.
		if err := os.MkdirAll(filepath.Join(m.e.srv.composeRoot(), "shop", AppRulesFile), 0o700); err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		m.e.srv.log = slog.New(panicOnMsg{Handler: slog.NewTextHandler(&logs, nil), msg: appRulesNotUpdated})
		if err := m.deploy(t, mountReleaseYAML("          - {source: data, target: /data}\n")); err != nil {
			t.Fatalf("a good deploy must stay good when the record update panics: %v\n%s", err, m.output())
		}
		if !strings.Contains(logs.String(), "deploy panic recovered") || !strings.Contains(logs.String(), "where=\"app rules record\"") {
			t.Fatalf("the panic must be logged:\n%s", logs.String())
		}
	})
}
