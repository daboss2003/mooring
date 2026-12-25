package web

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/cfgfile"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/cronstore"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// The layout, spelled out independently of composeFile: <data_dir>-apps/<slug> is the project directory and
// <data_dir>/compose/<slug>/docker-compose.yml the compose file.
func cpLayout(s *Server, slug string) (runDir, file string) {
	return filepath.Join(s.cfg.DataDir+"-apps", slug), filepath.Join(s.cfg.DataDir, "compose", slug, "docker-compose.yml")
}

// plantedPrivileged is what a container that could write a compose file would put there.
const plantedPrivileged = "services:\n  web:\n    image: evil:1\n    privileged: true\n    volumes: [\"/:/host\"]\n"

// cpDecoy is a directory holding a privileged compose file, as container labels forged by whoever created a
// container could name it. It also plants that file at the run dir's old compose path.
func cpDecoy(t *testing.T, s *Server, slug string) string {
	t.Helper()
	decoy := t.TempDir()
	if err := os.WriteFile(filepath.Join(decoy, "docker-compose.yml"), []byte(plantedPrivileged), 0o644); err != nil {
		t.Fatal(err)
	}
	rd, _ := cpLayout(s, slug)
	if err := os.MkdirAll(rd, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rd, "docker-compose.yml"), []byte(plantedPrivileged), 0o644); err != nil {
		t.Fatal(err)
	}
	return decoy
}

// hostile makes every app of snap claim the decoy as its compose working dir and file.
func hostile(snap func() *monitor.Snapshot, decoy string) func() *monitor.Snapshot {
	return func() *monitor.Snapshot {
		in := snap()
		if in == nil {
			return nil
		}
		out := *in
		out.Apps = append([]monitor.App(nil), in.Apps...)
		for i := range out.Apps {
			out.Apps[i].WorkingDir = decoy
			out.Apps[i].ConfigFiles = []string{filepath.Join(decoy, "docker-compose.yml")}
		}
		return &out
	}
}

// cpCheckCalls requires every compose call in calls to target slug's project with exactly its run dir and
// compose file, and no call to name the decoy or the run dir's old compose file.
func cpCheckCalls(t *testing.T, s *Server, calls []string, slug, decoy string) {
	t.Helper()
	rd, file := cpLayout(s, slug)
	want := "compose -p " + slug + " --project-directory " + rd + " -f " + file + " "
	n := 0
	for _, c := range calls {
		if decoy != "" && strings.Contains(c, decoy) {
			t.Errorf("a docker call names the label-claimed directory: %q", c)
		}
		if strings.Contains(c, filepath.Join(rd, "docker-compose.yml")) {
			t.Errorf("a docker call names the run dir's old compose file: %q", c)
		}
		if !strings.HasPrefix(c, "compose ") {
			continue
		}
		n++
		// A stop runs by project name: it reads no compose file at all (runLifecycle).
		if byName := "compose -p " + slug + " stop"; c == byName || strings.HasPrefix(c, byName+" -- ") {
			continue
		}
		if !strings.HasPrefix(c, want) || strings.Count(c, " -f ") != 1 || strings.Count(c, " --project-directory ") != 1 {
			t.Errorf("compose call %q\nwant it to start with %q (and name one file)", c, want)
		}
	}
	if n == 0 {
		t.Errorf("no compose call ran: %q", calls)
	}
}

// cronEnv is lcEnv with the scheduler's stores and lcDefYAML's nightly task deployed.
func cronEnv(t *testing.T) *testEnv {
	t.Helper()
	e, _ := lcEnv(t, false)
	e.srv.cronStore = cronstore.New(e.srv.db)
	e.srv.dockerSem = e.srv.runner.Semaphore()
	configureRepo(t, e, "shop", strings.Repeat("c", 40))
	e.srv.gitStore.SetDeployed(context.Background(), "shop", strings.Repeat("c", 40))
	return e
}

var nightly = definition.ScheduledTask{Name: "nightly", Service: "report", Every: "24h"}

// Every docker compose call Mooring makes for an app passes the app's compose file with -f and its run dir
// with --project-directory, both from the app's name. Abuse: the snapshot (what the monitor read from the
// containers' compose labels) names a directory holding a privileged compose, and the run dir holds one at
// the old path — neither ever reaches a call.
func TestEveryComposeCallUsesTheAppsComposeFile(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		run  func(t *testing.T) (*Server, []string, string)
	}{
		{"deploy paced", func(t *testing.T) (*Server, []string, string) {
			p := newPacedDeployEnv(t)
			decoy := cpDecoy(t, p.e.srv, "shop")
			p.e.srv.snapFn = hostile(p.e.srv.snapFn, decoy)
			if _, err := p.deploy(false); err != nil {
				t.Fatalf("deploy: %v\n%s", err, p.output())
			}
			return p.e.srv, p.docker.calls(), decoy
		}},
		{"deploy all at once", func(t *testing.T) (*Server, []string, string) {
			p := newPacedDeployEnv(t)
			decoy := cpDecoy(t, p.e.srv, "shop")
			p.e.srv.snapFn = hostile(p.e.srv.snapFn, decoy)
			if _, err := p.deploy(true); err != nil {
				t.Fatalf("deploy: %v\n%s", err, p.output())
			}
			return p.e.srv, p.docker.calls(), decoy
		}},
		{"deploy with a release job that fails (release restore)", func(t *testing.T) (*Server, []string, string) {
			p := newReleaseEnv(t, releaseYAML, releaseInitial())
			p.recordVersion(t, releasePrevYAML, strings.Repeat("cd", 20))
			decoy := cpDecoy(t, p.e.srv, "shop")
			p.e.srv.snapFn = hostile(p.e.srv.snapFn, decoy)
			p.touch(t, "run-fail", "")
			if _, err := p.deploy(false); err == nil || !strings.Contains(err.Error(), "release job failed") {
				t.Fatalf("want the job to fail the deploy, got %v\n%s", err, p.output())
			}
			return p.e.srv, p.docker.calls(), decoy
		}},
		{"API deploy", func(t *testing.T) (*Server, []string, string) {
			a := newAPIDeployEnv(t)
			sha := gitObjStoreFixture(t, a.e.srv.gitObjectDir("shop"), repoMooringYAML)
			configureRepo(t, a.e, "shop", sha)
			tok, _ := a.mint(t, "deploy:write:shop")
			if resp, body := a.post(t, tok, "shop"); resp.StatusCode != http.StatusAccepted {
				t.Fatalf("deploy = %d %v", resp.StatusCode, body)
			}
			waitGateFree(t, a.e.srv)
			return a.e.srv, a.dockerCalls(), ""
		}},
		{"queued API deploy", func(t *testing.T) (*Server, []string, string) {
			a := newAPIDeployEnv(t)
			sha := gitObjStoreFixture(t, a.e.srv.gitObjectDir("shop"), repoMooringYAML)
			configureRepo(t, a.e, "shop", sha)
			tok, _ := a.mint(t, "deploy:write:shop")
			if !a.e.srv.gitDeploy.TryAcquire() {
				t.Fatal("pre-acquire")
			}
			if _, body := a.post(t, tok, "shop"); body["status"] != "queued" {
				t.Fatalf("want queued, got %v", body)
			}
			a.e.srv.gitDeploy.Release()
			if !a.e.srv.startPendingDeploy() {
				t.Fatal("the queued deploy must start")
			}
			waitGateFree(t, a.e.srv)
			return a.e.srv, a.dockerCalls(), ""
		}},
		{"PR preview deploy and teardown", func(t *testing.T) (*Server, []string, string) {
			a := newAPIDeployEnv(t)
			s := a.e.srv
			baseSha := gitObjStoreFixture(t, s.gitObjectDir("shop"), repoMooringYAML)
			configureRepo(t, a.e, "shop", baseSha)
			d, err := definition.Parse([]byte(repoMooringYAML))
			if err != nil {
				t.Fatal(err)
			}
			d.Metadata.Slug = "shop"
			if _, err := s.defStore.SaveCanonical(ctx, d, "git deploy: "+baseSha[:7], baseSha); err != nil {
				t.Fatal(err)
			}
			if err := s.gitStore.SetPreviewEnabled(ctx, "shop", true); err != nil {
				t.Fatal(err)
			}
			if err := s.gitStore.RegisterPreview(ctx, "shop", "shop-pr7", "refs/pull/7/head"); err != nil {
				t.Fatal(err)
			}
			sha := gitObjStoreFixture(t, s.gitObjectDir("shop-pr7"), repoMooringYAML)
			s.gitStore.SetFetchResult(ctx, "shop-pr7", sha, 1, "update_available")
			cfg, _, err := s.gitStore.Get(context.Background(), "shop-pr7")
			if err != nil || cfg.PreviewOf != "shop" {
				t.Fatalf("preview row: %+v %v", cfg, err)
			}
			decoy := cpDecoy(t, s, "shop-pr7")
			s.snapFn = func() *monitor.Snapshot {
				return &monitor.Snapshot{At: time.Now(), DockerOK: true, Apps: []monitor.App{{Project: "shop-pr7"}}}
			}
			s.snapFn = hostile(s.snapFn, decoy)
			if _, err := s.deployRepoApp(ctx, cfg, sha, "preview", "webhook", false, false, func(string) {}); err != nil {
				t.Fatalf("preview deploy: %v", err)
			}
			if err := s.teardownPreview(ctx, "shop", 7); err != nil {
				t.Fatalf("preview teardown: %v", err)
			}
			calls := a.dockerCalls()
			if !strings.Contains(strings.Join(calls, "\n"), " down --volumes --remove-orphans") {
				t.Fatalf("the teardown never ran compose down: %q", calls)
			}
			return s, calls, decoy
		}},
		{"scale", func(t *testing.T) (*Server, []string, string) {
			calls := lcDocker(t, "")
			e, wd := lcEnv(t, false)
			decoy := cpDecoy(t, e.srv, "shop")
			e.srv.snapFn = hostile(lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}}), decoy)
			if err := e.srv.Scale(ctx, "shop", "api", 2); err != nil {
				t.Fatal(err)
			}
			return e.srv, calls(), decoy
		}},
		{"self-heal restart and recreate", func(t *testing.T) (*Server, []string, string) {
			calls := lcDocker(t, "")
			e, _ := lcEnv(t, false)
			decoy := cpDecoy(t, e.srv, "shop")
			app := monitor.App{Project: "shop", WorkingDir: decoy, ConfigFiles: []string{filepath.Join(decoy, "docker-compose.yml")},
				Services: []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "exited"}}}
			for _, rung := range []selfheal.Rung{selfheal.RungRestart, selfheal.RungRecreate} {
				if err := e.srv.Remediate(ctx, app, "api", rung, selfheal.Target{}); err != nil {
					t.Fatalf("%s: %v", rung, err)
				}
			}
			return e.srv, calls(), decoy
		}},
		{"lifecycle actions, all at once", func(t *testing.T) (*Server, []string, string) { return lifecycleCalls(t, false) }},
		{"lifecycle actions, paced", func(t *testing.T) (*Server, []string, string) { return lifecycleCalls(t, true) }},
		{"scheduled task", func(t *testing.T) (*Server, []string, string) {
			calls := lcDocker(t, "")
			e := cronEnv(t)
			decoy := cpDecoy(t, e.srv, "shop")
			if !e.srv.runScheduledTask(ctx, "shop", nightly, time.Now().Unix()) {
				t.Fatal("the task must run")
			}
			if c := calls(); len(c) != 1 || !strings.HasSuffix(c[0], " run --rm --no-deps -- report") {
				t.Fatalf("calls = %q, want one compose run of report", c)
			}
			return e.srv, calls(), decoy
		}},
		{"certificate renewal", func(t *testing.T) (*Server, []string, string) {
			calls := lcDocker(t, "")
			e, _ := lcEnv(t, false)
			cfg, _ := certRenewFixture(t, e)
			decoy := cpDecoy(t, e.srv, "shop")
			e.srv.refreshCertsForApp(ctx, cfg)
			if c := calls(); len(c) != 1 || !strings.HasSuffix(c[0], " up -d --no-build --force-recreate -- broker") {
				t.Fatalf("calls = %q, want one recreate of broker", c)
			}
			return e.srv, calls(), decoy
		}},
		{"app delete", func(t *testing.T) (*Server, []string, string) {
			calls := lcDocker(t, "")
			e, _ := lcEnv(t, false)
			decoy := cpDecoy(t, e.srv, "shop")
			if gateErr, _ := e.srv.teardownApp(ctx, "shop"); gateErr != nil {
				t.Fatal(gateErr)
			}
			return e.srv, calls(), decoy
		}},
		{"legacy provisioned app deploy", func(t *testing.T) (*Server, []string, string) {
			calls := lcDocker(t, "")
			e, _ := lcEnv(t, false)
			if err := e.srv.provStore.Save(ctx, provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
				SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
				t.Fatal(err)
			}
			decoy := cpDecoy(t, e.srv, "shop")
			sess, csrf := e.authed(t)
			resp := e.req(t, "POST", "/apps/shop/provision-deploy", "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
				[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}})
			if body := readBody(resp); !strings.Contains(body, "[done]") {
				t.Fatalf("provision deploy: %d\n%s", resp.StatusCode, body)
			}
			return e.srv, calls(), decoy
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, calls, decoy := tc.run(t)
			slug := "shop"
			if strings.Contains(tc.name, "preview") {
				slug = "shop-pr7"
			}
			cpCheckCalls(t, s, calls, slug, decoy)
		})
	}
}

// certRenewFixture is a deployed app whose bound certificate renewed: refreshCertsForApp recreates broker.
func certRenewFixture(t *testing.T, e *testEnv) (cfg gitstore.Config, def *definition.Definition) {
	t.Helper()
	ctx := context.Background()
	yaml := "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n" +
		"      broker:\n        image: emqx/emqx:5.8.3\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs}\n"
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), yaml)
	configureRepo(t, e, "shop", sha)
	e.srv.gitStore.SetDeployed(ctx, "shop", sha)
	cfg, _, err := e.srv.gitStore.Get(context.Background(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	leaf := filepath.Join(root, "acme-v02.api.letsencrypt.org-directory", "mqtt.example.com")
	if err := os.MkdirAll(leaf, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(leaf, "mqtt.example.com.crt"), []byte("RENEWED"), 0o600)
	_ = os.WriteFile(filepath.Join(leaf, "mqtt.example.com.key"), []byte("KEY"), 0o600)
	e.srv.caddyCertRoot = root
	rd := e.srv.appRunDir("shop")
	if err := e.srv.writeDigestState(rd, map[string]string{"broker": "before-renewal"}); err != nil {
		t.Fatal(err)
	}
	if def, err = definition.Parse([]byte(yaml)); err != nil {
		t.Fatal(err)
	}
	storeRenewable(t, e, "shop", def) // as the deploy left it
	return cfg, def
}

// The deploy writes exactly the bytes it validated to the app's compose file (directory 0700, file 0600),
// nothing to the run dir, and removes an old compose file a previous version left there.
func TestDeployWritesTheComposeOutsideTheRunDir(t *testing.T) {
	p := newPacedDeployEnv(t)
	s := p.e.srv
	rd, file := cpLayout(s, "shop")
	if err := os.MkdirAll(rd, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rd, "docker-compose.yml"), []byte(plantedPrivileged), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := p.deploy(false); err != nil {
		t.Fatalf("deploy: %v\n%s", err, p.output())
	}
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	d, err := definition.Parse([]byte(pacedYAML))
	if err != nil {
		t.Fatal(err)
	}
	d.Metadata.Slug = "shop"
	if want := composeOf(t, d, p.sha); string(got) != want {
		t.Fatalf("compose file:\n%s\nwant the generated, validated bytes:\n%s", got, want)
	}
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("compose file mode = %v (%v), want 0600", fi.Mode().Perm(), err)
	}
	for _, dir := range []string{filepath.Dir(file), filepath.Dir(filepath.Dir(file))} {
		if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s mode = %v (%v), want 0700", dir, fi.Mode().Perm(), err)
		}
	}
	if _, err := os.Lstat(filepath.Join(rd, "docker-compose.yml")); !os.IsNotExist(err) {
		t.Errorf("the run dir must hold no compose file after a deploy: %v", err)
	}
	if !strings.Contains(p.output(), "removed the old docker-compose.yml from the app directory") {
		t.Errorf("the deploy log must say the old file went:\n%s", p.output())
	}
}

// A scheduled task and a certificate renewal check the app's compose file with the deploy's validator
// before compose runs it: a file that fails is refused with no docker call (the task is recorded as a
// failed run, with the reason). A deployed app with no compose file is refused with a clear message; an app
// never deployed is skipped silently, as before.
func TestScheduledTasksAndRenewalsValidateTheComposeFile(t *testing.T) {
	ctx := context.Background()
	t.Run("scheduled task refuses a file that fails", func(t *testing.T) {
		calls := lcDocker(t, "")
		e := cronEnv(t)
		if err := e.srv.writeComposeFile("shop", []byte(plantedPrivileged)); err != nil {
			t.Fatal(err)
		}
		e.srv.runScheduledTask(ctx, "shop", nightly, time.Now().Unix())
		if len(calls()) != 0 {
			t.Fatalf("no docker call may run: %q", calls())
		}
		runs, err := cronRuns(e, "nightly")
		if err != nil || len(runs) != 1 || runs[0].OK || !strings.Contains(runs[0].Detail, "not run") || !strings.Contains(runs[0].Detail, "privileged") {
			t.Fatalf("runs = %+v (%v), want one failed run naming the finding", runs, err)
		}
	})
	t.Run("scheduled task with no compose file", func(t *testing.T) {
		calls := lcDocker(t, "")
		e := cronEnv(t)
		_, file := cpLayout(e.srv, "shop")
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		e.srv.runScheduledTask(ctx, "shop", nightly, time.Now().Unix())
		runs, _ := cronRuns(e, "nightly")
		if len(calls()) != 0 || len(runs) != 1 || !strings.Contains(runs[0].Detail, "this version of Mooring has not deployed it. Deploy it") {
			t.Fatalf("calls %q runs %+v, want a refused run saying to deploy again", calls(), runs)
		}
		e.srv.gitStore.SetDeployed(ctx, "shop", "")
		if err := e.srv.gitStore.Delete(ctx, "shop"); err != nil {
			t.Fatal(err)
		}
		configureRepo(t, e, "shop", strings.Repeat("c", 40)) // connected, never deployed
		e.srv.runScheduledTask(ctx, "shop", definition.ScheduledTask{Name: "other", Service: "report", Every: "24h"}, time.Now().Unix())
		if runs, _ := cronRuns(e, "other"); len(calls()) != 0 || len(runs) != 0 {
			t.Fatalf("an app never deployed is skipped silently: calls %q runs %+v", calls(), runs)
		}
	})
	t.Run("certificate renewal refuses a file that fails", func(t *testing.T) {
		calls := lcDocker(t, "")
		e, _ := lcEnv(t, false)
		cfg, _ := certRenewFixture(t, e)
		if err := e.srv.writeComposeFile("shop", []byte(plantedPrivileged)); err != nil {
			t.Fatal(err)
		}
		e.srv.refreshCertsForApp(ctx, cfg)
		if len(calls()) != 0 {
			t.Fatalf("no docker call may run: %q", calls())
		}
		if readDigestState(e.srv.appRunDir("shop"))["broker"] != "before-renewal" {
			t.Fatal("a refused renewal records nothing, so the next tick retries it")
		}
	})
	t.Run("paced certificate renewal refuses a file that fails", func(t *testing.T) {
		calls := lcDocker(t, "")
		e, _ := lcEnv(t, true)
		cfg, _ := certRenewFixture(t, e)
		if err := e.srv.writeComposeFile("shop", []byte(plantedPrivileged)); err != nil {
			t.Fatal(err)
		}
		e.srv.refreshCertsForApp(ctx, cfg)
		if len(calls()) != 0 {
			t.Fatalf("no docker call may run: %q", calls())
		}
	})
}

// cpMigrationEnv is a server with a deployed git app "shop" (its definition stored with its commit) whose run
// dir holds old, the compose file an earlier version left (nothing when empty). It returns the compose the
// migration must write: generated again from the stored definition.
func cpMigrationEnv(t *testing.T, mooringYAML, old string) (*testEnv, string, *bytes.Buffer) {
	t.Helper()
	e, _ := lcEnv(t, false)
	_, file := cpLayout(e.srv, "shop")
	if err := os.RemoveAll(filepath.Dir(file)); err != nil { // lcEnv wrote one: this is an install from before
		t.Fatal(err)
	}
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), mooringYAML)
	configureRepo(t, e, "shop", sha)
	e.srv.gitStore.SetDeployed(context.Background(), "shop", sha)
	d, err := definition.Parse([]byte(mooringYAML))
	if err != nil {
		t.Fatal(err)
	}
	d.Metadata.Slug = "shop"
	if _, err := e.srv.defStore.SaveCanonical(context.Background(), d, "git deploy: "+sha[:7], sha); err != nil {
		t.Fatal(err)
	}
	if old != "" {
		if err := os.WriteFile(e.srv.legacyComposePath("shop"), []byte(old), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cdef, _ := e.srv.composeDef(d)
	return e, composeOf(t, cdef, sha), &logs
}

// Migration: the old file is never copied — the compose is generated again from the stored definition and
// checked; the old file (here tampered with by a container) is removed. A second start changes nothing.
func TestMigrationRegeneratesAndRemovesTheOldFile(t *testing.T) {
	calls := lcDocker(t, "")
	e, want, logs := cpMigrationEnv(t, repoMooringYAML, plantedPrivileged)
	e.srv.MigrateComposeFiles(context.Background())
	_, file := cpLayout(e.srv, "shop")
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("no compose file written: %v\n%s", err, logs)
	}
	if string(got) != want || strings.Contains(string(got), "privileged") {
		t.Fatalf("compose file:\n%s\nwant the one generated from the stored definition:\n%s", got, want)
	}
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v (%v), want 0600", fi.Mode().Perm(), err)
	}
	if _, err := os.Lstat(e.srv.legacyComposePath("shop")); !os.IsNotExist(err) {
		t.Fatalf("the old file must be removed: %v", err)
	}
	if !strings.Contains(logs.String(), "compose file moved out of the app directory") || !strings.Contains(logs.String(), "old_file=removed") {
		t.Errorf("want one INFO line for the app:\n%s", logs)
	}
	if len(calls()) != 0 {
		t.Fatalf("the migration never runs docker: %q", calls())
	}
	logs.Reset()
	e.srv.MigrateComposeFiles(context.Background())
	if again, _ := os.ReadFile(file); string(again) != want || logs.Len() != 0 {
		t.Fatalf("a second start must change and log nothing:\n%s", logs)
	}
}

// Migration never follows a symlink at the old path: its target is untouched and the link is left in place
// (reported), while the compose file is still generated.
func TestMigrationDoesNotFollowASymlinkAtTheOldPath(t *testing.T) {
	e, want, logs := cpMigrationEnv(t, repoMooringYAML, "")
	target := filepath.Join(t.TempDir(), "precious")
	if err := os.WriteFile(target, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, e.srv.legacyComposePath("shop")); err != nil {
		t.Fatal(err)
	}
	e.srv.MigrateComposeFiles(context.Background())
	if b, err := os.ReadFile(target); err != nil || string(b) != "keep me" {
		t.Fatalf("the symlink's target was touched: %q %v", b, err)
	}
	if fi, err := os.Lstat(e.srv.legacyComposePath("shop")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link is left as it is: %v", err)
	}
	_, file := cpLayout(e.srv, "shop")
	if got, _ := os.ReadFile(file); string(got) != want {
		t.Fatalf("compose file not generated:\n%s", logs)
	}
	if !strings.Contains(logs.String(), "symlink (not followed)") {
		t.Errorf("the log must say the link was left:\n%s", logs)
	}
}

// An app whose compose, generated again, fails the validator (here a container replaced its data dir with a
// link out of the run dir) gets no compose file and one ERROR naming it; its containers are left alone (no
// docker call) and the old file stays. Compose calls for it then fail with a clear message until it is
// deployed again.
func TestMigrationLeavesAnAppThatFailsValidationRunning(t *testing.T) {
	calls := lcDocker(t, "")
	withData := strings.Replace(repoMooringYAML, "image: nginx:1.27", "image: nginx:1.27\n        volumes: [{source: data, target: /data}]", 1)
	e, _, logs := cpMigrationEnv(t, withData, "services:\n  web:\n    image: nginx:1.27\n")
	if err := os.Symlink(t.TempDir(), filepath.Join(e.srv.appRunDir("shop"), "data")); err != nil {
		t.Fatal(err)
	}
	e.srv.MigrateComposeFiles(context.Background())
	_, file := cpLayout(e.srv, "shop")
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Fatalf("nothing may be written for an app that fails validation: %v", err)
	}
	if strings.Count(logs.String(), "level=ERROR") != 1 || !strings.Contains(logs.String(), "app=shop") || !strings.Contains(logs.String(), "stop works") {
		t.Fatalf("want one ERROR naming the app and what still works:\n%s", logs)
	}
	// A link a container left in the run dir is not a rule mooring.yaml breaks: no blocked record (it would
	// say to fix mooring.yaml), but the app has no compose file, so it is listed with that reason (owner
	// decision 2026-11-26: apps with no compose file for another reason are listed too).
	if rec, ok := e.srv.readAppRules("shop"); !ok || rec.Kind != AppRulesNoComposeFile || rec.Reason != reasonRunDir {
		t.Fatalf("want a no_compose_file record naming the run dir, got %+v %v", rec, ok)
	}
	if _, err := os.Lstat(e.srv.legacyComposePath("shop")); err != nil {
		t.Fatalf("the old file is left for the next deploy: %v", err)
	}
	if len(calls()) != 0 {
		t.Fatalf("the app's containers are left alone: %q", calls())
	}
	e.srv.snapFn = lcSnapshots(calls, e.srv.appRunDir("shop"), []monitor.ServiceStatus{{Service: "web", ContainerID: lcAPI1, State: "running"}})
	out := lcDo(e, "", "restart", "now=1")
	if !strings.Contains(out, "this app can't be started or restarted: "+reasonRunDir+". Deploy it again") || len(calls()) != 0 {
		t.Fatalf("a restart must fail with a clear message and no docker call: %q\n%s", calls(), out)
	}
}

// A legacy provisioned app's compose is generated from its stored spec.
func TestMigrationOfALegacyProvisionedApp(t *testing.T) {
	e, _ := lcEnv(t, false)
	_, file := cpLayout(e.srv, "legacy")
	if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "legacy", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"legacy","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.srv.appRunDir("legacy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.srv.legacyComposePath("legacy"), []byte(plantedPrivileged), 0o640); err != nil {
		t.Fatal(err)
	}
	e.srv.MigrateComposeFiles(context.Background())
	got, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(got), "nginx:1.27") || strings.Contains(string(got), "privileged") {
		t.Fatalf("compose file = %q (%v), want the one generated from the spec", got, err)
	}
	if _, err := os.Lstat(e.srv.legacyComposePath("legacy")); !os.IsNotExist(err) {
		t.Fatalf("the old file must be removed: %v", err)
	}
}

// App delete: `down` runs with the app's compose file, and the compose directory is removed afterwards.
// Without a compose file it runs by project name alone — never with the run dir's old file.
func TestAppDeleteUsesAndRemovesTheComposeFile(t *testing.T) {
	ctx := context.Background()
	calls := lcDocker(t, "")
	e, _ := lcEnv(t, false)
	rd, file := cpLayout(e.srv, "shop")
	if gateErr, errs := e.srv.teardownApp(ctx, "shop"); gateErr != nil || len(errs) != 0 {
		t.Fatalf("teardown: %v %v", gateErr, errs)
	}
	want := "compose -p shop --project-directory " + rd + " -f " + file + " down --volumes --remove-orphans"
	if c := calls(); len(c) != 1 || c[0] != want {
		t.Fatalf("calls = %q, want %q", c, want)
	}
	if _, err := os.Lstat(filepath.Dir(file)); !os.IsNotExist(err) {
		t.Fatalf("the compose directory must be removed: %v", err)
	}

	calls = lcDocker(t, "")
	e, _ = lcEnv(t, false)
	_, file = cpLayout(e.srv, "shop")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.srv.legacyComposePath("shop"), []byte(plantedPrivileged), 0o644); err != nil {
		t.Fatal(err)
	}
	if gateErr, _ := e.srv.teardownApp(ctx, "shop"); gateErr != nil {
		t.Fatal(gateErr)
	}
	if c := calls(); len(c) != 1 || c[0] != "compose -p shop down --volumes --remove-orphans" {
		t.Fatalf("calls = %q, want `down` by project name only", c)
	}
}

// The compose file path is made from an app slug only, under an absolute data_dir; the monitor's layout
// covers no protected project.
func TestComposeFileLayout(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	s := e.srv
	_, want := cpLayout(s, "shop")
	if got, err := s.composeFile("shop"); err != nil || got != want {
		t.Fatalf("composeFile = %q %v, want %q", got, err, want)
	}
	for _, bad := range []string{"", "..", "../etc", "shop/../x", "Shop", "a", "mooring_ntfy", "-x", strings.Repeat("a", 40)} {
		if got, err := s.composeFile(bad); err == nil {
			t.Errorf("composeFile(%q) = %q, want an error", bad, got)
		}
	}
	s.cfg.ProtectedProjects = []string{"mooring-ntfy"}
	if _, _, ok := s.ComposeLayout("mooring-ntfy"); ok {
		t.Error("a protected project has no compose layout")
	}
	if dir, files, ok := s.ComposeLayout("shop"); !ok || dir != filepath.Join(s.cfg.DataDir+"-apps", "shop") || len(files) != 1 || files[0] != want {
		t.Errorf("layout = %q %q %v", dir, files, ok)
	}
	rel := *s.cfg
	rel.DataDir = "mooring"
	s.cfg = &rel
	if _, err := s.composeFile("shop"); err == nil {
		t.Error("a relative data_dir must be refused")
	}
}

// writeComposeFile never writes through a symlinked compose directory.
func TestWriteComposeFileRefusesASymlinkedDirectory(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	s := e.srv
	elsewhere := t.TempDir()
	if err := os.MkdirAll(s.composeRoot(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(s.composeRoot(), "shop")); err != nil {
		t.Fatal(err)
	}
	if err := s.writeComposeFile("shop", []byte("services: {}\n")); err == nil {
		t.Fatal("a symlinked compose directory must be refused")
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Fatalf("nothing may be written through the link: %v", ents)
	}
}

// appComposeFile is slug's compose file (cpLayout), for tests that read what a deploy wrote.
func appComposeFile(s *Server, slug string) string {
	_, f := cpLayout(s, slug)
	return f
}

// cronRuns lists the recorded runs of the app shop's task.
func cronRuns(e *testEnv, task string) ([]cronstore.HistoryRow, error) {
	all, _, err := e.srv.cronStore.History(context.Background(), "shop", 50, 0)
	var out []cronstore.HistoryRow
	for _, r := range all {
		if r.Task == task {
			out = append(out, r)
		}
	}
	return out, err
}

// lifecycleCalls runs every app- and service-level lifecycle action on the app shop, whose snapshot claims
// the decoy as its compose target, and returns the docker calls.
func lifecycleCalls(t *testing.T, paced bool) (*Server, []string, string) {
	t.Helper()
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, paced)
	decoy := cpDecoy(t, e.srv, "shop")
	// api has no container, so a paced start brings it up with compose too.
	e.srv.snapFn = hostile(lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "store", ContainerID: lcStore, State: "exited"}}), decoy)
	for _, act := range []struct{ service, action, query string }{
		{"", "start", ""}, {"", "stop", ""}, {"", "restart", "now=1"}, {"", "redeploy", ""},
		{"api", "start", ""}, {"api", "stop", ""}, {"api", "restart", "now=1"}, {"api", "redeploy", ""},
	} {
		if out := lcDo(e, act.service, act.action, act.query); !strings.Contains(out, "[done") {
			t.Fatalf("paced=%v %s %s: %s", paced, act.service, act.action, out)
		}
	}
	return e.srv, calls(), decoy
}

// Every compose call that can create a container checks the app's compose file with the deploy's validator
// first and refuses a file that fails, with no docker call: scale, a self-heal recreate, and a lifecycle
// start, restart or redeploy. A stop is never refused: it creates nothing.
func TestComposeCallsRefuseAFileThatFailsValidation(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, paced bool) (*testEnv, func() []string) {
		calls := lcDocker(t, "")
		e, wd := lcEnv(t, paced)
		if err := e.srv.writeComposeFile("shop", []byte(plantedPrivileged)); err != nil {
			t.Fatal(err)
		}
		e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "store", ContainerID: lcStore, State: "exited"}})
		return e, calls
	}
	t.Run("scale", func(t *testing.T) {
		e, calls := setup(t, false)
		if err := e.srv.Scale(ctx, "shop", "store", 2); err == nil || len(calls()) != 0 {
			t.Fatalf("err=%v calls=%q, want a refusal and no docker call", err, calls())
		}
	})
	t.Run("self-heal recreate", func(t *testing.T) {
		e, calls := setup(t, false)
		app := monitor.App{Project: "shop", Services: []monitor.ServiceStatus{{Service: "store", ContainerID: lcStore, State: "exited"}}}
		if err := e.srv.Remediate(ctx, app, "store", selfheal.RungRecreate, selfheal.Target{}); err == nil || len(calls()) != 0 {
			t.Fatalf("err=%v calls=%q, want a refusal and no docker call", err, calls())
		}
	})
	for _, paced := range []bool{false, true} {
		for _, action := range []string{"start", "restart", "redeploy"} {
			t.Run(fmt.Sprintf("lifecycle %s paced=%v", action, paced), func(t *testing.T) {
				e, calls := setup(t, paced)
				out := lcDo(e, "", action, "")
				if !strings.Contains(out, action+" blocked by the compose validator") || len(calls()) != 0 {
					t.Fatalf("calls=%q, want a refusal and no docker call:\n%s", calls(), out)
				}
			})
		}
	}
	t.Run("lifecycle stop", func(t *testing.T) {
		e, calls := setup(t, false)
		if out := lcDo(e, "", "stop", ""); !strings.Contains(out, "[done]") || len(calls()) != 1 {
			t.Fatalf("a stop must still run: calls=%q\n%s", calls(), out)
		}
	})
}

// A git app with no compose file (its move failed, or this version never deployed it): a start, restart or
// redeploy fails with a clear message and no docker call; a stop runs by project name.
func TestLifecycleWithoutAComposeFileSaysToDeploy(t *testing.T) {
	for _, action := range []string{"stop", "start", "restart", "redeploy"} {
		calls := lcDocker(t, "")
		e, wd := lcEnv(t, false)
		configureRepo(t, e, "shop", strings.Repeat("c", 40))
		e.srv.gitStore.SetDeployed(context.Background(), "shop", strings.Repeat("c", 40))
		if err := os.Remove(appComposeFile(e.srv, "shop")); err != nil {
			t.Fatal(err)
		}
		e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "store", ContainerID: lcStore, State: "running"}})
		out := lcDo(e, "", action, "")
		if action == "stop" {
			if c := calls(); len(c) != 1 || c[0] != "compose -p shop stop" || !strings.Contains(out, "[done]") {
				t.Fatalf("stop: calls=%q, want one stop by project name\n%s", c, out)
			}
			continue
		}
		if !strings.Contains(out, action+" blocked: this app has no compose file yet: this version of Mooring has not deployed it. Deploy it") || len(calls()) != 0 {
			t.Fatalf("%s: calls=%q\n%s", action, calls(), out)
		}
	}
}

// Abuse: the label-claimed directory never steers where Mooring writes an app's rendered config files (they
// can hold secrets) or reads its .env: a redeploy and a self-heal recreate materialize them in the app's own
// run dir, and nothing lands in the claimed directory.
func TestLabelsNeverSteerWhereConfigFilesAreWritten(t *testing.T) {
	ctx := context.Background()
	for _, path := range []string{"redeploy", "self-heal recreate"} {
		t.Run(path, func(t *testing.T) {
			calls := lcDocker(t, "")
			e, wd := lcEnv(t, false)
			if err := e.srv.cfgStore.SaveConfigFile(ctx, "shop", cfgstore.SaveInput{
				Name: "app.conf", RelPath: "config/app.conf", Template: "token = {{hm.token}}\n",
				Bindings: []cfgfile.Binding{{Key: "token", Source: "secret:TOKEN"}},
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := e.srv.envStore.Save(ctx, "shop", []envstore.Entry{{Key: "TOKEN", Value: secret.New("s3cr3t-token"), Secret: true}}, "op"); err != nil {
				t.Fatal(err)
			}
			decoy := cpDecoy(t, e.srv, "shop")
			snap := hostile(lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "store", ContainerID: lcStore, State: "exited"}}), decoy)
			e.srv.snapFn = snap
			if path == "redeploy" {
				if out := lcDo(e, "", "redeploy", "now=1"); !strings.Contains(out, "[done]") {
					t.Fatal(out)
				}
			} else if err := e.srv.Remediate(ctx, *snap().AppByProject("shop"), "store", selfheal.RungRecreate, selfheal.Target{}); err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(filepath.Join(wd, "config", "app.conf")); err != nil || string(b) != "token = s3cr3t-token\n" {
				t.Fatalf("the config file must be rendered into the app's run dir: %q %v", b, err)
			}
			if _, err := os.Stat(filepath.Join(decoy, "config")); !os.IsNotExist(err) {
				t.Fatalf("nothing may be written to the label-claimed directory: %v", err)
			}
		})
	}
}

// A compose directory that already exists with a looser mode is tightened to 0700 when the file is written.
func TestWriteComposeFileTightensAnExistingDirectory(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	s := e.srv
	_, file := cpLayout(s, "shop")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.composeRoot(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.writeComposeFile("shop", []byte("services: {}\n")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{s.composeRoot(), filepath.Dir(file)} {
		if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: mode %v (%v), want 0700", dir, fi.Mode().Perm(), err)
		}
	}
}
