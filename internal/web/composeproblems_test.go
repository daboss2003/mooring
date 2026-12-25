package web

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// The comment lines put every key of these files on another line than in the canonical Mooring stores, so a
// line taken from the stored text instead of the committed mooring.yaml is caught.
const rulesHeader = "# shop\n#\n# Comments that move every line down.\n#\n"

// nestedBindsYAML breaks the v0.35.0 rule on nested bind sources: blocked.
const nestedBindsYAML = rulesHeader + `apiVersion: mooring/v1
kind: App
metadata: {slug: shop}
spec:
  compose:
    source: generated
    services:
      web:
        image: nginx:1.27
        volumes:
          - {source: data, target: /data}
          - {source: data/uploads, target: /uploads}
`

// dotBindYAML mounts the run dir itself: blocked.
const dotBindYAML = rulesHeader + `apiVersion: mooring/v1
kind: App
metadata: {slug: shop}
spec:
  compose:
    source: generated
    services:
      web:
        image: nginx:1.27
        volumes:
          - source: .
            target: /srv
`

// l4ProxyYAML listens on 9001 through the L4 load balancer: the generated compose has no such port, so it
// passes, and only the next deploy is refused.
const l4ProxyYAML = rulesHeader + `apiVersion: mooring/v1
kind: App
metadata: {slug: shop}
spec:
  compose:
    source: generated
    services:
      web:
        image: nginx:1.27
  edge:
    l4_routes:
      - listen: 9001
        protocol: tcp
        service: web
        port: 53
        forward: proxy
`

// rulesEnv is a server with the deployed git app "shop": mooringYAML committed, deployed, and stored as its
// deployed definition the way an earlier version stored it (ParseStored: no v0.35.0 rule runs there). Its
// compose directory doesn't exist yet: an install from before. logs receives the server's log.
func rulesEnv(t *testing.T, mooringYAML string) (*testEnv, *bytes.Buffer) {
	t.Helper()
	ctx := context.Background()
	e, _ := lcEnv(t, false)
	if err := os.RemoveAll(e.srv.composeRoot()); err != nil {
		t.Fatal(err)
	}
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), mooringYAML)
	configureRepo(t, e, "shop", sha)
	e.srv.gitStore.SetDeployed(ctx, "shop", sha)
	d, err := definition.ParseStored([]byte(mooringYAML))
	if err != nil {
		t.Fatalf("an earlier version stored this definition: %v", err)
	}
	d.Metadata.Slug = "shop"
	if _, err := e.srv.defStore.SaveCanonical(ctx, d, "git deploy: "+sha[:7], sha); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	return e, &logs
}

// lineOf is the 1-based line of text holding sub.
func lineOf(t *testing.T, text, sub string) int {
	t.Helper()
	for i, l := range strings.Split(text, "\n") {
		if strings.Contains(l, sub) {
			return i + 1
		}
	}
	t.Fatalf("%q is not in the file", sub)
	return 0
}

// readRules reads shop's record as the file holds it, and checks its mode and its directory's.
func readRules(t *testing.T, e *testEnv) AppRules {
	t.Helper()
	path := filepath.Join(e.srv.composeRoot(), "shop", AppRulesFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no record: %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("record mode %v (%v), want 0600", fi.Mode().Perm(), err)
	}
	if fi, err := os.Stat(filepath.Dir(path)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("record directory mode %v (%v), want 0700", fi.Mode().Perm(), err)
	}
	rec, err := DecodeAppRules(b)
	if err != nil {
		t.Fatalf("record %s: %v", b, err)
	}
	return rec
}

func rulesRecordGone(t *testing.T, e *testEnv) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(e.srv.composeRoot(), "shop", AppRulesFile))
	return os.IsNotExist(err)
}

// logLines is the log lines at level that name app=shop.
func logLines(logs *bytes.Buffer, level string) []string {
	var out []string
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "level="+level) && strings.Contains(l, "app=shop") {
			out = append(out, l)
		}
	}
	return out
}

// An app whose stored definition breaks a v0.35.0 rule its compose depends on gets no compose file at the
// first start, a "blocked" record naming the rule and the line of the committed mooring.yaml, and ONE
// ERROR line saying what still works. Nothing runs docker.
func TestAppRulesRecordABlockedApp(t *testing.T) {
	// wording is how a deploy prints the rule (the definition's own check, which names the source as
	// mooring.yaml writes it), not the compose validator's ("./data/uploads").
	cases := []struct {
		name, yaml, path, rule, wording, at string
	}{
		{"nested bind sources", nestedBindsYAML, "spec.compose.services.web.volumes[1].source", "is inside bind source", `service "web" bind source "data/uploads" is inside bind source "data"`, "data/uploads"},
		{"the run dir itself", dotBindYAML, "spec.compose.services.web.volumes[0].source", "is the app directory itself", `service "web" bind source "." is the app directory itself`, "source: ."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := lcDocker(t, "")
			e, logs := rulesEnv(t, c.yaml)
			e.srv.MigrateComposeFiles(context.Background())
			if _, err := os.Lstat(appComposeFile(e.srv, "shop")); !os.IsNotExist(err) {
				t.Fatalf("no compose file may be written: %v", err)
			}
			rec := readRules(t, e)
			if rec.Version != 1 || rec.Kind != AppRulesBlocked || rec.Source != "git" || rec.File != "mooring.yaml" || len(rec.Problems) == 0 {
				t.Fatalf("record = %+v", rec)
			}
			p := rec.Problems[0]
			if p.Path != c.path || !strings.Contains(p.Rule, c.rule) {
				t.Fatalf("first problem = %+v, want %s at %s", p, c.rule, c.path)
			}
			if !strings.HasPrefix(p.Rule, c.wording) || len(rec.Problems) != 1 {
				t.Fatalf("problems = %+v, want one, worded as the deploy prints it (%s): the validator's finding about the same key is the same problem", rec.Problems, c.wording)
			}
			if want := lineOf(t, c.yaml, c.at); p.Line != want {
				t.Fatalf("line %d, want %d: the line of the committed mooring.yaml", p.Line, want)
			}
			if strings.Contains(p.Rule, "(line ") {
				t.Errorf("the rule names a line of the generated compose file: %q", p.Rule)
			}
			errs := logLines(logs, "ERROR")
			if len(errs) != 1 {
				t.Fatalf("want one ERROR line for the app:\n%s", logs)
			}
			for _, want := range []string{"can't be started or restarted", "stop works", "start, restart, scaling, self-healing restarts, recreates and restores, scheduled tasks, certificate renewals and redeploys are refused", c.rule, "mooring.yaml line"} {
				if !strings.Contains(errs[0], want) {
					t.Errorf("ERROR line lacks %q:\n%s", want, errs[0])
				}
			}
			if len(calls()) != 0 {
				t.Fatalf("nothing runs docker: %q", calls())
			}
		})
	}
}

// An app whose compose is fine but whose stored definition breaks a definition rule (an L4 route on 9001
// through the load balancer) keeps its compose file and gets a "next_deploy" record and a WARN line.
func TestAppRulesRecordANextDeployApp(t *testing.T) {
	e, logs := rulesEnv(t, l4ProxyYAML)
	e.srv.MigrateComposeFiles(context.Background())
	if _, err := os.Lstat(appComposeFile(e.srv, "shop")); err != nil {
		t.Fatalf("the compose file must be written: %v\n%s", err, logs)
	}
	rec := readRules(t, e)
	if rec.Kind != AppRulesNextDeploy || len(rec.Problems) != 1 {
		t.Fatalf("record = %+v", rec)
	}
	p := rec.Problems[0]
	if p.Path != "spec.edge.l4_routes[0].listen" || !strings.Contains(p.Rule, "listen port 9001 is not allowed") || p.Line != lineOf(t, l4ProxyYAML, "listen: 9001") {
		t.Fatalf("problem = %+v", p)
	}
	if len(logLines(logs, "ERROR")) != 0 {
		t.Errorf("no ERROR for an app that runs:\n%s", logs)
	}
	warns := logLines(logs, "WARN")
	if len(warns) != 1 || !strings.Contains(warns[0], "can't be deployed again") || !strings.Contains(warns[0], "listen port 9001") {
		t.Fatalf("want one WARN line naming the rule:\n%s", logs)
	}
}

// The record goes when the definition breaks no rule: a stale record is removed at start, and noteAppRules
// removes it once a fixed definition is deployed.
func TestAppRulesRecordRemovedWhenTheDefinitionIsFine(t *testing.T) {
	ctx := context.Background()
	e, _ := rulesEnv(t, repoMooringYAML)
	stale := &AppRules{Version: 1, Kind: AppRulesBlocked, Source: "git", File: "mooring.yaml", CheckedAt: "2026-11-26T10:00:00Z",
		Problems: []RuleProblem{{Rule: "an old problem"}}}
	if err := e.srv.writeAppRules("shop", stale); err != nil {
		t.Fatal(err)
	}
	e.srv.MigrateComposeFiles(ctx)
	if !rulesRecordGone(t, e) {
		t.Fatal("a record for an app that breaks no rule must be removed at start")
	}

	e, _ = rulesEnv(t, nestedBindsYAML)
	e.srv.MigrateComposeFiles(ctx)
	if readRules(t, e).Kind != AppRulesBlocked {
		t.Fatal("want a blocked record first")
	}
	fixed := strings.Replace(nestedBindsYAML, "data/uploads", "uploads", 1)
	cfg, _, err := e.srv.gitStore.Get(context.Background(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	sha := cfg.DeployedCommit // a deploy of the fix records a version like this one
	d, err := definition.Parse([]byte(fixed))
	if err != nil {
		t.Fatal(err)
	}
	d.Metadata.Slug = "shop"
	if _, err := e.srv.defStore.SaveCanonical(ctx, d, "git deploy: "+sha[:7], sha); err != nil {
		t.Fatal(err)
	}
	cdef, _ := e.srv.composeDef(d)
	if err := e.srv.writeComposeFile("shop", []byte(composeOf(t, cdef, sha))); err != nil {
		t.Fatal(err)
	}
	e.srv.noteAppRules(ctx, "shop")
	if !rulesRecordGone(t, e) {
		t.Fatal("noteAppRules must remove the record once the deployed definition is fine")
	}
}

// A legacy provisioned app whose stored spec now fails the compose validator gets a blocked record.
func TestAppRulesRecordALegacyApp(t *testing.T) {
	e, _ := lcEnv(t, false)
	if err := os.RemoveAll(e.srv.composeRoot()); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "legacy", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"legacy","services":[{"name":"web","image":"nginx:1.27","volumes":[{"source":".","target":"/srv"}]}]}`}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.srv.appRunDir("legacy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.srv.legacyComposePath("legacy"), []byte(plantedPrivileged), 0o640); err != nil {
		t.Fatal(err)
	}
	e.srv.MigrateComposeFiles(context.Background())
	rec, ok := e.srv.readAppRules("legacy")
	if !ok || rec.Kind != AppRulesBlocked || rec.Source != "provisioned" || !strings.Contains(rec.Problems[0].Rule, "is the app directory itself") {
		t.Fatalf("record = %+v %v", rec, ok)
	}
}

// What a compose call says when the app has no compose file: (a) it breaks a rule (the record), (b) a git
// app this version hasn't deployed, (c) a compose project Mooring didn't deploy. Each refuses start,
// restart and redeploy with no docker call.
func TestNoComposeFileMessages(t *testing.T) {
	ctx := context.Background()
	running := []monitor.ServiceStatus{{Service: "web", ContainerID: lcStore, State: "running"}}
	cases := []struct {
		name  string
		setup func(t *testing.T) (*testEnv, func() []string)
		want  []string
		not   []string
	}{
		{"a rule is broken", func(t *testing.T) (*testEnv, func() []string) {
			calls := lcDocker(t, "")
			e, _ := rulesEnv(t, nestedBindsYAML)
			e.srv.MigrateComposeFiles(ctx)
			e.srv.snapFn = lcSnapshots(calls, e.srv.appRunDir("shop"), running)
			return e, calls
		}, []string{
			"this app's deployed mooring.yaml breaks a rule this version of Mooring enforces, at mooring.yaml line " + itoa(lineOf(t, nestedBindsYAML, "data/uploads")) + " (spec.compose.services.web.volumes[1].source): ",
			"is inside bind source",
			"Fix mooring.yaml and deploy it; stop still works",
		}, []string{"has not deployed it", "didn't deploy"}},
		{"not deployed by this version", func(t *testing.T) (*testEnv, func() []string) {
			calls := lcDocker(t, "")
			e, wd := lcEnv(t, false)
			configureRepo(t, e, "shop", strings.Repeat("c", 40))
			e.srv.gitStore.SetDeployed(ctx, "shop", strings.Repeat("c", 40))
			if err := os.Remove(appComposeFile(e.srv, "shop")); err != nil {
				t.Fatal(err)
			}
			e.srv.snapFn = lcSnapshots(calls, wd, running)
			return e, calls
		}, []string{"this app has no compose file yet: this version of Mooring has not deployed it. Deploy it (every deploy writes the file); stop still works"},
			[]string{"breaks a rule", "didn't deploy"}},
		{"not deployed by Mooring", func(t *testing.T) (*testEnv, func() []string) {
			calls := lcDocker(t, "")
			e, wd := lcEnv(t, false) // a definition row, but no repository and no provisioned app
			if err := os.Remove(appComposeFile(e.srv, "shop")); err != nil {
				t.Fatal(err)
			}
			e.srv.snapFn = lcSnapshots(calls, wd, running)
			return e, calls
		}, []string{"Mooring didn't deploy this app, so it can't start, restart or redeploy it: there is no compose file Mooring generated for it; stop still works"},
			[]string{"breaks a rule", "has not deployed it", "Deploy it"}},
	}
	for _, c := range cases {
		for _, action := range []string{"start", "restart", "redeploy"} {
			t.Run(c.name+"/"+action, func(t *testing.T) {
				e, calls := c.setup(t)
				out := lcDo(e, "", action, "now=1")
				if !strings.HasPrefix(out, action+" blocked: ") || len(calls()) != 0 {
					t.Fatalf("calls=%q, want a refusal and no docker call:\n%s", calls(), out)
				}
				for _, w := range c.want {
					if !strings.Contains(out, w) {
						t.Errorf("output lacks %q:\n%s", w, out)
					}
				}
				for _, n := range c.not {
					if strings.Contains(out, n) {
						t.Errorf("output has %q:\n%s", n, out)
					}
				}
			})
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// A stop of an app with no compose file runs `docker compose -p <app> stop` without -f (the project's
// containers by their label, as app delete's `down` does), for the app and for one service, and records the
// operator hold. A start, restart or redeploy stays refused.
func TestStopWithoutAComposeFile(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct{ service, want string }{
		{"", "compose -p shop stop"},
		{"web", "compose -p shop stop -- web"},
	} {
		t.Run("service="+c.service, func(t *testing.T) {
			calls := lcDocker(t, "")
			e, _ := rulesEnv(t, nestedBindsYAML)
			e.srv.MigrateComposeFiles(ctx)
			e.srv.snapFn = lcSnapshots(calls, e.srv.appRunDir("shop"), []monitor.ServiceStatus{{Service: "web", ContainerID: lcStore, State: "running"}})
			out := lcDo(e, c.service, "stop", "")
			got := calls()
			if len(got) != 1 || got[0] != c.want || !strings.Contains(out, "[done]") {
				t.Fatalf("calls = %q, want [%q]:\n%s", got, c.want, out)
			}
			if !strings.Contains(out, "no compose file") {
				t.Errorf("the output must say the stop goes by project name:\n%s", out)
			}
			if !lcHeld(t, e)[selfheal.Key{App: "shop", Service: "web"}] {
				t.Error("a stop holds the service, so self-healing doesn't start it again")
			}
			for _, action := range []string{"start", "restart", "redeploy"} {
				if out := lcDo(e, c.service, action, "now=1"); !strings.Contains(out, action+" blocked: ") || len(calls()) != 1 {
					t.Fatalf("%s must stay refused: calls=%q\n%s", action, calls(), out)
				}
			}
		})
	}
}

// The app page shows the record to every role: an alert for a blocked app, a warning for a next_deploy one,
// each with the rule, where it is, and what works. No record, no notice.
func TestAppPageShowsTheRulesRecord(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, yaml string
		want       []string
	}{
		{"blocked", nestedBindsYAML, []string{`class="error" role="alert" id="app-rules"`, "This app can't be started or restarted", "is inside bind source",
			"mooring.yaml line " + itoa(lineOf(t, nestedBindsYAML, "data/uploads")) + " (spec.compose.services.web.volumes[1].source)", "Stop works"}},
		{"next deploy", l4ProxyYAML, []string{`class="notice notice-warn" role="status" id="app-rules"`, "This version of the app can't be deployed again", "listen port 9001",
			"mooring.yaml line " + itoa(lineOf(t, l4ProxyYAML, "listen: 9001")) + " (spec.edge.l4_routes[0].listen)"}},
		{"fine", repoMooringYAML, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _ := rulesEnv(t, c.yaml)
			e.srv.MigrateComposeFiles(ctx)
			addRoleUsers(t, e)
			e.srv.snapFn = func() *monitor.Snapshot {
				return &monitor.Snapshot{DockerOK: true, Apps: []monitor.App{{Project: "shop", Services: []monitor.ServiceStatus{{Service: "web", ContainerID: lcStore, State: "running"}}}}}
			}
			for _, user := range []string{"operator", "dep", "vie"} {
				resp, body := e.get(t, "/apps/shop", e.loginAs(t, user))
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("%s: status %d", user, resp.StatusCode)
				}
				if c.want == nil && strings.Contains(body, `id="app-rules"`) {
					t.Fatalf("%s: a notice for an app that breaks no rule", user)
				}
				for _, w := range c.want {
					if !strings.Contains(body, w) {
						t.Errorf("%s: page lacks %q", user, w)
					}
				}
			}
		})
	}
}

// addRoleUsers adds the deployer "dep" and the viewer "vie" (password testPassword) to e.
func addRoleUsers(t *testing.T, e *testEnv) {
	t.Helper()
	hash, err := crypto.HashPassword([]byte(testPassword), crypto.DefaultArgon2Params)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.cfg.ExtraUsers = []config.UserConfig{
		{Username: "dep", PasswordHash: hash, Role: config.RoleDeployer},
		{Username: "vie", PasswordHash: hash, Role: config.RoleViewer},
	}
	sec, err := buildSecState(e.srv.cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.sec.Store(sec)
}

// App delete removes the record with the compose directory.
func TestAppDeleteRemovesTheRulesRecord(t *testing.T) {
	lcDocker(t, "")
	e, _ := rulesEnv(t, nestedBindsYAML)
	e.srv.MigrateComposeFiles(context.Background())
	_ = readRules(t, e)
	if gateErr, errs := e.srv.teardownApp(context.Background(), "shop"); gateErr != nil || len(errs) != 0 {
		t.Fatalf("teardown: %v %v", gateErr, errs)
	}
	if _, err := os.Lstat(filepath.Join(e.srv.composeRoot(), "shop")); !os.IsNotExist(err) {
		t.Fatalf("the compose directory and its record must be gone: %v", err)
	}
}

// The record never follows a link: a symlinked record is neither read nor written through.
func TestAppRulesRecordFollowsNoLink(t *testing.T) {
	e, _ := rulesEnv(t, nestedBindsYAML)
	// A record that would read, so only the link stops it.
	const planted = `{"version":1,"kind":"blocked","source":"git","file":"mooring.yaml","checked_at":"2026-11-26T10:00:00Z","problems":[{"rule":"planted"}]}`
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte(planted), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(e.srv.composeRoot(), "shop")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, AppRulesFile)); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.srv.readAppRules("shop"); ok {
		t.Fatal("a symlinked record must not be read")
	}
	e.srv.noteAppRules(context.Background(), "shop")
	if b, _ := os.ReadFile(target); string(b) != planted {
		t.Fatalf("written through the link: %q", b)
	}
}

// DecodeAppRules refuses what Mooring never writes: another version, an unknown kind, no problem, control
// characters (a terminal escape in doctor's output), unknown fields, a second value.
func TestDecodeAppRulesRefuses(t *testing.T) {
	ok := `{"version":1,"kind":"blocked","source":"git","file":"mooring.yaml","checked_at":"2026-11-26T10:00:00Z","problems":[{"rule":"r","line":3,"path":"spec.x"}]}`
	noCompose := `{"version":1,"kind":"no_compose_file","source":"git","file":"mooring.yaml","checked_at":"2026-11-26T10:00:00Z","reason":"its compose file is missing"}`
	for _, good := range []string{ok, noCompose, strings.Replace(ok, `"spec.x"`, `"spec.compose.services.web-1.volumes[12].source"`, 1)} {
		if _, err := DecodeAppRules([]byte(good)); err != nil {
			t.Fatalf("a good record %s: %v", good, err)
		}
	}
	for name, b := range map[string]string{
		"version 2":               strings.Replace(ok, `"version":1`, `"version":2`, 1),
		"unknown kind":            strings.Replace(ok, `"blocked"`, `"broken"`, 1),
		"unknown source":          strings.Replace(ok, `"git"`, `"web"`, 1),
		"no problems":             strings.Replace(ok, `[{"rule":"r","line":3,"path":"spec.x"}]`, `[]`, 1),
		"empty rule":              strings.Replace(ok, `"rule":"r"`, `"rule":""`, 1),
		"escape in rule":          strings.Replace(ok, `"rule":"r"`, `"rule":"r\u001b[2J"`, 1),
		"newline in path":         strings.Replace(ok, `"spec.x"`, `"spec.x\nfake"`, 1),
		"negative line":           strings.Replace(ok, `"line":3`, `"line":-1`, 1),
		"unknown field":           strings.Replace(ok, `"version":1`, `"version":1,"extra":true`, 1),
		"two values":              ok + ok,
		"not json":                "{",
		"odd path":                strings.Replace(ok, `"spec.x"`, `"spec.x $(id)"`, 1),
		"reason on a rule record": strings.Replace(ok, `"problems"`, `"reason":"r","problems"`, 1),
		"no reason":               strings.Replace(noCompose, `,"reason":"its compose file is missing"`, ``, 1),
		"problems with a reason":  strings.Replace(noCompose, `"reason"`, `"problems":[{"rule":"r"}],"reason"`, 1),
		"escape in reason":        strings.Replace(noCompose, `is missing`, `is \u001b[2J missing`, 1),
	} {
		if _, err := DecodeAppRules([]byte(b)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
