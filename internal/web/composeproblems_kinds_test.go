package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/session"
	"github.com/daboss2003/mooring/internal/yamldiag"
)

// dollarTargetYAML has a $ in a volume TARGET: the definition rule names the target, and so must the record.
const dollarTargetYAML = rulesHeader + `apiVersion: mooring/v1
kind: App
metadata: {slug: shop}
spec:
  compose:
    source: generated
    services:
      web:
        image: nginx:1.27
        volumes:
          - source: data
            target: /data$x
`

// oneLetterYAML has a one-letter volume name: the definition rule has a line, the compose can't be generated.
const oneLetterYAML = rulesHeader + `apiVersion: mooring/v1
kind: App
metadata: {slug: shop}
spec:
  compose:
    source: generated
    services:
      web:
        image: nginx:1.27
        volumes:
          - name: v
            target: /data
`

// setupDockerignoreYAML captures a setup output over the .dockerignore Mooring writes: a deploy is refused,
// and so is the capture.
const setupDockerignoreYAML = rulesHeader + `apiVersion: mooring/v1
kind: App
metadata: {slug: shop}
spec:
  compose:
    source: generated
    services:
      web:
        image: nginx:1.27
  setup:
    script: "echo hi"
    trigger: on_demand
    produces: ["file:.dockerignore"]
`

// bindDataYAML binds data, which is fine in itself.
const bindDataYAML = rulesHeader + `apiVersion: mooring/v1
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
`

// The record's first problem is what a deploy prints first: the definition's own rule, at its exact key and
// line; a compose finding about the same entry is not repeated.
func TestAppRulesRecordOrderIsTheDeploysOrder(t *testing.T) {
	cases := []struct {
		name, yaml, path, rule, at string
	}{
		{"$ in a volume target", dollarTargetYAML, "spec.compose.services.web.volumes[0].target", "volume target", "target: /data$x"},
		{"a one-letter volume name", oneLetterYAML, "spec.compose.services.web.volumes[0].name", "must be at least two characters", "name: v"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, logs := rulesEnv(t, c.yaml)
			e.srv.MigrateComposeFiles(context.Background())
			rec := readRules(t, e)
			if rec.Kind != AppRulesBlocked {
				t.Fatalf("record = %+v\n%s", rec, logs)
			}
			p := rec.Problems[0]
			if p.Path != c.path || !strings.Contains(p.Rule, c.rule) || p.Line != lineOf(t, c.yaml, c.at) {
				t.Fatalf("first problem = %+v, want %q at %s line %d", p, c.rule, c.path, lineOf(t, c.yaml, c.at))
			}
			for _, q := range rec.Problems[1:] {
				if strings.HasPrefix(q.Path, "spec.compose.services.web.volumes[0]") {
					t.Errorf("a compose finding about the same entry is repeated: %+v", rec.Problems)
				}
			}
		})
	}
}

// mergeRuleProblems: every definition problem first (in order), then the compose findings that aren't about
// the same volumes/ports entry. A finding about the whole service is kept.
func TestMergeRuleProblems(t *testing.T) {
	const v = "spec.compose.services.web."
	def := []RuleProblem{{Rule: "d1", Path: v + "volumes[1].target"}, {Rule: "d2"}, {Rule: "d3", Path: v + "ports[0]"}}
	comp := []RuleProblem{{Rule: "c1", Path: v + "volumes[1].source"}, {Rule: "c2", Path: v + "volumes[0].source"},
		{Rule: "c3", Path: v + "ports[0]"}, {Rule: "c4", Path: "spec.compose.services.web"}, {Rule: "c5"}, {Rule: "c6", Path: v + "volumes[10].source"}}
	var got []string
	for _, p := range mergeRuleProblems(def, comp) {
		got = append(got, p.Rule)
	}
	if strings.Join(got, ",") != "d1,d2,d3,c2,c4,c5,c6" {
		t.Fatalf("order = %v", got)
	}
}

// A compose finding about a volume entry is mapped to the key it is about: the target, the name or the source.
func TestComposeFindingPathNamesTheKey(t *testing.T) {
	d, err := definition.ParseStored([]byte(dollarTargetYAML))
	if err != nil {
		t.Fatal(err)
	}
	b, err := definition.ComposeBytesAt(d, "")
	if err != nil {
		t.Fatal(err)
	}
	res := compose.ValidateBytes(b, compose.Env{}, t.TempDir(), compose.Options{})
	if res.OK() {
		t.Fatal("test setup: the compose must fail")
	}
	if got := composeFindingPath(b, res.Violations[0], d); got != "spec.compose.services.web.volumes[0].target" {
		t.Fatalf("%q → %s", res.Violations[0].Message, got)
	}
	vol := definition.Volume{Source: "data", Target: "/data"}
	for msg, want := range map[string]string{
		"a volume target of 5000 bytes is too long":      "target",
		`bind source "./data" escapes the app directory`: "source",
		`volume entry "./data:/da:ta": too many ':'`:     "source",
	} {
		if got := volumeFindingKey(msg, vol); got != want {
			t.Errorf("%q → %s, want %s", msg, got, want)
		}
	}
	if got := volumeFindingKey(`volume entry "./data:/da:ta": too many ':'`, definition.Volume{Source: "data", Target: "/da:ta"}); got != "target" {
		t.Errorf("a ':' in the target → %s", got)
	}
	if got := volumeFindingKey(`volume entry "v:/data": a one-letter name`, definition.Volume{Name: "v", Target: "/data"}); got != "name" {
		t.Errorf("one-letter name → %s", got)
	}
}

// Every definition problem goes in the record (up to the cap), not only the first; the submit check's
// error isn't repeated when ParseNamed already reported it.
func TestDefinitionProblemsAreAllRecorded(t *testing.T) {
	d := &yamldiag.Diagnostics{Problems: []yamldiag.Problem{
		{Kind: yamldiag.KindSemantic, Msg: "first", Path: "spec.a"},
		{Kind: yamldiag.KindSemantic, Msg: "second", Path: "spec.b"},
	}}
	got := ruleProblemsFrom(d, errors.New("first"))
	if len(got) != 2 || got[0].Rule != "first" || got[1].Rule != "second" || got[1].Path != "spec.b" {
		t.Fatalf("problems = %+v", got)
	}
	got = ruleProblemsFrom(d, errors.New("depends_on has a cycle: a → b → a"))
	if len(got) != 3 || got[2].Rule != "depends_on has a cycle: a → b → a" {
		t.Fatalf("problems = %+v", got)
	}
	if got := ruleProblemsFrom(nil, errors.New("only")); len(got) != 1 {
		t.Fatalf("problems = %+v", got)
	}
}

// A definition problem and no compose file (its start-up move failed for another reason) is a blocked app:
// its compose calls are refused, whatever the rule is about.
func TestAppRulesBlockedWhenTheFileIsMissingForAnotherReason(t *testing.T) {
	e, logs := rulesEnv(t, l4ProxyYAML)
	// A directory where the compose file goes: the move can't write it.
	if err := os.MkdirAll(appComposeFile(e.srv, "shop"), 0o700); err != nil {
		t.Fatal(err)
	}
	e.srv.MigrateComposeFiles(context.Background())
	rec := readRules(t, e)
	if rec.Kind != AppRulesBlocked || !strings.Contains(rec.Problems[0].Rule, "listen port 9001") {
		t.Fatalf("record = %+v\n%s", rec, logs)
	}
}

// An app with no compose file for a reason that isn't a broken rule gets a no_compose_file record with the
// reason (a fixed sentence, never a value from a file), at start and after a deploy; the app page, the
// compose calls and the start-up log say so; the record goes once the app has its compose file.
func TestAppRulesNoComposeFile(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		yaml   string
		setup  func(t *testing.T, e *testEnv)
		reason string
	}{
		{"the stored definition fails its HMAC", repoMooringYAML, func(t *testing.T, e *testEnv) {
			e.srv.defStore = definition.NewStore(e.srv.db, []byte(strings.Repeat("k", 32)))
		}, reasonTampered},
		{"a link in the run dir", bindDataYAML, func(t *testing.T, e *testEnv) {
			rd := e.srv.appRunDir("shop")
			if err := os.MkdirAll(rd, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(t.TempDir(), filepath.Join(rd, "data")); err != nil {
				t.Fatal(err)
			}
		}, reasonRunDir},
		{"the file can't be written", repoMooringYAML, func(t *testing.T, e *testEnv) {
			if err := os.MkdirAll(appComposeFile(e.srv, "shop"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, "write"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, logs := rulesEnv(t, c.yaml)
			c.setup(t, e)
			want := c.reason
			if want == "write" {
				want = "its compose file can't be written: " + appComposeFile(e.srv, "shop") + " is not a regular file"
			}
			e.srv.MigrateComposeFiles(ctx)
			rec := readRules(t, e)
			if rec.Kind != AppRulesNoComposeFile || rec.Reason != want || len(rec.Problems) != 0 {
				t.Fatalf("record = %+v, want reason %q\n%s", rec, want, logs)
			}
			if strings.Contains(rec.Reason, "in the app directory") {
				t.Errorf("the reason speaks of the app directory: %q", rec.Reason)
			}
			errs := logLines(logs, "ERROR")
			if len(errs) != 1 || !strings.Contains(errs[0], "can't be started or restarted: "+want) || !strings.Contains(errs[0], "stop works") ||
				!strings.Contains(errs[0], "until it is deployed again") {
				t.Fatalf("want one ERROR line with the reason:\n%s", logs)
			}
			// After a deploy (noteAppRules) the record is the same.
			e.srv.noteAppRules(ctx, "shop")
			if again := readRules(t, e); again.Kind != AppRulesNoComposeFile {
				t.Fatalf("after noteAppRules: %+v", again)
			}
		})
	}

	t.Run("app page, compose calls, removal", func(t *testing.T) {
		calls := lcDocker(t, "")
		e, _ := rulesEnv(t, repoMooringYAML)
		good := e.srv.defStore
		e.srv.defStore = definition.NewStore(e.srv.db, []byte(strings.Repeat("k", 32)))
		e.srv.MigrateComposeFiles(ctx)
		addRoleUsers(t, e)
		running := []monitor.ServiceStatus{{Service: "web", ContainerID: lcStore, State: "running"}}
		e.srv.snapFn = func() *monitor.Snapshot {
			return &monitor.Snapshot{DockerOK: true, Apps: []monitor.App{{Project: "shop", Services: running}}}
		}
		for _, user := range []string{"operator", "vie"} {
			_, body := e.get(t, "/apps/shop", e.loginAs(t, user))
			for _, w := range []string{`class="error" role="alert" id="app-rules"`, "This app can't be started or restarted: its stored definition fails its integrity check",
				"Stop works", "deployed again", "docs/backup-and-recovery.md#the-master-key-and-key-rotation"} {
				if !strings.Contains(body, w) {
					t.Errorf("%s: page lacks %q", user, w)
				}
			}
		}
		e.srv.snapFn = lcSnapshots(calls, e.srv.appRunDir("shop"), running)
		out := lcDo(e, "", "start", "now=1")
		if !strings.Contains(out, "start blocked: this app can't be started or restarted: "+reasonTampered+". Deploy it again (a deploy writes its compose file); stop still works") || len(calls()) != 0 {
			t.Fatalf("calls=%q:\n%s", calls(), out)
		}
		// The app gets its compose file (a deploy): the record goes.
		e.srv.defStore = good
		d, err := definition.Parse([]byte(repoMooringYAML))
		if err != nil {
			t.Fatal(err)
		}
		d.Metadata.Slug = "shop"
		if err := e.srv.writeComposeFile("shop", []byte(composeOf(t, d, ""))); err != nil {
			t.Fatal(err)
		}
		e.srv.noteAppRules(ctx, "shop")
		if !rulesRecordGone(t, e) {
			t.Fatal("the record must go once the app has its compose file")
		}
	})

	t.Run("a legacy app whose stored spec can't be read", func(t *testing.T) {
		e, _ := lcEnv(t, false)
		if err := os.RemoveAll(e.srv.composeRoot()); err != nil {
			t.Fatal(err)
		}
		if err := e.srv.provStore.Save(ctx, provstore.App{Slug: "legacy", Source: "generated", ComposePath: "docker-compose.yml", SpecJSON: `{"slug":`}); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(e.srv.appRunDir("legacy"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(e.srv.legacyComposePath("legacy"), []byte("services: {}\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		e.srv.MigrateComposeFiles(ctx)
		rec, ok := e.srv.readAppRules("legacy")
		if !ok || rec.Kind != AppRulesNoComposeFile || rec.Source != "provisioned" || rec.Reason != reasonSpecUnreadable {
			t.Fatalf("record = %+v %v", rec, ok)
		}
	})
}

// Wording: no hardcoded version, the full list of what a blocked app refuses, and what a setup.produces
// rule refuses for an app whose compose is fine.
func TestAppRulesWording(t *testing.T) {
	ctx := context.Background()
	e, logs := rulesEnv(t, nestedBindsYAML)
	e.srv.MigrateComposeFiles(ctx)
	rec := readRules(t, e)
	for _, text := range []string{rec.refusedText(), logs.String()} {
		if strings.Contains(text, "since v0.35.0") {
			t.Errorf("hardcoded version: %s", text)
		}
		if !strings.Contains(text, "breaks a rule this version of Mooring enforces") {
			t.Errorf("text lacks the rule sentence: %s", text)
		}
	}
	if errs := logLines(logs, "ERROR"); len(errs) != 1 || !strings.Contains(errs[0], "self-healing restarts, recreates and restores") {
		t.Fatalf("ERROR line:\n%s", logs)
	}

	e, logs = rulesEnv(t, setupDockerignoreYAML)
	e.srv.MigrateComposeFiles(ctx)
	rec = readRules(t, e)
	if rec.Kind != AppRulesNextDeploy || !strings.HasPrefix(rec.Problems[0].Path, "spec.setup.produces[0]") || !rec.SetupCaptureRule() {
		t.Fatalf("record = %+v\n%s", rec, logs)
	}
	warns := logLines(logs, "WARN")
	if len(warns) != 1 || !strings.Contains(warns[0], "setup run") || strings.Contains(warns[0], "everything but a deploy works") {
		t.Fatalf("WARN line:\n%s", logs)
	}
	v := e.srv.appRulesView("shop")
	if v == nil || !v.SetupCaptures {
		t.Fatalf("view = %+v", v)
	}
}

// Errors about the compose directory name it, never "the app directory" (safefs's words for a run dir).
func TestComposeDirErrorsNameTheComposeDirectory(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	path := appComposeFile(e.srv, "shop")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "x"), path); err != nil {
		t.Fatal(err)
	}
	err := e.srv.writeComposeFile("shop", []byte("services: {}\n"))
	if err == nil || strings.Contains(err.Error(), "app directory") || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("err = %v", err)
	}
}

// Deleting a provisioned app removes its compose directory under the deploy gate: while a deploy holds the
// gate the delete is refused and nothing is removed.
func TestProvisionDeleteWaitsForTheDeployGate(t *testing.T) {
	lcDocker(t, "") // the delete's `down` must succeed: it is the gate
	e, _ := lcEnv(t, false)
	e.srv.docker = newFakeEngine(t).client() // the app has no run dir: the delete reads its containers' mounts
	if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "legacy", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"legacy","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.writeComposeFile("legacy", []byte("services: {}\n")); err != nil {
		t.Fatal(err)
	}
	del := func() int {
		r := httptest.NewRequest(http.MethodPost, "/apps/legacy/provision-delete", strings.NewReader(url.Values{"password": {testPassword}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("project", "legacy")
		r = r.WithContext(withSession(r.Context(), &session.Session{Username: "operator"}))
		w := httptest.NewRecorder()
		e.srv.handleProvisionDelete(w, r)
		return w.Code
	}
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("gate busy")
	}
	code := del()
	e.srv.gitDeploy.Release()
	if code != http.StatusConflict {
		t.Fatalf("status %d, want 409 while a deploy holds the gate", code)
	}
	if _, err := os.Lstat(appComposeFile(e.srv, "legacy")); err != nil {
		t.Fatalf("nothing may be removed while the gate is held: %v", err)
	}
	if _, ok, _ := e.srv.provStore.Get("legacy"); !ok {
		t.Fatal("the app row must stay while the gate is held")
	}
	if code := del(); code != http.StatusSeeOther {
		t.Fatalf("status %d", code)
	}
	if _, err := os.Lstat(filepath.Dir(appComposeFile(e.srv, "legacy"))); !os.IsNotExist(err) {
		t.Fatalf("the compose directory must be gone: %v", err)
	}
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("the delete must release the gate")
	}
	e.srv.gitDeploy.Release()
}
