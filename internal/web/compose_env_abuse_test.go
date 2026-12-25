package web

import (
	"context"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// envBombDef references BOMB from the env twice: once optional (the deploy goes on when the env
// store has no value and the repo's .env supplies one) and never anywhere Mooring judges.
const envBombDef = `apiVersion: mooring/v1
kind: App
metadata: {slug: app}
spec:
  secrets: [{name: BOMB}]
  compose:
    services:
      web:
        image: nginx:1.27
        env:
          X: {secret: BOMB, optional: true}
`

// envAbuseBound is the hard limit for a deploy in these tests up to its (disabled) `up`.
const envAbuseBound = 30 * time.Second

type deployResult struct {
	lines []string
	err   error
}

// boundedDeploy runs deployRepoApp and fails the test when it has not returned in envAbuseBound:
// a validator that spins fails here instead of hanging the suite.
func boundedDeploy(t *testing.T, e *testEnv, slug, sha string) deployResult {
	t.Helper()
	cfg := configureRepo(t, e, slug, sha)
	ch := make(chan deployResult, 1)
	go func() {
		var r deployResult
		_, r.err = e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(l string) { r.lines = append(r.lines, l) })
		ch <- r
	}()
	select {
	case r := <-ch:
		return r
	case <-time.After(envAbuseBound):
		t.Fatalf("the deploy did not return within %s", envAbuseBound)
		panic("unreachable")
	}
}

// The reproduced hang, through the real deploy: the repo's .env (and, separately, the env store)
// gives a referenced variable a value that is a self-referential YAML anchor. The value is env
// content: the deploy passes validation at once and reaches `up`, and the compose written to the
// run dir still holds the reference, not the value.
func TestAbuse_DeployEnvValueBombDoesNotHang(t *testing.T) {
	const bomb = "a: &b [*b, *b]"
	for _, src := range []string{"repo .env", "env store"} {
		t.Run(src, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
			slug := "shop"
			files := map[string]string{"mooring.yaml": envBombDef}
			if src == "repo .env" {
				files[".env"] = "BOMB=" + bomb + "\n"
			} else if _, err := e.srv.envStore.Save(context.Background(), slug,
				[]envstore.Entry{{Key: "BOMB", Value: secret.New(bomb), Secret: true}}, "op"); err != nil {
				t.Fatal(err)
			}
			sha := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir(slug), files)
			r := boundedDeploy(t, e, slug, sha)
			if r.err == nil || !strings.Contains(r.err.Error(), "up failed") {
				t.Fatalf("want the deploy to pass validation and stop at the disabled up, got %v\n%s", r.err, strings.Join(r.lines, "\n"))
			}
			out, err := os.ReadFile(appComposeFile(e.srv, slug))
			if err != nil || !strings.Contains(string(out), "X=${BOMB:-}") || strings.Contains(string(out), "&b") {
				t.Errorf("the app's compose file must hold the reference, never the value: %v\n%s", err, out)
			}
		})
	}
}

// Every hostile value, from each source, through the env the deploy really builds
// (ParseEnvFile + mergeEnv over the store): the verdict on the generated compose never changes
// and the env file Mooring hands docker compose is still written.
func TestAbuse_MergedEnvValuesNeverChangeTheVerdict(t *testing.T) {
	def, err := definition.Parse([]byte(envBombDef))
	if err != nil {
		t.Fatal(err)
	}
	gen, err := definition.ComposeBytesAt(def, "")
	if err != nil {
		t.Fatal(err)
	}
	values := []string{
		"a: &b [*b, *b]", "*b", "x\n    privileged: true", "x\n  evil:\n    image: a:1\n    privileged: true",
		"x # comment", "x]}, privileged: true", `x" , "y`, "x\n---\nservices: {}", "x\ty", "{[", "<<: *m",
		"${BOMB}", "$BOMB", strings.Repeat("&b [*b, *b] ", 1<<12),
	}
	for _, val := range values {
		envs := map[string]compose.Env{
			"env store":        mergeEnv(compose.Env{}, map[string]string{"BOMB": val}),
			"store over .env":  mergeEnv(compose.ParseEnvFile([]byte("BOMB=plain\n")), map[string]string{"BOMB": val}),
			"generated secret": mergeEnv(compose.ParseEnvFile([]byte("OTHER=1\n")), map[string]string{"BOMB": val, "BOMB_PUB": val}),
		}
		if !strings.ContainsAny(val, "\n") {
			envs["repo .env"] = mergeEnv(compose.ParseEnvFile([]byte("BOMB="+val+"\nREF=${BOMB}\n")), nil)
		}
		for src, env := range envs {
			done := make(chan compose.Result, 1)
			go func() { done <- compose.ValidateBytes(gen, env, "/var/lib/mooring-apps/app", compose.Options{}) }()
			select {
			case res := <-done:
				if !res.OK() {
					t.Errorf("%s: an env value changed the verdict (%d finding(s))", src, len(res.Violations))
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: the validator did not return within 5s", src)
			}
		}
	}
}

// A variable in a bind source is refused in plain words on the deploy output, before the run dir
// is touched; the env value is not shown; the app is blocked and the deploy gate is free again.
func TestAbuse_DeployRefusesVariableInBindAndFreesTheGate(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	slug := "shop"
	def := "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n  compose:\n    services:\n      web:\n        image: nginx:1.27\n" +
		"        volumes:\n          - source: data/${WHERE}\n            target: /t\n"
	// docker compose reads this .env itself (the app has no stored env) and drops the ` #…` tail:
	// it would bind a directory four levels above the app's.
	const value = "../../../../srv #/../../placeholder-tail"
	sha := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir(slug), map[string]string{"mooring.yaml": def, ".env": "WHERE=" + value + "\n"})
	cfg := configureRepo(t, e, slug, sha)

	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("could not take the git gate")
	}
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.srv.streamDeploy(rec, "shop", "$ deploy shop", func(bg context.Context, emit func(string)) {
			_, err := e.srv.deployRepoApp(bg, cfg, sha, "manual", "operator", false, false, emit)
			if err != nil {
				emit("deploy failed: " + err.Error())
			}
		})
	}()
	select {
	case <-done:
	case <-time.After(envAbuseBound):
		t.Fatalf("the deploy did not return within %s", envAbuseBound)
	}
	body := rec.Body.String()
	// The definition layer refuses the `$` before the compose validator sees it (the validator's own
	// refusal is TestAbuse_VariableInJudgedPathIsRefused in internal/compose).
	for _, want := range []string{
		`mooring.yaml:10:21: service "web" volume source "data/${WHERE}" contains $, which docker compose reads as a variable: rename the path`,
		"deploy failed: mooring.yaml:10:21:",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("deploy output lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "placeholder-tail") || strings.Contains(body, "/srv") {
		t.Errorf("the env value is shown on the deploy output:\n%s", body)
	}
	if c, _, _ := e.srv.gitStore.Get(context.Background(), slug); c.UpdateState != "update_blocked" {
		t.Errorf("update state = %q, want update_blocked", c.UpdateState)
	}
	if _, err := os.Stat(appComposeFile(e.srv, slug)); !os.IsNotExist(err) {
		t.Errorf("the refused deploy wrote the compose file: %v", err)
	}
	gateFree(t, e)
}
