package web

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// compose_validation.mode: review waives the validator's policy findings, never the limits on filling in
// variables (compose.Violation.Hard): over one, every check refuses as it does outside review mode, and no
// message calls it a review-mode warning. The documents here are over the work limit whatever the env holds:
// a value of `$$` (what the generator writes for a '$' of mooring.yaml) past MaxRescan.

// hardDollars is a value whose '$' pass the work limit once the generator writes each as `$$`.
var hardDollars = strings.Repeat("$", compose.MaxRescan/compose.RescanPerDollar+1)

// hardComposeFile and softComposeFile are the app "shop" of lcEnv with its api service over the work limit,
// and with a policy finding review mode waives.
var (
	hardComposeFile = "services:\n  api:\n    image: nginx:1.27\n    command: ['" + strings.ReplaceAll(hardDollars, "$", "$$") + "']\n  store:\n    image: postgres:16\n  worker:\n    image: busybox:1.36\n"
	softComposeFile = "services:\n  api:\n    image: nginx:1.27\n    privileged: true\n  store:\n    image: postgres:16\n  worker:\n    image: busybox:1.36\n"
)

const workLimitText = "costs docker compose more than 1 MiB of text read"

// hardDef is mooring.yaml with a value of hardDollars.
func hardDef(slug string) string {
	return "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: " + slug + "}\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n        env:\n          PRICES: \"" + hardDollars + "\"\n"
}

// The checks of the app's compose file: a scheduled task's and a cert renewal's (composeRefusal), the record's
// (composeFileRefused), scaling and self-healing.
func TestReviewModeRefusesTheWorkLimitOnTheComposeFile(t *testing.T) {
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, false)
	copies := []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "exited"}}
	e.srv.snapFn = lcSnapshots(calls, wd, copies)
	e.srv.cfg.ComposeValidation.Mode = "review"
	app := monitor.App{Project: "shop", Services: copies}
	ctx := context.Background()
	env := e.srv.composeEnv(&monitor.App{Project: "shop", WorkingDir: wd})
	var warned []string
	warn := func(l string) { warned = append(warned, l) }
	actions := map[string]func() error{
		"self-heal recreate": func() error { return e.srv.Remediate(ctx, app, "api", selfheal.RungRecreate, selfheal.Target{}) },
		"self-heal redeploy": func() error { return e.srv.Remediate(ctx, app, "api", selfheal.RungRedeploy, selfheal.Target{}) },
		"scale":              func() error { return e.srv.Scale(ctx, "shop", "api", 2) },
	}

	if err := e.srv.writeComposeFile("shop", []byte(hardComposeFile)); err != nil {
		t.Fatal(err)
	}
	if why := e.srv.composeRefusal("shop", env, warn); !strings.Contains(why, workLimitText) || len(warned) != 0 {
		t.Errorf("composeRefusal over the work limit: %q, warnings %q", why, warned)
	}
	if !e.srv.composeFileRefused("shop") {
		t.Error("composeFileRefused: a file over the work limit is runnable")
	}
	for name, run := range actions {
		if err := run(); err == nil || !strings.Contains(err.Error(), "compose validation failed (1 findings)") {
			t.Errorf("%s over the work limit: %v", name, err)
		}
	}
	if got := calls(); len(got) != 0 {
		t.Fatalf("a refused action made a docker call: %q", got)
	}

	// A finding review mode waives: a warning, and each runs.
	if err := e.srv.writeComposeFile("shop", []byte(softComposeFile)); err != nil {
		t.Fatal(err)
	}
	if !e.srv.validateAppCompose("shop", env).Refused(false) {
		t.Fatal("the test's premise: privileged: true is a validator finding")
	}
	if why := e.srv.composeRefusal("shop", env, warn); why != "" || len(warned) != 1 || !strings.HasPrefix(warned[0], "WARNING (review mode)") {
		t.Errorf("composeRefusal of a waived finding: %q, warnings %q", why, warned)
	}
	if e.srv.composeFileRefused("shop") {
		t.Error("composeFileRefused: review mode waives a policy finding")
	}
	for name, run := range actions {
		if err := run(); err != nil {
			t.Errorf("%s with a waived finding: %v", name, err)
		}
	}
	if got := calls(); len(got) != len(actions) {
		t.Errorf("each action runs once with a waived finding: %q", got)
	}

	// Outside review mode both refuse.
	e.srv.cfg.ComposeValidation.Mode = "strict"
	if why := e.srv.composeRefusal("shop", env, warn); why == "" || !e.srv.composeFileRefused("shop") {
		t.Errorf("strict mode: %q", why)
	}
}

// The app rules record: the validator's findings in review mode are only the Hard ones, and a Hard one in the
// run dir is a reason there is no compose file.
func TestReviewModeRecordsTheWorkLimit(t *testing.T) {
	e, wd := lcEnv(t, false)
	e.srv.cfg.ComposeValidation.Mode = "review"
	env := e.srv.composeEnv(&monitor.App{Project: "shop", WorkingDir: wd})
	problems := e.srv.composeRuleProblems("shop", []byte(hardComposeFile), env, nil)
	if len(problems) != 1 || !strings.Contains(problems[0].Rule, workLimitText) {
		t.Errorf("rule problems over the work limit: %+v", problems)
	}
	if problems := e.srv.composeRuleProblems("shop", []byte(softComposeFile), env, nil); len(problems) != 0 {
		t.Errorf("rule problems of a waived finding: %+v", problems)
	}
	if r := e.srv.composeGapReason("shop", []byte(hardComposeFile), env); r != reasonRunDir {
		t.Errorf("gap reason over the work limit: %q", r)
	}
	if r := e.srv.composeGapReason("shop", []byte(softComposeFile), env); r != reasonMissing {
		t.Errorf("gap reason of a waived finding: %q", r)
	}
}

// The compose a deploy, a put-back or the start-up move generates: a git deploy, the deployed release's
// compose (deployedCompose) and a legacy app's (legacyProvisionCompose).
func TestReviewModeRefusesTheWorkLimitOnGeneratedCompose(t *testing.T) {
	ctx := context.Background()
	t.Run("git deploy", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
		e.srv.cfg.ComposeValidation.Mode = "review"
		sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), hardDef("shop"))
		cfg := configureRepo(t, e, "shop", sha)
		var lines []string
		_, err := e.srv.deployRepoApp(ctx, cfg, sha, "manual", "operator", false, false, func(l string) { lines = append(lines, l) })
		log := strings.Join(lines, "\n")
		if err == nil || !strings.Contains(err.Error(), "compose validation failed (1 finding(s))") || !strings.Contains(log, workLimitText) ||
			strings.Contains(log, "WARNING (review mode)") || !strings.Contains(log, "review doesn't waive these") {
			t.Fatalf("deploy over the work limit in review mode: %v\n%.2000s", err, log)
		}
		if _, err := os.Stat(appComposeFile(e.srv, "shop")); !os.IsNotExist(err) {
			t.Errorf("a refused deploy wrote the compose file: %v", err)
		}
	})
	t.Run("deployed release", func(t *testing.T) {
		e, wd := lcEnv(t, false)
		e.srv.cfg.ComposeValidation.Mode = "review"
		save := func(yaml string) {
			t.Helper()
			d, err := definition.Parse([]byte(yaml))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.srv.defStore.SaveCanonical(ctx, d, "git deploy", strings.Repeat("a", 40)); err != nil {
				t.Fatal(err)
			}
		}
		var lines []string
		onLine := func(l string) { lines = append(lines, l) }
		save(hardDef("shop"))
		if b, why := e.srv.deployedCompose("shop", wd, compose.Env{}, onLine); b != nil || !strings.Contains(why, workLimitText) || len(lines) != 0 {
			t.Errorf("deployedCompose over the work limit: %q, lines %q", why, lines)
		}
		// A finding review mode waives: a link in a bind source's path, left in the run dir.
		save("apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n        volumes:\n          - {source: data, target: /data}\n")
		if err := os.Symlink(t.TempDir(), filepath.Join(wd, "data")); err != nil {
			t.Fatal(err)
		}
		if b, why := e.srv.deployedCompose("shop", wd, compose.Env{}, onLine); b == nil || why != "" || len(lines) != 1 || !strings.HasPrefix(lines[0], "WARNING (review mode)") {
			t.Errorf("deployedCompose of a waived finding: %q, lines %q", why, lines)
		}
	})
	t.Run("legacy app", func(t *testing.T) {
		e, _ := lcEnv(t, false)
		e.srv.cfg.ComposeValidation.Mode = "review"
		spec, err := json.Marshal(map[string]any{"slug": "legacy", "services": []any{map[string]any{"name": "web", "image": "nginx:1.27", "env": []any{map[string]any{"key": "P", "value": hardDollars}}}}})
		if err != nil {
			t.Fatal(err)
		}
		a := provstore.App{Slug: "legacy", Source: "generated", ComposePath: "docker-compose.yml", SpecJSON: string(spec)}
		if b, why := e.srv.legacyProvisionCompose(a, compose.Env{}); b != nil || !strings.Contains(why, workLimitText) {
			t.Errorf("legacy compose over the work limit: %q", why)
		}
		a.SpecJSON = `{"slug":"legacy","services":[{"name":"web","image":"nginx:1.27","volumes":[{"source":"data","target":"/data"}]}]}`
		if err := os.MkdirAll(e.srv.appRunDir("legacy"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(t.TempDir(), filepath.Join(e.srv.appRunDir("legacy"), "data")); err != nil {
			t.Fatal(err)
		}
		if b, why := e.srv.legacyProvisionCompose(a, compose.Env{}); b == nil || why != "" {
			t.Errorf("legacy compose with a waived finding: %q", why)
		}
		e.srv.cfg.ComposeValidation.Mode = "strict"
		if b, why := e.srv.legacyProvisionCompose(a, compose.Env{}); b != nil || why == "" {
			t.Errorf("strict mode: the same finding is a refusal: %q", why)
		}
	})
}
