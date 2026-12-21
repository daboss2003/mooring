package web

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// refusedDotEnvs are .env files renderEnvFile refuses for an app with no stored variables, each with what its
// refusal says (a key, never a value).
var refusedDotEnvs = map[string]struct {
	plant func(t *testing.T, wd string)
	says  string
}{
	"a link": {func(t *testing.T, wd string) {
		target := filepath.Join(t.TempDir(), "elsewhere")
		writeFile(t, target, "A=from-the-link\n", 0o644)
		symlink(t, target, filepath.Join(wd, ".env"))
	}, ".env in the app directory is a symbolic link"},
	"over 1 MiB": {func(t *testing.T, wd string) {
		writeFile(t, filepath.Join(wd, ".env"), dotEnvOfSize(runDirReadCap+1), 0o644)
	}, ".env in the app directory is larger than 1 MiB"},
	"values too large as compose reads them": {func(t *testing.T, wd string) {
		writeFile(t, filepath.Join(wd, ".env"), composeDoubling("colon", 22), 0o644)
	}, "the .env value A"},
	"values too large as Mooring reads them": {func(t *testing.T, wd string) {
		writeFile(t, filepath.Join(wd, ".env"), doublingDotEnv(24), 0o644)
	}, "larger than 1 MiB once its variables are filled in"},
}

// An app whose .env renderEnvFile refuses can't be started (every compose call but a stop fails), though no
// rule is broken and its compose file is there. It gets the "can't be started" record with the refusal as its
// reason, at start and after a deploy; the start-up line says it lasts until .env is fixed; the app page shows
// it. Once .env is fixed the next start, or the next deploy, removes the record.
func TestAppRulesRecordsARefusedDotEnv(t *testing.T) {
	ctx := context.Background()
	for name, c := range refusedDotEnvs {
		t.Run(name, func(t *testing.T) {
			e, logs := rulesEnv(t, repoMooringYAML)
			wd := e.srv.appRunDir("shop")
			if err := os.MkdirAll(wd, 0o700); err != nil {
				t.Fatal(err)
			}
			c.plant(t, wd)
			e.srv.MigrateComposeFiles(ctx)
			if _, err := e.srv.readOwnComposeFile("shop"); err != nil {
				t.Fatalf("the test's premise: the app has its compose file: %v", err)
			}
			rec := readRules(t, e)
			if rec.Kind != AppRulesNoComposeFile || !strings.HasPrefix(rec.Reason, "its .env is refused: ") || !strings.Contains(rec.Reason, c.says) ||
				len(rec.Problems) != 0 || rec.File != "mooring.yaml" || strings.HasSuffix(rec.Reason, ".") {
				t.Fatalf("record = %+v\n%s", rec, logs)
			}
			for _, v := range []string{"from-the-link", "xxxxxxxx"} {
				if strings.Contains(rec.Reason, v) {
					t.Errorf("a value is in the reason: %q", rec.Reason)
				}
			}
			errs := logLines(logs, "ERROR")
			if len(errs) != 1 || !strings.Contains(errs[0], "can't be started or restarted: its .env is refused: ") || !strings.Contains(errs[0], "until its .env is fixed") {
				t.Fatalf("want one ERROR line with the reason:\n%s", logs)
			}
			// The app page says it.
			addRoleUsers(t, e)
			e.srv.snapFn = func() *monitor.Snapshot {
				return &monitor.Snapshot{DockerOK: true, Apps: []monitor.App{{Project: "shop", Services: []monitor.ServiceStatus{{Service: "web", ContainerID: lcStore, State: "running"}}}}}
			}
			_, body := e.get(t, "/apps/shop", e.loginAs(t, "operator"))
			page := strings.ReplaceAll(body, "&#39;", "'")
			if !strings.Contains(page, "This app can't be started or restarted: its .env is refused: ") {
				t.Errorf("the app page lacks the reason:\n%s", body)
			}
			// What to do is the .env, or the Environment page; a deploy alone writes the same record again.
			if !strings.Contains(page, dotEnvRefusedPage) || strings.Contains(page, "a deploy writes its compose file") || strings.Contains(page, "until the app is deployed again") {
				t.Errorf("the app page doesn't say what to fix:\n%s", body)
			}
			// After a deploy (noteAppRules) the record is the same; fixed, the next deploy removes it.
			e.srv.noteAppRules(ctx, "shop")
			if again := readRules(t, e); again.Reason != rec.Reason {
				t.Fatalf("after noteAppRules: %+v", again)
			}
			if err := os.Remove(filepath.Join(wd, ".env")); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(wd, ".env"), "A=1\n", 0o644)
			e.srv.noteAppRules(ctx, "shop")
			if !rulesRecordGone(t, e) {
				t.Fatalf("the record must go once .env is fixed: %+v", readRules(t, e))
			}
			// Broken again and fixed again: the next start removes it too.
			if err := os.Remove(filepath.Join(wd, ".env")); err != nil {
				t.Fatal(err)
			}
			c.plant(t, wd)
			e.srv.MigrateComposeFiles(ctx)
			if r := readRules(t, e); r.Kind != AppRulesNoComposeFile {
				t.Fatalf("record = %+v", r)
			}
			if err := os.Remove(filepath.Join(wd, ".env")); err != nil {
				t.Fatal(err)
			}
			e.srv.MigrateComposeFiles(ctx)
			if !rulesRecordGone(t, e) {
				t.Fatalf("the next start must remove the record once .env is fixed: %+v", readRules(t, e))
			}
		})
	}
}

// The app page's text for an app whose .env is refused (DotEnvRefused) and whose env file can't be written.
const (
	dotEnvRefusedPage  = `are refused until the app's <code>.env</code> is fixed: change it as the reason says, or add the app's variables on its <a href="/apps/shop/env">Environment page</a>. The next start or deploy checks it again.`
	envFileRefusedPage = `are refused until the app's env file can be written: fix what the reason names, in the app's <code>.env</code> or in its variables on its <a href="/apps/shop/env">Environment page</a>. The next start or deploy checks it again.`
)

// An app whose env store can't be read can't be started either: every compose call but a stop is refused. Its
// record has a reason of its own (never "its env file can't be written", with a fix in .env): too large to
// read, the store's own text (roll back to a smaller version); a database or decryption error, a fixed
// sentence (the cause is in Mooring's log; roll back, or check the database and the master key). The start-up
// line says it lasts until the stored environment can be read, and the app page, doctor's fix and a compose
// call's error say what to do, not that a deploy or .env does.
func TestAppRulesRecordsAnUnreadableStore(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		version func(t *testing.T, e *testEnv, project string)
		reason  string // the record's reason, or its start
		page    string // the app page's what-to-do
		fix     string // NoComposeFileFix
	}{
		{"too large to read", tooLargeEnvVersion,
			"its stored environment can't be read: the app's environment takes 32.1 MiB in Mooring's store, " + tooLargeToRead,
			storeTooLargePage,
			"roll the app's environment back to an earlier, smaller version on its Environment page; the next start or deploy checks it again"},
		{"a decryption error", undecryptableEnvVersion,
			"its stored environment can't be read: a database or decryption error (the reason is in Mooring's log)",
			storeUnreadablePage,
			"roll the app's environment back on its Environment page, or check the database and the master key (encryption_key); the reason is in Mooring's log; the next start or deploy checks it again"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, logs := rulesEnv(t, repoMooringYAML)
			saveEntries(t, e, "shop", envstore.Entry{Key: "K", Value: secret.New("stored")})
			tc.version(t, e, "shop")
			e.srv.MigrateComposeFiles(ctx)
			rec := readRules(t, e)
			if rec.Kind != AppRulesNoComposeFile || !strings.HasPrefix(rec.Reason, tc.reason) || !rec.EnvStoreUnreadable() || !rec.EnvRefused() || rec.DotEnvRefused() {
				t.Fatalf("record = %+v\n%s", rec, logs)
			}
			if strings.Contains(rec.Reason, "env file") || strings.Contains(rec.Reason, "message authentication failed") {
				t.Fatalf("the reason must be the store's, never the env file's or the cause: %q", rec.Reason)
			}
			var startup []string
			for _, l := range logLines(logs, "ERROR") {
				if strings.Contains(l, "can't be started or restarted") {
					startup = append(startup, l)
				}
			}
			if len(startup) != 1 || !strings.Contains(startup[0], "until Mooring can read its stored environment") {
				t.Fatalf("want one start-up ERROR line:\n%s", logs)
			}
			if got := rec.NoComposeFileFix(); got != tc.fix {
				t.Errorf("NoComposeFileFix = %q\nwant %q", got, tc.fix)
			}
			addRoleUsers(t, e)
			e.srv.snapFn = func() *monitor.Snapshot {
				return &monitor.Snapshot{DockerOK: true, Apps: []monitor.App{{Project: "shop", Services: []monitor.ServiceStatus{{Service: "web", ContainerID: lcStore, State: "running"}}}}}
			}
			_, body := e.get(t, "/apps/shop", e.loginAs(t, "operator"))
			page := strings.ReplaceAll(body, "&#39;", "'")
			if !strings.Contains(page, "This app can't be started or restarted: "+tc.reason) || !strings.Contains(page, tc.page) ||
				strings.Contains(page, "a deploy writes its compose file") || strings.Contains(page, dotEnvRefusedPage) || strings.Contains(page, envFileRefusedPage) {
				t.Errorf("the app page:\n%s", body)
			}
			// A compose call's own error for such a record (the compose file gone meanwhile) says the same.
			fix := strings.ToUpper(tc.fix[:1]) + tc.fix[1:]
			if got := rec.noComposeFileText(); !strings.HasSuffix(got, ". "+fix+"; stop still works") {
				t.Errorf("noComposeFileText = %q", got)
			}
		})
	}
}

// The app page's text for an app whose stored environment can't be read: too large, or for another reason.
const (
	storeTooLargePage   = `are refused until Mooring can read the app's stored environment: roll it back to an earlier, smaller version on its <a href="/apps/shop/env">Environment page</a>. The next start or deploy checks it again.`
	storeUnreadablePage = `are refused until Mooring can read the app's stored environment: roll it back to an earlier version on its <a href="/apps/shop/env">Environment page</a>, or check the database and the master key (<code>encryption_key</code>); the reason is in Mooring's log. The next start or deploy checks it again.`
)

// A value an env file can't carry (a NUL in a .env value merged with the stored variables) is the env-file
// kind still: its reason says the env file can't be written, and its fix is the .env or the variables.
func TestAppRulesRecordsAnEnvFileThatCantBeWritten(t *testing.T) {
	ctx := context.Background()
	e, logs := rulesEnv(t, repoMooringYAML)
	saveEntries(t, e, "shop", envstore.Entry{Key: "K", Value: secret.New("stored")})
	wd := e.srv.appRunDir("shop")
	if err := os.MkdirAll(wd, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(wd, ".env"), "NUL=a\x00b\n", 0o644)
	e.srv.MigrateComposeFiles(ctx)
	rec := readRules(t, e)
	if rec.Kind != AppRulesNoComposeFile || !strings.HasPrefix(rec.Reason, "its env file can't be written: ") || !rec.EnvRefused() || rec.EnvStoreUnreadable() || rec.DotEnvRefused() {
		t.Fatalf("record = %+v\n%s", rec, logs)
	}
	if got, want := rec.NoComposeFileFix(), "fix what the reason names, in the app's .env or in its variables on its Environment page; the next start or deploy checks it again"; got != want {
		t.Errorf("NoComposeFileFix = %q\nwant %q", got, want)
	}
	addRoleUsers(t, e)
	e.srv.snapFn = func() *monitor.Snapshot {
		return &monitor.Snapshot{DockerOK: true, Apps: []monitor.App{{Project: "shop", Services: []monitor.ServiceStatus{{Service: "web", ContainerID: lcStore, State: "running"}}}}}
	}
	_, body := e.get(t, "/apps/shop", e.loginAs(t, "operator"))
	if page := strings.ReplaceAll(body, "&#39;", "'"); !strings.Contains(page, envFileRefusedPage) || strings.Contains(page, "stored environment") {
		t.Errorf("the app page:\n%s", body)
	}
}

// An app whose deployed definition breaks a rule a next deploy refuses, and whose .env is refused, can't be
// started now: the record says that (the env reason), not that start works; once .env is fixed the rule is
// recorded again.
func TestAppRulesRefusedDotEnvWinsOverNextDeploy(t *testing.T) {
	ctx := context.Background()
	e, logs := rulesEnv(t, setupDockerignoreYAML)
	wd := e.srv.appRunDir("shop")
	if err := os.MkdirAll(wd, 0o700); err != nil {
		t.Fatal(err)
	}
	refusedDotEnvs["a link"].plant(t, wd)
	e.srv.MigrateComposeFiles(ctx)
	if rec := readRules(t, e); rec.Kind != AppRulesNoComposeFile || !strings.HasPrefix(rec.Reason, "its .env is refused: ") {
		t.Fatalf("record = %+v\n%s", rec, logs)
	}
	if err := os.Remove(filepath.Join(wd, ".env")); err != nil {
		t.Fatal(err)
	}
	e.srv.noteAppRules(ctx, "shop")
	if rec := readRules(t, e); rec.Kind != AppRulesNextDeploy || !rec.SetupCaptureRule() {
		t.Fatalf("record = %+v", rec)
	}
}

// With variables on the Environment page .env is never handed to compose (composeEnv leaves an unsafe one
// out): no record.
func TestAppRulesIgnoreDotEnvWithStoredVariables(t *testing.T) {
	ctx := context.Background()
	e, _ := rulesEnv(t, repoMooringYAML)
	wd := e.srv.appRunDir("shop")
	if err := os.MkdirAll(wd, 0o700); err != nil {
		t.Fatal(err)
	}
	refusedDotEnvs["a link"].plant(t, wd)
	if _, err := e.srv.envStore.Save(ctx, "shop", []envstore.Entry{{Key: "K", Value: secret.New("v")}}, "op"); err != nil {
		t.Fatal(err)
	}
	e.srv.MigrateComposeFiles(ctx)
	if !rulesRecordGone(t, e) {
		t.Fatalf("record = %+v", readRules(t, e))
	}
}

// A legacy provisioned app (a stored spec from before mooring.yaml) with its compose file and a refused .env
// gets the same record.
func TestAppRulesRecordsARefusedDotEnvOfALegacyApp(t *testing.T) {
	ctx := context.Background()
	e, wd := lcEnv(t, false)
	if err := e.srv.provStore.Save(ctx, provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
		t.Fatal(err)
	}
	e.srv.noteAppRules(ctx, "shop")
	if !rulesRecordGone(t, e) {
		t.Fatalf("the test's premise: no record without the .env: %+v", readRules(t, e))
	}
	refusedDotEnvs["over 1 MiB"].plant(t, wd)
	e.srv.noteAppRules(ctx, "shop")
	if rec := readRules(t, e); rec.Kind != AppRulesNoComposeFile || rec.Source != "provisioned" || !strings.HasPrefix(rec.Reason, "its .env is refused: ") {
		t.Fatalf("record = %+v", rec)
	}
}
