package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/secret"
)

// tooLargeEnvVersion adds a version of project's environment that Mooring refuses to read by its size alone:
// over the 32 MiB read limit, as only an earlier Mooring with no limit could save one. Its blob is never
// loaded, so zeros do.
func tooLargeEnvVersion(t *testing.T, e *testEnv, project string) {
	t.Helper()
	if _, err := e.srv.db.Exec(`INSERT INTO env_blobs(project, version, created_at, actor, blob_enc)
		VALUES(?, (SELECT COALESCE(MAX(version),0)+1 FROM env_blobs WHERE project = ?), 0, 'old', zeroblob(?))`,
		project, project, 2*envstore.MaxBytes+28+1); err != nil {
		t.Fatal(err)
	}
}

// undecryptableEnvVersion adds a version that doesn't decrypt (saved under another master key, say).
func undecryptableEnvVersion(t *testing.T, e *testEnv, project string) {
	t.Helper()
	if _, err := e.srv.db.Exec(`INSERT INTO env_blobs(project, version, created_at, actor, blob_enc)
		VALUES(?, (SELECT COALESCE(MAX(version),0)+1 FROM env_blobs WHERE project = ?), 0, 'old', zeroblob(64))`,
		project, project); err != nil {
		t.Fatal(err)
	}
}

const (
	// What envstore says of a version over its read limit (and what to do).
	tooLargeToRead = "more than the 32 MiB Mooring reads (it was saved before the 16 MiB limit existed); roll the environment back to an earlier, smaller version"
	// The fixed sentence for any other read failure (its cause goes to Mooring's log only).
	storeUnreadable = "Mooring could not read the app's environment from its store (the reason is in Mooring's log)"
)

func saveEntries(t *testing.T, e *testEnv, project string, es ...envstore.Entry) {
	t.Helper()
	if _, err := e.srv.envStore.Save(context.Background(), project, es, "op"); err != nil {
		t.Fatal(err)
	}
}

// A dashboard change that would take the app's environment over the 16 MiB the store keeps per app is refused
// with the store's own message, not "internal error": a secret, a variable, the bulk edit and a .env import.
func TestEnvSaveShowsWhyTheEnvIsTooLarge(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	saveEntries(t, e, "shop", envstore.Entry{Key: "FILL", Value: secret.New(strings.Repeat("f", envstore.MaxBytes-2048))})
	sess, csrf := e.authed(t)
	cookies := []*http.Cookie{sess, csrf}
	hdr := map[string]string{"Origin": "https://example.com"}
	const want = "env not saved: the app's environment would take 16.1 MiB in Mooring's store, more than the 16 MiB it keeps per app (env values and secrets together); remove variables or secrets the app no longer uses"
	check := func(name string, resp *http.Response) {
		t.Helper()
		body := readBody(resp)
		if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, want) {
			t.Errorf("%s: %d %q\nwant 422 and %q", name, resp.StatusCode, body, want)
		}
	}
	big := strings.Repeat("b", 4096)
	check("secret", e.req(t, "POST", "/apps/shop/env/secret", "127.0.0.1:1", hdr, cookies, url.Values{"key": {"S"}, "value": {big}, "csrf_token": {csrf.Value}}))
	check("variable", e.req(t, "POST", "/apps/shop/env/literal", "127.0.0.1:1", hdr, cookies, url.Values{"key": {"V"}, "value": {big}, "csrf_token": {csrf.Value}}))
	check("import", e.reqUpload(t, "/apps/shop/env/import", "127.0.0.1:1", csrf.Value, "envfile", ".env", "NOTES="+big+"\n", cookies))
	if _, v, _ := e.srv.envStore.Current("shop"); v != 1 {
		t.Errorf("a refused change was saved: version %d", v)
	}
}

// An environment the store can't read (over its read limit, or not decryptable) no longer makes the Environment
// page a bare 500: it says why, and lists the versions with their rollback buttons, the way out. The editing
// forms are left out (each change reads the environment first), every change says why it is refused, and the
// reveal of a secret does too. Rolling back to a readable version brings the page back.
func TestEnvPageShowsAnUnreadableStoreAndItsHistory(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	saveEntries(t, e, "shop", envstore.Entry{Key: "A", Value: secret.New("1")}, envstore.Entry{Key: "S", Value: secret.New("stored-secret"), Secret: true})
	tooLargeEnvVersion(t, e, "shop")
	sess, csrf := e.authed(t)
	cookies := []*http.Cookie{sess, csrf}
	hdr := map[string]string{"Origin": "https://example.com"}

	resp := e.req(t, "GET", "/apps/shop/env", "127.0.0.1:1", nil, cookies, nil)
	page := readBody(resp)
	unescaped := strings.ReplaceAll(page, "&#39;", "'")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("env page = %d: %s", resp.StatusCode, page)
	}
	for _, want := range []string{
		`role="alert"`, "This app's environment can't be shown or changed: the app's environment takes 32.1 MiB in Mooring's store, " + tooLargeToRead,
		`class="notice notice-warn"`, "Roll the environment back to a version Mooring can read",
		"<strong>v2</strong>", `action="/apps/shop/env/rollback"`, `name="version" value="1"`, `name="version" value="2"`,
	} {
		if !strings.Contains(unescaped, want) {
			t.Errorf("env page lacks %q:\n%s", want, page)
		}
	}
	for _, form := range []string{`action="/apps/shop/env/literal"`, `action="/apps/shop/env/secret"`, `action="/apps/shop/env/import"`, `action="/apps/shop/env"`} {
		if strings.Contains(page, form) {
			t.Errorf("env page offers %s for an environment it can't read", form)
		}
	}

	for _, c := range []struct{ path, key, value string }{
		{"/apps/shop/env", "literals", "B=2"},
		{"/apps/shop/env/literal", "key", "B"},
		{"/apps/shop/env/literal/remove", "key", "A"},
		{"/apps/shop/env/secret", "key", "T"},
		{"/apps/shop/env/secret/remove", "key", "S"},
		{"/apps/shop/env/reveal", "key", "S"},
	} {
		form := url.Values{c.key: {c.value}, "value": {"x"}, "csrf_token": {csrf.Value}}
		r := e.req(t, "POST", c.path, "127.0.0.1:1", hdr, cookies, form)
		body := readBody(r)
		if r.StatusCode != http.StatusConflict || !strings.Contains(body, tooLargeToRead) || strings.Contains(body, "stored-secret") {
			t.Errorf("POST %s: %d %q\nwant 409 and the reason", c.path, r.StatusCode, body)
		}
	}
	if r := e.reqUpload(t, "/apps/shop/env/import", "127.0.0.1:1", csrf.Value, "envfile", ".env", "B=2\n", cookies); r.StatusCode != http.StatusConflict || !strings.Contains(readBody(r), tooLargeToRead) {
		t.Errorf("import: %d", r.StatusCode)
	}

	// The way out.
	if r := e.req(t, "POST", "/apps/shop/env/rollback", "127.0.0.1:1", hdr, cookies, url.Values{"version": {"1"}, "csrf_token": {csrf.Value}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("rollback = %d: %s", r.StatusCode, readBody(r))
	}
	page = readBody(e.req(t, "GET", "/apps/shop/env", "127.0.0.1:1", nil, cookies, nil))
	if strings.Contains(page, `role="alert"`) || !strings.Contains(page, "A=1") || !strings.Contains(page, `action="/apps/shop/env/literal"`) || !strings.Contains(page, "<strong>v3</strong>") {
		t.Errorf("after the rollback:\n%s", page)
	}

	// A version that doesn't decrypt: a fixed sentence, never the cause, which goes to the log.
	saveEntries(t, e, "other", envstore.Entry{Key: "A", Value: secret.New("1")})
	undecryptableEnvVersion(t, e, "other")
	resp = e.req(t, "GET", "/apps/other/env", "127.0.0.1:1", nil, cookies, nil)
	page = readBody(resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ReplaceAll(page, "&#39;", "'"), storeUnreadable) ||
		strings.Contains(page, "decryption") || !strings.Contains(page, `name="version" value="1"`) {
		t.Errorf("undecryptable: %d\n%s", resp.StatusCode, page)
	}
}

// An unreadable store is an env that can't be built: composeEnv carries the refusal (envError), with neither
// the store's values nor .env's, and renderEnvFile refuses it — it never falls back to a copy of .env, which
// would start containers without the app's stored variables. Asked with an env that carries no error (built
// before the store became unreadable), renderEnvFile still refuses. The record says the app can't be started.
func TestUnreadableStoreRefusesTheEnvFile(t *testing.T) {
	for name, spoil := range map[string]func(*testing.T, *testEnv, string){"too large": tooLargeEnvVersion, "undecryptable": undecryptableEnvVersion} {
		t.Run(name, func(t *testing.T) {
			e, wd := lcEnv(t, false)
			saveEntries(t, e, "shop", envstore.Entry{Key: "K", Value: secret.New("stored")})
			spoil(t, e, "shop")
			writeFile(t, filepath.Join(wd, ".env"), "FROM_DOTENV=1\n", 0o644)
			capp, err := e.srv.composeApp("shop", nil)
			if err != nil {
				t.Fatal(err)
			}
			env := e.srv.composeEnv(capp)
			if err := envError(env); !errors.Is(err, errEnvStoreUnreadable) || errors.Is(err, errDotEnvUnsafe) {
				t.Fatalf("envError = %v, want the store refusal", err)
			}
			if _, ok := env["FROM_DOTENV"]; ok || len(env) != 1 {
				t.Errorf("the env holds values: %v", env)
			}
			for _, env := range []compose.Env{env, {}, {"FROM_DOTENV": "1"}} {
				path, cleanup, err := e.srv.renderEnvFile(capp, env)
				cleanup()
				if err == nil || !errors.Is(err, errEnvStoreUnreadable) || path != "" {
					t.Errorf("renderEnvFile(%v) = %q %v, want the store refusal", env, path, err)
				}
			}
			rec := e.srv.envRefusedRecord("shop", "git", "mooring.yaml")
			if rec == nil || !strings.HasPrefix(rec.Reason, "its stored environment can't be read: ") || !rec.EnvStoreUnreadable() || !rec.EnvRefused() || rec.DotEnvRefused() {
				t.Errorf("record %+v", rec)
			}
		})
	}
}

// Every compose call but a stop is refused with the reason, before docker runs: a lifecycle action, a
// scheduled task, a deploy. The stop still runs, by project name.
func TestComposeCallsRefuseAnUnreadableStore(t *testing.T) {
	t.Run("lifecycle", func(t *testing.T) {
		calls := rawDocker(t)
		e, wd := lcEnv(t, false)
		e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}})
		saveEntries(t, e, "shop", envstore.Entry{Key: "K", Value: secret.New("stored")})
		tooLargeEnvVersion(t, e, "shop")
		writeFile(t, filepath.Join(wd, ".env"), "FROM_DOTENV=1\n", 0o644)
		for _, action := range []string{"start", "restart", "redeploy"} {
			code, out := lcDoStatus(e, "", action)
			want := action + " blocked: could not write the env file: the app's environment takes 32.1 MiB in Mooring's store, " + tooLargeToRead
			if code != http.StatusInternalServerError || !strings.Contains(out, want) || len(calls()) != 0 {
				t.Fatalf("%s: status %d calls %q\n got %s\nwant %s", action, code, calls(), out, want)
			}
		}
		if code, out := lcDoStatus(e, "", "stop"); code != http.StatusOK || len(calls()) != 1 || calls()[0] != "compose -p shop --env-file /dev/null stop" {
			t.Fatalf("stop: %d %q\n%s", code, calls(), out)
		}
	})
	t.Run("scheduled task", func(t *testing.T) {
		calls := lcDocker(t, "")
		e := cronEnv(t)
		saveEntries(t, e, "shop", envstore.Entry{Key: "K", Value: secret.New("stored")})
		tooLargeEnvVersion(t, e, "shop")
		e.srv.runScheduledTask(context.Background(), "shop", nightly, time.Now().Unix())
		runs, err := cronRuns(e, "nightly")
		want := "service report: not run: could not write the env file: the app's environment takes 32.1 MiB in Mooring's store"
		if err != nil || len(calls()) != 0 || len(runs) != 1 || runs[0].OK || !strings.HasPrefix(runs[0].Detail, want) {
			t.Fatalf("calls %q runs %+v (%v), want one refused run starting %q", calls(), runs, err, want)
		}
	})
	t.Run("deploy", func(t *testing.T) {
		calls := rawDocker(t)
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
		sha := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir("shop"), map[string]string{"mooring.yaml": repoMooringYAML, ".env": "FROM_DOTENV=1\n"})
		cfg := configureRepo(t, e, "shop", sha)
		saveEntries(t, e, "shop", envstore.Entry{Key: "K", Value: secret.New("stored")})
		tooLargeEnvVersion(t, e, "shop")
		var out strings.Builder
		_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(l string) { out.WriteString(l + "\n") })
		if err == nil || !strings.Contains(err.Error(), tooLargeToRead) || len(calls()) != 0 {
			t.Fatalf("deploy: %v calls %q\n%s", err, calls(), out.String())
		}
		if _, err := os.Stat(filepath.Join(e.srv.appRunDir("shop"), ".env")); err == nil {
			t.Error("the deploy went on to the checkout")
		}
	})
}

// The keys that carry a refusal in an env can't be planted from a .env: a line naming one is no refusal, and
// its text never reaches a message.
func TestDotEnvCantPlantAnEnvRefusal(t *testing.T) {
	e, wd := lcEnv(t, false)
	saveEntries(t, e, "shop", envstore.Entry{Key: "K", Value: secret.New("stored")})
	writeFile(t, filepath.Join(wd, ".env"), "}env-store-error=forged store refusal\n}env-error=forged .env refusal\nA=1\n", 0o644)
	capp, err := e.srv.composeApp("shop", nil)
	if err != nil {
		t.Fatal(err)
	}
	env := e.srv.composeEnv(capp)
	if err := envError(env); err != nil {
		t.Fatalf("envError = %v", err)
	}
	if env["A"] != "1" || env["K"] != "stored" {
		t.Errorf("env = %v", env)
	}
	path, cleanup, err := e.srv.renderEnvFile(capp, env)
	defer cleanup()
	b, _ := os.ReadFile(path)
	if err != nil || strings.Contains(string(b), "forged") {
		t.Fatalf("renderEnvFile: %v\n%s", err, b)
	}
}
