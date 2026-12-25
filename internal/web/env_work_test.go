package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/git"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// operatorWorkDotEnv is the reported .env (1 MB): each of its 4 lines makes docker compose read 47 MB again,
// 30 s of compose's CPU per call. Mooring's own reader finds nothing wrong with it.
func operatorWorkDotEnv() string {
	var b strings.Builder
	for i := 0; i < 4; i++ {
		fmt.Fprintf(&b, "A%d=%s%s\n", i, strings.Repeat("${B-}", 180), strings.Repeat("}", 260000))
	}
	return b.String()
}

// certTailDotEnv holds 1023 values compose can fill in to 4 KiB each, then a single-quoted certificate over
// several lines with a line TOPSECRETTAIL==: under 4 MiB as compose reads the file, over it read line by line,
// where that line is a KEY= line of its own.
func certTailDotEnv() string {
	var b strings.Builder
	for i := 0; i < 1023; i++ {
		fmt.Fprintf(&b, "R%04d=$X\n", i)
	}
	b.WriteString("PEM='-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldY\n", 30) + "TOPSECRETTAIL==\n-----END PRIVATE KEY-----'\n") // gitleaks:allow
	return b.String()
}

// The copy of .env is refused for the work compose would do filling it in, naming the line it passes at; a
// refusal only a reading other than compose's own finds names no key (the name it would give is a piece of a
// certificate). Neither reaches a compose call.
func TestAbuse_DotEnvCopyRefusesComposesWork(t *testing.T) {
	for name, c := range map[string]struct{ dotenv, want, never string }{
		"operator references": {operatorWorkDotEnv(), "make docker compose read more than 1 MiB of it again, or copy more than 64 MiB, as it reads the file and fills them in (the limit is passed at A0)", ""},
		"a certificate line":  {certTailDotEnv(), "the .env values can come to more than 4 MiB together once their variables are filled in, read line by line (as a parser that doesn't know quoted values reads it) or past a line docker compose refuses", "TOPSECRETTAIL"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := resolveEnv(compose.ParseEnvFile([]byte(c.dotenv)), nil); err != nil {
				t.Fatalf("the test's premise: Mooring's own reader refuses it already: %v", err)
			}
			calls := rawDocker(t)
			e, wd := lcEnv(t, false)
			e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}})
			writeFile(t, filepath.Join(wd, ".env"), c.dotenv, 0o644)
			var code int
			var out string
			within(t, func() { code, out = lcDoStatus(e, "", "restart") })
			if got := calls(); len(got) != 0 {
				t.Fatalf("a compose call ran: %q\n%s", got, out)
			}
			if code != http.StatusConflict || !strings.Contains(out, "restart blocked: ") || !strings.Contains(out, c.want) {
				t.Fatalf("status %d:\n%s\nwant %q", code, out, c.want)
			}
			if c.never != "" && strings.Contains(out, c.never) {
				t.Errorf("a piece of a value is named:\n%s", out)
			}
		})
	}
}

// The early check runs envFileContent's checks on the compose bytes it is given, not the file on disk: the
// deploy's new compose isn't written yet.
func TestEnvFileRefusalBoundsTheGivenComposeFile(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	dotenv := []byte("X: " + strings.Repeat("v", runDirReadCap-16) + "\n")
	read := func() ([]byte, error) { return dotenv, nil }
	doc := func(n int) []byte {
		var b strings.Builder
		b.WriteString("services:\n  api:\n    image: nginx:1.27\n    environment:\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "      - Y%d=${X}\n", i)
		}
		return []byte(b.String())
	}
	env := compose.Env{}
	if err := e.srv.envFileRefusal("shop", env, read, doc(12)); err != nil {
		t.Fatalf("12 references to a 1 MiB value: %v", err)
	}
	err := e.srv.envFileRefusal("shop", env, read, doc(20))
	if !errors.Is(err, errDotEnvUnsafe) || !strings.Contains(err.Error(), "the app's compose file can come to more than 16 MiB once docker compose fills in the .env values it refers to") {
		t.Fatalf("20 references: %v", err)
	}
	// With stored variables the .env isn't copied: nothing of it is checked.
	saveEntries(t, e, "shop", envstore.Entry{Key: "K", Value: secret.New("v")})
	if err := e.srv.envFileRefusal("shop", compose.Env{"K": "v"}, read, doc(20)); err != nil {
		t.Fatalf("with stored variables: %v", err)
	}
}

// A .env the copy refuses only as docker compose reads it (a colon line, the operator references) fails a git
// deploy before the stop step, the checkout and any write, as one Mooring's own reader refuses does; the commit's
// .env or, when it has none, the run dir's.
func TestDeployRefusesADotEnvComposeReadsBeforeItStopsOrWrites(t *testing.T) {
	cases := map[string]struct {
		files   map[string]string
		runDir  string
		wantErr string
	}{
		"the commit's, a colon line": {map[string]string{".env": composeDoubling("colon", 22)}, "", "can be larger than 1 MiB as docker compose reads the file"},
		"the commit's, operators":    {map[string]string{".env": operatorWorkDotEnv()}, "", "(the limit is passed at A0)"},
		"the run dir's":              {nil, operatorWorkDotEnv(), "(the limit is passed at A0)"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
			m := newMountDeploy(t, web)
			web.Mounts = []fakeMount{m.bind("data", true)} // the new release's data/sub is under it: a deploy would stop web
			files := map[string]string{"mooring.yaml": mountReleaseYAML("          - {source: data/sub, target: /sub}\n")}
			for k, v := range c.files {
				files[k] = v
			}
			if c.runDir != "" {
				writeFile(t, filepath.Join(m.rd, ".env"), c.runDir, 0o644)
			}
			m.sha = gitObjStoreFixtureFiles(t, m.e.srv.gitObjectDir("shop"), files)
			m.cfg = configureRepo(t, m.e, "shop", m.sha)
			before, _ := os.ReadFile(appComposeFile(m.e.srv, "shop"))
			_, err := m.e.srv.deployRepoApp(context.Background(), m.cfg, m.sha, "manual", "operator", false, true, m.onLine)
			if err == nil || !errors.Is(err, errDotEnvUnsafe) || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("want the deploy refused with %q, got %v\n%s", c.wantErr, err, m.output())
			}
			if got := m.docker.calls(); len(got) != 0 {
				t.Fatalf("no docker call may run (no stop, no start again): %q", got)
			}
			if strings.Contains(m.output(), "extracting ") {
				t.Fatalf("nothing may be extracted:\n%s", m.output())
			}
			if after, _ := os.ReadFile(appComposeFile(m.e.srv, "shop")); !bytes.Equal(before, after) {
				t.Fatal("the compose file was written")
			}
			if cfg, _, err := m.e.srv.gitStore.Get(context.Background(), "shop"); err != nil || cfg.UpdateState != "update_blocked" {
				t.Fatalf("state = %q %v, want update_blocked", cfg.UpdateState, err)
			}
		})
	}
}

// The early check reads the .env the deploy's copy will be made from: the commit's; with none in the commit,
// the run dir's; none when the deployed commit has one and this one doesn't (the checkout removes it then).
func TestDeployDotEnvIsTheOneTheCopyWillRead(t *testing.T) {
	ctx := context.Background()
	rd := t.TempDir()
	writeFile(t, filepath.Join(rd, ".env"), "RUNDIR=1\n", 0o644)
	read := func(f func() ([]byte, error)) string {
		if f == nil {
			return "none"
		}
		b, err := f()
		if errors.Is(err, fs.ErrNotExist) {
			return "missing"
		}
		return string(b)
	}

	store := func(files map[string]string, drop []string, add map[string]string) (*git.Repo, string, string) {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "objects.git")
		deployed, staged := twoCommitStore(t, dir, files, drop, add)
		repo, err := git.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		return repo, deployed, staged
	}
	repo, _, staged := store(map[string]string{"x": "1"}, nil, map[string]string{".env": "COMMIT=1\n"})
	if got := read(deployDotEnv(ctx, repo, staged, rd)); got != "COMMIT=1\n" {
		t.Errorf("the commit's .env: %q", got)
	}
	repo, _, staged = store(map[string]string{"x": "1"}, nil, map[string]string{"y": "1"})
	if got := read(deployDotEnv(ctx, repo, staged, rd)); got != "RUNDIR=1\n" {
		t.Errorf("no .env in either commit: %q, want the run dir's", got)
	}
	repo, _, staged = store(map[string]string{".env": "OLD=1\n"}, []string{".env"}, map[string]string{"y": "1"})
	if got := read(deployDotEnv(ctx, repo, staged, rd)); got != "none" {
		t.Errorf("the deployed commit's .env, removed by the checkout: %q, want none", got)
	}
	repo, deployed, _ := store(map[string]string{"y": "1"}, nil, map[string]string{"y": "2"})
	if got := read(deployDotEnv(ctx, repo, deployed, filepath.Join(rd, "nope"))); got != "missing" {
		t.Errorf("no .env anywhere: %q", got)
	}
}

// The legacy provisioned-app deploy refuses an env renderEnvFile would refuse before its stop step and before
// it writes the compose file.
func TestProvisionDeployRefusesTheEnvBeforeItStopsOrWrites(t *testing.T) {
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, false)
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	engine := newFakeEngine(t, web)
	engine.calls = calls
	e.srv.docker = engine.client()
	e.srv.runner.SetStartGuard(e.srv.StartGuard)
	web.Mounts = []fakeMount{{Type: "bind", Source: e.srv.appRunDir("shop") + "/data", RW: true}}
	if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27","volumes":[{"source":"data/sub","target":"/sub"}]}]}`}); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(wd, ".env"), operatorWorkDotEnv(), 0o644)
	before, _ := os.ReadFile(appComposeFile(e.srv, "shop"))
	sess, csrf := e.authed(t)
	resp := e.req(t, "POST", "/apps/shop/provision-deploy", "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
		[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}})
	body := readBody(resp)
	if !strings.Contains(body, "deploy blocked: the .env file's references with a default") || strings.Contains(body, "[done]") {
		t.Fatalf("body:\n%s", body)
	}
	for _, c := range calls() {
		if strings.HasPrefix(c, "stop ") || strings.Contains(c, " up ") {
			t.Fatalf("nothing may be stopped or brought up: %q", calls())
		}
	}
	if after, _ := os.ReadFile(appComposeFile(e.srv, "shop")); !bytes.Equal(before, after) {
		t.Fatal("the compose file was written")
	}
}

// A change on the Environment page or a rollback can change what keeps the app from starting (its .env is
// copied only while it has no stored variables): the record is recomputed after it. While the deploy gate is
// held it is left, with a log line (a deploy writes it when it ends).
func TestEnvChangeRecomputesTheAppRules(t *testing.T) {
	ctx := context.Background()
	e, logs := rulesEnv(t, repoMooringYAML)
	wd := e.srv.appRunDir("shop")
	if err := os.MkdirAll(wd, 0o700); err != nil {
		t.Fatal(err)
	}
	refusedDotEnvs["a link"].plant(t, wd)
	e.srv.MigrateComposeFiles(ctx)
	if rec := readRules(t, e); !rec.DotEnvRefused() {
		t.Fatalf("the test's premise: the record says .env is refused: %+v", rec)
	}
	sess, csrf := e.authed(t)
	cookies := []*http.Cookie{sess, csrf}
	hdr := map[string]string{"Origin": "https://example.com"}
	post := func(path string, form url.Values) {
		t.Helper()
		form.Set("csrf_token", csrf.Value)
		if r := e.req(t, "POST", path, "127.0.0.1:1", hdr, cookies, form); r.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST %s = %d: %s", path, r.StatusCode, readBody(r))
		}
	}
	post("/apps/shop/env/secret", url.Values{"key": {"K"}, "value": {"v"}}) // v1: stored variables, .env not copied
	if !rulesRecordGone(t, e) {
		t.Fatalf("after a variable was added: %+v", readRules(t, e))
	}
	// The gate held: the change is saved, the record left as it was.
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("gate busy")
	}
	post("/apps/shop/env/secret/remove", url.Values{"key": {"K"}}) // v2: none, .env copied again
	e.srv.gitDeploy.Release()
	if !rulesRecordGone(t, e) || !strings.Contains(logs.String(), "app rules: not updated after the environment change") {
		t.Fatalf("with the gate held: record gone %v\n%s", rulesRecordGone(t, e), logs)
	}
	post("/apps/shop/env/literal", url.Values{"key": {"L"}, "value": {"x"}}) // v3
	post("/apps/shop/env/rollback", url.Values{"version": {"2"}})            // v4 = v2: none
	if rec := readRules(t, e); !rec.DotEnvRefused() {
		t.Fatalf("after the rollback to a version with no variables: %+v", rec)
	}
}

// A refused rollback says why in a sentence of its own: a version that isn't kept, or one too large to read,
// in the store's words; a database, decryption or decoding error never reaches the page, only the log.
func TestEnvRollbackShowsAPlainReason(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, nil))
	saveEntries(t, e, "shop", envstore.Entry{Key: "A", Value: secret.New("1")})
	undecryptableEnvVersion(t, e, "shop") // v2
	tooLargeEnvVersion(t, e, "shop")      // v3
	sess, csrf := e.authed(t)
	cookies := []*http.Cookie{sess, csrf}
	hdr := map[string]string{"Origin": "https://example.com"}
	rollback := func(version string) (int, string) {
		r := e.req(t, "POST", "/apps/shop/env/rollback", "127.0.0.1:1", hdr, cookies, url.Values{"version": {version}, "csrf_token": {csrf.Value}})
		return r.StatusCode, strings.TrimSpace(readBody(r))
	}
	for _, c := range []struct {
		version string
		code    int
		body    string
	}{
		{"99", http.StatusBadRequest, "rollback failed: " + envRollbackNoVersion},
		{"x", http.StatusBadRequest, "rollback failed: " + envRollbackNoVersion},
		{"0", http.StatusBadRequest, "rollback failed: " + envRollbackNoVersion},
		{"2", http.StatusInternalServerError, "rollback failed: " + envRollbackFailed},
		{"3", http.StatusUnprocessableEntity, "rollback failed: version 3 of the app's environment takes"},
	} {
		code, body := rollback(c.version)
		if code != c.code || !strings.HasPrefix(body, c.body) {
			t.Errorf("rollback to %q: %d %q, want %d %q", c.version, code, body, c.code, c.body)
		}
		for _, raw := range []string{"cipher", "decrypt", "message authentication", "sql", "json"} {
			if strings.Contains(strings.ToLower(body), raw) {
				t.Errorf("rollback to %q: the page shows a raw error: %q", c.version, body)
			}
		}
	}
	if !strings.Contains(logs.String(), "env rollback failed") || !strings.Contains(logs.String(), "version=2") {
		t.Errorf("the cause isn't logged:\n%s", logs.String())
	}
	if code, _ := rollback("1"); code != http.StatusSeeOther {
		t.Errorf("rollback to v1: %d", code)
	}
}
