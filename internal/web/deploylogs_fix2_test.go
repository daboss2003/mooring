package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/deploylog"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// saveShopSecret stores value as shop's secret key (the operator's save on the Env page).
func saveShopSecret(t *testing.T, e *testEnv, key, value string) {
	t.Helper()
	if _, err := e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: key, Value: secret.New(value), Secret: true}}, "operator"); err != nil {
		t.Error(err)
	}
}

// onEngineCall has hook see each request m's fake Docker engine gets, before the engine answers it.
func (m *mountDeploy) onEngineCall(hook func(*http.Request)) {
	inner := m.engine.srv.Config.Handler
	m.engine.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hook(r)
		inner.ServeHTTP(w, r)
	})
}

// printFileOnUp makes m's fake docker CLI print, on every `up`, "secretfile: " and the file at path.
func (m *mountDeploy) printFileOnUp(t *testing.T, path string) {
	t.Helper()
	script := filepath.Join(m.docker.dir, "docker")
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	cmd := "\tprintf 'secretfile: %s\\n' \"$(cat '" + path + "')\"\n"
	patched := strings.Replace(string(body), "*\" up \"*)\n", "*\" up \"*)\n"+cmd, 1)
	if patched == string(body) {
		t.Fatal("the fake CLI has no up case to patch")
	}
	if err := os.WriteFile(script, []byte(patched), 0o755); err != nil {
		t.Fatal(err)
	}
}

// changeMintedAtInfo has the operator change SESSION_KEY once the deploy has read its env and minted it: at the
// first /info the fake engine gets with SESSION_KEY stored (the deploy's plane check, after the read and before
// its next line). It returns the value the deploy read.
func changeMintedAtInfo(m *mountDeploy) func() string {
	var mu sync.Mutex
	var minted string
	m.onEngineCall(func(r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/info") {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if minted != "" {
			return
		}
		entries, _, err := m.e.srv.envStore.Current("shop")
		if err != nil {
			return
		}
		for _, en := range entries {
			if en.Key == "SESSION_KEY" {
				minted = en.Value.Reveal()
				if _, err := m.e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "SESSION_KEY", Value: secret.New("changed-session-key-0123"), Secret: true}}, "operator"); err != nil {
					minted = "save failed: " + err.Error()
				}
			}
		}
	})
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return minted
	}
}

// A save of SESSION_KEY between the deploy's read of its env and its next line doesn't unmask the value the
// deploy handed to docker compose: the masks hold the values the deploy read, never the store as a later line
// finds it. That value is in neither the saved log nor Mooring's log. (The new value is never read by this deploy,
// which has no secret or config file, so no line can show it: TestDeployLogMasksTheSecretFileValueTheDeployWrote
// covers a value read later.)
func TestDeployMasksTheEnvItReadWhenTheStoreChangesBeforeTheNextLine(t *testing.T) {
	t.Run("saved log", func(t *testing.T) {
		m := newMountDeploy(t)
		st := withDeployLogs(m.e)
		m.printEnvFileOnUp(t)
		minted := changeMintedAtInfo(m)
		if err := m.deploy(t, mintingYAML()); err != nil {
			t.Fatalf("deploy: %v\n%s", err, m.output())
		}
		read := minted()
		if read == "" || strings.HasPrefix(read, "save failed") || !strings.Contains(m.output(), "envfile: SESSION_KEY=") || !strings.Contains(m.output(), read) {
			t.Fatalf("the env file the up got must hold the value the deploy read (%q):\n%s", read, m.output())
		}
		_, text := savedLog(t, st, "shop")
		if strings.Contains(text, read) {
			t.Fatalf("LEAK: the saved log holds the value the deploy read:\n%s", text)
		}
		if !strings.Contains(text, "envfile: SESSION_KEY='"+deploylog.Redacted+"'") {
			t.Fatalf("the env file's line must be in the log, masked:\n%s", text)
		}
	})
	t.Run("journal", func(t *testing.T) {
		m := newMountDeploy(t)
		st := withDeployLogs(m.e)
		m.printEnvFileOnUp(t)
		minted := changeMintedAtInfo(m)
		m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), mintingYAML())
		m.cfg = configureRepo(t, m.e, "shop", m.sha)
		logs := &syncBuffer{}
		m.e.srv.log = newTextLog(logs)
		m.e.srv.autoDeploy(context.Background(), m.cfg, m.sha, "webhook")
		out := logs.String()
		read := minted()
		if read == "" || strings.HasPrefix(read, "save failed") || !strings.Contains(out, "deployed "+m.sha[:12]) {
			t.Fatalf("the auto-deploy must run and read SESSION_KEY (%q):\n%s", read, out)
		}
		if strings.Contains(out, read) {
			t.Fatalf("LEAK: Mooring's log holds the value the deploy read:\n%s", out)
		}
		if !strings.Contains(out, `line="envfile: SESSION_KEY='[redacted]'"`) {
			t.Fatalf("no masked env file line in Mooring's log:\n%s", out)
		}
		if _, text := savedLog(t, st, "shop"); strings.Contains(text, read) {
			t.Fatalf("LEAK: the auto-deploy's saved log holds the value the deploy read:\n%s", text)
		}
	})
}

// The value materializeManaged writes to a secret file is masked, though it was changed after the deploy read
// the env it hands to docker compose (so the env file has the value before): materializeManaged's own read of
// the store is handed to the masks.
func TestDeployLogMasksTheSecretFileValueTheDeployWrote(t *testing.T) {
	const (
		first  = "first-db-password-0123"
		second = "second-db-password-0123"
	)
	m := newMountDeploy(t)
	st := withDeployLogs(m.e)
	m.paced()
	saveShopSecret(t, m.e, "DB_PASSWORD", first)
	file := filepath.Join(m.rd, filepath.FromSlash(".mooring/secrets/web/DB_PASSWORD"))
	m.printFileOnUp(t, file)
	m.printEnvFileOnUp(t)
	changed := false
	m.probe = func(l string) {
		if strings.HasPrefix(l, "extracting ") && !changed {
			changed = true // after the env read, before materializeManaged
			saveShopSecret(t, m.e, "DB_PASSWORD", second)
		}
	}
	yaml := mountReleaseYAML("          - {source: data, target: /data}\n") +
		"        secret_files: [DB_PASSWORD]\n  secrets:\n    - name: DB_PASSWORD\n"
	if _, err := m.deployWith(t, yaml, false); err != nil {
		t.Fatalf("deploy: %v\n%s", err, m.output())
	}
	if !changed || !strings.Contains(m.output(), "secretfile: "+second) || !strings.Contains(m.output(), "envfile: DB_PASSWORD='"+first+"'") {
		t.Fatalf("the env file the up got must hold the value the deploy read first, the secret file the one saved before materializeManaged:\n%s", m.output())
	}
	_, text := savedLog(t, st, "shop")
	for _, v := range []string{first, second} {
		if strings.Contains(text, v) {
			t.Fatalf("LEAK: the saved log holds %q:\n%s", v, text)
		}
	}
	if !strings.Contains(text, "secretfile: "+deploylog.Redacted) {
		t.Fatalf("the secret file's line must be in the log, masked:\n%s", text)
	}
}

// A line never reads the database: with the single connection held (a transaction open), a masker takes in
// what a deploy published, a line is saved and the log is finished, promptly.
func TestDeployLineReadsNoDatabase(t *testing.T) {
	const v = "published-value-0123"
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	st := withDeployLogs(e)
	dl, tee := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, func(string) {})
	journal := e.srv.newDeployMasker("shop")
	tee("before")
	e.srv.publishDeployMasks("shop", []envstore.Entry{{Key: "A", Value: secret.New(v), Secret: true}})
	tx, err := e.srv.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() {
		got := journal.Mask("x " + v)
		tee("line " + v)
		e.srv.finishDeployLog(dl, "shop", nil, errors.New("failed near "+v))
		done <- got
	}()
	select {
	case got := <-done:
		if got != "x "+deploylog.Redacted {
			t.Errorf("journal mask = %q", got)
		}
	case <-time.After(2 * time.Second):
		_ = tx.Rollback()
		<-done
		t.Fatal("a line or the log's end waited on the database")
	}
	_ = tx.Rollback()
	meta, text := savedLog(t, st, "shop")
	if strings.Contains(text, v) || !strings.Contains(text, "\nline [redacted]\n") || meta.Error != "failed near [redacted]" {
		t.Fatalf("sidecar %+v\n%s", meta, text)
	}
}

// maskDeployText waits at most maskDeployTextWait for the env store: with the single connection held it gives
// up and returns the text Redacted whole.
func TestMaskDeployTextGivesUpOnABusyDatabase(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	saveShopSecret(t, e, "A", "stored-value-0123")
	if got := e.srv.maskDeployText("x stored-value-0123", "shop"); got != "x [redacted]" {
		t.Fatalf("maskDeployText = %q", got)
	}
	defer func(w time.Duration) { maskDeployTextWait = w }(maskDeployTextWait)
	maskDeployTextWait = 100 * time.Millisecond
	tx, err := e.srv.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	done := make(chan string, 1)
	go func() { done <- e.srv.maskDeployText("x stored-value-0123", "shop") }()
	select {
	case got := <-done:
		if got != deploylog.Redacted {
			t.Fatalf("maskDeployText with the database busy = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("maskDeployText waited on the busy database")
	}
}

// A panic in saving a deploy line — the first build of its masker, cutting the line, the log's Line — is
// logged once (without the line), the log takes no line after it, the live output gets every line, and the
// log's end is still written (its error [redacted]: the log's mask is broken).
func TestDeployLogLineStepPanics(t *testing.T) {
	const trip = "trips-a-step"
	for _, c := range []struct {
		step, where string
		kept        []string // the lines the log keeps
	}{
		{"build", "deploy line masking", nil},
		{"cut", "deploy log line", []string{"before"}},
		{"line", "deploy log line", []string{"before"}},
	} {
		t.Run(c.step, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			st := withDeployLogs(e)
			logs := &syncBuffer{}
			e.srv.log = newTextLog(logs)
			e.srv.deployLogSeam = func(step, line string) {
				if step == c.step && (step == "build" || strings.Contains(line, trip)) {
					panic("step bug " + trip)
				}
			}
			var live []string
			dl, tee := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, func(l string) { live = append(live, l) })
			if dl == nil {
				t.Fatalf("no log: %q", live)
			}
			in := []string{"before", "x " + trip + " y", "after", "multi\nline"}
			for _, l := range in {
				tee(l)
			}
			e.srv.finishDeployLog(dl, "shop", nil, errors.New("deploy failed"))
			if !slices.Equal(live, in) {
				t.Fatalf("the live output gets every line as it is: %q", live)
			}
			meta, text := savedLog(t, st, "shop")
			lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
			if len(lines) < 2 || !slices.Equal(lines[1:len(lines)-1], c.kept) || !strings.HasPrefix(lines[len(lines)-1], "result: failed: [redacted], finished ") {
				t.Fatalf("log (want %q kept):\n%s", c.kept, text)
			}
			if meta.Unfinished() || meta.Outcome != deploylog.OutcomeFailed {
				t.Fatalf("sidecar %+v", meta)
			}
			out := logs.String()
			if n := strings.Count(out, "deploy panic recovered"); n != 1 || !strings.Contains(out, `where="`+c.where+`"`) {
				t.Fatalf("want one panic record where=%q, got %d:\n%s", c.where, n, out)
			}
			if strings.Contains(out, trip) {
				t.Fatalf("Mooring's log holds the line or the panic value:\n%s", out)
			}
		})
	}
}

// An app's previous deploy's values are dropped when its next deploy begins (with deploy logs on or off),
// while a masker made before that (a journal's) keeps them and takes in what the new deploy publishes.
func TestResetDeployMasksAtTheNextDeploy(t *testing.T) {
	const (
		previous = "previous-deploy-value-0123"
		current  = "current-deploy-value-0123"
	)
	for _, logsOn := range []bool{true, false} {
		t.Run("deploy logs "+strconv.FormatBool(logsOn), func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			if logsOn {
				withDeployLogs(e)
			}
			e.srv.publishDeployMasks("shop", []envstore.Entry{{Key: "OLD", Value: secret.New(previous), Secret: true}})
			e.srv.publishDeployMasks("cart", []envstore.Entry{{Key: "OLD", Value: secret.New(previous), Secret: true}})
			journal := e.srv.newDeployMasker("shop")
			e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "webhook", Actor: "webhook"}, func(string) {})
			e.srv.deployMaskMu.Lock()
			shop, cart := slices.Clone(e.srv.deployMaskPub["shop"]), slices.Clone(e.srv.deployMaskPub["cart"])
			e.srv.deployMaskMu.Unlock()
			if len(shop) != 0 || !slices.Equal(cart, []string{previous}) {
				t.Fatalf("after the begin: shop %q (want none), cart %q (another app's stay)", shop, cart)
			}
			if got := e.srv.newDeployMasker("shop").Mask(previous); got != previous {
				t.Fatalf("a masker made after the begin still masks the previous deploy's value: %q", got)
			}
			e.srv.publishDeployMasks("shop", []envstore.Entry{{Key: "NEW", Value: secret.New(current), Secret: true}})
			if got := journal.Mask(previous + " " + current); got != "[redacted] [redacted]" {
				t.Fatalf("the journal's masker: %q", got)
			}
		})
	}
}

// storeEnvEntries is storeEnv with the entries it was rendered from: none when the store has none or can't be
// read (storeEnv's envStoreErrorKey map then).
func TestStoreEnvEntries(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	if env, entries := e.srv.storeEnvEntries("shop"); len(env) != 0 || entries != nil {
		t.Fatalf("no store rows: %v %v", env, entries)
	}
	saveEntries(t, e, "shop", envstore.Entry{Key: "A", Value: secret.New("a-value")}, envstore.Entry{Key: "B", Value: secret.New("b-secret-value"), Secret: true})
	env, entries := e.srv.storeEnvEntries("shop")
	if len(env) != 2 || env["A"] != "a-value" || env["B"] != "b-secret-value" || len(entries) != 2 || entries[1].Key != "B" || !entries[1].Secret {
		t.Fatalf("store env %v entries %+v", env, entries)
	}
	if got := e.srv.storeEnv("shop"); len(got) != 2 || got["B"] != "b-secret-value" {
		t.Fatalf("storeEnv = %v", got)
	}
	undecryptableEnvVersion(t, e, "shop")
	env, entries = e.srv.storeEnvEntries("shop")
	if _, refused := env[envStoreErrorKey]; !refused || len(env) != 1 || entries != nil {
		t.Fatalf("unreadable store: %v %+v", env, entries)
	}
}

// --- the deploy's texts that leave it ---

// problemSecret is a stored secret that is also the name of a service whose start fails: the deploy's problem
// text quotes it.
const problemSecret = "worker-example-0123456789"

// badImageYAML is a release whose image reference quotes ref: the deploy fails with an error that holds it.
func badImageYAML(ref string) string {
	return "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: \"alpine:3 " + ref + "\"\n"
}

// lastAuditDetail is the detail of the newest audit event with action.
func lastAuditDetail(t *testing.T, e *testEnv, action string) secAuditRow {
	t.Helper()
	rows := secAuditRows(t, e, action)
	if len(rows) == 0 {
		t.Fatalf("no %s audit event", action)
	}
	return rows[len(rows)-1]
}

// checkMaskedDetail fails unless the audit event's detail is the failure with the secret masked.
func checkMaskedDetail(t *testing.T, r secAuditRow, want string) {
	t.Helper()
	if r.Outcome != "error" || r.Detail != want || strings.Contains(r.Detail, journalToken) {
		t.Fatalf("audit %+v, want detail %q", r, want)
	}
}

// failingDeployEnv is the app "shop" with journalToken stored and a staged commit whose deploy fails with an
// error quoting it.
func failingDeployEnv(t *testing.T) (*testEnv, string) {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	saveShopSecret(t, e, "API_TOKEN", journalToken)
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), badImageYAML(journalToken))
	configureRepo(t, e, "shop", sha)
	return e, sha
}

const maskedImageFailure = `generate compose: service "web": image reference "alpine:3 [redacted]" is invalid`

// The audit event of a failed dashboard deploy, rollback and API deploy holds the failure masked.
func TestDeployAuditDetailIsMasked(t *testing.T) {
	post := func(t *testing.T, e *testEnv, path string) string {
		t.Helper()
		sess, csrf := e.authed(t)
		resp := e.req(t, "POST", path, "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
			[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}})
		return readBody(resp)
	}
	t.Run("dashboard deploy", func(t *testing.T) {
		e, sha := failingDeployEnv(t)
		body := post(t, e, "/apps/shop/git/deploy?sha="+sha)
		if !strings.Contains(body, "[failed: ") {
			t.Fatalf("the deploy must fail:\n%s", body)
		}
		checkMaskedDetail(t, lastAuditDetail(t, e, "git_deploy"), maskedImageFailure)
	})
	t.Run("rollback", func(t *testing.T) {
		e, sha := failingDeployEnv(t)
		e.srv.defStore = definition.NewStore(e.srv.db, make([]byte, 32))
		def := parseDef(t, mountReleaseYAML("          - {source: data, target: /data}\n"))
		def.Metadata.Slug = "shop"
		id, err := e.srv.defStore.SaveCanonical(context.Background(), def, "git deploy: "+sha[:12], sha)
		if err != nil {
			t.Fatal(err)
		}
		body := post(t, e, "/apps/shop/versions/"+strconv.FormatInt(id, 10)+"/rollback")
		if !strings.Contains(body, "[failed: ") {
			t.Fatalf("the rollback must fail:\n%s", body)
		}
		checkMaskedDetail(t, lastAuditDetail(t, e, "version_rollback"), maskedImageFailure)
	})
	t.Run("API deploy", func(t *testing.T) {
		e, sha := failingDeployEnv(t)
		cfg, _, _ := e.srv.gitStore.Get(context.Background(), "shop")
		e.srv.runAPIDeploy(context.Background(), cfg, sha, "api:tok-1", "198.51.100.7")
		checkMaskedDetail(t, lastAuditDetail(t, e, "git_deploy"), maskedImageFailure)
	})
}

// problemsDeploy is a paced mountDeploy of "shop" whose service problemSecret (also a stored secret) fails to
// start, with Mooring's log captured.
func problemsDeploy(t *testing.T) (*mountDeploy, *syncBuffer) {
	t.Helper()
	m := newMountDeploy(t)
	m.paced()
	saveShopSecret(t, m.e, "WORKER_TOKEN", problemSecret)
	m.docker.failUp(t, problemSecret)
	m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), mountReleaseYAML("          - {source: data, target: /data}\n")+
		"      "+problemSecret+":\n        image: alpine:3\n")
	m.cfg = configureRepo(t, m.e, "shop", m.sha)
	logs := &syncBuffer{}
	m.e.srv.log = newTextLog(logs)
	return m, logs
}

// checkProblemsRecord fails unless Mooring's log has msg's record with the problems masked, and no record of
// msg quotes the secret.
func checkProblemsRecord(t *testing.T, logs *syncBuffer, msg string) {
	t.Helper()
	found := false
	for _, rec := range strings.Split(logs.String(), "\n") {
		if !strings.Contains(rec, `msg="`+msg+`"`) {
			continue
		}
		if strings.Contains(rec, problemSecret) {
			t.Fatalf("LEAK: %s\n", rec)
		}
		found = found || strings.Contains(rec, `[redacted]: start failed: `)
	}
	if !found {
		t.Fatalf("no %q record with the problems masked:\n%s", msg, logs.String())
	}
}

// checkProblemsAlert fails unless the app's deploy_problems alert is firing with its summary masked.
func checkProblemsAlert(t *testing.T, e *testEnv) {
	t.Helper()
	var summary string
	if err := e.srv.db.QueryRow(`SELECT summary FROM alert_outbox WHERE kind=? AND dedupe_key='deploy:shop' AND transition='firing' ORDER BY id DESC LIMIT 1`, deployProblemsKind).Scan(&summary); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(summary, problemSecret) || !strings.HasPrefix(summary, "shop deployed with problems: ") || !strings.Contains(summary, "; [redacted]: start failed: ") {
		t.Fatalf("deploy_problems summary %q", summary)
	}
}

// The "finished with problems" warning of an auto-deploy and of an API deploy, the API deploy's audit event,
// and the deploy_problems alert hold the problems masked.
func TestDeployProblemsTextsAreMasked(t *testing.T) {
	t.Run("auto-deploy", func(t *testing.T) {
		m, logs := problemsDeploy(t)
		m.e.srv.autoDeploy(context.Background(), m.cfg, m.sha, "webhook")
		checkProblemsRecord(t, logs, "git auto-deploy finished with problems")
		checkProblemsAlert(t, m.e)
	})
	t.Run("API deploy", func(t *testing.T) {
		m, logs := problemsDeploy(t)
		m.e.srv.runAPIDeploy(context.Background(), m.cfg, m.sha, "api:tok-1", "198.51.100.7")
		checkProblemsRecord(t, logs, "git api deploy finished with problems")
		checkProblemsAlert(t, m.e)
		r := lastAuditDetail(t, m.e, "git_deploy")
		if r.Outcome != "ok" || strings.Contains(r.Detail, problemSecret) || !strings.HasPrefix(r.Detail, "deployed with problems: ") || !strings.Contains(r.Detail, "; [redacted]: start failed: ") {
			t.Fatalf("audit %+v", r)
		}
	})
}
