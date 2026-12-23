package web

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/deploylog"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// withDeployLogs gives e's server a deploy-log store at <data_dir>/deploy-logs, as serve does.
func withDeployLogs(e *testEnv) *deploylog.Store {
	st := deploylog.NewStore(filepath.Join(e.srv.cfg.DataDir, "deploy-logs"))
	e.srv.deployLogs = st
	return st
}

// savedLog is app's newest deploy log and its sidecar.
func savedLog(t *testing.T, st *deploylog.Store, app string) (deploylog.Meta, string) {
	t.Helper()
	logs, err := st.List(app)
	if err != nil || len(logs) == 0 {
		t.Fatalf("deploy logs of %s: %v %+v", app, err, logs)
	}
	m, rc, err := st.Open(app, logs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return m, string(b)
}

// echoOnUp makes m's fake docker CLI print line on every `up`, as an app's start can print anything.
func (m *mountDeploy) echoOnUp(t *testing.T, line string) {
	t.Helper()
	script := filepath.Join(m.docker.dir, "docker")
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	patched := strings.Replace(string(body), "*\" up \"*)\n", "*\" up \"*)\n\techo '"+line+"'\n", 1)
	if patched == string(body) {
		t.Fatal("the fake CLI has no up case to patch")
	}
	if err := os.WriteFile(script, []byte(patched), 0o755); err != nil {
		t.Fatal(err)
	}
}

var resultRe = regexp.MustCompile(`(?m)^result: (.*), finished \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ after \S+\n\z`)

// A deploy that fails before it records anything (no deploys row) still has a log: the header, what it said,
// and the failure.
func TestDeployLogOfAnEarlyFailure(t *testing.T) {
	t.Run("short sha", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		st := withDeployLogs(e)
		sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), repoMooringYAML)
		cfg := configureRepo(t, e, "shop", sha)
		_, err := e.srv.deployRepoApp(context.Background(), cfg, "abc123", "manual", "operator", false, false, func(string) {})
		if err == nil || err.Error() != "a full commit sha is required" {
			t.Fatalf("err = %v", err)
		}
		var rows int
		if err := e.srv.db.QueryRow(`SELECT COUNT(*) FROM deploys WHERE project='shop'`).Scan(&rows); err != nil || rows != 0 {
			t.Fatalf("deploys rows = %d (%v); the failure comes before the record", rows, err)
		}
		m, text := savedLog(t, st, "shop")
		lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		if len(lines) != 2 || !strings.HasPrefix(lines[0], "deploy shop @ abc123 (manual, by operator), started ") {
			t.Fatalf("log:\n%s", text)
		}
		if sm := resultRe.FindStringSubmatch(text); sm == nil || sm[1] != "failed: a full commit sha is required" {
			t.Fatalf("result line of:\n%s", text)
		}
		if m.Outcome != deploylog.OutcomeFailed || m.Error != "a full commit sha is required" || m.Unfinished() || m.Commit != "abc123" || m.Source != "manual" || m.Actor != "operator" {
			t.Fatalf("sidecar %+v", m)
		}
	})
	t.Run("bad definition", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		st := withDeployLogs(e)
		sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n  compose:\n    services:\n      web:\n        image: [\n")
		cfg := configureRepo(t, e, "shop", sha)
		var live []string
		_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "rollback", "operator", true, true, func(l string) { live = append(live, l) })
		if err == nil || len(live) == 0 {
			t.Fatalf("err = %v, lines %q: want a failure the deploy explains", err, live)
		}
		m, text := savedLog(t, st, "shop")
		if want := "deploy shop @ " + sha[:12] + " (rollback, by operator, all at once), started "; !strings.HasPrefix(text, want) {
			t.Fatalf("header: want %q in\n%s", want, text)
		}
		for _, l := range live {
			if !strings.Contains(text, l+"\n") {
				t.Errorf("the log lacks the deploy's line %q:\n%s", l, text)
			}
		}
		if sm := resultRe.FindStringSubmatch(text); sm == nil || sm[1] != "failed: "+strings.ReplaceAll(err.Error(), "\n", " ") {
			t.Fatalf("result line (err %q) of:\n%s", err, text)
		}
		if m.Outcome != deploylog.OutcomeFailed || !m.Rollback || !m.AtOnce || m.Commit != sha {
			t.Fatalf("sidecar %+v", m)
		}
	})
}

// A deploy that goes through has every line it wrote, then "result: deployed".
func TestDeployLogOfASuccessfulDeploy(t *testing.T) {
	m := newMountDeploy(t)
	st := withDeployLogs(m.e)
	if err := m.deploy(t, mountReleaseYAML("          - {source: data, target: /data}\n")); err != nil {
		t.Fatalf("deploy: %v\n%s", err, m.output())
	}
	meta, text := savedLog(t, st, "shop")
	if want := "deploy shop @ " + m.sha[:12] + " (manual, by operator, all at once), started "; !strings.HasPrefix(text, want) {
		t.Fatalf("header: want %q in\n%s", want, text)
	}
	if want := "\n" + m.output() + "\n"; !strings.Contains(text, want) {
		t.Fatalf("the log must hold every line of the deploy, in order:\n%s\n--- live:\n%s", text, m.output())
	}
	if !strings.Contains(text, "deployed "+m.sha[:12]+"\n") {
		t.Fatalf("log:\n%s", text)
	}
	if sm := resultRe.FindStringSubmatch(text); sm == nil || sm[1] != "deployed" {
		t.Fatalf("result line of:\n%s", text)
	}
	if meta.Outcome != deploylog.OutcomeOK || meta.Unfinished() || meta.Lines != len(m.lines) {
		t.Fatalf("sidecar %+v (deploy wrote %d lines)", meta, len(m.lines))
	}
}

// A paced deploy that goes ahead with a service that didn't start is "deployed with problems".
func TestDeployLogOfADeployWithProblems(t *testing.T) {
	m := newMountDeploy(t)
	st := withDeployLogs(m.e)
	m.paced()
	m.docker.failUp(t, "worker")
	problems, err := m.deployWith(t, mountReleaseYAML("          - {source: data, target: /data}\n")+
		"      worker:\n        image: alpine:3\n", false)
	if err != nil || len(problems) == 0 {
		t.Fatalf("want problems: %v %+v\n%s", err, problems, m.output())
	}
	meta, text := savedLog(t, st, "shop")
	if sm := resultRe.FindStringSubmatch(text); sm == nil || sm[1] != "deployed with problems" {
		t.Fatalf("result line of:\n%s", text)
	}
	if meta.Outcome != deploylog.OutcomeProblems {
		t.Fatalf("sidecar %+v", meta)
	}
}

// A stored secret the deploy's output prints is [redacted] in the saved log, and only there: the live output
// is unchanged. So are a literal that looks like a secret and the decoded form of a base64-stored secret.
func TestDeployLogMasksTheAppsSecrets(t *testing.T) {
	const (
		token  = "tok-example-0123456789"
		dbURL  = "postgres://app:notreallysecret@db.example.test/app"
		pemish = "line-one-of-a-multiline-value"
	)
	m := newMountDeploy(t)
	st := withDeployLogs(m.e)
	entries := []envstore.Entry{
		{Key: "API_TOKEN", Value: secret.New(token), Secret: true},
		{Key: "DATABASE_URL", Value: secret.New(dbURL)},
		{Key: "SIGNING_KEY", Value: secret.New(base64.StdEncoding.EncodeToString([]byte(pemish + "\nline-two-of-it"))), Secret: true, Enc: "b64"},
		{Key: "PORT", Value: secret.New("8080-plain-literal")},
	}
	if _, err := m.e.srv.envStore.Save(context.Background(), "shop", entries, "operator"); err != nil {
		t.Fatal(err)
	}
	m.echoOnUp(t, "app: token "+token+" url "+dbURL+" key "+pemish+" port 8080-plain-literal")
	if err := m.deploy(t, mountReleaseYAML("          - {source: data, target: /data}\n")); err != nil {
		t.Fatalf("deploy: %v\n%s", err, m.output())
	}
	want := "app: token " + token + " url " + dbURL + " key " + pemish + " port 8080-plain-literal"
	if !strings.Contains(m.output(), want) {
		t.Fatalf("the live output is unmasked; want %q in:\n%s", want, m.output())
	}
	_, text := savedLog(t, st, "shop")
	for _, v := range []string{token, "notreallysecret", pemish} {
		if strings.Contains(text, v) {
			t.Errorf("the saved log holds %q:\n%s", v, text)
		}
	}
	if want := "app: token [redacted] url [redacted] key [redacted] port 8080-plain-literal\n"; !strings.Contains(text, want) {
		t.Fatalf("want %q in the saved log:\n%s", want, text)
	}
}

// The credential patterns (the redactor's Text, deployLogText) apply to every line too.
func TestDeployLogAppliesTheTextMasking(t *testing.T) {
	m := newMountDeploy(t)
	st := withDeployLogs(m.e)
	m.e.srv.deployLogText = func(s string) string { return strings.ReplaceAll(s, "hunter2hunter2", "[redacted]") }
	m.echoOnUp(t, "app: password=hunter2hunter2")
	if err := m.deploy(t, mountReleaseYAML("          - {source: data, target: /data}\n")); err != nil {
		t.Fatalf("deploy: %v\n%s", err, m.output())
	}
	if _, text := savedLog(t, st, "shop"); strings.Contains(text, "hunter2hunter2") || !strings.Contains(text, "app: password=[redacted]\n") {
		t.Fatalf("saved log:\n%s", text)
	}
}

// A log that can't be started is one warning line on the deploy's output; the deploy goes on.
func TestDeployLogThatCannotStartWarns(t *testing.T) {
	m := newMountDeploy(t)
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m.e.srv.deployLogs = deploylog.NewStore(filepath.Join(file, "deploy-logs"))
	logs := &syncBuffer{}
	m.e.srv.log = newTextLog(logs)
	if err := m.deploy(t, mountReleaseYAML("          - {source: data, target: /data}\n")); err != nil {
		t.Fatalf("the deploy must go on: %v\n%s", err, m.output())
	}
	if len(m.lines) == 0 || !strings.HasPrefix(m.lines[0], "warning: this deploy's log is not saved: deploy logs: ") {
		t.Fatalf("first line: %q", m.lines)
	}
	if !strings.Contains(m.output(), "deployed "+m.sha[:12]) {
		t.Fatalf("the deploy must run:\n%s", m.output())
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "project=shop") {
		t.Fatalf("Mooring's log: %s", logs.String())
	}
}

// What the mount stop step says after the body ends (it is deferred) is in the log, before the result line.
func TestDeployLogHoldsTheLinesOfTheDeferredSteps(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	m := newMountDeploy(t, web)
	st := withDeployLogs(m.e)
	web.Mounts = []fakeMount{m.bind("data", true)}
	if err := os.Symlink("/nonexistent", filepath.Join(m.rd, "mooring.yaml")); err != nil {
		t.Fatal(err)
	}
	err := m.deploy(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n"))
	if err == nil {
		t.Fatal("the checkout must fail")
	}
	const again = "started shop-web-1 again: the deploy ended before it started the new release"
	if !strings.Contains(m.output(), again) {
		t.Fatalf("live output lacks %q:\n%s", again, m.output())
	}
	_, text := savedLog(t, st, "shop")
	at, res := strings.Index(text, again+"\n"), strings.Index(text, "\nresult: failed: ")
	if at < 0 || res < at {
		t.Fatalf("the log must hold %q before the result line:\n%s", again, text)
	}
}

// A deploy that panics is logged as failed with the panic's error (never the panic value).
func TestDeployLogOfAPanic(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	st := withDeployLogs(e)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), repoMooringYAML)
	cfg := configureRepo(t, e, "shop", sha)
	_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(l string) {
		if strings.HasPrefix(l, "$ docker compose up") {
			panic("boom-value")
		}
	})
	if !errors.Is(err, errDeployPanic) {
		t.Fatalf("err = %v", err)
	}
	meta, text := savedLog(t, st, "shop")
	if sm := resultRe.FindStringSubmatch(text); sm == nil || sm[1] != "failed: "+errDeployPanic.Error() {
		t.Fatalf("result line of:\n%s", text)
	}
	if meta.Outcome != deploylog.OutcomeFailed || strings.Contains(text, "boom-value") {
		t.Fatalf("sidecar %+v\n%s", meta, text)
	}
	if !strings.Contains(text, "$ docker compose up") {
		t.Fatalf("the line written before the panic is in the log:\n%s", text)
	}
}

// A line is cut to 64 KiB before it is masked (at the start of a character), and a short one is kept as it is.
func TestCutDeployLine(t *testing.T) {
	if got := cutDeployLine(strings.Repeat("x", 200<<10)); len(got) != maxDeployLineMask+len("…") || !strings.HasSuffix(got, "…") {
		t.Fatalf("cut to %d bytes, want %d", len(got), maxDeployLineMask+len("…"))
	}
	// "é" is two bytes: the cut moves back to the start of the one it would split.
	got := cutDeployLine(strings.Repeat("x", maxDeployLineMask-1) + "é" + "tail")
	if want := strings.Repeat("x", maxDeployLineMask-1) + "…"; got != want {
		t.Fatalf("cut in a character: %d bytes, want %d", len(got), len(want))
	}
	if got := cutDeployLine("short"); got != "short" {
		t.Fatalf("a short line is passed as it is: %q", got)
	}
}

// The tee: a long line reaches the saved log masked and cut (deploylog keeps MaxLineBytes of it), the live
// output gets the whole line unmasked.
func TestDeployLogTeeOfALongLine(t *testing.T) {
	const token = "tok-example-0123456789"
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	st := withDeployLogs(e)
	if _, err := e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "API_TOKEN", Value: secret.New(token), Secret: true}}, "operator"); err != nil {
		t.Fatal(err)
	}
	masked := 0 // the longest text the credential patterns were run on
	e.srv.deployLogText = func(s string) string { masked = max(masked, len(s)); return s }
	var live []string
	dl, tee := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "api", Actor: "api:tok", Commit: strings.Repeat("ab", 20)}, func(l string) { live = append(live, l) })
	if dl == nil {
		t.Fatalf("no log: %q", live)
	}
	long := "start " + token + " " + strings.Repeat("y", 100<<10)
	tee(long)
	e.srv.finishDeployLog(dl, "shop", nil, nil)
	if len(live) != 1 || live[0] != long {
		t.Fatalf("the live output must get the line as it is (%d lines)", len(live))
	}
	_, text := savedLog(t, st, "shop")
	lines := strings.Split(text, "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[1], "start [redacted] yyy") || len(lines[1]) > deploylog.MaxLineBytes+len("…") {
		t.Fatalf("the long line in the log: %d bytes, %.40q", len(lines[1]), lines[1])
	}
	if strings.Contains(text, token) {
		t.Fatal("the saved log holds the token")
	}
	if masked == 0 || masked > maxDeployLineMask+len("…") {
		t.Fatalf("masking ran on %d bytes, want at most %d", masked, maxDeployLineMask+len("…"))
	}
}

// A line holding line breaks is that many lines of the log, masked whole first: a pattern that spans lines (a
// PEM block) is masked with all of it in view.
func TestDeployLogTeeOfAMultiLineLine(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	st := withDeployLogs(e)
	e.srv.deployLogText = func(s string) string { return strings.ReplaceAll(s, "begin-marker\nsecret-body", "[redacted]") }
	var live []string
	dl, tee := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, func(l string) { live = append(live, l) })
	if dl == nil {
		t.Fatalf("no log: %q", live)
	}
	tee("intro begin-marker\nsecret-body\nafter")
	tee("mooring.yaml:8:16: this [ is never closed\n  8 |         image: [\n    |                ^")
	e.srv.finishDeployLog(dl, "shop", nil, errors.New("boom"))
	_, text := savedLog(t, st, "shop")
	lines := strings.Split(text, "\n")
	want := []string{"intro [redacted]", "after", "mooring.yaml:8:16: this [ is never closed", "  8 |         image: [", "    |                ^"}
	if len(lines) < len(want)+2 || strings.Join(lines[1:1+len(want)], "\n") != strings.Join(want, "\n") {
		t.Fatalf("log:\n%s", text)
	}
	if len(live) != 2 || live[0] != "intro begin-marker\nsecret-body\nafter" {
		t.Fatalf("the live output gets each line as it is: %q", live)
	}
}

// The masker's secret values: every secret entry, every literal that looks like one, and the decoded form of a
// base64-stored value; plain literals are not among them.
func TestDeploySecretValues(t *testing.T) {
	pem := "-----BEGIN " + "PRIVATE KEY-----\nnotakeynotakey\n-----END " + "PRIVATE KEY-----"
	got := deploySecretValues([]envstore.Entry{
		{Key: "A", Value: secret.New("secret-a-value"), Secret: true},
		{Key: "B", Value: secret.New("plain-b-value")},
		{Key: "C", Value: secret.New("https://u:notreallysecret@host.example.test/")},
		{Key: "D", Value: secret.New(base64.StdEncoding.EncodeToString([]byte(pem))), Enc: "b64"},
		{Key: "E", Value: secret.New(base64.StdEncoding.EncodeToString([]byte("decoded-e-value"))), Enc: "b64", Secret: true},
	})
	want := map[string]bool{
		"secret-a-value": true, "https://u:notreallysecret@host.example.test/": true,
		base64.StdEncoding.EncodeToString([]byte(pem)): true, pem: true,
		base64.StdEncoding.EncodeToString([]byte("decoded-e-value")): true, "decoded-e-value": true,
	}
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for _, v := range got {
		if !want[v] {
			t.Errorf("unexpected %q", v)
		}
	}
}
