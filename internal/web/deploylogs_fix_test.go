package web

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/deploylog"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// printEnvFileOnUp makes m's fake docker CLI print, on every `up`, each line of the env file it is handed, as an
// app's start can print its environment.
func (m *mountDeploy) printEnvFileOnUp(t *testing.T) {
	t.Helper()
	script := filepath.Join(m.docker.dir, "docker")
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	print := "\tp=''; for a in \"$@\"; do if [ \"$p\" = --env-file ] && [ -f \"$a\" ]; then sed 's/^/envfile: /' \"$a\"; fi; p=\"$a\"; done\n"
	patched := strings.Replace(string(body), "*\" up \"*)\n", "*\" up \"*)\n"+print, 1)
	if patched == string(body) {
		t.Fatal("the fake CLI has no up case to patch")
	}
	if err := os.WriteFile(script, []byte(patched), 0o755); err != nil {
		t.Fatal(err)
	}
}

// mintingYAML is a release whose mooring.yaml has the deploy mint SESSION_KEY.
func mintingYAML() string {
	return mountReleaseYAML("          - {source: data, target: /data}\n") +
		"  secrets:\n    - {name: SESSION_KEY, generate: \"hex:32\"}\n"
}

// envValueOf is the value app's env store holds for key.
func envValueOf(t *testing.T, e *testEnv, app, key string) string {
	t.Helper()
	entries, _, err := e.srv.envStore.Current(app)
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range entries {
		if en.Key == key {
			return en.Value.Reveal()
		}
	}
	t.Fatalf("%s has no %s: %+v", app, key, entries)
	return ""
}

// A secret the deploy mints itself (generate:, on its first deploy) is masked in that deploy's saved log,
// though the log's masker was built before the secret existed: the deploy refreshes it once it has read the
// env it hands to docker compose. The live output is unmasked, as always.
func TestDeployLogMasksASecretTheDeployMints(t *testing.T) {
	m := newMountDeploy(t)
	st := withDeployLogs(m.e)
	m.printEnvFileOnUp(t)
	if err := m.deploy(t, mintingYAML()); err != nil {
		t.Fatalf("deploy: %v\n%s", err, m.output())
	}
	minted := envValueOf(t, m.e, "shop", "SESSION_KEY")
	if !strings.Contains(m.output(), minted) {
		t.Fatalf("the fake up must print the env file, minted value included:\n%s", m.output())
	}
	_, text := savedLog(t, st, "shop")
	if strings.Contains(text, minted) {
		t.Fatalf("the saved log holds the secret the deploy minted:\n%s", text)
	}
	if !strings.Contains(text, "envfile: SESSION_KEY=") || !strings.Contains(text, deploylog.Redacted) {
		t.Fatalf("the env file's line must be in the log, masked:\n%s", text)
	}
}

// The masker takes in the env right when the deploy has read it: a value the deploy read (here one it minted)
// stays masked when it is changed in the store later in the deploy.
func TestDeployLogMasksTheValueTheDeployReadAfterAChange(t *testing.T) {
	m := newMountDeploy(t)
	st := withDeployLogs(m.e)
	m.printEnvFileOnUp(t)
	var minted string
	m.probe = func(l string) {
		if !strings.HasPrefix(l, "extracting ") || minted != "" {
			return
		}
		// The env file is written from the env the deploy read before this line; the operator changes the value.
		minted = envValueOf(t, m.e, "shop", "SESSION_KEY")
		if _, err := m.e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "SESSION_KEY", Value: secret.New("changed-session-key-0123"), Secret: true}}, "operator"); err != nil {
			t.Error(err)
		}
	}
	if err := m.deploy(t, mintingYAML()); err != nil {
		t.Fatalf("deploy: %v\n%s", err, m.output())
	}
	if minted == "" || !strings.Contains(m.output(), minted) {
		t.Fatalf("the env file the up got must hold the value the deploy read (%q):\n%s", minted, m.output())
	}
	if _, text := savedLog(t, st, "shop"); strings.Contains(text, minted) {
		t.Fatalf("the saved log holds the value the deploy read:\n%s", text)
	}
}

// So is it in the lines an auto-deploy writes to Mooring's log (its masker is built before the deploy too).
func TestDeployJournalMasksASecretTheDeployMints(t *testing.T) {
	m := newMountDeploy(t)
	m.printEnvFileOnUp(t)
	m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), mintingYAML())
	m.cfg = configureRepo(t, m.e, "shop", m.sha)
	logs := &syncBuffer{}
	m.e.srv.log = newTextLog(logs)
	m.e.srv.autoDeploy(context.Background(), m.cfg, m.sha, "webhook")
	out := logs.String()
	if !strings.Contains(out, "deployed "+m.sha[:12]) {
		t.Fatalf("the auto-deploy must run:\n%s", out)
	}
	minted := envValueOf(t, m.e, "shop", "SESSION_KEY")
	if strings.Contains(out, minted) {
		t.Fatalf("Mooring's log holds the secret the deploy minted:\n%s", out)
	}
	found := false
	for _, rec := range strings.Split(out, "\n") {
		if strings.Contains(rec, `msg="git auto-deploy"`) && strings.Contains(rec, "envfile: SESSION_KEY=") && strings.Contains(rec, deploylog.Redacted) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no masked env file line in Mooring's log:\n%s", out)
	}
}

// A deploy masker is built from the env as stored when it is made; after publishDeployMasks it takes in what was
// published on its next line, and it keeps every value it had (one changed meanwhile is masked in both forms).
// It never reads the store again: a value saved later and never published stays as it is.
func TestDeployMaskerTakesInWhatADeployPublishes(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	save := func(entries ...envstore.Entry) {
		t.Helper()
		if _, err := e.srv.envStore.Save(ctx, "shop", entries, "operator"); err != nil {
			t.Fatal(err)
		}
	}
	save(envstore.Entry{Key: "A", Value: secret.New("first-secret-value"), Secret: true})
	mask := e.srv.newDeployMasker("shop").Mask
	save(envstore.Entry{Key: "A", Value: secret.New("second-secret-value"), Secret: true},
		envstore.Entry{Key: "B", Value: secret.New("minted-secret-value"), Secret: true})
	if got := mask("first-secret-value second-secret-value"); got != "[redacted] second-secret-value" {
		t.Fatalf("before a publish the masker is as it was built: %q", got)
	}
	e.srv.publishDeployMasks("shop", []envstore.Entry{{Key: "A", Value: secret.New("second-secret-value"), Secret: true},
		{Key: "B", Value: secret.New("minted-secret-value"), Secret: true}})
	save(envstore.Entry{Key: "C", Value: secret.New("later-secret-value"), Secret: true})
	if got := mask("first-secret-value second-secret-value minted-secret-value later-secret-value"); got != "[redacted] [redacted] [redacted] later-secret-value" {
		t.Fatalf("after a publish: %q", got)
	}
}

// Lines masked while deploys publish to the maskers (run with -race).
func TestDeployMaskerConcurrentPublish(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	if _, err := e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "A", Value: secret.New("first-secret-value"), Secret: true}}, "operator"); err != nil {
		t.Fatal(err)
	}
	m := e.srv.newDeployMasker("shop")
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if got := m.Mask("x first-secret-value"); got != "x [redacted]" {
					t.Errorf("line %d: %q", i, got)
					return
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		e.srv.publishDeployMasks("shop", []envstore.Entry{{Key: "N", Value: secret.New("published-value-" + strconv.Itoa(i%5) + "-0123"), Secret: true}})
		if i%10 == 0 {
			e.srv.resetDeployMasks("shop")
		}
		time.Sleep(time.Millisecond)
	}
	wg.Wait()
}

// A panic in the masking of a line (a bug: the line is repository output) doesn't stop the deploy or its live
// output. It is logged once, without the line; that line is [redacted] in the saved log, which takes no line
// after it, and the log's end is recorded (a failure's error [redacted]).
func TestDeployLogMaskingPanic(t *testing.T) {
	const trip = "trips-the-mask"
	setup := func(t *testing.T) (*testEnv, *deploylog.Store, *syncBuffer) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		st := withDeployLogs(e)
		logs := &syncBuffer{}
		e.srv.log = newTextLog(logs)
		e.srv.deployLogText = func(s string) string {
			if strings.Contains(s, trip) {
				panic("mask bug")
			}
			return s
		}
		return e, st, logs
	}
	checkLogged := func(t *testing.T, logs *syncBuffer) {
		t.Helper()
		out := logs.String()
		if n := strings.Count(out, "level=ERROR"); n != 1 || !strings.Contains(out, "deploy line masking") {
			t.Fatalf("want one error record about the masking, got %d:\n%s", n, out)
		}
		if strings.Contains(out, trip) {
			t.Fatalf("Mooring's log holds the line:\n%s", out)
		}
	}
	t.Run("a line", func(t *testing.T) {
		e, st, logs := setup(t)
		var live []string
		dl, tee := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, func(l string) { live = append(live, l) })
		if dl == nil {
			t.Fatalf("no log: %q", live)
		}
		in := []string{"before", "x " + trip + " y", "after", "multi\n" + trip}
		for _, l := range in {
			tee(l)
		}
		e.srv.finishDeployLog(dl, "shop", nil, errors.New("deploy failed near "+trip))
		if !slices.Equal(live, in) {
			t.Fatalf("the live output gets every line as it is: %q", live)
		}
		meta, text := savedLog(t, st, "shop")
		lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		if len(lines) != 4 || lines[1] != "before" || lines[2] != deploylog.Redacted || !strings.HasPrefix(lines[3], "result: failed: [redacted], finished ") {
			t.Fatalf("log:\n%s", text)
		}
		if meta.Unfinished() || meta.Outcome != deploylog.OutcomeFailed || meta.Error != deploylog.Redacted {
			t.Fatalf("sidecar %+v", meta)
		}
		checkLogged(t, logs)
	})
	t.Run("the error", func(t *testing.T) {
		e, st, logs := setup(t)
		dl, tee := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, func(string) {})
		tee("before")
		e.srv.finishDeployLog(dl, "shop", nil, errors.New("deploy failed near "+trip))
		meta, text := savedLog(t, st, "shop")
		if meta.Unfinished() || meta.Error != deploylog.Redacted || !strings.Contains(text, "\nbefore\nresult: failed: [redacted], finished ") {
			t.Fatalf("sidecar %+v\n%s", meta, text)
		}
		checkLogged(t, logs)
	})
	t.Run("the journal", func(t *testing.T) {
		e, _, logs := setup(t)
		onLine := e.srv.deployJournal("git auto-deploy", []string{"shop"}, "project", "shop")
		onLine("x " + trip)
		onLine("after")
		out := logs.String()
		if strings.Count(out, `line=`+deploylog.Redacted) != 2 {
			t.Fatalf("each line is [redacted] once masking has failed:\n%s", out)
		}
		checkLogged(t, logs)
	})
}

// Deleting a compose project whose name isn't an app name (a discovered project) reports no deploy-log error.
func TestTeardownOfANonAppNameLeavesDeployLogsAlone(t *testing.T) {
	for _, name := range []string{"my_project", "x", "2048-game"} {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		withDeployLogs(e)
		if err, errs := e.srv.teardownApp(context.Background(), name); err != nil || len(errs) != 0 {
			t.Errorf("%s: teardown %v %v", name, err, errs)
		}
	}
}

// Values no masked line can hold are left out: one line longer than a masked line, and the decoded form of a
// base64 value that isn't text. A 4 MiB binary file stored as a secret then costs the masker nothing.
func TestDeploySecretValuesLeavesOutWhatNoLineHolds(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	bin := make([]byte, 4<<20)
	if _, err := rand.Read(bin); err != nil {
		t.Fatal(err)
	}
	bin[0] = 0xff // never UTF-8
	smallBin := []byte{0xff, 0xfe, 'n', 'o', 't', '-', 't', 'e', 'x', 't'}
	bundle := strings.Repeat("line-of-a-bundle-0123456789\n", 4000) // > 64 KiB, short lines
	atLimit := strings.Repeat("e", maxDeployLineMask)
	got := deploySecretValues([]envstore.Entry{
		{Key: "KEYSTORE", Value: secret.New(b64(bin)), Enc: "b64", Secret: true},
		{Key: "SMALL_BIN", Value: secret.New(b64(smallBin)), Enc: "b64", Secret: true},
		{Key: "LONG", Value: secret.New(strings.Repeat("k", maxDeployLineMask+1)), Secret: true},
		{Key: "BUNDLE", Value: secret.New(b64([]byte(bundle))), Enc: "b64", Secret: true},
		{Key: "AT_LIMIT", Value: secret.New(atLimit), Secret: true},
	})
	want := []string{b64(smallBin), bundle, atLimit}
	if len(got) != len(want) {
		t.Fatalf("got %d values, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("value %d: %.40q, want %.40q", i, got[i], want[i])
		}
	}

	keystore := []envstore.Entry{{Key: "KEYSTORE", Value: secret.New(b64(bin)), Enc: "b64", Secret: true}}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	mask := deploylog.NewMasker(deploySecretValues(keystore), nil)
	runtime.GC()
	runtime.ReadMemStats(&after)
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 2<<20 {
		t.Fatalf("the masker of a 4 MiB binary secret keeps %d KiB", grew>>10)
	}
	if got := mask("line"); got != "line" {
		t.Fatalf("mask = %q", got)
	}
	runtime.KeepAlive(keystore)
}

// The error of a failed preview deploy is in Mooring's log masked, as its lines are.
func TestPreviewDeployErrorIsMasked(t *testing.T) {
	lcDocker(t, "")
	e, _ := lcEnv(t, false)
	ctx := context.Background()
	if err := e.srv.gitStore.Save(ctx, gitstore.SaveInput{Project: "shop", RepoURL: "https://nonexistent.invalid/o/r.git",
		Ref: "refs/heads/main", ComposePath: "docker-compose.yml", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.gitStore.SetPreviewEnabled(ctx, "shop", true); err != nil {
		t.Fatal(err)
	}
	// The preview's slug is a provisioned app's: the preview fails, and its error names the slug.
	if err := e.srv.provStore.Save(ctx, provstore.App{Slug: "shop-pr7", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"shop-pr7","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
		t.Fatal(err)
	}
	e.srv.deployLogText = func(s string) string { return strings.ReplaceAll(s, `"shop-pr7"`, deploylog.Redacted) }
	capture := func() *syncBuffer {
		logs := &syncBuffer{}
		e.srv.log = newTextLog(logs)
		return logs
	}
	check := func(t *testing.T, logs *syncBuffer) {
		t.Helper()
		out := logs.String()
		if !strings.Contains(out, `msg="preview deploy failed" base=shop pr=7 err="preview: [redacted] is already a provisioned app`) {
			t.Fatalf("Mooring's log:\n%s", out)
		}
		if strings.Contains(out, "shop-pr7") {
			t.Fatalf("the error must be masked:\n%s", out)
		}
	}
	t.Run("webhook", func(t *testing.T) {
		logs := capture()
		e.srv.previewDeploy(ctx, "shop", 7)
		check(t, logs)
	})
	t.Run("queued", func(t *testing.T) {
		logs := capture()
		e.srv.deployQueue.add(pendingDeploy{key: prQueueKey("shop", 7), project: "shop", pr: 7, queued: time.Now()})
		if !e.srv.startPendingDeploy() {
			t.Fatal("the queued preview must start")
		}
		deadline := time.Now().Add(10 * time.Second)
		for !e.srv.gitDeploy.TryAcquire() {
			if time.Now().After(deadline) {
				t.Fatal("the queued preview never ended")
			}
			time.Sleep(10 * time.Millisecond)
		}
		e.srv.gitDeploy.Release()
		check(t, logs)
	})
}

// The Deploy logs tab and the app page's link are for the roles that may open the logs: not for a viewer.
func TestDeployLogLinksByRole(t *testing.T) {
	e, _ := deployLogsEnv(t)
	e.srv.snapFn = func() *monitor.Snapshot {
		return &monitor.Snapshot{Apps: []monitor.App{{Project: "shop", Services: []monitor.ServiceStatus{{Service: "web", Image: "nginx:1.27"}}}}}
	}
	for user, want := range map[string]bool{"operator": true, "dep": true, "vie": false} {
		sess := e.loginAs(t, user)
		for _, p := range []string{"/apps/shop/git", "/apps/shop/git/history", "/apps/shop", "/apps/shop/git/automation"} {
			resp, body := e.get(t, p, sess)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s GET %s = %d", user, p, resp.StatusCode)
			}
			if got := strings.Contains(body, `href="/apps/shop/git/deploy-logs"`); got != want {
				t.Errorf("%s GET %s: deploy logs link shown = %v, want %v", user, p, got, want)
			}
		}
	}
}
