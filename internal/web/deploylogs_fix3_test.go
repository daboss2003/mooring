package web

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/deploylog"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// --- a deploy's texts are masked whole, then cut ---

// cutSecret is a stored secret that is also the name of a service whose start fails, so the deploy's problems
// quote it. It sorts after the cutFillers and before "web".
const cutSecret = "svc-example-0123456789abcdefgh" // 30 bytes

// startFailedReason is the reason of a start the fake docker CLI fails.
const startFailedReason = "start failed: exit status 1"

// cutFillers are the names of services whose starts fail before cutSecret's: their problems
// ("<name>: start failed: exit status 1; ", 89 bytes each) put cutSecret's at byte 979 of the problems text,
// across its 1000-byte cut.
func cutFillers() []string {
	out := make([]string, 0, 11)
	for i := 1; i <= 11; i++ {
		out = append(out, fmt.Sprintf("f%02d-", i)+strings.Repeat("x", 54))
	}
	return out
}

// checkCutStraddles fails unless cutSecret straddles the 1000-byte cut of the problems text: a text cut before it
// is masked keeps the secret's start, which masking then misses.
func checkCutStraddles(t *testing.T) {
	t.Helper()
	at := 0
	for _, f := range cutFillers() {
		at += len(f + ": " + startFailedReason + "; ")
	}
	if at >= 1000-6 || at+len(cutSecret) <= 1000 {
		t.Fatalf("cutSecret starts at byte %d: it must straddle the 1000-byte cut", at)
	}
}

// cutProblemsDeploy is a paced mountDeploy of "shop" (deploy logs on) whose services cutFillers and cutSecret
// fail to start, and "web" starts: the deploy ends deployed with problems.
func cutProblemsDeploy(t *testing.T) (*mountDeploy, *deploylog.Store) {
	t.Helper()
	m := newMountDeploy(t)
	st := withDeployLogs(m.e)
	m.paced()
	saveShopSecret(t, m.e, "WORKER_TOKEN", cutSecret)
	yaml := mountReleaseYAML("          - {source: data, target: /data}\n")
	for _, name := range append(cutFillers(), cutSecret) {
		m.docker.failUp(t, name)
		yaml += "      " + name + ":\n        image: alpine:3\n"
	}
	m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), yaml)
	m.cfg = configureRepo(t, m.e, "shop", m.sha)
	return m, st
}

// checkCutMasked fails unless text quotes the problems with cutSecret masked, and nothing of it: not even its first
// 6 bytes (what is left after a cut that comes later, such as audit.Log's).
func checkCutMasked(t *testing.T, what, text string) {
	t.Helper()
	checkCutStraddles(t)
	if strings.Contains(text, cutSecret[:6]) {
		t.Fatalf("LEAK (%s): the start of the secret survives:\n%s", what, text)
	}
	if !strings.Contains(text, "; "+deploylog.Redacted) {
		t.Fatalf("%s: no masked problem:\n%s", what, text)
	}
}

// checkCutSavedLog fails unless the deploy's saved log quotes the problems masked: one ⚠ line per filler, none
// with the secret.
func checkCutSavedLog(t *testing.T, st *deploylog.Store) {
	t.Helper()
	_, text := savedLog(t, st, "shop")
	if strings.Contains(text, cutSecret[:6]) {
		t.Fatalf("LEAK: the saved log quotes the secret:\n%s", text)
	}
	for _, f := range cutFillers() {
		if !strings.Contains(text, "\n⚠ "+f+": "+startFailedReason+"\n") {
			t.Fatalf("no ⚠ line of %s (the problems text this test cuts is not as it expects):\n%s", f, text)
		}
	}
}

// checkCutAlert fails unless the app's deploy_problems alert summary quotes the problems masked.
func checkCutAlert(t *testing.T, e *testEnv) {
	t.Helper()
	var summary string
	if err := e.srv.db.QueryRow(`SELECT summary FROM alert_outbox WHERE kind=? AND dedupe_key='deploy:shop' AND transition='firing' ORDER BY id DESC LIMIT 1`, deployProblemsKind).Scan(&summary); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(summary, "shop deployed with problems: f01-") {
		t.Fatalf("deploy_problems summary %q", summary)
	}
	checkCutMasked(t, "alert summary", summary)
}

// checkCutRecord fails unless Mooring's log has msg's record with the problems masked, and none of its records
// quotes the secret.
func checkCutRecord(t *testing.T, logs *syncBuffer, msg string) {
	t.Helper()
	found := false
	for _, rec := range strings.Split(logs.String(), "\n") {
		if strings.Contains(rec, cutSecret[:6]) {
			t.Fatalf("LEAK: %s", rec)
		}
		if strings.Contains(rec, `msg="`+msg+`"`) {
			found = true
			checkCutMasked(t, msg, rec)
		}
	}
	if !found {
		t.Fatalf("no %q record:\n%s", msg, logs.String())
	}
}

// postDeploy makes an authenticated dashboard POST to path and returns the streamed body.
func postDeploy(t *testing.T, e *testEnv, path string) string {
	t.Helper()
	sess, csrf := e.authed(t)
	resp := e.req(t, "POST", path, "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
		[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}})
	return readBody(resp)
}

// saveRollbackVersion stores a definition version of shop whose commit is sha, and returns the dashboard path that
// rolls back to it.
func saveRollbackVersion(t *testing.T, e *testEnv, sha string) string {
	t.Helper()
	e.srv.defStore = definition.NewStore(e.srv.db, make([]byte, 32))
	def := parseDef(t, mountReleaseYAML("          - {source: data, target: /data}\n"))
	def.Metadata.Slug = "shop"
	id, err := e.srv.defStore.SaveCanonical(context.Background(), def, "git deploy: "+sha[:12], sha)
	if err != nil {
		t.Fatal(err)
	}
	return "/apps/shop/versions/" + strconv.FormatInt(id, 10) + "/rollback"
}

// A problem's reason is masked before it is cut, in the deploy_problems alert's summary (cut at 1000 bytes) and in
// the "⚠ <service>: <reason>" line (cut at 500): a stored secret at the cut is masked whole, not left with its
// start.
func TestDeployProblemsAreMaskedBeforeTheyAreCut(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	st := withDeployLogs(e)
	saveShopSecret(t, e, "API_TOKEN", cutSecret)
	alertReason := strings.Repeat("x", 975) + cutSecret + " tail" // at byte 980 of "web: <reason>"
	lineReason := strings.Repeat("y", 480) + cutSecret + " tail"  // at byte 480 of the reason
	dl, tee := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, func(string) {})
	e.srv.reportDeployProblems("shop", []rolloutProblem{{Service: "web", Reason: alertReason}}, tee)
	e.srv.reportDeployProblems("shop", []rolloutProblem{{Service: "web", Reason: lineReason}}, tee)
	e.srv.finishDeployLog(dl, "shop", []rolloutProblem{{Service: "web", Reason: "x"}}, nil)

	var summary string
	if err := e.srv.db.QueryRow(`SELECT summary FROM alert_outbox WHERE kind=? AND dedupe_key='deploy:shop' ORDER BY id ASC LIMIT 1`, deployProblemsKind).Scan(&summary); err != nil {
		t.Fatal(err)
	}
	if want := "shop deployed with problems: web: " + strings.Repeat("x", 975) + "[redacted] tail"; summary != want {
		t.Errorf("alert summary %q…, want %q…", summary[len(summary)-40:], want[len(want)-40:])
	}
	_, text := savedLog(t, st, "shop")
	if strings.Contains(text, cutSecret[:6]) || !strings.Contains(text, "\n⚠ web: "+strings.Repeat("y", 480)+"[redacted] tail\n") {
		t.Errorf("LEAK or no masked ⚠ line in the saved log:\n%s", text)
	}
}

// deployProblemsText masks the problems text whole, then cuts it (nil: no masking); deployVerdict's detail of a
// deploy with problems is that text.
func TestDeployProblemsTextMasksThenCuts(t *testing.T) {
	mask := func(s string) string { return strings.ReplaceAll(s, cutSecret, deploylog.Redacted) }
	problems := []rolloutProblem{{Service: "web", Reason: strings.Repeat("x", 975) + cutSecret + " tail"}}
	masked := "web: " + strings.Repeat("x", 975) + "[redacted] tail"
	if got := deployProblemsText(problems, mask); got != masked {
		t.Fatalf("deployProblemsText = …%q", got[len(got)-40:])
	}
	if got := deployProblemsText(problems, nil); got != deployText("web: "+problems[0].Reason, 1000) {
		t.Fatalf("with no mask = …%q", got[len(got)-40:])
	}
	emit := func(string) {}
	if _, detail := deployVerdict(emit, false, problems, nil, mask); detail != "deployed with problems: "+masked {
		t.Fatalf("detail …%q", detail[len(detail)-40:])
	}
	if _, detail := deployVerdict(emit, true, problems, nil, mask); detail != "all at once; deployed with problems: "+masked {
		t.Fatalf("all at once: detail …%q", detail[len(detail)-40:])
	}
}

// Every text of a deploy with problems that leaves it — the audit detail, the "finished with problems" warnings,
// the deploy_problems alert, the saved log — quotes a secret at the problems text's cut masked whole, for each
// entry point.
func TestDeployProblemsAtTheCutAreMaskedAtEveryEntryPoint(t *testing.T) {
	t.Run("dashboard deploy", func(t *testing.T) {
		m, st := cutProblemsDeploy(t)
		body := postDeploy(t, m.e, "/apps/shop/git/deploy?sha="+m.sha)
		if !strings.Contains(body, "[done — deployed with problems]") {
			t.Fatalf("the deploy must end with problems:\n%s", body)
		}
		r := lastAuditDetail(t, m.e, "git_deploy")
		if r.Outcome != "ok" || !strings.HasPrefix(r.Detail, "deployed with problems: f01-") {
			t.Fatalf("audit %+v", r)
		}
		checkCutMasked(t, "audit detail", r.Detail)
		checkCutAlert(t, m.e)
		checkCutSavedLog(t, st)
	})
	t.Run("rollback", func(t *testing.T) {
		m, st := cutProblemsDeploy(t)
		body := postDeploy(t, m.e, saveRollbackVersion(t, m.e, m.sha))
		if !strings.Contains(body, "[done — deployed with problems]") {
			t.Fatalf("the rollback must end with problems:\n%s", body)
		}
		checkCutMasked(t, "audit detail", lastAuditDetail(t, m.e, "version_rollback").Detail)
		checkCutSavedLog(t, st)
	})
	t.Run("API deploy", func(t *testing.T) {
		m, st := cutProblemsDeploy(t)
		logs := &syncBuffer{}
		m.e.srv.log = newTextLog(logs)
		m.e.srv.runAPIDeploy(context.Background(), m.cfg, m.sha, "api:tok-1", "198.51.100.7")
		checkCutRecord(t, logs, "git api deploy finished with problems")
		checkCutMasked(t, "audit detail", lastAuditDetail(t, m.e, "git_deploy").Detail)
		checkCutAlert(t, m.e)
		checkCutSavedLog(t, st)
	})
	t.Run("auto-deploy", func(t *testing.T) {
		m, st := cutProblemsDeploy(t)
		logs := &syncBuffer{}
		m.e.srv.log = newTextLog(logs)
		m.e.srv.autoDeploy(context.Background(), m.cfg, m.sha, "webhook")
		checkCutRecord(t, logs, "git auto-deploy finished with problems")
		checkCutSavedLog(t, st)
	})
}

// The two failures of a paced deploy that quote its problems — every start failed, or the deploy stopped before
// any service started — mask them before they are cut.
func TestDeployProblemsInAFailureAreMaskedBeforeTheCut(t *testing.T) {
	t.Run("every start failed", func(t *testing.T) {
		m, _ := cutProblemsDeploy(t)
		m.docker.failUp(t, "web")
		_, err := m.e.srv.deployRepoApp(context.Background(), m.cfg, m.sha, "manual", "operator", false, false, m.onLine)
		if err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed: f01-") {
			t.Fatalf("err = %v\n%s", err, m.output())
		}
		checkCutMasked(t, "the error", err.Error())
	})
	t.Run("stopped before any service started", func(t *testing.T) {
		m, _ := cutProblemsDeploy(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		m.probe = func(l string) {
			if strings.HasPrefix(l, "  ⚠ "+cutSecret+": ") {
				cancel() // the deploy's deadline, right after the secret's start failed
			}
		}
		_, err := m.e.srv.deployRepoApp(ctx, m.cfg, m.sha, "manual", "operator", false, false, m.onLine)
		if err == nil || !strings.HasPrefix(err.Error(), "the deploy stopped before any service was started (f01-") {
			t.Fatalf("err = %v\n%s", err, m.output())
		}
		checkCutMasked(t, "the error", err.Error())
	})
}

// --- the preview failure's mask is bounded ---

// The error of a failed preview deploy is masked waiting at most maskDeployTextWait for the env store: with the
// single connection held, it is logged [redacted] and previewDeploy returns.
func TestPreviewDeployErrorMaskIsBounded(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "") // no runner: the preview fails at once
	logs := &syncBuffer{}
	e.srv.log = newTextLog(logs)
	defer func(w time.Duration) { maskDeployTextWait = w }(maskDeployTextWait)
	maskDeployTextWait = 50 * time.Millisecond
	var mu sync.Mutex
	builds := 0
	var tx *sql.Tx
	e.srv.deployLogSeam = func(step, _ string) {
		if step != "build" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if builds++; builds == 2 { // the journal's is the first; the failure's mask the second
			var err error
			if tx, err = e.srv.db.BeginTx(context.Background(), nil); err != nil {
				t.Error(err)
			}
		}
	}
	release := func() {
		mu.Lock()
		defer mu.Unlock()
		if tx != nil {
			_ = tx.Rollback()
			tx = nil
		}
	}
	defer release()
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.srv.previewDeploy(context.Background(), "shop", 7)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		release()
		<-done
		t.Fatalf("previewDeploy waited on the busy database:\n%s", logs.String())
	}
	if out := logs.String(); !strings.Contains(out, `msg="preview deploy failed" base=shop pr=7 err=[redacted]`) {
		t.Fatalf("Mooring's log:\n%s", out)
	}
}

// --- the masks take what the deploy published, in order ---

// maskDeployText masks a value the deploy read (published) that the store no longer holds, as well as the
// store's current value.
func TestMaskDeployTextTakesWhatTheDeployPublished(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	saveShopSecret(t, e, "API_TOKEN", "store-now-value-0123")
	e.srv.publishDeployMasks("shop", []envstore.Entry{{Key: "API_TOKEN", Value: secret.New("read-by-deploy-0123"), Secret: true}})
	if got := e.srv.maskDeployText("a read-by-deploy-0123 b store-now-value-0123", "shop"); got != "a [redacted] b [redacted]" {
		t.Fatalf("maskDeployText = %q", got)
	}
}

// One deployTextMasker reads the store once for all its texts. With the single connection held it gives up after
// maskDeployTextWait: every non-empty text is [redacted], with one warning, and "" stays "".
func TestDeployTextMaskerGivesUpOnABusyDatabase(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	logs := &syncBuffer{}
	e.srv.log = newTextLog(logs)
	saveShopSecret(t, e, "A", "stored-value-0123")
	var builds atomic.Int32
	e.srv.deployLogSeam = func(step, _ string) {
		if step == "build" {
			builds.Add(1)
		}
	}
	mask := e.srv.deployTextMasker("shop")
	if a, b := mask("x stored-value-0123"), mask("y stored-value-0123"); a != "x [redacted]" || b != "y [redacted]" || builds.Load() != 1 {
		t.Fatalf("masks %q %q, %d builds (want one)", a, b, builds.Load())
	}
	defer func(w time.Duration) { maskDeployTextWait = w }(maskDeployTextWait)
	maskDeployTextWait = 50 * time.Millisecond
	tx, err := e.srv.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	done := make(chan []string, 1)
	go func() {
		mask := e.srv.deployTextMasker("shop")
		done <- []string{mask("x stored-value-0123"), mask("plain"), mask("")}
	}()
	select {
	case got := <-done:
		if got[0] != deploylog.Redacted || got[1] != deploylog.Redacted || got[2] != "" {
			t.Fatalf("with the database busy: %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("deployTextMasker waited on the busy database")
	}
	if n := strings.Count(logs.String(), "level=WARN"); n != 1 {
		t.Fatalf("want one warning, got %d:\n%s", n, logs.String())
	}
}

// publishDeployMasks moves the epoch only once the values are in: a masker that masks a line in between (here
// inside the test seam's "publish" step) still has the old epoch, so its next line, after the publish, takes the
// values in. Moving the epoch first would let that line build at the new epoch without them, and every later
// line would show them.
func TestDeployMaskPublishMovesTheEpochLast(t *testing.T) {
	const v = "published-order-value-0123"
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	m := e.srv.newDeployMasker("shop")
	inSeam := ""
	e.srv.deployLogSeam = func(step, _ string) {
		if step == "publish" {
			inSeam = m.Mask("x " + v)
		}
	}
	e.srv.publishDeployMasks("shop", []envstore.Entry{{Key: "K", Value: secret.New(v), Secret: true}})
	if inSeam != "x "+v {
		t.Fatalf("in the publish step (values in, epoch not moved yet) the masker is as it was: %q", inSeam)
	}
	if got := m.Mask("x " + v); got != "x "+deploylog.Redacted {
		t.Fatalf("LEAK: after the publish returned: %q", got)
	}
}

// --- the published values are dropped when the deploy ends ---

// hasPublished reports whether deployMaskPub holds an entry for app.
func hasPublished(e *testEnv, app string) bool {
	e.srv.deployMaskMu.Lock()
	defer e.srv.deployMaskMu.Unlock()
	_, ok := e.srv.deployMaskPub[app]
	return ok
}

// watchPublished has the deploy log's seam note that app's deploy published (deployMaskPub holds an entry for
// app while a line is saved); panicOnPublish makes the "publish" step panic.
func watchPublished(e *testEnv, app string, panicOnPublish bool) func() bool {
	var saw atomic.Bool
	e.srv.deployLogSeam = func(step, _ string) {
		switch {
		case step == "publish" && panicOnPublish:
			panic("publish bug")
		case step == "line" && hasPublished(e, app):
			saw.Store(true)
		}
	}
	return saw.Load
}

// publishedDeploy is a mountDeploy of "shop" (deploy logs on) with a stored secret, its commit staged.
func publishedDeploy(t *testing.T) *mountDeploy {
	t.Helper()
	m := newMountDeploy(t)
	withDeployLogs(m.e)
	saveShopSecret(t, m.e, "API_TOKEN", "published-example-0123")
	m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), mountReleaseYAML("          - {source: data, target: /data}\n"))
	m.cfg = configureRepo(t, m.e, "shop", m.sha)
	return m
}

// Each deploy entry point drops what its deploy published once its texts that leave it are written: after a
// deploy, a rollback, an API deploy, an auto-deploy, a preview deploy, a deploy that panicked, and a panic after
// the deploy.
func TestDeployMasksAreDroppedWhenTheDeployEnds(t *testing.T) {
	check := func(t *testing.T, e *testEnv, app string, published func() bool) {
		t.Helper()
		if published != nil && !published() {
			t.Fatal("the deploy published nothing (the test's premise)")
		}
		if hasPublished(e, app) {
			t.Fatalf("RETAINED: deployMaskPub still holds %s's values after its deploy", app)
		}
	}
	t.Run("dashboard deploy", func(t *testing.T) {
		m := publishedDeploy(t)
		published := watchPublished(m.e, "shop", false)
		if body := postDeploy(t, m.e, "/apps/shop/git/deploy?sha="+m.sha); !strings.Contains(body, "\n[done]") {
			t.Fatalf("deploy:\n%s", body)
		}
		check(t, m.e, "shop", published)
	})
	t.Run("rollback", func(t *testing.T) {
		m := publishedDeploy(t)
		published := watchPublished(m.e, "shop", false)
		if body := postDeploy(t, m.e, saveRollbackVersion(t, m.e, m.sha)); !strings.Contains(body, "\n[done]") {
			t.Fatalf("rollback:\n%s", body)
		}
		check(t, m.e, "shop", published)
	})
	t.Run("API deploy", func(t *testing.T) {
		m := publishedDeploy(t)
		published := watchPublished(m.e, "shop", false)
		m.e.srv.runAPIDeploy(context.Background(), m.cfg, m.sha, "api:tok-1", "198.51.100.7")
		if r := lastAuditDetail(t, m.e, "git_deploy"); r.Outcome != "ok" {
			t.Fatalf("audit %+v", r)
		}
		check(t, m.e, "shop", published)
	})
	t.Run("auto-deploy", func(t *testing.T) {
		m := publishedDeploy(t)
		published := watchPublished(m.e, "shop", false)
		m.e.srv.autoDeploy(context.Background(), m.cfg, m.sha, "webhook")
		check(t, m.e, "shop", published)
	})
	t.Run("preview deploy", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "") // no runner: the preview fails at once
		// What the preview's deploy published, and another app's values, which stay.
		e.srv.publishDeployMasks("shop-pr7", []envstore.Entry{{Key: "A", Value: secret.New("preview-example-0123"), Secret: true}})
		e.srv.publishDeployMasks("cart", []envstore.Entry{{Key: "A", Value: secret.New("cart-example-0123"), Secret: true}})
		e.srv.previewDeploy(context.Background(), "shop", 7)
		check(t, e, "shop-pr7", nil)
		if !hasPublished(e, "cart") {
			t.Fatal("another app's values were dropped")
		}
	})
	t.Run("deploy panic", func(t *testing.T) {
		m := publishedDeploy(t)
		watchPublished(m.e, "shop", true) // the panic comes right after the values are in
		postDeploy(t, m.e, "/apps/shop/git/deploy?sha="+m.sha)
		if hasPublished(m.e, "shop") {
			t.Fatal("RETAINED: deployMaskPub still holds shop's values after its deploy panicked")
		}
		if r := lastAuditDetail(t, m.e, "git_deploy"); r.Detail != errDeployPanic.Error() {
			t.Fatalf("the deploy must have panicked: audit %+v", r)
		}
	})
	t.Run("panic after the deploy", func(t *testing.T) {
		m := publishedDeploy(t)
		published := watchPublished(m.e, "shop", false)
		sess, csrf := m.e.authed(t)
		m.e.srv.audit.SetSink(func(_ time.Time, ev audit.Event) {
			if ev.Action == "git_deploy" {
				panic("audit sink bug")
			}
		})
		resp := m.e.req(t, "POST", "/apps/shop/git/deploy?sha="+m.sha, "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
			[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}})
		if body := readBody(resp); !strings.Contains(body, "deploy failed: internal error") {
			t.Fatalf("the panic must end the stream:\n%s", body)
		}
		check(t, m.e, "shop", published)
	})
}

// --- the audit entry after a deploy is bounded ---

// holdDBOnceTheDeployEnded has the first deploy masker built after app's newest deploy log is finished (the deploy
// has returned; its entry point masks its texts) take the single database connection, as a transaction a deploy
// panic left open does. The returned func gives it back.
func holdDBOnceTheDeployEnded(t *testing.T, e *testEnv, st *deploylog.Store, app string) func() {
	t.Helper()
	var mu sync.Mutex
	var tx *sql.Tx
	taken := false
	e.srv.deployLogSeam = func(step, _ string) {
		if step != "build" {
			return
		}
		if logs, err := st.List(app); err != nil || len(logs) == 0 || logs[0].Unfinished() {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if taken {
			return
		}
		taken = true
		var err error
		if tx, err = e.srv.db.BeginTx(context.Background(), nil); err != nil {
			t.Error(err)
		}
	}
	release := func() {
		mu.Lock()
		defer mu.Unlock()
		if tx != nil {
			_ = tx.Rollback()
			tx = nil
		}
	}
	t.Cleanup(release)
	return release
}

// The audit entry an entry point writes after its deploy waits at most deployAuditWait for the database: with the
// single connection held it gives up, audit.Log says so in Mooring's log, the entry point returns and the deploy
// gate is free.
func TestDeployAuditWriteIsBounded(t *testing.T) {
	defer func(m, a time.Duration) { maskDeployTextWait, deployAuditWait = m, a }(maskDeployTextWait, deployAuditWait)
	maskDeployTextWait, deployAuditWait = 50*time.Millisecond, 300*time.Millisecond
	setup := func(t *testing.T) (*testEnv, string, *syncBuffer, func()) {
		e, sha := failingDeployEnv(t)
		st := withDeployLogs(e)
		alogs := &syncBuffer{}
		e.srv.audit = audit.New(e.srv.db, newTextLog(alogs))
		return e, sha, alogs, holdDBOnceTheDeployEnded(t, e, st, "shop")
	}
	run := func(t *testing.T, release func(), alogs *syncBuffer, action string, entry func()) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			entry()
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			release()
			<-done
			t.Fatal("the entry point waited on the busy database to write its audit entry")
		}
		if out := alogs.String(); !strings.Contains(out, `msg="audit write failed" action=`+action) {
			t.Fatalf("no record of the failed audit write:\n%s", out)
		}
	}
	t.Run("dashboard deploy", func(t *testing.T) {
		e, sha, alogs, release := setup(t)
		sess, csrf := e.authed(t)
		run(t, release, alogs, "git_deploy", func() {
			resp := e.req(t, "POST", "/apps/shop/git/deploy?sha="+sha, "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
				[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}})
			readBody(resp)
		})
		gateFree(t, e)
	})
	t.Run("rollback", func(t *testing.T) {
		e, sha, alogs, release := setup(t)
		path := saveRollbackVersion(t, e, sha)
		sess, csrf := e.authed(t)
		run(t, release, alogs, "version_rollback", func() {
			resp := e.req(t, "POST", path, "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
				[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}})
			readBody(resp)
		})
		gateFree(t, e)
	})
	t.Run("API deploy", func(t *testing.T) {
		e, sha, alogs, release := setup(t)
		cfg, _, _ := e.srv.gitStore.Get(context.Background(), "shop")
		run(t, release, alogs, "git_deploy", func() {
			e.srv.runAPIDeploy(context.Background(), cfg, sha, "api:tok-1", "198.51.100.7")
		})
	})
}
