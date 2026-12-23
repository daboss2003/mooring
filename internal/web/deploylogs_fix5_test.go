package web

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/deploylog"
)

// --- a release command's lines are masked whole, then cut ---

// releaseCutSecret is a stored secret a release command prints across the releaseLineMax cut of its line.
const releaseCutSecret = "cutrel-example-0123456789abcdef" // 31 bytes

// releaseCutAt is where releaseCutSecret starts in that line: a line cut before it is masked keeps the secret's
// first 16 bytes.
const releaseCutAt = releaseLineMax - 16

// releaseFillers is how many lines the release command prints between its two secret lines: the second one is
// past releaseLogHead, so it reaches the log by the tail (flush), after a "lines omitted" line.
const releaseFillers = releaseLogHead + releaseLogTail + 100

// printOnRelease makes p's fake docker CLI print out ahead of the release job's own output ("migrating").
func (p *pacedDeployEnv) printOnRelease(t *testing.T, out string) {
	t.Helper()
	p.touch(t, "run-out", out)
	script := filepath.Join(p.docker.dir, "docker")
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	patched := strings.Replace(string(body), "*\" run --rm \"*)\n", "*\" run --rm \"*)\n\tcat \"$d/run-out\"\n", 1)
	if patched == string(body) {
		t.Fatal("the fake CLI has no release run case to patch")
	}
	if err := os.WriteFile(script, []byte(patched), 0o755); err != nil {
		t.Fatal(err)
	}
}

// A release command's output line that holds a stored secret across the releaseLineMax cut is masked whole before
// it is cut, as a line of the head and as one of the tail: neither the saved deploy log nor Mooring's log keeps the
// secret's start.
func TestDeployLogReleaseLineIsMaskedBeforeTheCut(t *testing.T) {
	if releaseCutAt > releaseLineMax-6 || releaseCutAt+len(releaseCutSecret) <= releaseLineMax {
		t.Fatal("releaseCutSecret must straddle the releaseLineMax cut with at least 6 bytes before it")
	}
	p := newReleaseEnv(t, releaseYAML, releaseInitial())
	st := withDeployLogs(p.e)
	logs := &syncBuffer{}
	p.e.srv.log = newTextLog(logs)
	saveShopSecret(t, p.e, "RELEASE_TOKEN", releaseCutSecret)
	line := strings.Repeat("x", releaseCutAt) + releaseCutSecret + " tail"
	var out strings.Builder
	out.WriteString(line + "\n")
	for i := 1; i <= releaseFillers; i++ {
		fmt.Fprintf(&out, "filler %d\n", i)
	}
	out.WriteString(line + "\n")
	p.printOnRelease(t, out.String())

	p.e.srv.autoDeploy(context.Background(), p.cfg, p.sha, "webhook")

	masked := "release: " + strings.Repeat("x", releaseCutAt) + deploylog.Redacted + " tail"
	omitted := fmt.Sprintf("release: … %d lines omitted", releaseFillers+3-releaseLogHead-releaseLogTail)
	_, text := savedLog(t, st, "shop")
	if strings.Contains(text, releaseCutSecret[:6]) {
		t.Fatalf("LEAK: the saved log keeps the secret's start:\n%s", lastBytes(text, 600))
	}
	if n := strings.Count(text, "\n"+masked+"\n"); n != 2 || !strings.Contains(text, "\n"+omitted+"\n") || !strings.Contains(text, "\nrelease: done\n") {
		t.Fatalf("want the masked line twice (head and tail, %d found) and %q:\n%s", n, omitted, lastBytes(text, 600))
	}
	journal := logs.String()
	if strings.Contains(journal, releaseCutSecret[:6]) {
		t.Fatalf("LEAK: Mooring's log keeps the secret's start:\n%s", lastBytes(journal, 600))
	}
	if n := strings.Count(journal, ` line="`+masked+`"`); n != 2 {
		t.Fatalf("want the masked line twice in Mooring's log, %d found:\n%s", n, lastBytes(journal, 600))
	}
}

// lastBytes is the last n bytes of s.
func lastBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}

// --- a recovered panic's value is not logged ---

// deployPanicMarker is the value the panics below carry: text from repository content, which Mooring's log must
// not get.
const deployPanicMarker = "repo-content-marker-7f3a"

// panicOnLog is a log handler that panics with deployPanicMarker on the record named msg; every other record goes
// to Handler.
type panicOnLog struct {
	slog.Handler
	msg string
}

func (h panicOnLog) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.msg {
		panic(deployPanicMarker + " at " + r.Message)
	}
	return h.Handler.Handle(ctx, r)
}

// panicLogs gives e's server a log that panics on the record named msg (none when msg is ""), and returns what the
// log gets.
func panicLogs(e *testEnv, msg string) *syncBuffer {
	logs := &syncBuffer{}
	e.srv.log = slog.New(panicOnLog{Handler: slog.NewTextHandler(logs, nil), msg: msg})
	return logs
}

// checkDeployPanicLogged fails unless Mooring's log holds the recovered panic where, project, then exactly the
// fields attrs (text as the log writes them: " via=api:<id>", " pr=7", or "" for none), its type and a stack, and
// nothing holds the panic's value.
func checkDeployPanicLogged(t *testing.T, logs *syncBuffer, where, project, attrs string) {
	t.Helper()
	out := logs.String()
	if strings.Contains(out, deployPanicMarker) {
		t.Fatalf("LEAK: Mooring's log holds the panic value:\n%s", out)
	}
	for _, rec := range strings.Split(out, "\n") {
		if strings.Contains(rec, `msg="deploy panic recovered"`) && strings.Contains(rec, ` where="`+where+`" `) &&
			strings.Contains(rec, " project="+project+attrs+` panic=string stack="goroutine `) {
			return
		}
	}
	t.Fatalf("no deploy panic record where=%q project=%s%s with its type and stack:\n%s", where, project, attrs, out)
}

// A panic in the goroutine of an API deploy, of a queued deploy and of a preview webhook is logged as the deploy's
// panics are (logDeployPanic: its type and the stack, not its value), with the fields the record had before (the
// API deploy's token, a pull request's number), and the deploy gate is released.
func TestDeployLogPanicValueIsNotLogged(t *testing.T) {
	t.Run("api deploy", func(t *testing.T) {
		a := newAPIDeployEnv(t)
		// A definition the deploy refuses: it fails, and the failure's log record panics.
		sha := gitObjStoreFixture(t, a.e.srv.gitObjectDir("shop"), "apiVersion: mooring/v1\nkind: NotAnApp\n")
		configureRepo(t, a.e, "shop", sha)
		tok, id := a.mint(t, "deploy:write:shop")
		logs := panicLogs(a.e, "git api deploy failed")
		if resp, body := a.post(t, tok, "shop"); resp.StatusCode != http.StatusAccepted || body["status"] != "accepted" {
			t.Fatalf("deploy = %d %v, want 202 accepted", resp.StatusCode, body)
		}
		waitGateFree(t, a.e.srv)
		checkDeployPanicLogged(t, logs, "api deploy", "shop", " via=api:"+id)
	})
	for _, c := range []struct {
		name, key string
		pr        int
		attrs     string // no pr field for an app's queued deploy
	}{{"queued deploy", appQueueKey("shop"), 0, ""}, {"queued preview deploy", prQueueKey("shop", 7), 7, " pr=7"}} {
		t.Run(c.name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			logs := panicLogs(e, "")
			e.srv.queuedRun = func(context.Context, pendingDeploy) { panic(deployPanicMarker) }
			e.srv.deployQueue.add(pendingDeploy{key: c.key, project: "shop", pr: c.pr, queued: time.Now()})
			if !e.srv.startPendingDeploy() {
				t.Fatal("the queued deploy did not start")
			}
			gateFree(t, e)
			checkDeployPanicLogged(t, logs, "queued deploy", "shop", c.attrs)
		})
	}
	t.Run("preview webhook", func(t *testing.T) {
		pe := newPlaneEnv(t) // no runner: the preview deploy fails at once, and the failure's log record panics
		if err := pe.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
			t.Fatal(err)
		}
		logs := panicLogs(pe.testEnv, "preview deploy failed")
		if resp := pe.sendPR(freshPR(7).String()); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("pull request opened: status %d, want 202", resp.StatusCode)
		}
		gateFree(t, pe.testEnv)
		checkDeployPanicLogged(t, logs, "preview webhook", "shop", " pr=7")
	})
}
