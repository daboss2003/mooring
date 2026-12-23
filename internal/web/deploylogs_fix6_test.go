package web

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/deploylog"
)

// --- a release job's mask is built before the job runs ---

// releaseOutSecret is a stored secret the release job prints.
const releaseOutSecret = "relout-example-0123456789abcdef"

// gateRelease makes p's fake docker CLI, at the release job's run, create $d/run-started, wait (about 10 s at
// most) for $d/run-go, then print out ahead of the job's own output ("migrating").
func (p *pacedDeployEnv) gateRelease(t *testing.T, out string) {
	t.Helper()
	p.touch(t, "run-out", out)
	script := filepath.Join(p.docker.dir, "docker")
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	gate := "\t: > \"$d/run-started\"\n" +
		"\tn=0; while [ ! -f \"$d/run-go\" ] && [ $n -lt 1000 ]; do sleep 0.01; n=$((n+1)); done\n" +
		"\tcat \"$d/run-out\"\n"
	patched := strings.Replace(string(body), "*\" run --rm \"*)\n", "*\" run --rm \"*)\n"+gate, 1)
	if patched == string(body) {
		t.Fatal("the fake CLI has no release run case to patch")
	}
	if err := os.WriteFile(script, []byte(patched), 0o755); err != nil {
		t.Fatal(err)
	}
}

// waitUntil polls cond until it holds (true), done is closed or 30 s pass (false).
func waitUntil(cond func() bool, done <-chan struct{}) bool {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		select {
		case <-done:
			return cond()
		case <-time.After(5 * time.Millisecond):
		}
	}
	return false
}

// A release job's mask is built before the job runs. With the single database connection taken once the job has
// started (as a long write, or a transaction a panic left open, can take it), the job's lines are still masked with
// the app's stored values and keep the rest of their text. A mask built at the job's first line (on docker's output
// reader) would wait for the database there, give up after maskDeployTextWait and turn every line of the job into
// "release: [redacted]".
func TestDeployLogReleaseMaskIsBuiltBeforeTheJobRuns(t *testing.T) {
	defer func(w time.Duration) { maskDeployTextWait = w }(maskDeployTextWait)
	maskDeployTextWait = time.Second
	p := newReleaseEnv(t, releaseYAML, releaseInitial())
	st := withDeployLogs(p.e)
	logs := &syncBuffer{}
	p.e.srv.log = newTextLog(logs)
	saveShopSecret(t, p.e, "RELEASE_TOKEN", releaseOutSecret)
	p.gateRelease(t, "applying 3 migrations\ntoken is "+releaseOutSecret+" here\n")

	done := make(chan struct{})
	go func() {
		defer close(done)
		p.e.srv.autoDeploy(context.Background(), p.cfg, p.sha, "webhook")
	}()
	started := filepath.Join(p.docker.dir, "run-started")
	if !waitUntil(func() bool { _, err := os.Stat(started); return err == nil }, done) {
		<-done
		t.Fatalf("the release job did not run:\n%s", logs.String())
	}
	tx, err := p.e.srv.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	p.touch(t, "run-go", "")
	ended := waitUntil(func() bool { return strings.Contains(logs.String(), `line="release: done"`) }, done)
	_ = tx.Rollback()
	<-done
	if !ended {
		t.Fatalf("the release job did not end while the database was held:\n%s", logs.String())
	}

	_, text := savedLog(t, st, "shop")
	if strings.Contains(text, releaseOutSecret[:12]) {
		t.Fatalf("LEAK: the saved log holds the secret:\n%s", text)
	}
	for _, want := range []string{"release: applying 3 migrations", "release: token is " + deploylog.Redacted + " here", "release: migrating"} {
		if !strings.Contains(text, "\n"+want+"\n") {
			t.Fatalf("the saved log lacks %q (the release job's mask was not ready when its lines came):\n%s", want, text)
		}
	}
	if out := logs.String(); strings.Contains(out, "could not be read in time") {
		t.Fatalf("a deploy mask waited for the database:\n%s", out)
	}
}

// The release job's mask is built before the docker slot is taken: the slot is free whenever a deploy mask is built
// between the job's command line and its first line of output. A mask built after the slot is taken (or at the
// job's first line) would hold the slot while the env store is read.
func TestDeployLogReleaseMaskIsBuiltBeforeTheDockerSlot(t *testing.T) {
	p := newReleaseEnv(t, releaseYAML, releaseInitial())
	withDeployLogs(p.e)
	saveShopSecret(t, p.e, "RELEASE_TOKEN", releaseOutSecret)
	sem := p.e.srv.runner.Semaphore()
	var mu sync.Mutex
	window, builds, slotHeld := false, 0, 0
	p.e.srv.deployLogSeam = func(step, line string) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case step == "line" && strings.HasPrefix(line, "$ docker compose run --rm "):
			window = true
		case step == "line" && strings.HasPrefix(line, "release: "):
			window = false
		case step == "build" && window:
			builds++
			if sem.TryAcquire() {
				sem.Release()
			} else {
				slotHeld++
			}
		}
	}
	problems, err := p.deploy(false)
	if err != nil || len(problems) != 0 {
		t.Fatalf("deploy: problems=%v err=%v\n%s", problems, err, p.output())
	}
	if !strings.Contains(p.output(), "\nrelease: migrating\n") {
		t.Fatalf("the release job's output is missing:\n%s", p.output())
	}
	mu.Lock()
	defer mu.Unlock()
	if builds == 0 {
		t.Fatalf("no deploy mask was built between the release job's command line and its output:\n%s", p.output())
	}
	if slotHeld > 0 {
		t.Fatalf("%d of %d deploy mask builds there ran while the docker slot was held", slotHeld, builds)
	}
}
