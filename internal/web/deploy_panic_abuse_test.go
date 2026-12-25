package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/gitstore"
)

// gateFree waits for the deploy gate to be released and leaves it free.
func gateFree(t *testing.T, e *testEnv) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !e.srv.gitDeploy.TryAcquire() {
		if time.Now().After(deadline) {
			t.Fatal("the deploy gate was not released")
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.srv.gitDeploy.Release()
}

// A panic in the work of a manual deploy or rollback stream (it runs on repository content) is a
// failed deploy: one plain line on the stream, the gate released, the process still running. The
// panic value is not written to the stream.
func TestAbuse_StreamDeployPanicIsRecovered(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("could not take the git gate")
	}
	rec := httptest.NewRecorder()
	e.srv.streamDeploy(rec, "shop", "$ deploy shop", func(_ context.Context, emit func(string)) {
		emit("before")
		panic("value-from-the-env-store")
	})
	body := rec.Body.String()
	if !strings.Contains(body, "before\n") || !strings.Contains(body, "deploy failed: internal error") {
		t.Errorf("want the failure on the stream, got:\n%s", body)
	}
	if strings.Contains(body, "value-from-the-env-store") {
		t.Errorf("the panic value reached the stream:\n%s", body)
	}
	gateFree(t, e)
}

// A panic inside deployRepoApp itself ends the way an error return does: an error to the caller,
// the app blocked (not left "deploying"), the deploy record closed, the foreground count restored.
func TestAbuse_DeployPanicIsAFailedDeploy(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	slug := "shop"
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir(slug), repoMooringYAML)
	cfg := configureRepo(t, e, slug, sha)

	// The output callback is the seam: it panics on the `up` line, which is written after the
	// deploy record is opened and the app is marked "deploying".
	var lines []string
	_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(l string) {
		lines = append(lines, l)
		if strings.HasPrefix(l, "$ docker compose up") {
			panic("boom: " + l)
		}
	})
	if !errors.Is(err, errDeployPanic) {
		t.Fatalf("err = %v (lines %q), want errDeployPanic", err, lines)
	}
	if strings.Contains(err.Error(), "boom") {
		t.Errorf("the panic value is in the error: %v", err)
	}
	if c, _, _ := e.srv.gitStore.Get(context.Background(), slug); c.UpdateState != "update_blocked" {
		t.Errorf("update state = %q, want update_blocked", c.UpdateState)
	}
	if n := e.srv.foreground.Load(); n != 0 {
		t.Errorf("foreground count = %d, want 0", n)
	}
	var rows, closed int
	if err := e.srv.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(finished_at != 0 AND outcome = 'error'), 0) FROM deploys WHERE project=?`, slug).Scan(&rows, &closed); err != nil || rows != 1 || closed != 1 {
		t.Errorf("deploy records = %d, closed as an error = %d (%v); want 1 and 1", rows, closed, err)
	}
}

// panicOnHandler is a log handler that panics on one message: the seam for a panic inside the
// webhook's deploy goroutine, at the point the real code logs a failed fetch.
type panicOnHandler struct {
	slog.Handler
	msg string
	hit chan struct{}
}

func (h panicOnHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.msg {
		close(h.hit)
		panic("injected at: " + r.Message)
	}
	return h.Handler.Handle(ctx, r)
}

// The push webhook's own deploy goroutine: a panic in it must not end the process, and the gate
// is released. The fetch of an unreachable repository fails and the line that logs it panics.
func TestAbuse_WebhookDeployPanicIsRecovered(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	slug := "shop"
	if err := e.srv.gitStore.Save(ctx, gitstore.SaveInput{
		Project: slug, RepoURL: "https://nonexistent.invalid/o/r.git", Ref: "refs/heads/main",
		ComposePath: "docker-compose.yml", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	// A plain file where the object store belongs: the fetch fails at once, without the network.
	if err := os.MkdirAll(filepath.Dir(e.srv.gitObjectDir(slug)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.srv.gitObjectDir(slug), []byte("not a repository"), 0o600); err != nil {
		t.Fatal(err)
	}
	token, _, err := e.srv.gitStore.RotateWebhook(ctx, slug)
	if err != nil {
		t.Fatal(err)
	}
	_, secret, ok := e.srv.gitStore.WebhookLookup(token)
	if !ok {
		t.Fatal("webhook lookup failed")
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts + ".n-1"))
	hdr := map[string]string{"X-Mooring-Timestamp": ts, "X-Mooring-Nonce": "n-1", "X-Mooring-Signature": hex.EncodeToString(mac.Sum(nil))}

	fetchPanics := make(chan struct{})
	e.srv.log = slog.New(panicOnHandler{Handler: slog.NewTextHandler(io.Discard, nil), msg: "git fetch failed", hit: fetchPanics})
	if resp := e.req(t, "POST", "/webhook/"+token, "8.8.8.8:5000", hdr, nil, nil); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("valid webhook: status %d, want 202", resp.StatusCode)
	}
	select {
	case <-fetchPanics:
	case <-time.After(60 * time.Second):
		t.Fatal("the webhook goroutine never ran")
	}
	gateFree(t, e)
}
