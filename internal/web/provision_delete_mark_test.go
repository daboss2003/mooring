package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/session"
)

// A provisioned app's delete marks the app as an app delete does (teardownApp), from when it holds the deploy
// gate to its end: an operator's start, restart or redeploy is refused at once meanwhile, and a paced restart that
// passed runLifecycle's check before the delete began, and was waiting for the docker slot, is refused once it has
// the slot. Nothing runs `up` between the delete's `down` and the removal of its compose directory, which would
// leave containers no record tracks. The mark ends with the delete, and a delete refused for the gate sets none.
func TestProvisionDeleteRefusesLifecycleActionsUntilItEnds(t *testing.T) {
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, true)
	e.srv.snapFn = lcSlotSnapshot(calls, wd)
	if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"shop","services":[{"name":"api","image":"nginx:1.27"}]}`}); err != nil {
		t.Fatal(err)
	}
	del := func() <-chan int {
		done := make(chan int, 1)
		go func() {
			r := httptest.NewRequest(http.MethodPost, "/apps/shop/provision-delete", strings.NewReader(url.Values{"password": {testPassword}}.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.SetPathValue("project", "shop")
			r = r.WithContext(withSession(r.Context(), &session.Session{Username: "operator"}))
			w := httptest.NewRecorder()
			e.srv.handleProvisionDelete(w, r)
			done <- w.Code
		}()
		return done
	}

	// Refused for the gate: no mark.
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("gate")
	}
	select {
	case code := <-del():
		if code != http.StatusConflict {
			t.Fatalf("delete while the gate is held: %d, want 409", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the delete never answered")
	}
	e.srv.gitDeploy.Release()
	if e.srv.deleteRunning("shop") {
		t.Fatal("a delete refused for the gate left a mark")
	}

	sem := e.srv.runner.Semaphore()
	if err := sem.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	restart := lcStart(e, "", "restart", "")
	waitSlotWaiter(t, "(*rolloutRun).acquireSlot")
	deleted := del()
	waitSlotWaiter(t, "(*Server).handleProvisionDelete") // its `down`, holding the gate

	for _, c := range []struct{ service, action, query string }{
		{"", "start", ""}, {"", "restart", "now=1"}, {"", "redeploy", "now=1"},
		{"api", "start", ""}, {"api", "restart", "copy=" + lcAPI1},
	} {
		r := lcWait(t, lcStart(e, c.service, c.action, c.query), 5*time.Second, fmt.Sprintf("%+v during the delete", c))
		if want := actionBlocked(c.action, appDeletingReason) + "\n"; r.code != http.StatusConflict || r.body != want {
			t.Fatalf("%+v during the delete: %d %q, want 409 %q", c, r.code, r.body, want)
		}
	}

	sem.Release()
	r := lcWait(t, restart, 30*time.Second, "the waiting restart")
	if want := "not started: " + appDeletingReason; r.code != http.StatusOK || !strings.Contains(r.body, want) {
		t.Fatalf("the restart that waited for the slot: %d %q, want %q", r.code, r.body, want)
	}
	select {
	case code := <-deleted:
		if code != http.StatusSeeOther {
			t.Fatalf("delete: %d", code)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the delete never ended")
	}
	if got := calls(); len(got) != 1 || !strings.HasSuffix(got[0], " down --remove-orphans") {
		t.Fatalf("docker calls = %q, want only the delete's down", got)
	}
	if e.srv.lifecycleBlock("shop") != "" {
		t.Fatal("the delete's mark must end with it")
	}
}
