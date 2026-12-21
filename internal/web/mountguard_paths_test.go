package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/provstore"
)

// The legacy provisioned-app deploy gets the same stop step as a git deploy, before the compose is written.
func TestProvisionDeployStopsMountConflicts(t *testing.T) {
	calls := lcDocker(t, "")
	e, _ := lcEnv(t, false)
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
	sess, csrf := e.authed(t)
	resp := e.req(t, "POST", "/apps/shop/provision-deploy", "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
		[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}})
	body := readBody(resp)
	if !strings.Contains(body, "[done]") || !strings.Contains(body, "stopped shop-web-1 before writing the new release: it can write data, which contains data/sub") {
		t.Fatalf("provision deploy: %d\n%s", resp.StatusCode, body)
	}
	stop, up := -1, -1
	for i, c := range calls() {
		switch {
		case strings.HasPrefix(c, "stop -- "+webID) && stop < 0:
			stop = i
		case strings.Contains(c, " up -d --remove-orphans") && up < 0:
			up = i
		}
	}
	if stop < 0 || up < 0 || stop > up {
		t.Fatalf("stop %d, up %d: %q", stop, up, calls())
	}
}

// A release job's dependencies' start and the job's run come before the new release's own services start, so
// a failed release starts the stopped containers again: TestReleaseFailureStartsWhatTheMountStepStopped.

// The project label is checked on each inspect, not only on the list.
func TestGuardChecksTheLabelOnTheInspect(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running", InspectProject: "other"}
	g := newGuardEnv(t, nestedReleaseCompose, web)
	web.Mounts = []fakeMount{g.bind("data", true)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, "up", "-d"))}); err != nil {
		t.Fatalf("a container whose inspect names another app is not this app's: %v", err)
	}
	web.InspectProject = ""
	guardErr(t, g.e.srv.StartGuard(ctx, dockerexec.StartRequest{Job: ptr(g.job(t, "up", "-d"))}), "can write data")
}
