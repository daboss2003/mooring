package web

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
)

const blogBindsMQTT = `route "mqtt.example.com" is a cert binding of app "blog" — pick a different one`

// routeBindingServer is a test server where app "blog" has a cert binding for MQTT.Example.com (any
// case: the legacy form keeps it as typed) and app "shop" one for own.example.com.
func routeBindingServer(t *testing.T) *testEnv {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	for _, b := range []struct{ project, host string }{{"blog", "MQTT.Example.com"}, {"shop", "own.example.com"}} {
		if err := e.srv.cfgStore.SaveCertBinding(ctx, b.project, cfgstore.CertBinding{BindingName: "web-cert", Hostname: b.host, SyncDirRel: "certs", Required: true}); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// A route on a hostname another app has a cert binding for is refused on every ingest path
// (applyRoutes), whatever the case; the app's stored routes stay as they were. The app's own cert
// binding doesn't stop its own route.
func TestApplyRoutesRefusesAnotherAppsCertBinding(t *testing.T) {
	ctx := context.Background()
	e := routeBindingServer(t)
	s := e.srv
	if err := s.applyRoutes(ctx, "shop", routeDef(definition.Route{Hostname: "app.example.com", Service: "web", Port: 8080})); err != nil {
		t.Fatal(err)
	}
	err := s.applyRoutes(ctx, "shop", routeDef(
		definition.Route{Hostname: "www.example.com", Service: "web", Port: 8080},
		definition.Route{Hostname: "mqtt.example.com", PathPrefix: "/ws", Service: "web", Port: 8080},
	))
	if err == nil || err.Error() != blogBindsMQTT {
		t.Fatalf("applyRoutes = %v, want %q", err, blogBindsMQTT)
	}
	if got := storedHosts(t, s); len(got) != 1 || got[0] != "shop app.example.com" {
		t.Fatalf("a refused apply must leave the stored routes unchanged, got %v", got)
	}
	if err := s.applyRoutes(ctx, "shop", routeDef(definition.Route{Hostname: "own.example.com", Service: "web", Port: 8080})); err != nil {
		t.Fatalf("the app's own cert binding: %v", err)
	}
	if err := s.applyRoutes(ctx, "blog", routeDef(definition.Route{Hostname: "mqtt.example.com", Service: "web", Port: 8080})); err != nil {
		t.Fatalf("blog routes its own cert binding's hostname: %v", err)
	}
}

// A catch-all new to the app serves every name one label below its apex, so another app's cert binding
// there refuses it (v0.38.0, owner decision: it used to be skipped). The exact-name rule still applies.
func TestRouteCertBindingCheckCatchAll(t *testing.T) {
	ctx := context.Background()
	e := routeBindingServer(t)
	if err := e.srv.cfgStore.SaveCertBinding(ctx, "blog", cfgstore.CertBinding{BindingName: "star", Hostname: "*.example.com", SyncDirRel: "star", Required: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.routeCertBindingConflict(ctx, "shop", "*.example.com"); err == nil ||
		!strings.Contains(err.Error(), `catch-all route "*.example.com" would serve `) || !strings.Contains(err.Error(), `a cert binding of app "blog"`) {
		t.Fatalf("catch-all = %v, want the refusal naming blog's cert binding", err)
	}
	if err := e.srv.routeCertBindingConflict(ctx, "shop", "mqtt.example.com"); err == nil || err.Error() != blogBindsMQTT {
		t.Fatalf("exact name = %v, want %q", err, blogBindsMQTT)
	}
}

// The git deploy refuses such a route right after the subdomains are expanded: nothing is generated,
// built or written into the app's directory, no route is stored and the state is update_blocked. A
// route on the app's own cert binding goes on.
func TestDeployRefusesRouteOnAnotherAppsCertBindingBeforeBuild(t *testing.T) {
	e := routeBindingServer(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.cfg.Edge.BaseDomain = "example.com"
	deploy := func(routeYAML string) error {
		t.Helper()
		if err := os.RemoveAll(e.srv.gitObjectDir("shop")); err != nil {
			t.Fatal(err)
		}
		sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), repoMooringYAML+"  edge:\n    routes:\n"+routeYAML)
		cfg := configureRepo(t, e, "shop", sha)
		_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {})
		return err
	}
	err := deploy("      - {hostname: www.example.com, service: web, port: 80}\n      - {subdomain: mqtt, service: web, port: 80}\n")
	if err == nil || err.Error() != blogBindsMQTT {
		t.Fatalf("deploy = %v, want %q", err, blogBindsMQTT)
	}
	if got, _, _ := e.srv.gitStore.Get(context.Background(), "shop"); got.UpdateState != "update_blocked" {
		t.Errorf("state = %q, want update_blocked", got.UpdateState)
	}
	if _, serr := os.Stat(appComposeFile(e.srv, "shop")); serr == nil {
		t.Error("the refusal must come before the compose is generated")
	}
	if _, serr := os.Stat(e.srv.appRunDir("shop")); serr == nil {
		t.Error("the refusal must come before the app's directory is written")
	}
	if got := storedHosts(t, e.srv); len(got) != 0 {
		t.Errorf("no route may be stored: %v", got)
	}

	if err := deploy("      - {hostname: own.example.com, service: web, port: 80}\n"); err == nil || strings.Contains(err.Error(), "is a cert binding of app") {
		t.Fatalf("a route on the app's own cert binding must not be refused (the disabled write plane fails later), got %v", err)
	}
}

// A cert-binding lookup that fails refuses the route (fail closed), at ingest and at deploy before
// the build.
func TestRouteCertBindingCheckFailsClosed(t *testing.T) {
	ctx := context.Background()
	e := routeBindingServer(t)
	db, err := store.Open(filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	cipher, err := secret.NewCipher(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.cfgStore = cfgstore.New(db, cipher)
	const want = `route "app.example.com": could not check the other apps' cert bindings: `
	err = e.srv.applyRoutes(ctx, "shop", routeDef(definition.Route{Hostname: "app.example.com", Service: "web", Port: 8080}))
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("applyRoutes = %v, want it to start with %q", err, want)
	}
	if got := storedHosts(t, e.srv); len(got) != 0 {
		t.Fatalf("no route may be stored: %v", got)
	}

	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), repoMooringYAML+"  edge:\n    routes:\n      - {hostname: app.example.com, service: web, port: 80}\n")
	cfg := configureRepo(t, e, "shop", sha)
	_, err = e.srv.deployRepoApp(ctx, cfg, sha, "manual", "operator", false, false, func(string) {})
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("deploy = %v, want it to start with %q", err, want)
	}
	if _, serr := os.Stat(e.srv.appRunDir("shop")); serr == nil {
		t.Error("the refusal must come before the app's directory is written")
	}
}
