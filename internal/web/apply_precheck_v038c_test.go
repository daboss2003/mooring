package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/ops"
	"github.com/daboss2003/mooring/internal/scale"
	"github.com/daboss2003/mooring/internal/secret"
)

// withRoute is def with one more edge route (what a definition stored before the duplicate check, or one
// whose subdomains expanded onto a literal hostname, can hold; Parse refuses it as new input).
func withRoute(def *definition.Definition, r definition.Route) *definition.Definition {
	def.Spec.Edge.Routes = append(def.Spec.Edge.Routes, r)
	return def
}

// A definition with one route twice is refused before anything is stored: no new version (it would be the
// current one, and a rollback target), and the stored routes stay as they were.
func TestApplyDefinitionDuplicateRouteStoresNothing(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	if err := e.srv.applyDefinition(ctx, "shop", parseDef(t, shopRoutesYAML), "git deploy: old", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	before := definitionVersions(t, e, "shop")
	routesBefore := storedHosts(t, e.srv)

	dup := withRoute(parseDef(t, shopRoutesYAML), definition.Route{Hostname: "mqtt.example.com", Service: "web", Port: 8080})
	const want = `edge route "mqtt.example.com" is declared twice — keep one`
	if err := e.srv.applyDefinition(ctx, "shop", dup, "git deploy: dup", testDeploySHA); err == nil || err.Error() != want {
		t.Fatalf("applyDefinition = %v, want %q", err, want)
	}
	if after := definitionVersions(t, e, "shop"); after != before {
		t.Fatalf("a refused definition was stored: versions %d -> %d", before, after)
	}
	if got := storedHosts(t, e.srv); !reflect.DeepEqual(got, routesBefore) {
		t.Fatalf("stored routes changed: %v -> %v", routesBefore, got)
	}
	// Every ingest path: applyRoutes refuses it the same way.
	if err := e.srv.applyRoutes(ctx, "shop", dup); err == nil || err.Error() != want {
		t.Fatalf("applyRoutes = %v, want %q", err, want)
	}

	// One stored before this release still reads; its next edit is refused the same way.
	if _, err := e.srv.defStore.SaveCanonical(ctx, dup, "git deploy: before the check", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	cur, err := e.srv.defStore.Current("shop")
	if err != nil || cur == nil || len(cur.Spec.Edge.Routes) != 2 {
		t.Fatalf("a stored definition with the route twice must stay readable: %v %+v", err, cur)
	}
	if err := e.srv.applyDefinition(ctx, "shop", cur, "dashboard: scaling web", ""); err == nil || err.Error() != want {
		t.Fatalf("a dashboard edit of it = %v, want %q", err, want)
	}
}

// The check compares as the edge store does: the hostname in any case with one trailing dot off, the path
// without trailing slashes. Other paths on one hostname are separate routes.
func TestCheckRoutesDuplicateNormalised(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	for name, tc := range map[string]struct {
		routes []definition.Route
		want   string
	}{
		"case and dot": {[]definition.Route{
			{Hostname: "shop.example.com", PathPrefix: "/api", Service: "web", Port: 80},
			{Hostname: "SHOP.example.com.", PathPrefix: "/api/", Service: "web", Port: 80},
		}, `edge route "SHOP.example.com./api/" is declared twice — keep one`},
		"empty and root": {[]definition.Route{
			{Hostname: "shop.example.com", Service: "web", Port: 80},
			{Hostname: "shop.example.com", PathPrefix: "/", Service: "web", Port: 80},
		}, `edge route "shop.example.com/" is declared twice — keep one`},
		"other paths": {[]definition.Route{
			{Hostname: "shop.example.com", Service: "web", Port: 80},
			{Hostname: "shop.example.com", PathPrefix: "/api", Service: "web", Port: 80},
			{Hostname: "shop.example.com", PathPrefix: "/apiv2", Service: "web", Port: 80},
		}, ""},
	} {
		err := e.srv.checkRoutes(ctx, "shop", routeDef(tc.routes...))
		if got := errString(err); got != tc.want {
			t.Errorf("%s: checkRoutes = %q, want %q", name, got, tc.want)
		}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// A subdomain and the literal hostname it expands to are one route: the deploy refuses it right after the
// expansion, before anything is generated or built. A literal duplicate is refused when the file is read.
func TestDeployRefusesDuplicateRouteBeforeBuild(t *testing.T) {
	for name, tc := range map[string]struct{ routes, want string }{
		"subdomain and hostname": {"      - {subdomain: api, service: web, port: 80}\n      - {hostname: api.example.com, service: web, port: 80}\n",
			`edge route "api.example.com" is declared twice — keep one`},
		"same hostname": {"      - {hostname: api.example.com, service: web, port: 80}\n      - {hostname: api.example.com, path_prefix: /, service: web, port: 80}\n",
			`edge route "api.example.com/" is declared twice — keep one`},
	} {
		t.Run(name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
			e.srv.cfg.Edge.BaseDomain = "example.com"
			slug := "shop"
			sha := gitObjStoreFixture(t, e.srv.gitObjectDir(slug), repoMooringYAML+"  edge:\n    routes:\n"+tc.routes)
			cfg := configureRepo(t, e, slug, sha)
			_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("deploy = %v, want %q", err, tc.want)
			}
			if got, _, _ := e.srv.gitStore.Get(context.Background(), slug); got.UpdateState != "update_blocked" {
				t.Errorf("state = %q, want update_blocked", got.UpdateState)
			}
			if _, serr := os.Stat(appComposeFile(e.srv, slug)); serr == nil {
				t.Error("the refusal must come before the compose is generated")
			}
		})
	}
}

// scalingEnv is redirectEnv with the scale store and shop/web running, shop deployed once.
func scalingEnv(t *testing.T) *testEnv {
	t.Helper()
	e := redirectEnv(t)
	e.srv.scaling = scale.NewStore(e.srv.db)
	e.srv.snapFn = func() *monitor.Snapshot {
		return &monitor.Snapshot{Apps: []monitor.App{{Project: "shop", Services: []monitor.ServiceStatus{{Service: "web", Image: "nginx:1.27"}}}}}
	}
	if err := e.srv.applyDefinition(context.Background(), "shop", parseDef(t, shopRoutesYAML), "git deploy: old", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	return e
}

// A scaling entry the scale store refuses (dead band, no per-copy reservations) is refused before the
// definition is stored, with the store's own text; the app's later dashboard edits are not blocked by it.
func TestApplyDefinitionScalingRefusalStoresNothing(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		form url.Values
		want string
	}{
		"dead band, disabled": {url.Values{"service": {"web"}, "min": {"1"}, "max": {"1"}, "up_cpu": {"50"}, "down_cpu": {"40"},
			"per_replica_mem_mib": {"256"}, "per_replica_cpu_milli": {"500"}},
			`scaling policy rejected: apply scaling for "web": scaling policy invalid: cpu up/down thresholds must differ by >= 20 points (dead band)`},
		"dead band, enabled": {url.Values{"service": {"web"}, "enabled": {"on"}, "attest": {"on"}, "min": {"1"}, "max": {"1"}, "up_cpu": {"50"}, "down_cpu": {"40"},
			"per_replica_mem_mib": {"256"}, "per_replica_cpu_milli": {"500"}},
			`scaling policy rejected: apply scaling for "web": scaling policy invalid: cpu up/down thresholds must differ by >= 20 points (dead band)`},
		"enabled, no reservations": {url.Values{"service": {"web"}, "enabled": {"on"}, "attest": {"on"}, "min": {"1"}, "max": {"1"}},
			`scaling policy rejected: apply scaling for "web": scaling requires non-zero per-replica memory and cpu reservations`},
	} {
		t.Run(name, func(t *testing.T) {
			e := scalingEnv(t)
			before := definitionVersions(t, e, "shop")
			code, body := postScaling(t, e, tc.form)
			if code != http.StatusUnprocessableEntity || strings.TrimSpace(body) != tc.want {
				t.Fatalf("scaling save = %d %q, want 422 %q", code, strings.TrimSpace(body), tc.want)
			}
			if after := definitionVersions(t, e, "shop"); after != before {
				t.Fatalf("a refused scaling edit was stored: versions %d -> %d", before, after)
			}
			if _, ok, _ := e.srv.scaling.PolicyFor(scale.Key{App: "shop", Service: "web"}); ok {
				t.Fatal("a refused policy was stored")
			}
			// The app's next dashboard edit goes through.
			cur, _ := e.srv.defStore.Current("shop")
			cur.Spec.Scaling = append(cur.Spec.Scaling, definition.Scaling{Service: "web", Min: 1, Max: 1})
			if err := e.srv.applyDefinition(ctx, "shop", cur, "dashboard: scaling web", ""); err != nil {
				t.Fatalf("a later edit: %v", err)
			}
			if after := definitionVersions(t, e, "shop"); after != before+1 {
				t.Fatalf("the later edit: versions %d -> %d", before, after)
			}
		})
	}
}

// An ops_interface whose secret the ops store refuses (shorter than 16 characters) is refused before the
// definition is stored, with the store's own text; nothing is written to the ops store either.
func TestApplyDefinitionOpsRefusalStoresNothing(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	cipher, err := secret.NewCipher(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.opsStore = ops.NewConfigStore(e.srv.db, cipher)
	if _, err := e.srv.envStore.Save(ctx, "shop", []envstore.Entry{{Key: "OPS_SECRET", Value: secret.New("too-short")}}, "operator"); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "shop", parseDef(t, shopRoutesYAML), "git deploy: old", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	before := definitionVersions(t, e, "shop")
	def := parseDef(t, strings.Replace(shopRoutesYAML, "spec:\n", "spec:\n"+opsSecrets+
		"  ops_interface:\n    enabled: true\n    base_url: http://web:8080\n    secret: OPS_SECRET\n", 1))
	const want = "apply ops_interface: shared secret must be at least 16 characters"
	if err := e.srv.applyDefinition(ctx, "shop", def, "git deploy: ops", testDeploySHA); err == nil || err.Error() != want {
		t.Fatalf("applyDefinition = %v, want %q", err, want)
	}
	if after := definitionVersions(t, e, "shop"); after != before {
		t.Fatalf("a refused definition was stored: versions %d -> %d", before, after)
	}
	if _, ok, _ := e.srv.opsStore.Get("shop"); ok {
		t.Fatal("a refused ops config was stored")
	}
	// With a long enough secret it is stored and applied.
	if _, err := e.srv.envStore.Save(ctx, "shop", []envstore.Entry{{Key: "OPS_SECRET", Value: secret.New("a-long-enough-secret-value")}}, "operator"); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "shop", def, "git deploy: ops", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	if c, ok, _ := e.srv.opsStore.Get("shop"); !ok || !c.Enabled || !c.HasSecret {
		t.Fatalf("ops config not applied: %+v %v", c, ok)
	}
}

// catchAllBindingServer is catchAllTestServer with a cert-binding store.
func catchAllBindingServer(t *testing.T) *Server {
	t.Helper()
	s := catchAllTestServer(t)
	cipher, err := secret.NewCipher(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.cfgStore = cfgstore.New(s.db, cipher)
	return s
}

func bindHost(t *testing.T, s *Server, project, host string) {
	t.Helper()
	if err := s.cfgStore.SaveCertBinding(context.Background(), project, cfgstore.CertBinding{
		BindingName: certBindingKey("web", host), Hostname: host, SyncDirRel: definition.ManagedCertDir("web", host), Required: true,
	}); err != nil {
		t.Fatal(err)
	}
}

const catchAllOverBlog = `catch-all route "*.shop.example.com" would serve "mqtt.shop.example.com", a cert binding of app "blog" — remove that binding first or pick a different namespace`

// A catch-all new to the app is refused while another app has a cert binding one label below its apex (the
// catch-all would serve that hostname): on every ingest path and in the deploy's pre-build check. Nothing
// is stored.
func TestNewCatchAllRefusedOverOtherAppsCertBinding(t *testing.T) {
	s := catchAllBindingServer(t)
	ctx := context.Background()
	bindHost(t, s, "blog", "MQTT.shop.example.com.")
	bindHost(t, s, "blog", "deep.sub.shop.example.com") // two labels below: not served by the catch-all
	bindHost(t, s, "cafe", "shop.example.com")          // the apex: not served by the catch-all

	if err := s.applyRoutes(ctx, "shop", catchAllRouteDef()); err == nil || err.Error() != catchAllOverBlog {
		t.Fatalf("applyRoutes = %v, want %q", err, catchAllOverBlog)
	}
	if err := s.checkRoutes(ctx, "shop", catchAllRouteDef()); err == nil || err.Error() != catchAllOverBlog {
		t.Fatalf("checkRoutes = %v, want %q", err, catchAllOverBlog)
	}
	if err := s.routesCertBindingConflict(ctx, "shop", catchAllRouteDef()); err == nil || err.Error() != catchAllOverBlog {
		t.Fatalf("the deploy's check = %v, want %q", err, catchAllOverBlog)
	}
	if routes, _ := s.edgeRoutes.List(); len(routes) != 0 {
		t.Fatalf("a refused catch-all must not be stored: %+v", routes)
	}
	// Abuse: a route the app has on the bound hostname itself, or on another name under the apex, is not
	// the catch-all; it exempts nothing.
	if err := s.edgeRoutes.ReplaceProject(ctx, "shop", []edge.Route{
		{Hostname: "www.shop.example.com", Upstream: "web:8080", Enabled: true},
		{Hostname: "shop.example.com", PathPrefix: "/x", Upstream: "web:8080", Enabled: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.checkRoutes(ctx, "shop", catchAllRouteDef()); err == nil || err.Error() != catchAllOverBlog {
		t.Fatalf("checkRoutes with other stored routes = %v, want %q", err, catchAllOverBlog)
	}
	// Nor does another app's stored catch-all on another namespace.
	if err := s.edgeRoutes.ReplaceProject(ctx, "cafe", []edge.Route{{Hostname: "*.cafe.example.com", Upstream: "web:8080", Enabled: true, CatchAll: true}}); err != nil {
		t.Fatal(err)
	}
	if err := s.routesCertBindingConflict(ctx, "shop", catchAllRouteDef()); err == nil || err.Error() != catchAllOverBlog {
		t.Fatalf("the deploy's check = %v, want %q", err, catchAllOverBlog)
	}
}

// A catch-all the app already has is not checked (the same exemption as an exact route), and the app's own
// cert binding under the apex never refuses its catch-all.
func TestCatchAllCertBindingExemptions(t *testing.T) {
	ctx := context.Background()

	s := catchAllBindingServer(t)
	storeCatchAll(t, s, "shop")
	bindHost(t, s, "blog", "mqtt.shop.example.com")
	if err := s.applyRoutes(ctx, "shop", catchAllRouteDef()); err != nil {
		t.Fatalf("the app's stored catch-all: %v", err)
	}
	if err := s.routesCertBindingConflict(ctx, "shop", catchAllRouteDef()); err != nil {
		t.Fatalf("the deploy's check of the app's stored catch-all: %v", err)
	}

	s = catchAllBindingServer(t)
	bindHost(t, s, "shop", "mqtt.shop.example.com")
	if err := s.applyRoutes(ctx, "shop", catchAllRouteDef()); err != nil {
		t.Fatalf("the app's own cert binding: %v", err)
	}
	if routes, _ := s.edgeRoutes.List(); len(routes) != 1 || !routes[0].CatchAll {
		t.Fatalf("catch-all not stored: %+v", routes)
	}
}

// A cert-binding lookup that fails refuses a new catch-all.
func TestCatchAllCertBindingLookupFailureRefuses(t *testing.T) {
	s := catchAllBindingServer(t)
	ctx := context.Background()
	if _, err := s.db.Exec(`DROP TABLE app_cert_bindings`); err != nil {
		t.Fatal(err)
	}
	const want = `catch-all route "*.shop.example.com": could not check the other apps' cert bindings: `
	if err := s.checkRoutes(ctx, "shop", catchAllRouteDef()); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("checkRoutes = %v, want %q…", err, want)
	}
	if err := s.routesCertBindingConflict(ctx, "shop", catchAllRouteDef()); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("the deploy's check = %v, want %q…", err, want)
	}
}

// The git deploy refuses a new catch-all over another app's cert binding before anything is generated or
// built; once the app has the catch-all, it is not refused.
func TestDeployRefusesNewCatchAllOverCertBinding(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.cfg.Edge.BaseDomains = []config.EdgeBaseDomain{catchAllNamespace()}
	slug := "shop"
	bindHost(t, e.srv, "blog", "mqtt.shop.example.com")
	yaml := repoMooringYAML + "  edge:\n    base_domain: shop\n    routes:\n      - subdomain: \"*\"\n        service: web\n        port: 80\n"
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir(slug), yaml)
	cfg := configureRepo(t, e, slug, sha)

	_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {})
	if err == nil || err.Error() != catchAllOverBlog {
		t.Fatalf("deploy = %v, want %q", err, catchAllOverBlog)
	}
	if got, _, _ := e.srv.gitStore.Get(context.Background(), slug); got.UpdateState != "update_blocked" {
		t.Errorf("state = %q, want update_blocked", got.UpdateState)
	}
	if _, serr := os.Stat(appComposeFile(e.srv, slug)); serr == nil {
		t.Error("the refusal must come before the compose is generated")
	}

	storeCatchAll(t, e.srv, slug)
	cfg = configureRepo(t, e, slug, sha)
	_, err = e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {})
	if err == nil || strings.Contains(err.Error(), "would serve") {
		t.Fatalf("the app's stored catch-all must not be refused (the disabled write plane fails later), got %v", err)
	}
}
