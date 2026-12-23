package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/l4"
	"github.com/daboss2003/mooring/internal/session"
	"github.com/daboss2003/mooring/internal/store"
)

// shopRoutesYAML is app shop routing mqtt.example.com.
const shopRoutesYAML = `apiVersion: mooring/v1
kind: App
metadata:
  slug: shop
spec:
  compose:
    source: generated
    services:
      web:
        image: ghcr.io/acme/shop:1
        ports:
          - internal: 8080
  edge:
    routes:
      - hostname: mqtt.example.com
        service: web
        port: 8080
`

const testDeploySHA = "0123456789abcdef0123456789abcdef01234567"

func parseDef(t *testing.T, y string) *definition.Definition {
	t.Helper()
	d, err := definition.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// saveBinding stores a cert-binding row the way a deploy registers one (or an older release left it).
func saveBinding(t *testing.T, e *testEnv, project, service, host string) {
	t.Helper()
	if err := e.srv.cfgStore.SaveCertBinding(context.Background(), project, cfgstore.CertBinding{
		BindingName: certBindingKey(service, host), Hostname: host, SyncDirRel: definition.ManagedCertDir(service, host), Required: true,
	}); err != nil {
		t.Fatal(err)
	}
}

func bindingNamesOf(t *testing.T, e *testEnv, project string) []string {
	t.Helper()
	cbs, err := e.srv.cfgStore.CertBindings(project)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, cb := range cbs {
		out = append(out, cb.BindingName)
	}
	slices.Sort(out)
	return out
}

func definitionVersions(t *testing.T, e *testEnv, project string) int {
	t.Helper()
	v, err := e.srv.defStore.List(project)
	if err != nil {
		t.Fatal(err)
	}
	return len(v)
}

// postForm runs one dashboard form post through handler, signed in.
func postForm(t *testing.T, handler http.HandlerFunc, project string, form url.Values) (int, string) {
	t.Helper()
	r := httptest.NewRequest("POST", "/apps/"+project+"/cert-bindings", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("project", project)
	r = r.WithContext(withSession(context.Background(), &session.Session{Username: "operator"}))
	rec := httptest.NewRecorder()
	handler(rec, r)
	body, _ := io.ReadAll(rec.Result().Body)
	return rec.Code, string(body)
}

// Item 1: an app's routes it already has are not checked against other apps' cert bindings (that app's key
// copy is refused at every copy anyway). Shop routes mqtt.example.com; blog has a row for it from before
// the upgrade. Shop's dashboard edits and its deploys go on; a NEW route on a hostname blog binds is
// still refused.
func TestRouteCertBindingCheckOnlyNewHostnames(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	if err := e.srv.applyDefinition(ctx, "shop", parseDef(t, shopRoutesYAML), "git deploy: old", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	saveBinding(t, e, "blog", "web", "mqtt.example.com")
	saveBinding(t, e, "blog", "web", "api.example.com")

	cur, err := e.srv.defStore.Current("shop")
	if err != nil || cur == nil {
		t.Fatal(err)
	}
	cur.Spec.Scaling = append(cur.Spec.Scaling, definition.Scaling{Service: "web", Enabled: true, Min: 1, Max: 1})
	if err := e.srv.applyDefinition(ctx, "shop", cur, "dashboard: scaling web", ""); err != nil {
		t.Fatalf("a dashboard edit of an app keeping its routes: %v", err)
	}
	if after, _ := e.srv.defStore.Current("shop"); after == nil || len(after.Spec.Scaling) != 1 {
		t.Fatalf("the edit must be saved, got %+v", after)
	}
	if err := e.srv.routesCertBindingConflict(ctx, "shop", parseDef(t, shopRoutesYAML)); err != nil {
		t.Fatalf("the deploy's check of a route the app has: %v", err)
	}
	// Compared lower case with one trailing dot off.
	if err := e.srv.routeCertBindingConflict(ctx, "shop", "MQTT.example.com."); err != nil {
		t.Fatalf("another spelling of the stored route: %v", err)
	}

	const apiByBlog = `route "api.example.com" is a cert binding of app "blog" — pick a different one`
	withAPI := parseDef(t, shopRoutesYAML+"      - hostname: api.example.com\n        service: web\n        port: 8080\n")
	if err := e.srv.routesCertBindingConflict(ctx, "shop", withAPI); err == nil || err.Error() != apiByBlog {
		t.Fatalf("a new route: %v, want %q", err, apiByBlog)
	}
	if err := e.srv.applyDefinition(ctx, "shop", withAPI, "git deploy: new", testDeploySHA); err == nil || err.Error() != apiByBlog {
		t.Fatalf("applyDefinition with a new route = %v, want %q", err, apiByBlog)
	}
	// Another app has no route there: it is refused.
	if err := e.srv.routeCertBindingConflict(ctx, "cafe", "mqtt.example.com"); err == nil || !strings.Contains(err.Error(), `is a cert binding of app "blog"`) {
		t.Fatalf("an app without the route: %v", err)
	}
}

// Abuse: the exemption is the app's own stored routes only. Another app can't borrow it with another
// spelling of the hostname, and the app that has it gains nothing for a hostname it doesn't route.
func TestRouteCertBindingExemptionAbuse(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	if err := e.srv.edgeRoutes.ReplaceProject(ctx, "shop", []edge.Route{{Hostname: "mqtt.example.com", PathPrefix: "/ws", Upstream: "web:8080", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	saveBinding(t, e, "blog", "web", "mqtt.example.com")
	saveBinding(t, e, "blog", "web", "api.example.com")
	for _, h := range []string{"mqtt.example.com", "MQTT.Example.com.", " mqtt.example.com "} {
		if err := e.srv.routeCertBindingConflict(ctx, "cafe", h); err == nil || !strings.Contains(err.Error(), `is a cert binding of app "blog"`) {
			t.Errorf("cafe, %q: %v", h, err)
		}
	}
	for _, h := range []string{"api.example.com", "API.example.com."} {
		if err := e.srv.routeCertBindingConflict(ctx, "shop", h); err == nil || !strings.Contains(err.Error(), `is a cert binding of app "blog"`) {
			t.Errorf("shop, %q: %v", h, err)
		}
	}
	// The stored route is on a path: the hostname is held, on any path.
	if err := e.srv.routeCertBindingConflict(ctx, "shop", "mqtt.example.com"); err != nil {
		t.Errorf("shop's own hostname on another path: %v", err)
	}
}

// When the app's stored routes can't be read, every hostname counts as new: the check runs.
func TestRouteCertBindingStoredRoutesUnreadableFailsClosed(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	if err := e.srv.edgeRoutes.ReplaceProject(ctx, "shop", []edge.Route{{Hostname: "mqtt.example.com", Upstream: "web:8080", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	saveBinding(t, e, "blog", "web", "mqtt.example.com")
	if err := e.srv.routeCertBindingConflict(ctx, "shop", "mqtt.example.com"); err != nil {
		t.Fatalf("stored route: %v", err)
	}
	closed, err := store.Open(filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	e.srv.edgeRoutes = edge.NewRouteStore(closed)
	if err := e.srv.routeCertBindingConflict(ctx, "shop", "mqtt.example.com"); err == nil || !strings.Contains(err.Error(), `is a cert binding of app "blog"`) {
		t.Fatalf("unreadable routes must not exempt anything, got %v", err)
	}
}

// The git deploy's check before the build: a route the app already has goes on, a new one on another
// app's cert binding is refused before anything is generated.
func TestDeployRouteCertBindingCheckOnlyNewHostnames(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	ctx := context.Background()
	if err := e.srv.edgeRoutes.ReplaceProject(ctx, "shop", []edge.Route{{Hostname: "mqtt.example.com", Upstream: "web:80", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	saveBinding(t, e, "blog", "web", "mqtt.example.com")
	saveBinding(t, e, "blog", "web", "api.example.com")
	deploy := func(routeYAML string) error {
		t.Helper()
		if err := os.RemoveAll(e.srv.gitObjectDir("shop")); err != nil {
			t.Fatal(err)
		}
		sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), repoMooringYAML+"  edge:\n    routes:\n"+routeYAML)
		cfg := configureRepo(t, e, "shop", sha)
		_, err := e.srv.deployRepoApp(ctx, cfg, sha, "manual", "operator", false, false, func(string) {})
		return err
	}
	const apiByBlog = `route "api.example.com" is a cert binding of app "blog" — pick a different one`
	if err := deploy("      - {hostname: mqtt.example.com, service: web, port: 80}\n      - {hostname: api.example.com, service: web, port: 80}\n"); err == nil || err.Error() != apiByBlog {
		t.Fatalf("deploy with a new route = %v, want %q", err, apiByBlog)
	}
	if _, serr := os.Stat(e.srv.appRunDir("shop")); serr == nil {
		t.Fatal("the refusal must come before the app's directory is written")
	}
	if err := deploy("      - {hostname: mqtt.example.com, service: web, port: 80}\n"); err == nil || strings.Contains(err.Error(), "is a cert binding of app") {
		t.Fatalf("a route the app has must pass the check (the disabled write plane fails later), got %v", err)
	}
	if _, serr := os.Stat(e.srv.appRunDir("shop")); serr != nil {
		t.Fatalf("the deploy must have gone past the checks: %v", serr)
	}
}

// Item 4: a dashboard edit refused by a route check stores nothing: the canonical stays as it was (no new
// version), and the edge routes stay as stored.
func TestApplyDefinitionRefusalStoresNothing(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	if err := e.srv.applyDefinition(ctx, "shop", parseDef(t, shopRoutesYAML), "git deploy: old", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	before := definitionVersions(t, e, "shop")
	// The dashboard was moved onto the app's hostname (it refuses routes the app has too, on purpose).
	e.srv.cfg.Admin.Hostname = "mqtt.example.com"
	cur, err := e.srv.defStore.Current("shop")
	if err != nil || cur == nil {
		t.Fatal(err)
	}
	cur.Spec.Scaling = append(cur.Spec.Scaling, definition.Scaling{Service: "web", Enabled: true, Min: 1, Max: 1})
	const want = `route "mqtt.example.com" is the dashboard hostname — pick a different one`
	if err := e.srv.applyDefinition(ctx, "shop", cur, "dashboard: scaling web", ""); err == nil || err.Error() != want {
		t.Fatalf("applyDefinition = %v, want %q", err, want)
	}
	if got := definitionVersions(t, e, "shop"); got != before {
		t.Fatalf("a refused edit wrote a definition version (%d → %d)", before, got)
	}
	if after, _ := e.srv.defStore.Current("shop"); after == nil || len(after.Spec.Scaling) != 0 {
		t.Fatalf("the canonical must stay as it was, got %+v", after)
	}
	if got := storedHosts(t, e.srv); !reflect.DeepEqual(got, []string{"shop mqtt.example.com"}) {
		t.Fatalf("stored routes = %v", got)
	}
}

// A listener another app's L4 route holds is refused before the definition or any route is stored (the L4
// store's own refusal came after the canonical and the edge routes were written).
func TestApplyDefinitionL4RefusalStoresNothing(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	e.srv.l4Routes = l4.NewRouteStore(e.srv.db)
	if err := e.srv.l4Routes.ReplaceProject(ctx, "blog", []l4.Route{{Listen: 1883, Protocol: "tcp", Service: "mq", Port: 1883}}); err != nil {
		t.Fatal(err)
	}
	d := parseDef(t, shopRoutesYAML+"    l4_routes:\n      - {listen: 1883, protocol: tcp, service: web, port: 1883}\n")
	const want = `l4 route 1883/tcp is already in use by app "blog" — pick a different listen port`
	if err := e.srv.applyDefinition(ctx, "shop", d, "git deploy: x", testDeploySHA); err == nil || err.Error() != want {
		t.Fatalf("applyDefinition = %v, want %q", err, want)
	}
	if got := definitionVersions(t, e, "shop"); got != 0 {
		t.Fatalf("a definition version was stored: %d", got)
	}
	if got := storedHosts(t, e.srv); len(got) != 0 {
		t.Fatalf("edge routes were stored: %v", got)
	}
}

// blogBindingsYAML is app blog: service web binds mqtt.example.com and keep.example.com, service api binds
// mqtt.example.com.
const blogBindingsYAML = "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: blog}\nspec:\n  compose:\n    source: generated\n    services:\n" +
	"      web:\n        image: nginx:1.27\n        cert_bindings:\n" +
	"          - {hostname: mqtt.example.com, mount: /etc/certs/mqtt}\n          - {hostname: keep.example.com, mount: /etc/certs/keep}\n" +
	"      api:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs/mqtt}\n"

// Item 2a: deleting a cert binding on the dashboard removes this app's row for it (that service's), once
// the definition is saved, and the edge is reconciled without it. Rows the legacy form saved stay; another
// service's binding of the same hostname stays until it is deleted too. Then another app's new route on
// that hostname is accepted.
func TestDashboardCertBindingDeleteDropsItsRow(t *testing.T) {
	e := redirectEnv(t)
	lastReconcile := recordCertHosts(t, e)
	ctx := context.Background()
	d := parseDef(t, blogBindingsYAML)
	if err := e.srv.registerCertBindings(ctx, "blog", d, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "blog", d, "git deploy: x", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.cfgStore.SaveCertBinding(ctx, "blog", cfgstore.CertBinding{BindingName: "web_cert", Hostname: "legacy.example.com", SyncDirRel: "certs", Required: true}); err != nil {
		t.Fatal(err)
	}
	del := func(service, host string) {
		t.Helper()
		if code, body := postForm(t, e.srv.handleCertBindingDelete, "blog", url.Values{"service": {service}, "hostname": {host}}); code != http.StatusSeeOther {
			t.Fatalf("delete %s %s: %d %q", service, host, code, body)
		}
	}
	del("web", "mqtt.example.com")
	want := []string{certBindingKey("api", "mqtt.example.com"), certBindingKey("web", "keep.example.com"), "web_cert"}
	if got := bindingNamesOf(t, e, "blog"); !reflect.DeepEqual(got, want) {
		t.Fatalf("blog's rows = %v, want %v", got, want)
	}
	if err := e.srv.routeCertBindingConflict(ctx, "shop", "mqtt.example.com"); err == nil {
		t.Fatal("service api still binds mqtt.example.com: another app's route must still be refused")
	}

	del("api", "mqtt.example.com")
	want = []string{certBindingKey("web", "keep.example.com"), "web_cert"}
	if got := bindingNamesOf(t, e, "blog"); !reflect.DeepEqual(got, want) {
		t.Fatalf("blog's rows = %v, want %v", got, want)
	}
	if got := lastReconcile(); !reflect.DeepEqual(got, []string{"keep.example.com", "legacy.example.com"}) {
		t.Fatalf("the edge was last reconciled with %v: the deleted binding must be gone before it", got)
	}
	if err := e.srv.applyRoutes(ctx, "shop", routeDef(definition.Route{Hostname: "mqtt.example.com", Service: "web", Port: 8080})); err != nil {
		t.Fatalf("another app's new route on a deleted binding's hostname: %v", err)
	}
}

// A row the legacy form saved for the same hostname stays when the dashboard deletes the mooring.yaml
// binding (as a deploy's prune keeps it).
func TestDashboardCertBindingDeleteKeepsLegacyRow(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	d := parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: blog}\nspec:\n  compose:\n    source: generated\n    services:\n"+
		"      web:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs/mqtt}\n")
	if err := e.srv.registerCertBindings(ctx, "blog", d, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "blog", d, "git deploy: x", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.cfgStore.SaveCertBinding(ctx, "blog", cfgstore.CertBinding{BindingName: "web_cert", Hostname: "mqtt.example.com", SyncDirRel: "certs", Required: true}); err != nil {
		t.Fatal(err)
	}
	if code, body := postForm(t, e.srv.handleCertBindingDelete, "blog", url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}}); code != http.StatusSeeOther {
		t.Fatalf("delete: %d %q", code, body)
	}
	if got := bindingNamesOf(t, e, "blog"); !reflect.DeepEqual(got, []string{"web_cert"}) {
		t.Fatalf("blog's rows = %v, want the legacy one only", got)
	}
}

// Item 2b: adding a cert binding on the dashboard writes its row as a deploy registers it, after the
// definition is saved, and reconciles the edge, which issues the certificate. Another app's new route on
// that hostname is then refused; a later deploy whose mooring.yaml leaves it out removes the row.
func TestDashboardCertBindingAddRegistersRow(t *testing.T) {
	e := redirectEnv(t)
	lastReconcile := recordCertHosts(t, e)
	ctx := context.Background()
	plain := parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: blog}\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n")
	if err := e.srv.applyDefinition(ctx, "blog", plain, "git deploy: x", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	if code, body := postForm(t, e.srv.handleCertBindingSave, "blog", url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}, "mount": {"/etc/certs/mqtt"}}); code != http.StatusSeeOther {
		t.Fatalf("add: %d %q", code, body)
	}
	cbs, err := e.srv.cfgStore.CertBindings("blog")
	if err != nil {
		t.Fatal(err)
	}
	want := cfgstore.CertBinding{Project: "blog", BindingName: certBindingKey("web", "mqtt.example.com"), Hostname: "mqtt.example.com", SyncDirRel: ".mooring/certs/web/mqtt.example.com", Required: true}
	if len(cbs) != 1 || cbs[0] != want || !definitionCertBinding(cbs[0]) {
		t.Fatalf("blog's rows = %+v, want [%+v]", cbs, want)
	}
	if got := lastReconcile(); !reflect.DeepEqual(got, []string{"mqtt.example.com"}) {
		t.Fatalf("the edge must be reconciled with the new binding, last saw %v", got)
	}
	if cur, _ := e.srv.defStore.Current("blog"); cur == nil || len(cur.Spec.Compose.Services["web"].CertBindings) != 1 {
		t.Fatalf("the definition must hold the binding: %+v", cur)
	}
	const want2 = `route "mqtt.example.com" is a cert binding of app "blog" — pick a different one`
	if err := e.srv.applyRoutes(ctx, "shop", routeDef(definition.Route{Hostname: "mqtt.example.com", Service: "web", Port: 8080})); err == nil || err.Error() != want2 {
		t.Fatalf("another app's new route = %v, want %q", err, want2)
	}
	if err := e.srv.registerCertBindings(ctx, "blog", plain, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if got := bindingNamesOf(t, e, "blog"); len(got) != 0 {
		t.Fatalf("a deploy without the binding must remove its row, left %v", got)
	}
}

// Item 3: the cert-binding checks compare hostnames lower case with one trailing dot off, on both sides: a
// trailing dot doesn't get past another app's route or binding or the dashboard hostname, and a row stored
// before hostnames were normalised still counts. The legacy form stores the normalised name.
func TestCertBindingChecksNormaliseHostnames(t *testing.T) {
	e := certOwnersServer(t)
	ctx := context.Background()
	for _, tc := range []struct{ host, want string }{
		{"www.example.com.", `cert_binding "www.example.com."` + otherAppsMsg},
		{"WWW.Example.com.", `cert_binding "WWW.Example.com."` + otherAppsMsg},
		{"mqtt.example.com.", `cert_binding "mqtt.example.com."` + otherAppsMsg},
		{"admin.example.com.", `cert_binding "admin.example.com." is the dashboard hostname — pick a different one`},
	} {
		if err := e.srv.certBindingConflict(ctx, "shop", tc.host); err == nil || err.Error() != tc.want {
			t.Errorf("certBindingConflict(%q) = %v, want %q", tc.host, err, tc.want)
		}
	}
	if err := e.srv.certBindingConflict(ctx, "shop", "Own.example.com."); err != nil {
		t.Errorf("the app's own route: %v", err)
	}
	// A row an older release stored as typed.
	if _, err := e.srv.db.ExecContext(ctx,
		`INSERT INTO app_cert_bindings(project, binding_name, hostname, sync_dir_rel, required, tls_ca, updated_at) VALUES('blog', 'old_cert', 'API.Example.com.', 'certs', 1, '', ?)`,
		time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.certBindingConflict(ctx, "shop", "api.example.com"); err == nil || err.Error() != `cert_binding "api.example.com"`+otherAppsMsg {
		t.Errorf("an old row: %v", err)
	}
	if err := e.srv.routeCertBindingConflict(ctx, "shop", "api.example.com"); err == nil || !strings.Contains(err.Error(), `is a cert binding of app "blog"`) {
		t.Errorf("a route on an old row's hostname: %v", err)
	}
	// The legacy form (no canonical definition) refuses a trailing-dot spelling and stores what it accepts
	// normalised.
	if code, body := postForm(t, e.srv.handleCertBindingSave, "shop", url.Values{"binding_name": {"web_cert"}, "hostname": {"MQTT.example.com."}, "sync_dir_rel": {"certs"}}); code != http.StatusUnprocessableEntity {
		t.Errorf("legacy form, another app's binding with a dot: %d %q", code, body)
	}
	if code, body := postForm(t, e.srv.handleCertBindingSave, "shop", url.Values{"binding_name": {"web_cert"}, "hostname": {"New.Example.com."}, "sync_dir_rel": {"certs"}}); code != http.StatusSeeOther {
		t.Fatalf("legacy form: %d %q", code, body)
	}
	if got := storedCertHosts(t, e, "shop"); !reflect.DeepEqual(got, []string{"new.example.com"}) {
		t.Fatalf("legacy form stored %v, want [new.example.com]", got)
	}
}

// A cert-binding row that can't be written after a dashboard add, or removed after a dashboard delete:
// the definition change stays saved, the answer says to submit again, and submitting again completes it.
func TestDashboardCertBindingRowWriteFails(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	plain := parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: blog}\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n")
	if err := e.srv.applyDefinition(ctx, "blog", plain, "git deploy: x", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	exec := func(q string) {
		t.Helper()
		if _, err := e.srv.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	add := url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}, "mount": {"/etc/certs/mqtt"}}
	exec(`CREATE TRIGGER no_cert_rows BEFORE INSERT ON app_cert_bindings BEGIN SELECT RAISE(ABORT, 'refused for test'); END`)
	code, body := postForm(t, e.srv.handleCertBindingSave, "blog", add)
	if code != http.StatusInternalServerError || body != dashboardCertAddFailed+"\n" {
		t.Fatalf("add: got %d %q", code, body)
	}
	if cur, _ := e.srv.defStore.Current("blog"); cur == nil || len(cur.Spec.Compose.Services["web"].CertBindings) != 1 {
		t.Fatalf("the definition change stays saved: %+v", cur)
	}
	exec(`DROP TRIGGER no_cert_rows`)
	if code, body := postForm(t, e.srv.handleCertBindingSave, "blog", add); code != http.StatusSeeOther {
		t.Fatalf("add again: %d %q", code, body)
	}
	if got := bindingNamesOf(t, e, "blog"); !reflect.DeepEqual(got, []string{certBindingKey("web", "mqtt.example.com")}) {
		t.Fatalf("rows after the second add = %v", got)
	}

	del := url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}}
	exec(`CREATE TRIGGER keep_cert_rows BEFORE DELETE ON app_cert_bindings BEGIN SELECT RAISE(ABORT, 'refused for test'); END`)
	code, body = postForm(t, e.srv.handleCertBindingDelete, "blog", del)
	if code != http.StatusInternalServerError || body != dashboardCertDeleteFailed+"\n" {
		t.Fatalf("delete: got %d %q", code, body)
	}
	if cur, _ := e.srv.defStore.Current("blog"); cur == nil || len(cur.Spec.Compose.Services["web"].CertBindings) != 0 {
		t.Fatalf("the definition change stays saved: %+v", cur)
	}
	exec(`DROP TRIGGER keep_cert_rows`)
	// As the answer says: the binding is no longer listed, so it is added back, then deleted.
	if code, body := postForm(t, e.srv.handleCertBindingSave, "blog", add); code != http.StatusSeeOther {
		t.Fatalf("add back: %d %q", code, body)
	}
	if code, body := postForm(t, e.srv.handleCertBindingDelete, "blog", del); code != http.StatusSeeOther {
		t.Fatalf("delete again: %d %q", code, body)
	}
	if got := bindingNamesOf(t, e, "blog"); len(got) != 0 {
		t.Fatalf("rows after the second delete = %v", got)
	}
}

// A delete naming the hostname in another spelling removes nothing from the definition (it matches
// exactly there), so the row stays too: the definition and the rows never disagree.
func TestDashboardCertBindingDeleteOtherSpellingKeepsRow(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	d := parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: blog}\nspec:\n  compose:\n    source: generated\n    services:\n"+
		"      web:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs/mqtt}\n")
	if err := e.srv.registerCertBindings(ctx, "blog", d, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "blog", d, "git deploy: x", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	if code, body := postForm(t, e.srv.handleCertBindingDelete, "blog", url.Values{"service": {"web"}, "hostname": {"MQTT.Example.com."}}); code != http.StatusSeeOther {
		t.Fatalf("delete: %d %q", code, body)
	}
	if cur, _ := e.srv.defStore.Current("blog"); cur == nil || len(cur.Spec.Compose.Services["web"].CertBindings) != 1 {
		t.Fatalf("the definition keeps the binding: %+v", cur)
	}
	if got := bindingNamesOf(t, e, "blog"); !reflect.DeepEqual(got, []string{certBindingKey("web", "mqtt.example.com")}) {
		t.Fatalf("blog's rows = %v, want the binding's row kept", got)
	}
}
