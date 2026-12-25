package web

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/daboss2003/mooring/internal/cfgfile"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/session"
)

// The definition's rules for a service name and a hostname (internal/definition/schema.go svcRe and
// hostnameRe), which bound what certBindingKey is given.
var (
	v038cServiceRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	v038cHostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))+$`)
)

func validBindingInput(service, host string) bool {
	return v038cServiceRe.MatchString(service) && len(host) <= 253 && v038cHostnameRe.MatchString(host)
}

// decodeCertBindingKey reads a certBindingKey name back into its service and hostname: the service is
// everything before "_AT_" (its "A" is the name's first capital: neither a service name nor a hostname
// has one), the hostname everything after it with "_" as "." (a hostname has no "_").
func decodeCertBindingKey(k string) (service, host string, ok bool) {
	i := strings.IndexFunc(k, unicode.IsUpper)
	if i < 1 || !strings.HasPrefix(k[i-1:], "_AT_") {
		return "", "", false
	}
	return k[:i-1], strings.ReplaceAll(k[i+3:], "_", "."), true
}

// checkCertBindingKey is the property certBindingKey must have for a valid service and hostname: the name
// passes the store's key rule, reads back to exactly its inputs (so no two bindings share one), and is no
// name an older release gave any binding.
func checkCertBindingKey(t *testing.T, service, host string) string {
	t.Helper()
	k := certBindingKey(service, host)
	if !cfgfile.ValidKey(k) {
		t.Fatalf("certBindingKey(%q, %q) = %q fails the store's key rule", service, host, k)
	}
	if s, h, ok := decodeCertBindingKey(k); !ok || s != service || h != host {
		t.Fatalf("certBindingKey(%q, %q) = %q reads back as (%q, %q, %v)", service, host, k, s, h, ok)
	}
	if strings.IndexFunc(k, unicode.IsUpper) < 0 {
		t.Fatalf("certBindingKey(%q, %q) = %q has no capital, so it could be an older release's name", service, host, k)
	}
	return k
}

// Item 1: the pairs that shared a binding name get one each, and each pair's name is one of its own.
func TestCertBindingKeyCollisions(t *testing.T) {
	for _, tc := range []struct{ a, b [2]string }{
		{[2]string{"web", "mqtt.example.com"}, [2]string{"web-mqtt", "example.com"}},
		{[2]string{"web", "mqtt-example.com"}, [2]string{"web", "mqtt.example.com"}},
		{[2]string{"web", "mqtt.example.com"}, [2]string{"web_mqtt", "example.com"}},
		{[2]string{"web_", "a.example.com"}, [2]string{"web", "a.example.com"}},
		{[2]string{"web_at", "a.example.com"}, [2]string{"web", "at.a.example.com"}},
		{[2]string{"a-b", "c.d-e.example.com"}, [2]string{"a", "b-c.d-e.example.com"}},
		{[2]string{"x", "a-.b.example.com"}, [2]string{"x", "a.-b.example.com"}},
	} {
		if !validBindingInput(tc.a[0], tc.a[1]) {
			continue // a.-b is no hostname: only the valid side is compared
		}
		ka := checkCertBindingKey(t, tc.a[0], tc.a[1])
		if validBindingInput(tc.b[0], tc.b[1]) {
			if kb := checkCertBindingKey(t, tc.b[0], tc.b[1]); ka == kb {
				t.Errorf("%v and %v share the binding name %q", tc.a, tc.b, ka)
			}
		}
		if ka == legacyBindingName(tc.a[0], tc.a[1]) || ka == legacyBindingName(tc.b[0], tc.b[1]) {
			t.Errorf("%v got an older release's name %q", tc.a, ka)
		}
	}
	if got := certBindingKey("web", "mqtt.example.com"); got != "web_AT_mqtt_example_com" {
		t.Errorf("certBindingKey(web, mqtt.example.com) = %q", got)
	}
}

// legacyBindingName is the name releases before v0.38.0 gave a binding (written out here, not called, so
// the test pins what older releases stored).
func legacyBindingName(service, host string) string {
	return service + "-" + strings.ReplaceAll(host, ".", "-")
}

// Property: over many valid services and hostnames, no two pairs share a name and every name reads back.
func TestCertBindingKeyInjectiveProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(20261222))
	pick := func(alphabet string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(b)
	}
	const alnum = "abc019"
	seen := map[string][2]string{}
	for i := 0; i < 50000; i++ {
		service := pick(alnum, 1) + pick(alnum+"_-", rng.Intn(5))
		host := pick(alnum, 1) + pick(alnum+"-", rng.Intn(3))
		for labels := 1 + rng.Intn(3); labels > 0; labels-- {
			host += "." + pick(alnum, 1) + pick(alnum+"-", rng.Intn(3))
		}
		if !validBindingInput(service, host) {
			t.Fatalf("generator made an invalid pair (%q, %q)", service, host)
		}
		k := checkCertBindingKey(t, service, host)
		if prev, ok := seen[k]; ok && prev != [2]string{service, host} {
			t.Fatalf("%v and (%q, %q) share the binding name %q", prev, service, host, k)
		}
		seen[k] = [2]string{service, host}
	}
}

func FuzzCertBindingKey(f *testing.F) {
	f.Add("web", "mqtt.example.com", "web-mqtt", "example.com")
	f.Add("web", "mqtt-example.com", "web", "mqtt.example.com")
	f.Add("web_", "a.example.com", "web", "_a.example.com")
	f.Add("a__b_c", "d.e", "a", "b.c-d-e")
	f.Fuzz(func(t *testing.T, s1, h1, s2, h2 string) {
		if !validBindingInput(s1, h1) {
			return
		}
		k1 := checkCertBindingKey(t, s1, h1)
		if !validBindingInput(s2, h2) {
			return
		}
		if k2 := certBindingKey(s2, h2); k1 == k2 && (s1 != s2 || h1 != h2) {
			t.Fatalf("(%q, %q) and (%q, %q) share the binding name %q", s1, h1, s2, h2, k1)
		}
		if k1 == legacyBindingName(s2, h2) {
			t.Fatalf("(%q, %q) got (%q, %q)'s older-release name %q", s1, h1, s2, h2, k1)
		}
	})
}

// threeBindingsYAML is app blog whose bindings all had the binding name web-mqtt-example-com before v0.38.0.
const threeBindingsYAML = "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: blog}\nspec:\n  compose:\n    source: generated\n    services:\n" +
	"      web:\n        image: nginx:1.27\n        cert_bindings:\n" +
	"          - {hostname: mqtt.example.com, mount: /etc/certs/a}\n          - {hostname: mqtt-example.com, mount: /etc/certs/b}\n" +
	"      web-mqtt:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: example.com, mount: /etc/certs/c}\n"

func bindingRows(t *testing.T, e *testEnv, project string) []string {
	t.Helper()
	cbs, err := e.srv.cfgStore.CertBindings(project)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, cb := range cbs {
		out = append(out, cb.BindingName+" "+cb.Hostname+" "+cb.SyncDirRel)
	}
	slices.Sort(out)
	return out
}

func rowOf(service, host string) string {
	return certBindingKey(service, host) + " " + host + " " + definition.ManagedCertDir(service, host)
}

// Item 1: bindings whose old names collided each get a row of their own; the one row an older release
// left for them (the last writer's) is replaced, and the deploy says nothing about removing a binding.
func TestRegisterCertBindingsCollisionGetsOneRowEach(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	// What an older release left: one row, the last of the three it wrote.
	if err := e.srv.cfgStore.SaveCertBinding(ctx, "blog", cfgstore.CertBinding{BindingName: "web-mqtt-example-com", Hostname: "example.com",
		SyncDirRel: definition.ManagedCertDir("web-mqtt", "example.com"), Required: true}); err != nil {
		t.Fatal(err)
	}
	var lines []string
	if err := e.srv.registerCertBindings(ctx, "blog", parseDef(t, threeBindingsYAML), func(l string) { lines = append(lines, l) }); err != nil {
		t.Fatal(err)
	}
	want := []string{rowOf("web", "mqtt-example.com"), rowOf("web", "mqtt.example.com"), rowOf("web-mqtt", "example.com")}
	slices.Sort(want)
	if got := bindingRows(t, e, "blog"); !reflect.DeepEqual(got, want) {
		t.Fatalf("rows =\n%q\nwant\n%q", got, want)
	}
	if len(lines) != 0 {
		t.Fatalf("no binding left mooring.yaml, yet the deploy said %q", lines)
	}
	// Each is another app's: none of the three hostnames can be bound by another app.
	for _, h := range []string{"mqtt.example.com", "mqtt-example.com", "example.com"} {
		if err := e.srv.certBindingConflict(ctx, "shop", h); err == nil {
			t.Errorf("another app's binding on %s: accepted", h)
		}
	}
}

// Item 1, end to end: a deploy of an app whose row an older release wrote leaves exactly one row for the
// binding, under the new name.
func TestDeployRenamesOldFormatCertBindingRow(t *testing.T) {
	e := certOwnersServer(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "own.example.com")
	ctx := context.Background()
	if err := e.srv.cfgStore.SaveCertBinding(ctx, "shop", cfgstore.CertBinding{BindingName: "web-own-example-com", Hostname: "own.example.com",
		SyncDirRel: definition.ManagedCertDir("web", "own.example.com"), Required: true}); err != nil {
		t.Fatal(err)
	}
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), repoMooringYAML+"        cert_bindings: [{hostname: own.example.com, mount: /etc/certs/own}]\n")
	cfg := configureRepo(t, e, "shop", sha)
	var lines []string
	_, err := e.srv.deployRepoApp(ctx, cfg, sha, "manual", "operator", false, false, func(l string) { lines = append(lines, l) })
	if err == nil || strings.Contains(err.Error(), "cert_binding") {
		t.Fatalf("want the deploy to get past the cert bindings (the disabled write plane fails later), got %v", err)
	}
	if got, want := bindingRows(t, e, "shop"), []string{"web_AT_own_example_com own.example.com .mooring/certs/web/own.example.com"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("rows = %q, want %q", got, want)
	}
	for _, l := range lines {
		if strings.Contains(l, "removed the cert binding") {
			t.Errorf("a renamed row is no removed binding: %q", l)
		}
	}
}

// Item 1: when the new row can't be written, the old one stays: the binding never goes without a row. Since
// round 6 the failed write fails the registration (and the deploy).
func TestRegisterCertBindingsRenameFailureKeepsOldRow(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	old := cfgstore.CertBinding{BindingName: "web-mqtt-example-com", Hostname: "mqtt.example.com", SyncDirRel: definition.ManagedCertDir("web", "mqtt.example.com"), Required: true}
	if err := e.srv.cfgStore.SaveCertBinding(ctx, "blog", old); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.db.ExecContext(ctx, `CREATE TRIGGER no_new_rows BEFORE INSERT ON app_cert_bindings WHEN NEW.binding_name <> 'web-mqtt-example-com' BEGIN SELECT RAISE(ABORT, 'refused for test'); END`); err != nil {
		t.Fatal(err)
	}
	var lines []string
	d := parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: blog}\nspec:\n  compose:\n    source: generated\n    services:\n"+
		"      web:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs/mqtt}\n")
	err := e.srv.registerCertBindings(ctx, "blog", d, func(l string) { lines = append(lines, l) })
	if err == nil || !strings.HasPrefix(err.Error(), `cert_binding "mqtt.example.com" (service "web") could not be registered: `) {
		t.Fatalf("registerCertBindings = %v", err)
	}
	if got := bindingNamesOf(t, e, "blog"); !reflect.DeepEqual(got, []string{"web-mqtt-example-com"}) {
		t.Fatalf("rows = %v, want the old row kept", got)
	}
	if len(lines) != 0 {
		t.Fatalf("lines = %q", lines)
	}
}

// oldDeployedBlog is app blog as an older release deployed it: its definition holds web's binding on
// mqtt.example.com and the row has the old name.
func oldDeployedBlog(t *testing.T, e *testEnv) {
	t.Helper()
	ctx := context.Background()
	d := parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: blog}\nspec:\n  compose:\n    source: generated\n    services:\n"+
		"      web:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs/mqtt}\n")
	if err := e.srv.applyDefinition(ctx, "blog", d, "git deploy: x", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.cfgStore.SaveCertBinding(ctx, "blog", cfgstore.CertBinding{BindingName: "web-mqtt-example-com", Hostname: "mqtt.example.com",
		SyncDirRel: definition.ManagedCertDir("web", "mqtt.example.com"), Required: true}); err != nil {
		t.Fatal(err)
	}
}

// Item 1: until the next deploy, the dashboard handles a row with the old name: a delete removes it, and
// saving the binding again leaves one row, under the new name.
func TestDashboardHandlesOldFormatRow(t *testing.T) {
	t.Run("delete", func(t *testing.T) {
		e := redirectEnv(t)
		oldDeployedBlog(t, e)
		if code, body := postForm(t, e.srv.handleCertBindingDelete, "blog", url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}}); code != http.StatusSeeOther {
			t.Fatalf("delete: %d %q", code, body)
		}
		if got := bindingNamesOf(t, e, "blog"); len(got) != 0 {
			t.Fatalf("rows = %v, want the old row removed", got)
		}
		if err := e.srv.certBindingConflict(context.Background(), "shop", "mqtt.example.com"); err != nil {
			t.Fatalf("another app may bind the hostname now: %v", err)
		}
	})
	t.Run("save again", func(t *testing.T) {
		e := redirectEnv(t)
		oldDeployedBlog(t, e)
		if code, body := postForm(t, e.srv.handleCertBindingSave, "blog", url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}, "mount": {"/etc/certs/other"}}); code != http.StatusSeeOther {
			t.Fatalf("save: %d %q", code, body)
		}
		if got, want := bindingRows(t, e, "blog"), []string{rowOf("web", "mqtt.example.com")}; !reflect.DeepEqual(got, want) {
			t.Fatalf("rows = %q, want %q", got, want)
		}
	})
	t.Run("recognised as a deploy's", func(t *testing.T) {
		for _, cb := range []cfgstore.CertBinding{
			{BindingName: "web-mqtt-example-com", Hostname: "mqtt.example.com", SyncDirRel: ".mooring/certs/web/mqtt.example.com"},
			{BindingName: "web_AT_mqtt_example_com", Hostname: "mqtt.example.com", SyncDirRel: ".mooring/certs/web/mqtt.example.com"},
		} {
			if !definitionCertBinding(cb) {
				t.Errorf("%+v is a deploy's row", cb)
			}
		}
		for _, cb := range []cfgstore.CertBinding{
			{BindingName: "web-mqtt-example-com", Hostname: "mqtt.example.com", SyncDirRel: "certs/mqtt"},
			{BindingName: "api_AT_mqtt_example_com", Hostname: "mqtt.example.com", SyncDirRel: ".mooring/certs/web/mqtt.example.com"},
			{BindingName: "api-mqtt-example-com", Hostname: "mqtt.example.com", SyncDirRel: ".mooring/certs/web/mqtt.example.com"},
			{BindingName: "web_cert", Hostname: "mqtt.example.com", SyncDirRel: ".mooring/certs/web/mqtt.example.com"},
		} {
			if definitionCertBinding(cb) {
				t.Errorf("%+v is no deploy's row", cb)
			}
		}
	})
}

const catchAllMsg = ` is served by app "blog"'s catch-all route "*.example.com" — a cert binding can only name this app's own hostnames or one no other app uses`

// catchAllServer is a server where app blog has the catch-all *.example.com.
func catchAllServer(t *testing.T) *testEnv {
	t.Helper()
	e := redirectEnv(t)
	if err := e.srv.edgeRoutes.ReplaceProject(context.Background(), "blog", []edge.Route{{Hostname: "*.example.com", Upstream: "web:80", Enabled: true, CatchAll: true}}); err != nil {
		t.Fatal(err)
	}
	return e
}

// Item 2: a cert binding on a name another app's catch-all serves (one label below its apex) is refused;
// the apex itself, a name two labels below, and the app's own catch-all are not.
func TestCertBindingUnderAnotherAppsCatchAll(t *testing.T) {
	e := catchAllServer(t)
	ctx := context.Background()
	for _, h := range []string{"x.example.com", "X.Example.COM.", "mqtt-1.example.com"} {
		if err := e.srv.certBindingConflict(ctx, "shop", h); err == nil || err.Error() != fmt.Sprintf("cert_binding %q", h)+catchAllMsg || !isCertBindingRefusal(err) {
			t.Errorf("certBindingConflict(shop, %q) = %v", h, err)
		}
	}
	for _, h := range []string{"example.com", "a.b.example.com", "x.example.org", "xexample.com"} {
		if err := e.srv.certBindingConflict(ctx, "shop", h); err != nil {
			t.Errorf("certBindingConflict(shop, %q) = %v, want accepted", h, err)
		}
	}
	if err := e.srv.certBindingConflict(ctx, "blog", "x.example.com"); err != nil {
		t.Errorf("the app's own catch-all: %v", err)
	}
	// The dashboard form refuses it, on both paths.
	if code, body := postForm(t, e.srv.handleCertBindingSave, "shop", url.Values{"binding_name": {"c"}, "hostname": {"x.example.com"}, "sync_dir_rel": {"certs"}}); code != http.StatusUnprocessableEntity ||
		body != `cert binding rejected: cert_binding "x.example.com"`+catchAllMsg+"\n" {
		t.Errorf("legacy form: %d %q", code, body)
	}
	if err := e.srv.applyDefinition(ctx, "shop", parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n"), "git deploy: x", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	if code, body := postForm(t, e.srv.handleCertBindingSave, "shop", url.Values{"service": {"web"}, "hostname": {"x.example.com"}, "mount": {"/etc/certs"}}); code != http.StatusUnprocessableEntity ||
		!strings.Contains(body, catchAllMsg) {
		t.Errorf("per-service form: %d %q", code, body)
	}
	if got := bindingNamesOf(t, e, "shop"); len(got) != 0 {
		t.Errorf("rows = %v", got)
	}
	// Every copy refuses it too, and removes an earlier copy.
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "x.example.com")
	rd := t.TempDir()
	dir := writeCertCopy(t, rd, "web", "x.example.com")
	d := certBindingDef(t, "x.example.com")
	if err := e.srv.syncCertBindings(rd, d); err == nil || err.Error() != `cert_binding "x.example.com"`+catchAllMsg {
		t.Errorf("syncCertBindings = %v", err)
	}
	if !gone(filepath.Join(dir, "tls.key")) {
		t.Error("the refused copy must be removed")
	}
	if p := e.srv.renewCertBindings(ctx, "shop", rd, d); len(p) != 1 || !p[0].Refused {
		t.Errorf("renewCertBindings = %+v", p)
	}
}

// Item 2: the deploy refuses it before anything is built.
func TestDeployRefusesCertBindingUnderAnotherAppsCatchAll(t *testing.T) {
	e := catchAllServer(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "x.example.com") // without the check, no wait for a certificate
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), repoMooringYAML+"        cert_bindings: [{hostname: x.example.com, mount: /etc/certs}]\n")
	cfg := configureRepo(t, e, "shop", sha)
	_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {})
	if err == nil || err.Error() != `cert_binding "x.example.com"`+catchAllMsg {
		t.Fatalf("deploy = %v", err)
	}
	if _, serr := os.Stat(e.srv.appRunDir("shop")); serr == nil {
		t.Fatal("the refusal must come before the app's directory is written")
	}
}

// Item 3: while a deploy of the app holds the git-deploy gate, a dashboard cert-binding add or delete is
// refused with 409 and changes nothing; once it ends, both work. While another git operation holds the
// gate, they are refused saying so.
func TestCertBindingFormsRefusedWhileAppDeploys(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	d := parseDef(t, blogBindingsYAML)
	if err := e.srv.registerCertBindings(ctx, "blog", d, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "blog", d, "git deploy: x", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	rowsBefore, versBefore := bindingRows(t, e, "blog"), definitionVersions(t, e, "blog")
	del := url.Values{"service": {"web"}, "hostname": {"keep.example.com"}}
	add := url.Values{"service": {"web"}, "hostname": {"new.example.com"}, "mount": {"/etc/certs/new"}}
	unchanged := func(what string) {
		t.Helper()
		if got := bindingRows(t, e, "blog"); !reflect.DeepEqual(got, rowsBefore) {
			t.Fatalf("%s: rows %q, want %q", what, got, rowsBefore)
		}
		if got := definitionVersions(t, e, "blog"); got != versBefore {
			t.Fatalf("%s: definition versions %d → %d", what, versBefore, got)
		}
	}

	// A deploy of blog: it holds the gate and has marked the app (stopMountConflicts).
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("gate busy")
	}
	e.srv.holdDown("blog", deployMarkID)
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		form url.Values
	}{"delete": {e.srv.handleCertBindingDelete, del}, "add": {e.srv.handleCertBindingSave, add}} {
		if code, body := postForm(t, tc.h, "blog", tc.form); code != http.StatusConflict || body != "a deploy of this app is running — try again when it finishes\n" {
			t.Errorf("%s during blog's deploy: %d %q", name, code, body)
		}
		unchanged(name + " during the deploy")
	}
	e.srv.endHoldDown("blog", []string{deployMarkID})

	// Another git operation (another app's deploy, a fetch) holds the gate.
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		form url.Values
	}{"delete": {e.srv.handleCertBindingDelete, del}, "add": {e.srv.handleCertBindingSave, add}} {
		if code, body := postForm(t, tc.h, "blog", tc.form); code != http.StatusConflict || body != "a deploy or another git operation is running — try again when it finishes\n" {
			t.Errorf("%s while the gate is busy: %d %q", name, code, body)
		}
		unchanged(name + " while the gate is busy")
	}
	e.srv.gitDeploy.Release()

	if code, body := postForm(t, e.srv.handleCertBindingDelete, "blog", del); code != http.StatusSeeOther {
		t.Fatalf("delete after the deploy: %d %q", code, body)
	}
	if code, body := postForm(t, e.srv.handleCertBindingSave, "blog", add); code != http.StatusSeeOther {
		t.Fatalf("add after the deploy: %d %q", code, body)
	}
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("the forms must give the gate back")
	}
	e.srv.gitDeploy.Release()
	want := []string{rowOf("api", "mqtt.example.com"), rowOf("web", "mqtt.example.com"), rowOf("web", "new.example.com")}
	slices.Sort(want)
	if got := bindingRows(t, e, "blog"); !reflect.DeepEqual(got, want) {
		t.Fatalf("rows = %q, want %q", got, want)
	}
}

// tamperDefinition makes project's stored definition unreadable (its MAC no longer verifies), as a changed
// encryption key or an edited row does.
func tamperDefinition(t *testing.T, e *testEnv, project string) {
	t.Helper()
	if _, err := e.srv.db.ExecContext(context.Background(), `UPDATE definition_versions SET hmac = zeroblob(32) WHERE slug = ?`, project); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.defStore.Current(project); err == nil {
		t.Fatal("the definition must be unreadable now")
	}
}

// Item 4: an app whose stored mooring.yaml can't be read gets a refusal naming the fix from every
// config-files and cert-binding handler, never the legacy form's answer, and nothing is written.
func TestConfigFilesRefuseUnreadableDefinition(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	oldDeployedBlog(t, e)
	if err := e.srv.cfgStore.SaveConfigFile(ctx, "blog", cfgstore.SaveInput{Name: "legacy", RelPath: "conf/a.conf", Template: "x"}); err != nil {
		t.Fatal(err)
	}
	tamperDefinition(t, e, "blog")
	rows := bindingRows(t, e, "blog")
	msg := func(verb string) string {
		return `app "blog"'s stored mooring.yaml can't be read — deploy it again, then ` + verb + "\n"
	}
	for _, tc := range []struct {
		name string
		h    http.HandlerFunc
		form url.Values
		want string
	}{
		{"cert binding add", e.srv.handleCertBindingSave, url.Values{"service": {"web"}, "hostname": {"new.example.com"}, "mount": {"/etc/certs/new"}, "binding_name": {"n"}, "sync_dir_rel": {"certs"}}, msg("change cert bindings")},
		{"cert binding add, legacy fields only", e.srv.handleCertBindingSave, url.Values{"binding_name": {"n"}, "hostname": {"new.example.com"}, "sync_dir_rel": {"certs"}}, msg("change cert bindings")},
		{"cert binding delete", e.srv.handleCertBindingDelete, url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}, "binding_name": {"web-mqtt-example-com"}}, msg("change cert bindings")},
		{"config file save", e.srv.handleConfigFileSave, url.Values{"service": {"web"}, "mount": {"/etc/a.conf"}, "template": {"x"}, "name": {"n"}, "rel_path": {"conf/n.conf"}}, msg("change config files")},
		{"config file delete", e.srv.handleConfigFileDelete, url.Values{"service": {"web"}, "mount": {"/etc/a.conf"}, "name": {"legacy"}}, msg("change config files")},
		{"config file migrate", e.srv.handleConfigFileMigrate, url.Values{"service": {"web"}, "mount": {"/etc/a.conf"}, "name": {"legacy"}}, msg("migrate config files")},
	} {
		if code, body := postForm(t, tc.h, "blog", tc.form); code != http.StatusUnprocessableEntity || body != tc.want {
			t.Errorf("%s: %d %q, want 422 %q", tc.name, code, body, tc.want)
		}
	}
	if got := bindingRows(t, e, "blog"); !reflect.DeepEqual(got, rows) {
		t.Errorf("rows = %q, want %q", got, rows)
	}
	if files, err := e.srv.cfgStore.ConfigFiles("blog"); err != nil || len(files) != 1 || files[0].Name != "legacy" {
		t.Errorf("legacy config files = %+v (%v), want only the one there before", files, err)
	}
	// The page shows the same instead of the legacy editor.
	r := httptest.NewRequest("GET", "/apps/blog/config-files", nil)
	r.SetPathValue("project", "blog")
	r = r.WithContext(withSession(context.Background(), &session.Session{Username: "operator"}))
	rec := httptest.NewRecorder()
	e.srv.handleConfigFilesGet(rec, r)
	body, _ := io.ReadAll(rec.Result().Body)
	if rec.Code != http.StatusUnprocessableEntity || string(body) != msg("open config files") {
		t.Errorf("config files page: %d %q", rec.Code, body)
	}
}

// renewMountEnv is app shop deployed with broker binding mqtt.example.com (its copy in the run dir is what
// the edge holds, so it hasn't renewed), after a dashboard add of new.example.com, whose certificate the edge
// now holds. composeServices are the services of the compose file the deploy wrote.
func renewMountEnv(t *testing.T, composeServices string) (calls func() []string, rd string, renew func()) {
	t.Helper()
	calls = lcDocker(t, "")
	e, _ := lcEnv(t, false)
	ctx := context.Background()
	deployed := "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n" +
		"      broker:\n        image: emqx/emqx:5.8.3\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs/mqtt}\n"
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), deployed)
	configureRepo(t, e, "shop", sha)
	e.srv.gitStore.SetDeployed(ctx, "shop", sha)
	cfg, _, err := e.srv.gitStore.Get(context.Background(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	rd = e.srv.appRunDir("shop")
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "mqtt.example.com", "new.example.com")
	if err := copyCertBinding(rd, e.srv.caddyCertRoot, "broker", "mqtt.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.writeDigestState(rd, e.srv.managedDigests(rd, parseDef(t, deployed))); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.writeComposeFile("shop", []byte("services:\n"+composeServices)); err != nil {
		t.Fatal(err)
	}
	lcCertSnapshots(e, calls, rd)
	now := parseDef(t, deployed+"          - {hostname: new.example.com, mount: /etc/certs/new}\n")
	storeRenewable(t, e, "shop", now) // the dashboard add stored it and wrote its row
	return calls, rd, func() { e.srv.refreshCertsForApp(ctx, cfg) }
}

// Item 5: a cert binding the service's compose file doesn't mount yet (added on the dashboard; the next
// deploy mounts it) is copied, but its copy recreates nothing; one the compose file mounts recreates the
// service as before, and so does a service the compose file doesn't define (nothing to judge by).
func TestCertRenewRecreatesOnlyForMountedBindings(t *testing.T) {
	const mqtt = "      - ./.mooring/certs/broker/mqtt.example.com:/etc/certs/mqtt:ro\n"
	const both = mqtt + "      - ./.mooring/certs/broker/new.example.com:/etc/certs/new:ro\n"
	for _, tc := range []struct {
		name     string
		services string
		recreate bool
	}{
		{"not mounted yet", "  broker:\n    image: emqx/emqx:5.8.3\n    volumes:\n" + mqtt, false},
		{"long form, not mounted yet", "  broker:\n    image: emqx/emqx:5.8.3\n    volumes:\n      - {type: bind, source: ./.mooring/certs/broker/mqtt.example.com, target: /etc/certs/mqtt, read_only: true}\n", false},
		{"mounted", "  broker:\n    image: emqx/emqx:5.8.3\n    volumes:\n" + both, true},
		{"service not in the compose file", "  api:\n    image: nginx:1.27\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, rd, renew := renewMountEnv(t, tc.services)
			before := readDigestState(rd)
			renew()
			if got := fileText(filepath.Join(rd, ".mooring/certs/broker/new.example.com/tls.key")); got != "PEM.key" {
				t.Fatalf("the new binding's key must be copied, got %q", got)
			}
			got := calls()
			if tc.recreate {
				if want := lcCompose(rd, "up -d --no-build --force-recreate -- broker"); len(got) != 1 || got[0] != want {
					t.Fatalf("docker calls = %q, want %q", got, want)
				}
				return
			}
			if len(got) != 0 {
				t.Fatalf("docker calls = %q, want none", got)
			}
			if after := readDigestState(rd); !reflect.DeepEqual(after, before) {
				t.Fatalf("digests %v → %v: nothing was recreated, nothing recorded", before, after)
			}
		})
	}
}

// Follow-up (a): a hostname the app routes itself (on any path) is its own, also under another app's
// catch-all: its cert binding there is accepted. An app without a route there is still refused, and another
// app's exact route on the name still refuses everyone else.
func TestCertBindingOwnRouteUnderAnotherAppsCatchAll(t *testing.T) {
	e := catchAllServer(t)
	ctx := context.Background()
	if err := e.srv.edgeRoutes.ReplaceProject(ctx, "shop", []edge.Route{{Hostname: "x.example.com", PathPrefix: "/api", Upstream: "web:80", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"x.example.com", "X.Example.com."} {
		if err := e.srv.certBindingConflict(ctx, "shop", h); err != nil {
			t.Errorf("shop routes %s itself: %v", h, err)
		}
	}
	if err := e.srv.certBindingConflict(ctx, "cafe", "x.example.com"); err == nil || err.Error() != `cert_binding "x.example.com" is used by app "shop" — a cert binding can only name this app's own hostnames or one no other app uses` {
		t.Errorf("cafe, on shop's route: %v", err)
	}
	if err := e.srv.certBindingConflict(ctx, "shop", "y.example.com"); err == nil || err.Error() != `cert_binding "y.example.com"`+catchAllMsg {
		t.Errorf("shop, on a name it doesn't route: %v", err)
	}
	if err := e.srv.edgeRoutes.ReplaceProject(ctx, "cafe", []edge.Route{{Hostname: "z.example.com", Upstream: "web:80", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.certBindingConflict(ctx, "pub", "z.example.com"); err == nil || !strings.Contains(err.Error(), `is used by app "cafe"`) {
		t.Errorf("pub, on cafe's route under blog's catch-all: %v", err)
	}
}

// legacyCertEnv is app shop with the rows a deploy wrote for rows (each service and hostname, under the
// current name), their copied certificates in the run dir, and one legacy config file whose bindings are
// bindings. It returns the run dir and the app.
func legacyCertEnv(t *testing.T, bindings []cfgfile.Binding, template string, rows ...[2]string) (*testEnv, string, *monitor.App) {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	rd := t.TempDir()
	for _, r := range rows {
		if err := e.srv.cfgStore.SaveCertBinding(ctx, "shop", cfgstore.CertBinding{BindingName: certBindingKey(r[0], r[1]), Hostname: r[1],
			SyncDirRel: definition.ManagedCertDir(r[0], r[1]), Required: true}); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(rd, filepath.FromSlash(definition.ManagedCertDir(r[0], r[1])))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"tls.crt", "tls.key"} {
			if err := os.WriteFile(filepath.Join(dir, f), []byte("PEM"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := e.srv.cfgStore.SaveConfigFile(ctx, "shop", cfgstore.SaveInput{Name: "broker.conf", RelPath: "conf/broker.conf", Template: template, Bindings: bindings}); err != nil {
		t.Fatal(err)
	}
	return e, rd, &monitor.App{Project: "shop", WorkingDir: rd}
}

// Follow-up (b): a legacy config file naming a cert binding by the name an older release gave its row
// resolves to the renamed row; the .ca it names is gated on that row; an old name that several bindings had
// is refused naming each, never guessed; a name no row has, now or before, is still not defined.
func TestLegacyConfigFileOldCertBindingName(t *testing.T) {
	t.Run("resolves to the renamed row", func(t *testing.T) {
		e, rd, app := legacyCertEnv(t, []cfgfile.Binding{{Key: "crt", Source: "cert:web-mqtt-example-com.crt"}, {Key: "key", Source: "cert:web-mqtt-example-com.key"}},
			"cert = {{hm.crt}}\nkey = {{hm.key}}\n", [2]string{"web", "mqtt.example.com"}, [2]string{"web", "other.example.com"})
		if err := e.srv.materializeConfigFiles(app, nil); err != nil {
			t.Fatalf("materialize: %v", err)
		}
		dir := filepath.Join(rd, ".mooring/certs/web/mqtt.example.com")
		if got, want := fileText(filepath.Join(rd, "conf/broker.conf")), "cert = "+filepath.Join(dir, "tls.crt")+"\nkey = "+filepath.Join(dir, "tls.key")+"\n"; got != want {
			t.Fatalf("rendered %q, want %q", got, want)
		}
	})
	t.Run("ca is gated on the renamed row", func(t *testing.T) {
		e, _, app := legacyCertEnv(t, []cfgfile.Binding{{Key: "ca", Source: "cert:web-mqtt-example-com.ca"}}, "ca = {{hm.ca}}\n", [2]string{"web", "mqtt.example.com"})
		err := e.srv.materializeConfigFiles(app, nil)
		if err == nil || !strings.Contains(err.Error(), "required cert tls.ca not present yet") {
			t.Fatalf("materialize = %v, want the tls.ca gate", err)
		}
	})
	const ambiguous = `cert binding "web-mqtt-example-com" is ambiguous: an older release gave that name to service "web"'s cert binding on mqtt-example.com, service "web"'s cert binding on mqtt.example.com and service "web-mqtt"'s cert binding on example.com — use one of their current names: web_AT_mqtt-example_com, web_AT_mqtt_example_com, web-mqtt_AT_example_com`
	t.Run("an old name several bindings had", func(t *testing.T) {
		e, rd, app := legacyCertEnv(t, []cfgfile.Binding{{Key: "crt", Source: "cert:web-mqtt-example-com.crt"}}, "cert = {{hm.crt}}\n",
			[2]string{"web", "mqtt.example.com"}, [2]string{"web", "mqtt-example.com"}, [2]string{"web-mqtt", "example.com"})
		err := e.srv.materializeConfigFiles(app, nil)
		if err == nil || !strings.Contains(err.Error(), ambiguous) {
			t.Fatalf("materialize = %v, want %q", err, ambiguous)
		}
		if !gone(filepath.Join(rd, "conf/broker.conf")) {
			t.Fatal("nothing may be written")
		}
	})
	t.Run("a row still under the old name", func(t *testing.T) {
		e, rd, app := legacyCertEnv(t, []cfgfile.Binding{{Key: "crt", Source: "cert:web-mqtt-example-com.crt"}}, "cert = {{hm.crt}}\n",
			[2]string{"web", "mqtt-example.com"}, [2]string{"web-mqtt", "example.com"})
		// The last writer's row, as an older release left it: that row is the one meant.
		if err := e.srv.cfgStore.SaveCertBinding(context.Background(), "shop", cfgstore.CertBinding{BindingName: "web-mqtt-example-com", Hostname: "mqtt.example.com",
			SyncDirRel: definition.ManagedCertDir("web", "mqtt.example.com"), Required: true}); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(rd, ".mooring/certs/web/mqtt.example.com")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"tls.crt", "tls.key"} {
			if err := os.WriteFile(filepath.Join(dir, f), []byte("PEM"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := e.srv.materializeConfigFiles(app, nil); err != nil {
			t.Fatalf("materialize: %v", err)
		}
		if got, want := fileText(filepath.Join(rd, "conf/broker.conf")), "cert = "+filepath.Join(dir, "tls.crt")+"\n"; got != want {
			t.Fatalf("rendered %q, want %q", got, want)
		}
	})
	t.Run("a name no row had", func(t *testing.T) {
		e, _, app := legacyCertEnv(t, []cfgfile.Binding{{Key: "crt", Source: "cert:api-mqtt-example-com.crt"}}, "cert = {{hm.crt}}\n", [2]string{"web", "mqtt.example.com"})
		if err := e.srv.materializeConfigFiles(app, nil); err == nil || !strings.Contains(err.Error(), `cert binding "api-mqtt-example-com" not defined`) {
			t.Fatalf("materialize = %v", err)
		}
	})
	t.Run("legacy form rows get no old name", func(t *testing.T) {
		e, _, app := legacyCertEnv(t, []cfgfile.Binding{{Key: "crt", Source: "cert:web-mqtt-example-com.crt"}}, "cert = {{hm.crt}}\n")
		if err := e.srv.cfgStore.SaveCertBinding(context.Background(), "shop", cfgstore.CertBinding{BindingName: "mine", Hostname: "mqtt.example.com", SyncDirRel: "certs/web/mqtt.example.com"}); err != nil {
			t.Fatal(err)
		}
		if err := e.srv.materializeConfigFiles(app, nil); err == nil || !strings.Contains(err.Error(), `cert binding "web-mqtt-example-com" not defined`) {
			t.Fatalf("materialize = %v", err)
		}
	})
}

// Follow-up (b), migration: moving such a legacy config file into the definition maps the old name to the
// renamed row's hostname, and refuses an old name several bindings had (the legacy file is kept).
func TestLegacyConfigFileMigrateOldCertBindingName(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rows    [][2]string
		wantErr string
	}{
		{"one binding", [][2]string{{"web", "mqtt.example.com"}}, ""},
		{"several", [][2]string{{"web", "mqtt.example.com"}, {"web-mqtt", "example.com"}}, `migration rejected: cert binding "web-mqtt-example-com" is ambiguous: an older release gave that name to service "web"'s cert binding on mqtt.example.com and service "web-mqtt"'s cert binding on example.com — use one of their current names: web_AT_mqtt_example_com, web-mqtt_AT_example_com`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := redirectEnv(t)
			ctx := context.Background()
			plain := parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs}\n")
			if err := e.srv.applyDefinition(ctx, "shop", plain, "git deploy: x", testDeploySHA); err != nil {
				t.Fatal(err)
			}
			for _, r := range tc.rows {
				if err := e.srv.cfgStore.SaveCertBinding(ctx, "shop", cfgstore.CertBinding{BindingName: certBindingKey(r[0], r[1]), Hostname: r[1], SyncDirRel: definition.ManagedCertDir(r[0], r[1]), Required: true}); err != nil {
					t.Fatal(err)
				}
			}
			if err := e.srv.cfgStore.SaveConfigFile(ctx, "shop", cfgstore.SaveInput{Name: "broker.conf", RelPath: "conf/broker.conf", Template: "cert = {{hm.crt}}\n",
				Bindings: []cfgfile.Binding{{Key: "crt", Source: "cert:web-mqtt-example-com.crt"}}}); err != nil {
				t.Fatal(err)
			}
			code, body := postForm(t, e.srv.handleConfigFileMigrate, "shop", url.Values{"name": {"broker.conf"}, "service": {"web"}, "mount": {"/etc/broker.conf"}})
			if tc.wantErr != "" {
				if code != http.StatusUnprocessableEntity || body != tc.wantErr+"\n" {
					t.Fatalf("migrate: %d %q, want 422 %q", code, body, tc.wantErr)
				}
				if files, _ := e.srv.cfgStore.ConfigFiles("shop"); len(files) != 1 {
					t.Fatal("the legacy file must be kept")
				}
				return
			}
			if code != http.StatusSeeOther {
				t.Fatalf("migrate: %d %q", code, body)
			}
			cur, err := e.srv.defStore.Current("shop")
			if err != nil || cur == nil {
				t.Fatal(err)
			}
			cfs := cur.Spec.Compose.Services["web"].ConfigFiles
			if len(cfs) != 1 || cfs[0].Bindings["crt"].Cert != "mqtt.example.com.crt" {
				t.Fatalf("migrated config files = %+v", cfs)
			}
		})
	}
}
