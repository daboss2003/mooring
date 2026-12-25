package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/session"
)

const otherAppsMsg = ` is used by app "blog" — a cert binding can only name this app's own hostnames or one no other app uses`

// certOwnersServer is a test server whose dashboard is at admin.example.com, where app "blog" routes
// www.example.com (on a path) and binds mqtt.example.com, and app "shop" routes own.example.com.
func certOwnersServer(t *testing.T) *testEnv {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.cfg.Admin.Hostname = "Admin.Example.com"
	ctx := context.Background()
	if err := e.srv.edgeRoutes.ReplaceProject(ctx, "blog", []edge.Route{{Hostname: "www.example.com", PathPrefix: "/blog", Upstream: "web:80", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.edgeRoutes.ReplaceProject(ctx, "shop", []edge.Route{{Hostname: "own.example.com", Upstream: "web:80", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.cfgStore.SaveCertBinding(ctx, "blog", cfgstore.CertBinding{BindingName: "emqx-mqtt", Hostname: "mqtt.example.com", SyncDirRel: ".mooring/certs/emqx/mqtt.example.com", Required: true}); err != nil {
		t.Fatal(err)
	}
	return e
}

// certRefusals is each refused hostname with the refusal it gets.
var certRefusals = []struct{ host, want string }{
	{"admin.example.com", `cert_binding "admin.example.com" is the dashboard hostname — pick a different one`},
	{"www.example.com", `cert_binding "www.example.com"` + otherAppsMsg},
	{"mqtt.example.com", `cert_binding "mqtt.example.com"` + otherAppsMsg},
}

func certBindingDef(t *testing.T, hosts ...string) *definition.Definition {
	t.Helper()
	y := "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n" +
		"      web:\n        image: nginx:1.27\n        cert_bindings:\n"
	for _, h := range hosts {
		y += "          - {hostname: " + h + ", mount: /etc/certs/" + h + "}\n"
	}
	d, err := definition.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// fakeCaddyLeaves is a Caddy certificate store holding a leaf for each host.
func fakeCaddyLeaves(t *testing.T, hosts ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, h := range hosts {
		dir := filepath.Join(root, "acme", h)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, ext := range []string{".crt", ".key"} {
			if err := os.WriteFile(filepath.Join(dir, h+ext), []byte("PEM"+ext), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

func storedCertHosts(t *testing.T, e *testEnv, project string) []string {
	t.Helper()
	cbs, err := e.srv.cfgStore.CertBindings(project)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, cb := range cbs {
		out = append(out, cb.Hostname)
	}
	return out
}

// A git deploy refuses a cert binding on the dashboard hostname or on a hostname another app routes
// (any path) or binds, before anything is generated, built or stored.
func TestDeployRefusesCertBindingBeforeBuild(t *testing.T) {
	for _, tc := range certRefusals {
		t.Run(tc.host, func(t *testing.T) {
			e := certOwnersServer(t)
			e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
			e.srv.caddyCertRoot = fakeCaddyLeaves(t, tc.host)
			yaml := repoMooringYAML + "        cert_bindings: [{hostname: " + tc.host + ", mount: /etc/certs}]\n"
			sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), yaml)
			cfg := configureRepo(t, e, "shop", sha)
			_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {})
			if err == nil || err.Error() != tc.want {
				t.Fatalf("deploy = %v, want %q", err, tc.want)
			}
			if got, _, _ := e.srv.gitStore.Get(context.Background(), "shop"); got.UpdateState != "update_blocked" {
				t.Errorf("state = %q, want update_blocked", got.UpdateState)
			}
			if _, serr := os.Stat(appComposeFile(e.srv, "shop")); serr == nil {
				t.Error("the refusal must come before the compose is generated")
			}
			// Before anything is written into the app's directory (Dockerfiles, config and secret files).
			if _, serr := os.Stat(e.srv.appRunDir("shop")); serr == nil {
				t.Error("the refusal must come before the app's directory is written")
			}
			if got := storedCertHosts(t, e, "shop"); len(got) != 0 {
				t.Errorf("no cert binding may be stored: %v", got)
			}
		})
	}
}

// The app's own route hostname is allowed: the deploy registers the binding and copies the key, then
// goes on (to the disabled write plane here).
func TestDeployAllowsCertBindingOnOwnRoute(t *testing.T) {
	e := certOwnersServer(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "own.example.com")
	yaml := repoMooringYAML + "        cert_bindings: [{hostname: own.example.com, mount: /etc/certs}]\n"
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), yaml)
	cfg := configureRepo(t, e, "shop", sha)
	_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {})
	if err == nil || strings.Contains(err.Error(), "cert_binding") {
		t.Fatalf("the app's own hostname must not be refused (the disabled write plane fails later), got %v", err)
	}
	if got := storedCertHosts(t, e, "shop"); len(got) != 1 || got[0] != "own.example.com" {
		t.Errorf("stored cert bindings = %v", got)
	}
	key := filepath.Join(e.srv.appRunDir("shop"), filepath.FromSlash(definition.ManagedCertDir("web", "own.example.com")), "tls.key")
	if _, err := os.Stat(key); err != nil {
		t.Errorf("the key must be copied for the app's own hostname: %v", err)
	}
}

// registerCertBindings refuses before it writes anything: a good binding next to a refused one is not
// stored either.
func TestRegisterCertBindingsRefusesAndWritesNothing(t *testing.T) {
	for _, tc := range certRefusals {
		e := certOwnersServer(t)
		err := e.srv.registerCertBindings(context.Background(), "shop", certBindingDef(t, "own.example.com", tc.host), func(string) {})
		if err == nil || err.Error() != tc.want {
			t.Fatalf("%s: registerCertBindings = %v, want %q", tc.host, err, tc.want)
		}
		if got := storedCertHosts(t, e, "shop"); len(got) != 0 {
			t.Fatalf("%s: nothing may be stored, got %v", tc.host, got)
		}
	}
	e := certOwnersServer(t)
	if err := e.srv.registerCertBindings(context.Background(), "shop", certBindingDef(t, "own.example.com", "api.example.com"), func(string) {}); err != nil {
		t.Fatalf("the app's own and an unused hostname: %v", err)
	}
	if got := storedCertHosts(t, e, "shop"); len(got) != 2 {
		t.Fatalf("stored = %v", got)
	}
}

// The dashboard cert-binding form answers 422 with the refusal, on the canonical and the legacy path,
// and saves nothing.
func TestCertBindingFormRefuses(t *testing.T) {
	post := func(e *testEnv, form url.Values) (int, string) {
		r := httptest.NewRequest("POST", "/apps/shop/cert-bindings", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("project", "shop")
		r = r.WithContext(withSession(context.Background(), &session.Session{Username: "operator"}))
		rec := httptest.NewRecorder()
		e.srv.handleCertBindingSave(rec, r)
		body, _ := io.ReadAll(rec.Result().Body)
		return rec.Code, string(body)
	}
	for _, tc := range certRefusals {
		// Legacy: no canonical definition.
		e := certOwnersServer(t)
		code, body := post(e, url.Values{"binding_name": {"web_cert"}, "hostname": {tc.host}, "sync_dir_rel": {"certs"}})
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, tc.want) {
			t.Errorf("legacy %s: got %d %q", tc.host, code, body)
		}
		if got := storedCertHosts(t, e, "shop"); len(got) != 0 {
			t.Errorf("legacy %s: stored %v", tc.host, got)
		}

		// Canonical: the app's definition stays as it was.
		e = certOwnersServer(t)
		ds := definition.NewStore(e.srv.db, make([]byte, 32))
		e.srv.defStore = ds
		saveOpsDef(t, ds, "  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n")
		before, _ := ds.List("shop")
		code, body = post(e, url.Values{"service": {"web"}, "hostname": {tc.host}, "mount": {"/etc/certs"}})
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, tc.want) {
			t.Errorf("canonical %s: got %d %q", tc.host, code, body)
		}
		if after, _ := ds.List("shop"); len(after) != len(before) {
			t.Errorf("canonical %s: a definition version was written", tc.host)
		}
	}
	// Any case is the same hostname (a mooring.yaml hostname is lower case; the legacy form takes any).
	e := certOwnersServer(t)
	for _, host := range []string{"MQTT.Example.com", "WWW.Example.com"} {
		if code, body := post(e, url.Values{"binding_name": {"web_cert"}, "hostname": {host}, "sync_dir_rel": {"certs"}}); code != http.StatusUnprocessableEntity ||
			!strings.Contains(body, `cert_binding "`+host+`"`+otherAppsMsg) {
			t.Errorf("legacy %s: got %d %q", host, code, body)
		}
	}
	// The app's own route hostname is accepted.
	e = certOwnersServer(t)
	if code, body := post(e, url.Values{"binding_name": {"web_cert"}, "hostname": {"own.example.com"}, "sync_dir_rel": {"certs"}}); code != http.StatusSeeOther {
		t.Fatalf("own hostname: got %d %q", code, body)
	}
}

// Every copy checks again: a binding stored before the upgrade on the dashboard hostname or on another
// app's hostname copies no key, and the error names why. The app's own hostname is still copied.
func TestSyncCertBindingsRefusesStoredBinding(t *testing.T) {
	for _, tc := range certRefusals {
		e := certOwnersServer(t)
		e.srv.caddyCertRoot = fakeCaddyLeaves(t, "own.example.com", tc.host)
		rd := t.TempDir()
		err := e.srv.syncCertBindings(rd, certBindingDef(t, "own.example.com", tc.host))
		if err == nil || err.Error() != tc.want {
			t.Fatalf("%s: syncCertBindings = %v, want %q", tc.host, err, tc.want)
		}
		_ = filepath.WalkDir(rd, func(p string, d os.DirEntry, _ error) error {
			if d != nil && d.Name() == "tls.key" {
				t.Errorf("%s: a key was copied: %s", tc.host, p)
			}
			return nil
		})
	}
	e := certOwnersServer(t)
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "own.example.com")
	rd := t.TempDir()
	if err := e.srv.syncCertBindings(rd, certBindingDef(t, "own.example.com")); err != nil {
		t.Fatalf("own hostname: %v", err)
	}
	if _, err := os.Stat(filepath.Join(rd, filepath.FromSlash(definition.ManagedCertDir("web", "own.example.com")), "tls.key")); err != nil {
		t.Fatalf("own hostname: key not copied: %v", err)
	}
}
