package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/session"
)

const staleBlogBindingYAML = "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: blog}\nspec:\n  compose:\n    source: generated\n    services:\n" +
	"      web:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs/mqtt}\n"

const staleEditRefusal = "mooring.yaml changed meanwhile (another save or a deploy) — reload the page and try again"

// postConfigFile runs the per-service config-file save with def as the definition the handler read.
func postConfigFile(t *testing.T, e *testEnv, def *definition.Definition, project string) (int, string) {
	t.Helper()
	form := url.Values{"service": {"web"}, "mount": {"/etc/app/app.conf"}, "template": {"x = 1\n"}}
	r := httptest.NewRequest("POST", "/apps/"+project+"/config-files", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("project", project)
	r = r.WithContext(withSession(context.Background(), &session.Session{Username: "operator"}))
	rec := httptest.NewRecorder()
	e.srv.saveCanonicalConfigFile(rec, r, def, project)
	return rec.Code, rec.Body.String()
}

func storedBlogWeb(t *testing.T, e *testEnv) definition.Service {
	t.Helper()
	cur, err := e.srv.defStore.Current("blog")
	if err != nil || cur == nil {
		t.Fatalf("Current: %v %v", cur, err)
	}
	return cur.Spec.Compose.Services["web"]
}

// Two dashboard editors of one app: a config-file save that read the definition before a cert-binding delete
// finished is refused and stores nothing, so it can't put the deleted binding back without its row. After a
// reload the same save works and the binding stays deleted.
func TestStaleEditorCannotRestoreDeletedBinding(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	d := parseDef(t, staleBlogBindingYAML)
	if err := e.srv.registerCertBindings(ctx, "blog", d, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "blog", d, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	stale, err := e.srv.configDef("blog") // the config-file handler's read
	if err != nil {
		t.Fatal(err)
	}
	if code, body := postForm(t, e.srv.handleCertBindingDelete, "blog", url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}}); code != http.StatusSeeOther {
		t.Fatalf("delete: %d %q", code, body)
	}
	versions := definitionVersions(t, e, "blog")

	code, body := postConfigFile(t, e, stale, "blog")
	if code != http.StatusUnprocessableEntity || body != "config file rejected: "+staleEditRefusal+"\n" {
		t.Fatalf("stale save = %d %q, want 422 with the reload refusal", code, body)
	}
	if n := definitionVersions(t, e, "blog"); n != versions {
		t.Fatalf("a refused save stored a version: %d -> %d", versions, n)
	}
	web := storedBlogWeb(t, e)
	if len(web.CertBindings) != 0 || len(web.ConfigFiles) != 0 {
		t.Fatalf("stored service after the refused save: bindings %+v config files %+v", web.CertBindings, web.ConfigFiles)
	}
	if rows := bindingNamesOf(t, e, "blog"); len(rows) != 0 {
		t.Fatalf("rows = %v", rows)
	}

	fresh, err := e.srv.configDef("blog")
	if err != nil {
		t.Fatal(err)
	}
	if code, body := postConfigFile(t, e, fresh, "blog"); code != http.StatusSeeOther {
		t.Fatalf("save after a reload = %d %q", code, body)
	}
	web = storedBlogWeb(t, e)
	if len(web.CertBindings) != 0 || len(web.ConfigFiles) != 1 {
		t.Fatalf("stored service after the save: bindings %+v config files %+v", web.CertBindings, web.ConfigFiles)
	}
}

// applyDefinition refuses a definition read before the newest version with the reload text, before any
// projection is applied; a git deploy (a definition parsed from the repo) is never checked, and an editor
// that read before it is refused afterwards.
func TestApplyDefinitionStaleReadRefused(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	if err := e.srv.applyDefinition(ctx, "shop", parseDef(t, shopRoutesYAML), "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	stale, err := e.srv.defStore.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	other, err := e.srv.defStore.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	other.Spec.Scaling = []definition.Scaling{{Service: "web", Max: 3}}
	if err := e.srv.applyDefinition(ctx, "shop", other, "dashboard: scaling web", ""); err != nil {
		t.Fatalf("a save from the newest version: %v", err)
	}

	// The stale copy would move the route; it is refused before the routes are replaced.
	stale.Spec.Edge.Routes[0].Hostname = "www.example.com"
	err = e.srv.applyDefinition(ctx, "shop", stale, "dashboard: config-file web /x", "")
	if err == nil || err.Error() != staleEditRefusal || !errors.Is(err, errDefinitionChanged) {
		t.Fatalf("stale apply = %v, want %q", err, staleEditRefusal)
	}
	if got := storedHosts(t, e.srv); len(got) != 1 || got[0] != "shop mqtt.example.com" {
		t.Fatalf("a refused apply changed the routes: %v", got)
	}

	// A git deploy stores whatever was saved since, and an editor that read before it is refused.
	before, err := e.srv.defStore.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "shop", parseDef(t, shopRoutesYAML), "git deploy: 2", testDeploySHA); err != nil {
		t.Fatalf("git deploy after a dashboard save: %v", err)
	}
	if err := e.srv.applyDefinition(ctx, "shop", before, "dashboard: scaling web", ""); err == nil || err.Error() != staleEditRefusal {
		t.Fatalf("an editor that read before the deploy = %v, want %q", err, staleEditRefusal)
	}
	cur, err := e.srv.defStore.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	if len(cur.Spec.Scaling) != 0 {
		t.Fatalf("the deploy's definition must be the newest, got scaling %+v", cur.Spec.Scaling)
	}
}
