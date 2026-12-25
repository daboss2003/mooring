package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/session"
	"github.com/daboss2003/mooring/internal/store"
)

// dashboardRouteServer is a Server with a route store and the given config.
func dashboardRouteServer(t *testing.T, cfg *config.Config) *Server {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &Server{cfg: cfg, db: db, edgeRoutes: edge.NewRouteStore(db), log: quietWebLog()}
}

func routeDef(routes ...definition.Route) *definition.Definition {
	d := &definition.Definition{}
	d.Spec.Edge.Routes = routes
	return d
}

func storedHosts(t *testing.T, s *Server) []string {
	t.Helper()
	routes, err := s.edgeRoutes.List()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range routes {
		out = append(out, r.AppID+" "+r.Hostname)
	}
	return out
}

// A route on the dashboard's hostname is refused on every ingest path (applyRoutes), whatever its case
// and whether the dashboard hostname is set directly (admin.hostname) or as admin.subdomain under the
// default base domain. The app's stored routes stay as they were. Without a dashboard hostname
// (reached through the SSH tunnel only) nothing is refused.
func TestApplyRoutesRefusesDashboardHostname(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		admin config.AdminConfig
		def   func() *definition.Definition
		host  string
	}{
		{"admin.hostname", config.AdminConfig{Hostname: "Admin.Example.COM"},
			func() *definition.Definition {
				return routeDef(definition.Route{Hostname: "admin.example.com", Service: "web", Port: 8080})
			}, "admin.example.com"},
		{"admin.subdomain", config.AdminConfig{Subdomain: "admin"},
			func() *definition.Definition {
				return routeDef(definition.Route{Subdomain: "admin", Service: "web", Port: 8080})
			}, "admin.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := dashboardRouteServer(t, &config.Config{Admin: tc.admin, Edge: config.EdgeConfig{BaseDomain: "example.com"}})
			if err := s.applyRoutes(ctx, "shop", routeDef(definition.Route{Hostname: "app.example.com", Service: "web", Port: 8080})); err != nil {
				t.Fatal(err)
			}
			def := tc.def()
			if err := s.expandSubdomains(def); err != nil {
				t.Fatal(err)
			}
			def.Spec.Edge.Routes = append([]definition.Route{{Hostname: "www.example.com", Service: "web", Port: 8080}}, def.Spec.Edge.Routes...)
			err := s.applyRoutes(ctx, "shop", def)
			want := `route "` + tc.host + `" is the dashboard hostname — pick a different one`
			if err == nil || err.Error() != want {
				t.Fatalf("applyRoutes = %v, want %q", err, want)
			}
			if got := storedHosts(t, s); len(got) != 1 || got[0] != "shop app.example.com" {
				t.Fatalf("a refused apply must leave the stored routes unchanged, got %v", got)
			}
		})
	}

	s := dashboardRouteServer(t, &config.Config{Edge: config.EdgeConfig{BaseDomain: "example.com"}})
	if err := s.applyRoutes(ctx, "shop", routeDef(definition.Route{Hostname: "admin.example.com", Service: "web", Port: 8080})); err != nil {
		t.Fatalf("without a dashboard hostname nothing is refused: %v", err)
	}
	if err := (&Server{}).dashboardHostnameConflict("admin.example.com"); err != nil {
		t.Fatalf("no config: %v", err)
	}
}

// A dashboard move saved in the settings (it applies at the next start) is refused too, as is the
// hostname the dashboard has now.
func TestApplyRoutesRefusesPendingDashboardHostname(t *testing.T) {
	ctx := context.Background()
	s := dashboardRouteServer(t, &config.Config{Admin: config.AdminConfig{Subdomain: "admin"}, Edge: config.EdgeConfig{BaseDomain: "example.com"}})
	moved := *s.cfg
	moved.Edge.BaseDomain = "new.example.com"
	s.SetLive(&moved)

	for _, host := range []string{"admin.new.example.com", "ADMIN.example.com"} {
		err := s.applyRoutes(ctx, "shop", routeDef(definition.Route{Hostname: host, Service: "web", Port: 8080}))
		want := `route "` + host + `" is the dashboard hostname — pick a different one`
		if err == nil || err.Error() != want {
			t.Fatalf("%s: applyRoutes = %v, want %q", host, err, want)
		}
	}
	if got := storedHosts(t, s); len(got) != 0 {
		t.Fatalf("refused routes were stored: %v", got)
	}
	if err := s.applyRoutes(ctx, "shop", routeDef(definition.Route{Hostname: "app.new.example.com", Service: "web", Port: 8080})); err != nil {
		t.Fatalf("another hostname under the new base domain: %v", err)
	}
}

// The git deploy refuses a route on the dashboard hostname right after the subdomains are expanded:
// nothing is generated, built or started and no route is stored.
func TestDeployRefusesDashboardHostnameBeforeBuild(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.cfg.Edge.BaseDomain = "example.com"
	e.srv.cfg.Admin.Hostname = "Admin.Example.com"
	slug := "shop"
	yaml := repoMooringYAML + "  edge:\n    routes:\n      - subdomain: admin\n        service: web\n        port: 80\n"
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir(slug), yaml)
	cfg := configureRepo(t, e, slug, sha)

	_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {})
	want := `route "admin.example.com" is the dashboard hostname — pick a different one`
	if err == nil || err.Error() != want {
		t.Fatalf("deploy = %v, want %q", err, want)
	}
	if got, _, _ := e.srv.gitStore.Get(context.Background(), slug); got.UpdateState != "update_blocked" {
		t.Errorf("state = %q, want update_blocked", got.UpdateState)
	}
	if _, serr := os.Stat(appComposeFile(e.srv, slug)); serr == nil {
		t.Error("the refusal must come before the compose is generated")
	}
	if got := storedHosts(t, e.srv); len(got) != 0 {
		t.Errorf("no route may be stored: %v", got)
	}

	// Another hostname goes on (to the disabled write plane here).
	e.srv.cfg.Admin.Hostname = "dash.example.com"
	cfg = configureRepo(t, e, slug, sha)
	if _, err = e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {}); err == nil || strings.Contains(err.Error(), "dashboard hostname") {
		t.Fatalf("a route on another hostname must not be refused (the disabled write plane fails later), got %v", err)
	}
}

// The managed ntfy route doesn't go through applyRoutes: its own form refuses the dashboard hostname
// before the container starts.
func TestManagedNtfyRefusesDashboardHostname(t *testing.T) {
	// Intentional: no docker on PATH. ntfy.EnsureRunning runs through RunInternal, which a disabled write
	// plane doesn't stop: a provision that got past every check would start a real container.
	t.Setenv("PATH", t.TempDir())
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.cfg.Admin.Hostname = "admin.example.com"
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	// A managed ntfy of another name is configured: a provision that passes the hostname checks stops at
	// the one-instance check, before anything is started.
	existing := []byte(`{"url":"http://127.0.0.1:2586","topic":"alerts","token":"test-token"}`)
	if err := e.srv.alertStore.SaveChannel(context.Background(), "Existing ntfy", "ntfy_managed", existing); err != nil {
		t.Fatal(err)
	}
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(admin.Close)
	e.srv.edgeRecon = edge.NewReconciler(e.srv.edgeRoutes, edge.NewAdmin(admin.Listener.Addr().String()), edge.BaseConfig{
		AdminListen: "127.0.0.1:2019", ACMEEmail: "ops@example.com", ACMECA: "https://acme.example/directory",
	}, quietWebLog())

	provision := func(host string) string {
		form := url.Values{"ntfy_hostname": {host}, "ntfy_topic": {"alerts"}}
		r := httptest.NewRequest("POST", "/alerts/channels", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = r.WithContext(withSession(context.Background(), &session.Session{Username: "operator"}))
		rec := httptest.NewRecorder()
		e.srv.provisionManagedNtfy(rec, r, "Mooring ntfy")
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: status %d", host, rec.Code)
		}
		u, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return u.Query().Get("err")
	}

	if msg := provision("ADMIN.example.com"); msg != `route "admin.example.com" is the dashboard hostname — pick a different one` {
		t.Fatalf("ntfy on the dashboard hostname: err=%q", msg)
	}
	// Another hostname gets past the check, to the one-instance refusal.
	if msg := provision("ntfy.example.com"); !strings.Contains(msg, "A Mooring-hosted ntfy is already configured (Existing ntfy)") {
		t.Fatalf("ntfy on another hostname: err=%q", msg)
	}
	if got := storedHosts(t, e.srv); len(got) != 0 {
		t.Fatalf("no ntfy route may be stored: %v", got)
	}
}
