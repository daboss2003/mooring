package edge

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/store"
)

func guardByHost(t *testing.T, s *RouteStore) map[string]Route {
	t.Helper()
	routes, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Route{}
	for _, r := range routes {
		out[r.Hostname+r.PathPrefix] = r
	}
	return out
}

// path_guard and path_guard_allow round-trip through every write path (ReplaceProject, Save insert,
// Save update) into guard_off and guard_allow, and back through List.
func TestRouteStoreGuardRoundTrip(t *testing.T) {
	s := newRouteStore(t)
	ctx := context.Background()
	r := func(host, prefix string) Route {
		return Route{Hostname: host, PathPrefix: prefix, Upstream: "web:8080", UpstreamScheme: "http", Enabled: true}
	}
	off := r("off.example.com", "")
	off.GuardOff = true
	allow := r("allow.example.com", "/files")
	allow.GuardAllow = []string{"/files/export.sql", "/files/dl/*"}
	if err := s.ReplaceProject(ctx, "shop", []Route{r("app.example.com", ""), off, allow}); err != nil {
		t.Fatal(err)
	}
	saved := r("saved.example.com", "")
	saved.AppID, saved.GuardAllow = "blog", []string{"/backup.sql"}
	if err := s.Save(ctx, saved); err != nil {
		t.Fatal(err)
	}
	got := guardByHost(t, s)
	for key, want := range map[string]struct {
		off   bool
		allow []string
	}{
		"app.example.com":         {false, nil},
		"off.example.com":         {true, nil},
		"allow.example.com/files": {false, []string{"/files/export.sql", "/files/dl/*"}},
		"saved.example.com":       {false, []string{"/backup.sql"}},
	} {
		if got[key].GuardOff != want.off || !reflect.DeepEqual(got[key].GuardAllow, want.allow) {
			t.Errorf("%s: GuardOff=%v GuardAllow=%q, want %v %q", key, got[key].GuardOff, got[key].GuardAllow, want.off, want.allow)
		}
	}
	cols := map[string][2]any{}
	rows, err := s.db.Query(`SELECT hostname, guard_off, guard_allow FROM app_routes`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var h, a string
		var o int
		if err := rows.Scan(&h, &o, &a); err != nil {
			t.Fatal(err)
		}
		cols[h] = [2]any{o, a}
	}
	rows.Close() // before the next statement: the store has one connection
	want := map[string][2]any{
		"app.example.com":   {0, ""},
		"off.example.com":   {1, ""},
		"allow.example.com": {0, `["/files/export.sql","/files/dl/*"]`},
		"saved.example.com": {0, `["/backup.sql"]`},
	}
	if !reflect.DeepEqual(cols, want) {
		t.Errorf("(guard_off, guard_allow) = %v, want %v", cols, want)
	}
	// Save updates both.
	up := got["saved.example.com"]
	up.GuardAllow = nil
	up.GuardOff = true
	if err := s.Save(ctx, up); err != nil {
		t.Fatal(err)
	}
	if g := guardByHost(t, s)["saved.example.com"]; !g.GuardOff || g.GuardAllow != nil {
		t.Errorf("Save update: GuardOff=%v GuardAllow=%q", g.GuardOff, g.GuardAllow)
	}
	up.GuardOff, up.GuardAllow = false, []string{"/a.sql", "/b.sql"}
	if err := s.Save(ctx, up); err != nil {
		t.Fatal(err)
	}
	if g := guardByHost(t, s)["saved.example.com"]; g.GuardOff || !reflect.DeepEqual(g.GuardAllow, []string{"/a.sql", "/b.sql"}) {
		t.Errorf("Save update: GuardOff=%v GuardAllow=%q", g.GuardOff, g.GuardAllow)
	}
	// A redeploy replaces them.
	if err := s.ReplaceProject(ctx, "shop", []Route{r("off.example.com", "")}); err != nil {
		t.Fatal(err)
	}
	if g := guardByHost(t, s)["off.example.com"]; g.GuardOff {
		t.Error("ReplaceProject must rewrite guard_off")
	}
}

// Neither write path stores an allow list ValidateGuardAllow refuses, or path_guard: false with one.
func TestRouteStoreGuardRefusesBadAllow(t *testing.T) {
	s := newRouteStore(t)
	ctx := context.Background()
	for _, r := range []Route{
		{Hostname: "a.example.com", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, GuardAllow: []string{"/a/../b"}},
		{Hostname: "a.example.com", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, GuardAllow: []string{"/*"}},
		{Hostname: "a.example.com", PathPrefix: "/p", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, GuardAllow: []string{"/q.sql"}},
		{Hostname: "a.example.com", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, GuardOff: true, GuardAllow: []string{"/x.sql"}},
		{Hostname: "a.example.com", PathPrefix: "/p", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, GuardAllow: []string{"/p/*"}},
		{Hostname: "a.example.com", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, GuardAllow: []string{"/dl\u202e/*"}},
	} {
		if err := s.ReplaceProject(ctx, "shop", []Route{r}); err == nil {
			t.Errorf("ReplaceProject stored %+v", r)
		}
		r.AppID = "shop"
		if err := s.Save(ctx, r); err == nil {
			t.Errorf("Save stored %+v", r)
		}
	}
	if routes, _ := s.List(); len(routes) != 0 {
		t.Errorf("%d routes stored", len(routes))
	}
}

// Upgrade: a route stored before migration 0048 reads back guarded, with no allow list, so every
// existing app is guarded after the upgrade without a redeploy.
func TestRouteStoreGuardMigrationGuardsStoredRoutes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var applied int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_meta WHERE name = '0048_app_routes_path_guard.sql'`).Scan(&applied); err != nil || applied != 1 {
		t.Fatalf("migration 0048 not recorded: %d %v", applied, err)
	}
	for _, c := range []string{"guard_allow", "guard_off"} {
		if _, err := db.Exec(`ALTER TABLE app_routes DROP COLUMN ` + c); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO app_routes(app_id, hostname, upstream, upstream_scheme, path_prefix, redirect_http, http_plain, hsts, security_headers, enabled, tls_ca, lb, catch_all, created_at)
		VALUES('shop', 'old.example.com', 'web:8080', 'http', '', 1, 0, 1, 1, 1, '', '', 0, 0),
		      ('shop', 'old.example.com', 'web:8080', 'http', '/api', 1, 1, 0, 0, 1, '', '', 0, 0)`); err != nil {
		t.Fatal(err)
	}
	mig, err := os.ReadFile(filepath.Join("..", "store", "migrations", "0048_app_routes_path_guard.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(mig)); err != nil {
		t.Fatalf("migration 0048 on an existing table: %v", err)
	}
	routes, err := NewRouteStore(db).List()
	if err != nil || len(routes) != 2 {
		t.Fatalf("list after migration: %v %d", err, len(routes))
	}
	for i := range routes {
		if routes[i].GuardOff || routes[i].GuardAllow != nil {
			t.Errorf("route %q %q stored before the upgrade: GuardOff=%v GuardAllow=%q, want guarded", routes[i].Hostname, routes[i].PathPrefix, routes[i].GuardOff, routes[i].GuardAllow)
		}
		routes[i].Pool = []string{"172.18.0.5:8080"}
	}
	out, err := Render(baseCfg(), routes, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/.env", "/api/.env"} {
		if res := rdServe(t, out, rdReq{host: "old.example.com", path: target, tls: true}); res.kind != "404" || !res.guard {
			t.Errorf("%s on a pre-upgrade route: got %s guard=%v, want the guard", target, res.kind, res.guard)
		}
	}
}

// A guard_allow value that isn't a valid allow list, read back, fails closed: the route is guarded
// with no allow entries (the edge keeps rendering every other route), and the store says so.
func TestRouteStoreGuardMalformedAllowFailsClosed(t *testing.T) {
	s := newRouteStore(t)
	var logs bytes.Buffer
	s.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	ctx := context.Background()
	if err := s.ReplaceProject(ctx, "shop", []Route{
		{Hostname: "app.example.com", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, GuardAllow: []string{"/export.sql"}},
		{Hostname: "ok.example.com", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, GuardAllow: []string{"/export.sql"}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		allow string
		off   int
	}{
		{`not json`, 0},
		{`{"a":1}`, 0},
		{`["/export.sql", 1]`, 0},
		{`["/a/../.env"]`, 0},
		{`["/*"]`, 0},
		{`["/dl\u202e/*"]`, 0}, // a bidi override, in JSON's own escape
		{`["/dl\u0085/*"]`, 0},
		{`"/export.sql"`, 0},
		{`["/export.sql"]`, 1}, // path_guard: false with an allow list: never written
		{`["/export.sql"]`, 2}, // only 1 turns the guard off
	} {
		logs.Reset()
		if _, err := s.db.Exec(`UPDATE app_routes SET guard_allow = ?, guard_off = ? WHERE hostname = 'app.example.com'`, c.allow, c.off); err != nil {
			t.Fatal(err)
		}
		got := guardByHost(t, s)
		if r := got["app.example.com"]; r.GuardOff || r.GuardAllow != nil {
			t.Errorf("guard_allow %q guard_off %d: GuardOff=%v GuardAllow=%q, want guarded with no allow list", c.allow, c.off, r.GuardOff, r.GuardAllow)
		}
		if r := got["ok.example.com"]; !reflect.DeepEqual(r.GuardAllow, []string{"/export.sql"}) {
			t.Errorf("another route lost its allow list: %q", r.GuardAllow)
		}
		if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "app.example.com") {
			t.Errorf("guard_allow %q guard_off %d: no warning naming the route: %q", c.allow, c.off, logs.String())
		}
		if strings.Contains(logs.String(), "ok.example.com") {
			t.Errorf("a warning for a good row: %q", logs.String())
		}
		// List runs at every reconcile: the same bad value is reported once.
		logs.Reset()
		if _, err := s.List(); err != nil {
			t.Fatal(err)
		}
		if logs.Len() != 0 {
			t.Errorf("guard_allow %q warned again: %q", c.allow, logs.String())
		}
	}
	// '' and an empty array are no allow list, without a warning.
	for _, v := range []string{``, `[]`} {
		logs.Reset()
		if _, err := s.db.Exec(`UPDATE app_routes SET guard_allow = ?, guard_off = 0 WHERE hostname = 'app.example.com'`, v); err != nil {
			t.Fatal(err)
		}
		if r := guardByHost(t, s)["app.example.com"]; r.GuardOff || r.GuardAllow != nil || logs.Len() != 0 {
			t.Errorf("guard_allow %q: GuardOff=%v GuardAllow=%q log %q", v, r.GuardOff, r.GuardAllow, logs.String())
		}
	}
}
