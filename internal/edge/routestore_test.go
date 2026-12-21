package edge

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/daboss2003/mooring/internal/store"
)

func newRouteStore(t *testing.T) *RouteStore {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return NewRouteStore(db)
}

func TestRouteStoreRoundTripAndRender(t *testing.T) {
	s := newRouteStore(t)
	ctx := context.Background()
	if err := s.Save(ctx, Route{Hostname: "App.Example.com", Upstream: "shop-web:8080", UpstreamScheme: "http", HSTS: true, SecurityHeaders: true, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	routes, err := s.List()
	if err != nil || len(routes) != 1 {
		t.Fatalf("list: %v %d", err, len(routes))
	}
	if routes[0].Hostname != "app.example.com" { // normalized lowercase
		t.Errorf("hostname not normalized: %q", routes[0].Hostname)
	}
	// The stored set renders to a valid config.
	if _, err := Render(baseCfg(), routes, nil); err != nil {
		t.Fatalf("render stored routes: %v", err)
	}
	_ = s.Delete(ctx, routes[0].ID())
	if r, _ := s.List(); len(r) != 0 {
		t.Error("route not deleted")
	}
}

// A catch-all route round-trips (its CatchAll flag + *.apex hostname persist through migration
// 0035), and CatchAllOwner enforces one catch-all per namespace server-wide, regardless of path,
// excluding the owning app itself.
func TestRouteStoreCatchAll(t *testing.T) {
	s := newRouteStore(t)
	ctx := context.Background()
	if err := s.ReplaceProject(ctx, "shop", []Route{
		{Hostname: "*.shop.example.com", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, CatchAll: true},
	}); err != nil {
		t.Fatalf("store catch-all: %v", err)
	}
	routes, err := s.List()
	if err != nil || len(routes) != 1 || !routes[0].CatchAll || routes[0].Hostname != "*.shop.example.com" {
		t.Fatalf("catch-all did not round-trip: %+v err=%v", routes, err)
	}
	if owner, taken, err := s.CatchAllOwner(ctx, "shop.example.com", "other"); err != nil || !taken || owner != "shop" {
		t.Errorf("CatchAllOwner(other) = %q,%v,%v want shop,true,nil", owner, taken, err)
	}
	if _, taken, err := s.CatchAllOwner(ctx, "shop.example.com", "shop"); err != nil || taken {
		t.Errorf("CatchAllOwner must exclude the owning app itself (taken=%v)", taken)
	}
	if _, taken, err := s.CatchAllOwner(ctx, "unclaimed.example.com", "x"); err != nil || taken {
		t.Errorf("unexpected catch-all owner for an unclaimed namespace (taken=%v)", taken)
	}
}

// One catch-all per namespace, server-wide — enforced INSIDE ReplaceProject's transaction, so a
// second app claiming the same apex on a DIFFERENT path (which UNIQUE(hostname,path_prefix) does not
// catch) is still refused, and the original owner survives (Finding 4).
func TestRouteStoreCatchAllOnePerNamespace(t *testing.T) {
	s := newRouteStore(t)
	ctx := context.Background()
	if err := s.ReplaceProject(ctx, "shop", []Route{
		{Hostname: "*.shop.example.com", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, CatchAll: true},
	}); err != nil {
		t.Fatalf("first catch-all: %v", err)
	}
	err := s.ReplaceProject(ctx, "other", []Route{
		{Hostname: "*.shop.example.com", PathPrefix: "/api", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, CatchAll: true},
	})
	if err == nil {
		t.Error("a second app's catch-all on the same apex (different path) must be refused")
	}
	if owner, taken, _ := s.CatchAllOwner(ctx, "shop.example.com", "x"); !taken || owner != "shop" {
		t.Errorf("owner after the refused claim = %q,%v want shop,true", owner, taken)
	}
}

// The store refuses to persist an unsafe route (control-plane upstream).
func TestRouteStoreRejectsControlPlaneUpstream(t *testing.T) {
	s := newRouteStore(t)
	if err := s.Save(context.Background(), Route{Hostname: "x.example.com", Upstream: "127.0.0.1:9000", UpstreamScheme: "http", Enabled: true}); err == nil {
		t.Error("a control-plane upstream must be rejected at the store")
	}
}

// ReplaceProject makes mooring.yaml the source of truth: it swaps one project's
// routes atomically and never touches another project's, and a cross-app hostname
// collision is rejected (the original owner survives).
func TestReplaceProject(t *testing.T) {
	s := newRouteStore(t)
	ctx := context.Background()
	if err := s.ReplaceProject(ctx, "shop", []Route{
		{Hostname: "shop.example.com", Upstream: "web:8080", Enabled: true},
		{Hostname: "api.example.com", Upstream: "api:3000", Enabled: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceProject(ctx, "blog", []Route{{Hostname: "blog.example.com", Upstream: "blog:80", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	// Re-applying shop replaces only shop's routes; blog is untouched.
	if err := s.ReplaceProject(ctx, "shop", []Route{{Hostname: "shop.example.com", Upstream: "web:9090", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	routes, _ := s.List()
	if len(routes) != 2 {
		t.Fatalf("expected shop(1)+blog(1)=2 routes, got %d", len(routes))
	}
	// A second app claiming a hostname another app owns is rejected; owner survives.
	err := s.ReplaceProject(ctx, "evil", []Route{{Hostname: "blog.example.com", Upstream: "evil:80", Enabled: true}})
	if err == nil {
		t.Fatal("a cross-app hostname collision must be rejected")
	}
	routes, _ = s.List()
	if len(routes) != 2 {
		t.Fatalf("owner's route must survive a rejected collision, got %d routes", len(routes))
	}
}

// Apps may share a hostname on different path prefixes, but an equivalent spelling of a prefix
// another app holds ("" for "/", "/api/" for "/api") is the same claim and is refused, inside
// the write transaction.
func TestReplaceProjectRefusesEquivalentPrefixOfAnotherApp(t *testing.T) {
	s := newRouteStore(t)
	ctx := context.Background()
	route := func(prefix string) Route {
		return Route{Hostname: "a.example.com", PathPrefix: prefix, Upstream: "web:8080", UpstreamScheme: "http", Enabled: true}
	}
	if err := s.ReplaceProject(ctx, "alpha", []Route{route("/"), route("/api")}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"", "/", "/api/", "/api"} {
		if err := s.ReplaceProject(ctx, "beta", []Route{route(p)}); err == nil {
			t.Errorf("beta claiming %q on alpha's hostname was accepted", p)
		}
		if owner, taken, err := s.HostnameOwner(ctx, "A.example.com", p, "beta"); err != nil || !taken || owner != "alpha" {
			t.Errorf("HostnameOwner(%q) = %q, %v, %v; want alpha", p, owner, taken, err)
		}
		if err := s.Save(ctx, Route{AppID: "beta", Hostname: "a.example.com", PathPrefix: p, Upstream: "web:8080", UpstreamScheme: "http", Enabled: true}); err == nil {
			t.Errorf("Save: beta claiming %q on alpha's hostname was accepted", p)
		}
	}
	if err := s.ReplaceProject(ctx, "beta", []Route{route("/blog")}); err != nil {
		t.Errorf("a distinct prefix on a shared hostname must still be allowed: %v", err)
	}
	if err := s.ReplaceProject(ctx, "alpha", []Route{route(""), route("/api/")}); err != nil {
		t.Errorf("an app re-spelling its own prefixes must be allowed: %v", err)
	}
}

func lbByRoute(t *testing.T, s *RouteStore) map[string]Route {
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

// lb is persisted by ReplaceProject (deploys) and Save (insert and update), and read back by List.
func TestRouteStoreLBRoundTrip(t *testing.T) {
	s := newRouteStore(t)
	ctx := context.Background()
	if err := s.ReplaceProject(ctx, "shop", []Route{
		{Hostname: "a.example.com", PathPrefix: "/", Upstream: "web:8080", Enabled: true, LB: "cookie"},
		{Hostname: "a.example.com", PathPrefix: "/api", Upstream: "api:3000", Enabled: true, LB: "round_robin"},
		{Hostname: "b.example.com", Upstream: "web:8080", Enabled: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(ctx, Route{AppID: "blog", Hostname: "c.example.com", Upstream: "blog:80", UpstreamScheme: "http", Enabled: true, LB: "ip_hash"}); err != nil {
		t.Fatal(err)
	}
	got := lbByRoute(t, s)
	for key, want := range map[string]string{"a.example.com/": "cookie", "a.example.com/api": "round_robin", "b.example.com": "", "c.example.com": "ip_hash"} {
		if got[key].LB != want {
			t.Errorf("%s: lb = %q, want %q", key, got[key].LB, want)
		}
	}
	c := got["c.example.com"]
	c.LB = "least_conn"
	if err := s.Save(ctx, c); err != nil {
		t.Fatal(err)
	}
	if got := lbByRoute(t, s)["c.example.com"].LB; got != "least_conn" {
		t.Errorf("Save update: lb = %q, want least_conn", got)
	}
	// A redeploy replaces the value.
	if err := s.ReplaceProject(ctx, "shop", []Route{{Hostname: "a.example.com", PathPrefix: "/", Upstream: "web:8080", Enabled: true, LB: "ip_hash"}}); err != nil {
		t.Fatal(err)
	}
	if got := lbByRoute(t, s)["a.example.com/"].LB; got != "ip_hash" {
		t.Errorf("ReplaceProject: lb = %q, want ip_hash", got)
	}
	// An invalid value never reaches the table.
	if err := s.ReplaceProject(ctx, "shop", []Route{{Hostname: "a.example.com", Upstream: "web:8080", Enabled: true, LB: "sticky"}}); err == nil {
		t.Error("ReplaceProject must refuse an invalid lb")
	}
	if err := s.Save(ctx, Route{AppID: "blog", Hostname: "d.example.com", Upstream: "blog:80", UpstreamScheme: "http", Enabled: true, LB: "sticky"}); err == nil {
		t.Error("Save must refuse an invalid lb")
	}
}

// Migration 0034 adds the lb column to an existing app_routes table; rows that predate it read
// back as "" (least_conn).
func TestRouteStoreLBMigrationKeepsExistingRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var applied int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_meta WHERE name = '0034_app_routes_lb.sql'`).Scan(&applied); err != nil || applied != 1 {
		t.Fatalf("migration 0034 not recorded: %d %v", applied, err)
	}
	// Recreate the pre-0034 table shape holding a route, then apply the migration file to it.
	if _, err := db.Exec(`ALTER TABLE app_routes DROP COLUMN lb`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO app_routes(app_id, hostname, upstream, upstream_scheme, path_prefix, redirect_http, hsts, security_headers, enabled, tls_ca, created_at)
		VALUES('shop', 'old.example.com', 'web:8080', 'http', '', 1, 1, 1, 1, '', 0)`); err != nil {
		t.Fatal(err)
	}
	mig, err := os.ReadFile(filepath.Join("..", "store", "migrations", "0034_app_routes_lb.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(mig)); err != nil {
		t.Fatalf("migration 0034 on an existing table: %v", err)
	}
	routes, err := NewRouteStore(db).List()
	if err != nil || len(routes) != 1 {
		t.Fatalf("list after migration: %v %d", err, len(routes))
	}
	if routes[0].LB != "" || routes[0].Hostname != "old.example.com" {
		t.Errorf("existing row after migration = %+v, want lb \"\"", routes[0])
	}
	db.Close()
}

// keepCatchAlls drops a stored catch-all whose namespace has lost consent/dns01 (so a revoked
// catch-all stops at the next reconcile, not at the next redeploy), keeps a consented one, and never
// touches a non-catch-all route. This closes the fail-open consent-drift gap.
func TestReconcilerKeepCatchAlls(t *testing.T) {
	routes := []Route{
		{Hostname: "api.shop.example.com", Upstream: "api:80", Enabled: true},               // normal: always kept
		{Hostname: "*.shop.example.com", Upstream: "web:80", Enabled: true, CatchAll: true}, // consented apex
		{Hostname: "*.gone.example.com", Upstream: "web:80", Enabled: true, CatchAll: true}, // consent revoked
	}
	r := &Reconciler{catchAllOK: func(apex string) bool { return apex == "shop.example.com" }}
	kept := r.keepCatchAlls(append([]Route(nil), routes...))
	gotHosts := map[string]bool{}
	for _, rt := range kept {
		gotHosts[rt.Hostname] = true
	}
	if !gotHosts["api.shop.example.com"] {
		t.Error("a non-catch-all route must always be kept")
	}
	if !gotHosts["*.shop.example.com"] {
		t.Error("a catch-all whose namespace still consents must be kept")
	}
	if gotHosts["*.gone.example.com"] {
		t.Error("a catch-all whose namespace lost consent must be dropped")
	}
	// With no consent hook wired, every route is kept (no re-check).
	none := (&Reconciler{}).keepCatchAlls(append([]Route(nil), routes...))
	if len(none) != len(routes) {
		t.Errorf("no consent hook must keep all routes, got %d want %d", len(none), len(routes))
	}
}

// The opt-out round-trips through both write paths, and the legacy redirect_http column is written
// as the route's effective value.
func TestRouteStorePlainHTTPRoundTrip(t *testing.T) {
	s := newRouteStore(t)
	ctx := context.Background()
	plain := Route{Hostname: "plain.example.com", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, PlainHTTP: true}
	if err := s.ReplaceProject(ctx, "shop", []Route{
		{Hostname: "app.example.com", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true},
		plain,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(ctx, Route{AppID: "other", Hostname: "saved.example.com", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, PlainHTTP: true}); err != nil {
		t.Fatal(err)
	}
	routes, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range routes {
		got[r.Hostname] = r.PlainHTTP
	}
	if want := map[string]bool{"app.example.com": false, "plain.example.com": true, "saved.example.com": true}; !reflect.DeepEqual(got, want) {
		t.Fatalf("PlainHTTP by host = %v, want %v", got, want)
	}
	rows, err := s.db.Query(`SELECT hostname, redirect_http, http_plain FROM app_routes ORDER BY hostname`)
	if err != nil {
		t.Fatal(err)
	}
	cols := map[string][2]int{}
	for rows.Next() {
		var h string
		var redir, plain int
		if err := rows.Scan(&h, &redir, &plain); err != nil {
			t.Fatal(err)
		}
		cols[h] = [2]int{redir, plain}
	}
	rows.Close() // before the next statement: the store has one connection
	if want := map[string][2]int{"app.example.com": {1, 0}, "plain.example.com": {0, 1}, "saved.example.com": {0, 1}}; !reflect.DeepEqual(cols, want) {
		t.Errorf("(redirect_http, http_plain) by host = %v, want %v", cols, want)
	}
	// An update through Save flips it back.
	for _, r := range routes {
		if r.Hostname == "saved.example.com" {
			r.PlainHTTP = false
			if err := s.Save(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
	}
	routes, _ = s.List()
	for _, r := range routes {
		if r.Hostname == "saved.example.com" && r.PlainHTTP {
			t.Error("Save must update http_plain")
		}
	}
}

// Upgrade: a route stored before migration 0045 has redirect_http = 0 only because nothing read
// that column. After the migration it redirects, with no redeploy: the stored 0 is not an opt-out.
func TestRouteStoreUpgradeRedirectsStoredRoutes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var applied int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_meta WHERE name = '0045_app_routes_http_plain.sql'`).Scan(&applied); err != nil || applied != 1 {
		t.Fatalf("migration 0045 not recorded: %d %v", applied, err)
	}
	// Recreate the pre-0045 table shape holding two routes, then apply the migration file to it.
	if _, err := db.Exec(`ALTER TABLE app_routes DROP COLUMN http_plain`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO app_routes(app_id, hostname, upstream, upstream_scheme, path_prefix, redirect_http, hsts, security_headers, enabled, tls_ca, lb, catch_all, created_at)
		VALUES('shop', 'old.example.com', 'web:8080', 'http', '', 0, 1, 1, 1, '', '', 0, 0),
		      ('shop', 'old.example.com', 'web:8080', 'http', '/api', 1, 0, 0, 1, '', '', 0, 0)`); err != nil {
		t.Fatal(err)
	}
	mig, err := os.ReadFile(filepath.Join("..", "store", "migrations", "0045_app_routes_http_plain.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(mig)); err != nil {
		t.Fatalf("migration 0045 on an existing table: %v", err)
	}
	routes, err := NewRouteStore(db).List()
	if err != nil || len(routes) != 2 {
		t.Fatalf("list after migration: %v %d", err, len(routes))
	}
	for i := range routes {
		if routes[i].PlainHTTP {
			t.Errorf("route %q %q stored before the upgrade must redirect, got PlainHTTP", routes[i].Hostname, routes[i].PathPrefix)
		}
		routes[i].Pool = []string{"172.18.0.5:8080"}
	}
	// The old column is left exactly as it was.
	var zeros int
	if err := db.QueryRow(`SELECT COUNT(*) FROM app_routes WHERE redirect_http = 0`).Scan(&zeros); err != nil || zeros != 1 {
		t.Errorf("redirect_http must not be rewritten: %d rows at 0 (%v)", zeros, err)
	}
	out, err := Render(baseCfg(), routes, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/", "/api/x"} {
		if got := rdServe(t, out, rdReq{host: "old.example.com", path: p}); got.kind != "redirect" {
			t.Errorf("http %s on a pre-upgrade route: got %s, want redirect", p, got.kind)
		}
		if got := rdServe(t, out, rdReq{host: "old.example.com", path: p, tls: true}); got.kind != "proxy" {
			t.Errorf("https %s on a pre-upgrade route: got %s, want proxy", p, got.kind)
		}
	}
}
