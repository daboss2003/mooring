package web

import (
	"context"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/edge"
)

const catchAllOverCafe = `catch-all route "*.shop.example.com" would serve "y.shop.example.com", a cert binding of app "cafe" — remove that binding first or pick a different namespace`

// Catch-all both ways (owner decision 2026-12-22): a new catch-all *.apex is not refused over another app's
// cert binding on x.apex when that app routes x.apex itself, on any path (the edge matches its exact route
// before any catch-all). Every binding under the apex is checked: one with no such route still refuses it,
// naming its app, also after an exempted one.
func TestNewCatchAllOverBindingOfARoutedName(t *testing.T) {
	s := catchAllBindingServer(t)
	ctx := context.Background()
	if err := s.edgeRoutes.ReplaceProject(ctx, "blog", []edge.Route{{Hostname: "mqtt.shop.example.com", PathPrefix: "/ws", Upstream: "web:8080", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	bindHost(t, s, "blog", "MQTT.shop.example.com.")
	if err := s.checkRoutes(ctx, "shop", catchAllRouteDef()); err != nil {
		t.Fatalf("checkRoutes over blog's binding of the name blog routes = %v, want accepted", err)
	}
	if err := s.routesCertBindingConflict(ctx, "shop", catchAllRouteDef()); err != nil {
		t.Fatalf("the deploy's check = %v, want accepted", err)
	}

	bindHost(t, s, "cafe", "y.shop.example.com")
	if err := s.checkRoutes(ctx, "shop", catchAllRouteDef()); err == nil || err.Error() != catchAllOverCafe {
		t.Fatalf("checkRoutes = %v, want %q", err, catchAllOverCafe)
	}
	if err := s.routesCertBindingConflict(ctx, "shop", catchAllRouteDef()); err == nil || err.Error() != catchAllOverCafe {
		t.Fatalf("the deploy's check = %v, want %q", err, catchAllOverCafe)
	}
	if err := s.applyRoutes(ctx, "shop", catchAllRouteDef()); err == nil || err.Error() != catchAllOverCafe {
		t.Fatalf("applyRoutes = %v, want %q", err, catchAllOverCafe)
	}

	// Abuse: cafe's route on another name under the apex, another app's route on cafe's name, and the
	// catch-all app's own route on it exempt nothing.
	for project, host := range map[string]string{"cafe": "z.shop.example.com", "zoo": "y.shop.example.com"} {
		if err := s.edgeRoutes.ReplaceProject(ctx, project, []edge.Route{{Hostname: host, Upstream: "web:8080", Enabled: true}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.edgeRoutes.ReplaceProject(ctx, "shop", []edge.Route{{Hostname: "y.shop.example.com", PathPrefix: "/own", Upstream: "web:8080", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	if err := s.routeCertBindingConflict(ctx, "shop", "*.shop.example.com"); err == nil || err.Error() != catchAllOverCafe {
		t.Fatalf("with other routes on the names = %v, want %q", err, catchAllOverCafe)
	}
	if err := s.edgeRoutes.ReplaceProject(ctx, "shop", nil); err != nil {
		t.Fatal(err)
	}

	// Once cafe routes its name too, the catch-all is stored.
	if err := s.edgeRoutes.ReplaceProject(ctx, "zoo", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.edgeRoutes.ReplaceProject(ctx, "cafe", []edge.Route{{Hostname: "y.shop.example.com", Upstream: "web:8080", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	if err := s.applyRoutes(ctx, "shop", catchAllRouteDef()); err != nil {
		t.Fatalf("applyRoutes with every binding's name routed by its app = %v", err)
	}
	if owner, ok, err := s.edgeRoutes.CatchAllOwner(ctx, "shop.example.com", ""); err != nil || !ok || owner != "shop" {
		t.Fatalf("catch-all not stored: %q %v %v", owner, ok, err)
	}
}

// A failed read of the edge routes (needed for the exemption) refuses a new catch-all over a binding.
func TestNewCatchAllRouteLookupFailureRefuses(t *testing.T) {
	s := catchAllBindingServer(t)
	ctx := context.Background()
	bindHost(t, s, "blog", "mqtt.shop.example.com")
	if _, err := s.db.Exec(`DROP TABLE app_routes`); err != nil {
		t.Fatal(err)
	}
	const want = `catch-all route "*.shop.example.com": could not check the other apps' edge routes: `
	if err := s.checkRoutes(ctx, "shop", catchAllRouteDef()); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("checkRoutes = %v, want %q…", err, want)
	}
	if err := s.routesCertBindingConflict(ctx, "shop", catchAllRouteDef()); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("the deploy's check = %v, want %q…", err, want)
	}
}
