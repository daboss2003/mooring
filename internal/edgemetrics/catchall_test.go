package edgemetrics

import (
	"testing"
	"time"
)

// A catch-all route (*.apex) serves every one-label name under its apex that no exact route, cert
// binding or the dashboard claims — the edge's own rule (internal/edge/render.go, the claimed-host
// shadow). Requests through it are attributed to its service.
func TestHostIndexCatchAll(t *testing.T) {
	web := Key{App: "shop", Service: "web"}
	api := Key{App: "shop", Service: "api"}
	v1 := Key{App: "other", Service: "v1"}
	admin := Key{App: "tenants", Service: "app"}
	idx := NewHostIndex()
	idx.SetClaimed([]Route{
		{Host: "*.Tenants.example.com", Key: web},
		{Host: "api.tenants.example.com", Key: api},
		{Host: "only.tenants.example.com", PathPrefix: "/v1", Key: v1},
		{Host: "half.tenants.example.com", Key: Key{App: "other"}}, // incomplete: not attributed, still claimed
		{Host: "*.paths.example.com", PathPrefix: "/app/", Key: admin},
	}, []string{
		" Dash.tenants.example.com ", // the dashboard host
		"mqtt.tenants.example.com",   // a cert binding
		"off.tenants.example.com",    // a disabled route
		"*.tenants.example.com",      // a catch-all's own name claims nothing
		"",
	})

	cases := []struct {
		name, host, path string
		key              Key
		routeHost        string
		prefix           string
		ok               bool
	}{
		{"one label under the apex", "acme.tenants.example.com", "/x", web, "*.tenants.example.com", "", true},
		{"letter case", "ACME.Tenants.Example.COM", "/", web, "*.tenants.example.com", "", true},
		{"an exact route wins", "api.tenants.example.com", "/v1/x", api, "api.tenants.example.com", "", true},
		{"an exact route, other case", "API.tenants.example.com", "/", api, "api.tenants.example.com", "", true},
		{"a path-scoped exact route", "only.tenants.example.com", "/v1/orders", v1, "only.tenants.example.com", "/v1", true},
		{"the exact host's other paths are not the catch-all's", "only.tenants.example.com", "/other", Key{}, "", "", false},
		{"an incomplete exact route claims its host", "half.tenants.example.com", "/", Key{}, "", "", false},
		{"the dashboard host", "dash.tenants.example.com", "/", Key{}, "", "", false},
		{"a cert binding host", "mqtt.tenants.example.com", "/", Key{}, "", "", false},
		{"a disabled route's host", "off.tenants.example.com", "/", Key{}, "", "", false},
		{"two labels deep", "a.b.tenants.example.com", "/", Key{}, "", "", false},
		{"the apex itself", "tenants.example.com", "/", Key{}, "", "", false},
		{"an empty label", ".tenants.example.com", "/", Key{}, "", "", false},
		{"another apex", "acme.example.com", "/", Key{}, "", "", false},
		{"a suffix that is not a label boundary", "acmetenants.example.com", "/", Key{}, "", "", false},
		{"a catch-all's path prefix", "t1.paths.example.com", "/app/x", admin, "*.paths.example.com", "/app", true},
		{"outside the catch-all's prefix", "t1.paths.example.com", "/other", Key{}, "", "", false},
		{"a sibling of the prefix", "t1.paths.example.com", "/apps", Key{}, "", "", false},
	}
	for _, c := range cases {
		key, routeHost, prefix, ok := idx.LookupRouteHost(c.host, c.path)
		if ok != c.ok || key != c.key || routeHost != c.routeHost || prefix != c.prefix {
			t.Errorf("%s: LookupRouteHost(%q, %q) = (%+v, %q, %q, %v), want (%+v, %q, %q, %v)",
				c.name, c.host, c.path, key, routeHost, prefix, ok, c.key, c.routeHost, c.prefix, c.ok)
		}
		if k, ok := idx.Lookup(c.host, c.path); ok != c.ok || k != c.key {
			t.Errorf("%s: Lookup = (%+v, %v)", c.name, k, ok)
		}
		if k, p, ok := idx.LookupRoute(c.host, c.path); ok != c.ok || k != c.key || p != c.prefix {
			t.Errorf("%s: LookupRoute = (%+v, %q, %v)", c.name, k, p, ok)
		}
	}

	// Set is SetClaimed with no other claimed host: the catch-all answers for the dashboard's name then.
	idx.Set([]Route{{Host: "*.tenants.example.com", Key: web}})
	if k, ok := idx.Lookup("dash.tenants.example.com", "/"); !ok || k != web {
		t.Errorf("Set: Lookup = (%+v, %v), want the catch-all", k, ok)
	}
	// A new table replaces the claimed hosts too.
	idx.SetClaimed(nil, []string{"acme.tenants.example.com"})
	if _, ok := idx.Lookup("acme.tenants.example.com", "/"); ok {
		t.Error("an empty table attributes nothing")
	}
}

// The scaling signal and the history: a request through a catch-all is a sample of its service.
func TestCollectorCatchAllFeedsTheEdgeSignal(t *testing.T) {
	var c clock
	c.set(time.Unix(1_800_000_000, 0))
	agg := New(30 * time.Second)
	agg.now = c.now
	h := NewHistory()
	h.now = c.now
	web := Key{App: "shop", Service: "web"}
	idx := NewHostIndex()
	idx.SetClaimed([]Route{{Host: "*.tenants.example.com", Key: web}}, []string{"dash.tenants.example.com"})
	col := NewCollector(agg, idx).WithHistory(h)

	for _, host := range []string{"acme.tenants.example.com", "Globex.tenants.example.com", "initech.tenants.example.com"} {
		col.Ingest(caddyLine(t, host, "GET", "/", 200, 0.08, "text/html"))
	}
	col.Ingest(caddyLine(t, "dash.tenants.example.com", "GET", "/", 200, 0.5, "text/html")) // the dashboard: not the tenant app's
	col.Ingest(caddyLine(t, "a.b.tenants.example.com", "GET", "/", 404, 0.5, "text/html"))  // the edge's default 404

	p95, rate, present := agg.Stats(web)
	if !present || p95 != 80 || rate != 3.0/30 {
		t.Errorf("catch-all service: p95 %v rate %v present %v, want 80 ms, 3 requests in 30 s", p95, rate, present)
	}
	rows, _ := h.Drain(c.now(), true)
	if len(rows) != 1 || rows[0].Key != web || rows[0].Requests != 3 {
		t.Errorf("history rows %+v, want 3 requests for shop/web", rows)
	}
}

// Lookup takes the read lock only: route reloads and lookups run at once.
func TestHostIndexConcurrentSetAndLookup(t *testing.T) {
	idx := NewHostIndex()
	routes := []Route{{Host: "*.tenants.example.com", Key: Key{App: "shop", Service: "web"}}, {Host: "api.tenants.example.com", Key: Key{App: "shop", Service: "api"}}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2000; i++ {
			idx.SetClaimed(routes, []string{"dash.tenants.example.com"})
		}
	}()
	for i := 0; i < 2000; i++ {
		if k, ok := idx.Lookup("acme.tenants.example.com", "/"); ok && k.Service != "web" {
			t.Fatalf("got %+v", k)
		}
		if _, ok := idx.Lookup("dash.tenants.example.com", "/"); ok {
			t.Fatal("a claimed host was attributed")
		}
	}
	<-done
}
