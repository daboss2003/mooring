package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/edgemetrics"
)

// accessLine is one access-log line in Caddy's shape. tls false is a request over plain http://.
func accessLine(t *testing.T, host, uri, clientIP string, status int, durS float64, contentType string, tls bool) []byte {
	t.Helper()
	req := map[string]any{"remote_ip": clientIP, "client_ip": clientIP, "proto": "HTTP/1.1", "method": "GET", "host": host, "uri": uri}
	if tls {
		req["tls"] = map[string]any{"resumed": false, "version": 772, "proto": "http/1.1", "server_name": host}
	}
	resp := map[string][]string{"Server": {"Caddy"}}
	if contentType != "" {
		resp["Content-Type"] = []string{contentType}
	}
	b, err := json.Marshal(map[string]any{"level": "info", "logger": "http.log.access.mooring_access", "msg": "handled request",
		"request": req, "duration": durS, "size": 12, "status": status, "resp_headers": resp})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The edge's access-log drain feeds the request history as serve wires it: a request, a WebSocket and
// an event stream are counted (only the request timed); a blocked address's 403 and the edge's own
// http:// redirect are not. The scaler's p95 is the timed request's.
func TestEdgeAccessLineFeedsHistory(t *testing.T) {
	m := newEdgeMeasurement()
	m.idx.Set(edgeAccessRoutes([]edge.Route{{AppID: "shop", Hostname: "shop.example.com", Upstream: "web:8080", Enabled: true}}, nil))
	bad := netip.MustParseAddr("203.0.113.9")
	h := edgeAccessLine(func([]byte) {}, m.coll, nil, false, func(a netip.Addr) bool { return a == bad })
	h(accessLine(t, "shop.example.com", "/api", "192.0.2.10", 200, 0.040, "application/json", true))
	h(accessLine(t, "shop.example.com", "/ws", "192.0.2.10", 101, 300, "", true))
	h(accessLine(t, "shop.example.com", "/events", "192.0.2.10", 200, 600, "text/event-stream; charset=utf-8", true))
	h(accessLine(t, "shop.example.com", "/", bad.String(), 403, 0.001, "", true))
	h(accessLine(t, "shop.example.com", "/", "192.0.2.10", 308, 0.0001, "", false))

	rows, _ := m.hist.Drain(time.Now(), true)
	var requests uint32
	var timed uint64
	for _, r := range rows {
		if r.Key != (edgemetrics.Key{App: "shop", Service: "web"}) {
			t.Fatalf("a row for %+v", r.Key)
		}
		requests += r.Requests
		timed += r.Hist.Total()
	}
	if requests != 3 || timed != 1 {
		t.Fatalf("history: %d requests, %d timed; want 3 and 1", requests, timed)
	}
	p95, rate, ok := m.agg.Stats(edgemetrics.Key{App: "shop", Service: "web"})
	if !ok || p95 != 40 || rate <= 0 {
		t.Fatalf("scaler window: p95 %v rate %v present %v; want 40 ms, >0, true", p95, rate, ok)
	}
}

// A catch-all route serves, and is credited with, any one-label name under its apex that nothing else
// claims: not the dashboard host, an exact route in any state, or a cert binding's host. A catch-all
// whose namespace has lost consent is not served (the reconciler drops it), so it is credited nothing.
func TestEdgeAccessIndexCatchAll(t *testing.T) {
	routes := []edge.Route{
		{AppID: "shop", Hostname: "*.tenants.example.com", Upstream: "web:8080", Enabled: true, CatchAll: true},
		{AppID: "shop", Hostname: "api.tenants.example.com", Upstream: "api:8080", Enabled: true},
		{AppID: "other", Hostname: "off.tenants.example.com", Upstream: "web:8080", Enabled: false},
	}
	certs := []cfgstore.CertHost{{Hostname: "mqtt.tenants.example.com", Project: "broker"}}
	const admin = "dash.tenants.example.com"
	web, api := edgemetrics.Key{App: "shop", Service: "web"}, edgemetrics.Key{App: "shop", Service: "api"}

	var asked []string
	consent := map[string]bool{"tenants.example.com": true}
	ok := func(apex string) bool { asked = append(asked, apex); return consent[apex] }
	idx := edgemetrics.NewHostIndex()
	setEdgeAccessIndex(idx, routes, certs, edge.BaseConfig{AdminHostname: admin}, ok)
	for _, c := range []struct {
		host string
		key  edgemetrics.Key
		ok   bool
	}{
		{"acme.tenants.example.com", web, true},
		{"api.tenants.example.com", api, true},
		{admin, edgemetrics.Key{}, false},                      // the dashboard host
		{"mqtt.tenants.example.com", edgemetrics.Key{}, false}, // a cert binding
		{"off.tenants.example.com", edgemetrics.Key{}, false},  // a disabled exact route
		{"a.b.tenants.example.com", edgemetrics.Key{}, false},  // two labels deep
	} {
		if k, got := idx.Lookup(c.host, "/"); got != c.ok || k != c.key {
			t.Errorf("consent on: Lookup(%s) = %+v %v, want %+v %v", c.host, k, got, c.key, c.ok)
		}
	}
	if len(asked) != 1 || asked[0] != "tenants.example.com" {
		t.Fatalf("consent asked for %v, want the catch-all's apex once", asked)
	}

	// Through the drain, as serve feeds it: the catch-all's request is history; the claimed hosts' are not.
	m := newEdgeMeasurement()
	setEdgeAccessIndex(m.idx, routes, certs, edge.BaseConfig{AdminHostname: admin}, ok)
	h := edgeAccessLine(func([]byte) {}, m.coll, nil, false, nil)
	for _, host := range []string{"acme.tenants.example.com", admin, "mqtt.tenants.example.com", "off.tenants.example.com"} {
		h(accessLine(t, host, "/", "192.0.2.10", 404, 0.002, "", true))
	}
	if rows, _ := m.hist.Drain(time.Now(), true); len(rows) != 1 || rows[0].Key != web || rows[0].Requests != 1 {
		t.Fatalf("consent on: history rows %+v, want one request for shop/web", rows)
	}

	// Consent revoked: the catch-all is not attributed (its names get the edge's default 404).
	consent["tenants.example.com"] = false
	setEdgeAccessIndex(m.idx, routes, certs, edge.BaseConfig{AdminHostname: admin}, ok)
	h(accessLine(t, "acme.tenants.example.com", "/", "192.0.2.10", 404, 0.002, "", true))
	if rows, _ := m.hist.Drain(time.Now(), true); len(rows) != 0 {
		t.Fatalf("consent off: history rows %+v, want none", rows)
	}
	if k, got := m.idx.Lookup("api.tenants.example.com", "/"); !got || k != api {
		t.Fatalf("consent off: the exact route still serves: %+v %v", k, got)
	}
}

// A host the edge refuses is served for no app, so no service is credited with its requests: a route on
// the dashboard hostname (whose requests are the dashboard's own) and a route whose CA is not in
// edge.cas. Each stays claimed, so a catch-all over it isn't credited either; a route whose CA is
// configured is.
func TestEdgeAccessIndexSkipsRefusedHosts(t *testing.T) {
	routes := []edge.Route{
		{AppID: "shop", Hostname: "Dash.Tenants.example.com", Upstream: "web:8080", Enabled: true},
		{AppID: "shop", Hostname: "corp.tenants.example.com", Upstream: "api:8080", Enabled: true, CA: "corp"},
		{AppID: "shop", Hostname: "lab.tenants.example.com", Upstream: "api:8080", Enabled: true, CA: "internal"},
		{AppID: "shop", Hostname: "*.tenants.example.com", Upstream: "web:8080", Enabled: true, CatchAll: true},
	}
	base := edge.BaseConfig{AdminHostname: "dash.tenants.example.com", CAs: []edge.CA{{Name: "internal", DirectoryURL: "https://ca.example.com/acme/directory"}}}
	if got := edge.RefusedHosts(base, routes, nil); len(got) != 2 {
		t.Fatalf("fixture: the edge refuses %v, want the dashboard host and the corp route", got)
	}
	m := newEdgeMeasurement()
	setEdgeAccessIndex(m.idx, routes, nil, base, func(string) bool { return true })
	for _, c := range []struct {
		host string
		ok   bool
	}{
		{"dash.tenants.example.com", false},
		{"corp.tenants.example.com", false},
		{"lab.tenants.example.com", true},
		{"acme.tenants.example.com", true}, // the catch-all
	} {
		if _, got := m.idx.Lookup(c.host, "/"); got != c.ok {
			t.Errorf("Lookup(%s) attributed %v, want %v", c.host, got, c.ok)
		}
	}
	h := edgeAccessLine(func([]byte) {}, m.coll, nil, false, nil)
	for _, host := range []string{"dash.tenants.example.com", "corp.tenants.example.com"} {
		h(accessLine(t, host, "/", "192.0.2.10", 200, 0.002, "", true))
	}
	if rows, _ := m.hist.Drain(time.Now(), true); len(rows) != 0 {
		t.Fatalf("history rows %+v for refused hosts, want none", rows)
	}
	if _, _, ok := m.agg.Stats(edgemetrics.Key{App: "shop", Service: "web"}); ok {
		t.Fatal("the dashboard's requests fed shop/web's scaling window")
	}
}

// Every edge reconcile rebuilds the attribution before it discovers pools, so the index changes when the
// render does: on a deploy's or route edit's reconcile, on a cert binding's, and on the periodic one that
// picks up a catch-all consent change.
func TestEdgeIdxOnReconcile(t *testing.T) {
	var order []string
	want := edge.Discovery{OK: true}
	routes := []edge.Route{{AppID: "shop", Hostname: "shop.example.com"}}
	fn := edgeIdxOnReconcile(func() { order = append(order, "refresh") },
		func(_ context.Context, rs []edge.Route, ex map[string]bool) edge.Discovery {
			if len(rs) != 1 || !ex["c1"] {
				t.Errorf("discover got %v %v", rs, ex)
			}
			order = append(order, "discover")
			return want
		})
	if got := fn(context.Background(), routes, map[string]bool{"c1": true}); !got.OK || len(order) != 2 || order[0] != "refresh" || order[1] != "discover" {
		t.Fatalf("got %+v, calls %v; want the discoverer's result after a refresh", got, order)
	}
}
