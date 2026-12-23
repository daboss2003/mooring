package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/daboss2003/mooring/internal/store"
)

// certView is what a document asks Caddy to manage certificates for: the server's automatic_https skip
// list, the automate list, and each policy subject's issuer directory.
type certView struct {
	skip     []string
	automate []string
	caOf     map[string]string
}

func certViewOf(t *testing.T, out []byte) certView {
	t.Helper()
	var doc struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					AutomaticHTTPS *struct {
						Skip []string `json:"skip"`
					} `json:"automatic_https"`
				} `json:"servers"`
			} `json:"http"`
			TLS *struct {
				Certificates *struct {
					Automate []string `json:"automate"`
				} `json:"certificates"`
				Automation struct {
					Policies []struct {
						Subjects []string `json:"subjects"`
						Issuers  []struct {
							CA string `json:"ca"`
						} `json:"issuers"`
					} `json:"policies"`
				} `json:"automation"`
			} `json:"tls"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	v := certView{caOf: map[string]string{}}
	if a := doc.Apps.HTTP.Servers["edge"].AutomaticHTTPS; a != nil {
		v.skip = a.Skip
	}
	if tls := doc.Apps.TLS; tls != nil {
		if tls.Certificates != nil {
			v.automate = tls.Certificates.Automate
		}
		for _, p := range tls.Automation.Policies {
			for _, s := range p.Subjects {
				v.caOf[s] = p.Issuers[0].CA
			}
		}
	}
	return v
}

// matcherHosts maps every hostname in a host matcher of the edge server's routes to the indexes of the
// routes naming it.
func matcherHosts(t *testing.T, out []byte) map[string][]int {
	t.Helper()
	hosts := map[string][]int{}
	for i, r := range rdRoutes(t, out) {
		for _, m := range r.sets {
			for _, h := range m.Host {
				hosts[h] = append(hosts[h], i)
			}
		}
	}
	return hosts
}

// withoutSkip is out with the edge server's automatic_https removed, re-encoded the way Render encodes.
func withoutSkip(t *testing.T, out []byte) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	srv := doc["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["edge"].(map[string]any)
	delete(srv, "automatic_https")
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func reencode(t *testing.T, out []byte) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const internalCADir = "https://ca.lan/acme/acme/directory"

func internalCA() []CA { return []CA{{Name: "internal", DirectoryURL: internalCADir}} }

// An app route on the dashboard hostname is left out of the render, which no longer fails: the dashboard
// keeps exactly its routes and certificate, every other app is served, and the route's app receives none
// of the dashboard's requests (abuse: a route an app declares must never take over the dashboard
// hostname, from any address, in any spelling, with any path, CA or redirect choice).
func TestRenderDropsRouteOnDashboardHostname(t *testing.T) {
	base := adminBase()
	base.CAs = internalCA()
	others := []Route{
		rdRoute1("app.example.com", "", "172.18.0.5:8080"),
		{AppID: "lan", Hostname: "api.lan", Upstream: "api:3000", Pool: []string{"172.18.0.7:3000"}, UpstreamScheme: "http", Enabled: true, CA: "internal"},
	}
	without := rdRender(t, base, others)
	colliding := func(host, prefix string) Route {
		return Route{AppID: "evil", Hostname: host, PathPrefix: prefix, Upstream: "web:8080", Pool: []string{"172.18.0.66:8080"}, UpstreamScheme: "http", Enabled: true}
	}
	cases := []struct {
		name string
		r    Route
	}{
		{"a webhook path", colliding("admin.example.com", "/webhook")},
		{"the whole host, another case", colliding("ADMIN.Example.COM", "")},
		{"surrounding spaces", colliding(" admin.example.com ", "/api")},
		{"a CA that is gone", func() Route { r := colliding("admin.example.com", ""); r.CA = "gone"; return r }()},
		{"a known CA", func() Route { r := colliding("admin.example.com", ""); r.CA = "internal"; return r }()},
		{"no container", func() Route { r := colliding("admin.example.com", ""); r.Pool = nil; return r }()},
		{"plain http", func() Route { r := colliding("admin.example.com", ""); r.PlainHTTP = true; return r }()},
	}
	for _, c := range cases {
		for _, first := range []bool{true, false} {
			routes := append(append([]Route{}, others...), c.r)
			if first {
				routes = append([]Route{c.r}, others...)
			}
			for _, certOnly := range [][]CertHost{nil, {{Hostname: "Admin.example.com", CA: "gone"}}} {
				out, err := Render(base, routes, certOnly)
				if err != nil {
					t.Fatalf("%s (first=%v): a route on the dashboard hostname must not fail the render: %v", c.name, first, err)
				}
				if !bytes.Equal(out, without) {
					t.Errorf("%s (first=%v, cert-only=%v): the document must be the one without the route:\n%s", c.name, first, certOnly != nil, out)
				}
			}
			if got := RefusedHosts(base, routes, nil); !reflect.DeepEqual(got, map[string]string{"admin.example.com": "is the dashboard hostname"}) {
				t.Errorf("%s: RefusedHosts = %v", c.name, got)
			}
		}
	}

	out := rdRender(t, base, append([]Route{cases[0].r}, others...))
	rdDashboardInvariants(t, out, "admin.example.com", "127.0.0.1:9001")
	if v := certViewOf(t, out); v.skip != nil || v.caOf["admin.example.com"] != base.ACMECA || !slices.Contains(v.automate, "admin.example.com") {
		t.Errorf("the dashboard keeps its certificate from the default issuer and is never skipped: %+v", v)
	}
	const allowed, other = "203.0.113.7", "198.51.100.77"
	reqs := []struct {
		q    rdReq
		kind string
		dial string
	}{
		{rdReq{host: "admin.example.com", path: "/", tls: true, peer: allowed}, "proxy", "127.0.0.1:9001"},
		{rdReq{host: "admin.example.com", path: "/webhook/x", method: "POST", tls: true, peer: allowed}, "proxy", "127.0.0.1:9001"},
		{rdReq{host: "admin.example.com", path: "/webhook/" + rdTok, method: "POST", tls: true, peer: other}, "proxy", "127.0.0.1:9001"},
		{rdReq{host: "admin.example.com", path: "/webhook/x", method: "POST", tls: true, peer: other}, "default", ""},
		{rdReq{host: "admin.example.com", path: "/webhook/x", tls: true, peer: other}, "default", ""},
		{rdReq{host: "admin.example.com", path: "/", peer: other}, "default", ""},
		{rdReq{host: "admin.example.com", path: "/", peer: allowed}, "redirect", ""},
		{rdReq{host: "app.example.com", path: "/", tls: true, peer: other}, "proxy", "172.18.0.5:8080"},
		{rdReq{host: "api.lan", path: "/", tls: true, peer: other}, "proxy", "172.18.0.7:3000"},
	}
	for _, c := range reqs {
		if got := rdServe(t, out, c.q); got.kind != c.kind || got.dial != c.dial {
			t.Errorf("%+v: got %s %s (route %d), want %s %s", c.q, got.kind, got.dial, got.route, c.kind, c.dial)
		}
	}
	if bytes.Contains(out, []byte("172.18.0.66")) {
		t.Errorf("the colliding route's upstream must not be in the document:\n%s", out)
	}
}

// A route whose CA (config.yaml edge.cas) is gone is not served and nothing asks a CA for its
// certificate: no route, no policy subject, no automate entry, and its hostname is in the server's
// automatic_https skip list (Caddy's automatic HTTPS would otherwise manage a certificate from its default
// public issuer for a hostname it finds in a host matcher). The host's CA is its first enabled route's,
// so a later route on it without ca: is left out too. The render doesn't fail and every other route is
// exactly as it would be without the left-out ones.
func TestRenderMissingCARouteNotServed(t *testing.T) {
	base := baseCfg()
	base.CAs = internalCA()
	keep := []Route{
		{AppID: "pub", Hostname: "pub.example.com", Upstream: "web:8080", Pool: []string{"172.18.0.5:8080"}, UpstreamScheme: "http", Enabled: true},
		{AppID: "lan", Hostname: "api.lan", Upstream: "api:3000", Pool: []string{"172.18.0.7:3000"}, UpstreamScheme: "http", Enabled: true, CA: "internal"},
	}
	gone := []Route{
		{AppID: "corp", Hostname: "corp.example.com", PathPrefix: "/api", Upstream: "api:3000", Pool: []string{"172.18.0.20:3000"}, UpstreamScheme: "http", Enabled: true, CA: "corp"},
		{AppID: "corp", Hostname: "corp.example.com", Upstream: "web:8080", Pool: []string{"172.18.0.21:8080"}, UpstreamScheme: "http", Enabled: true},
		{AppID: "corp", Hostname: "CORP2.example.com", Upstream: "web:8080", UpstreamScheme: "http", HSTS: true, SecurityHeaders: true, Enabled: true, CA: "corp"},
	}
	routes := []Route{gone[0], keep[0], gone[1], keep[1], gone[2]}
	out, err := Render(base, routes, nil)
	if err != nil {
		t.Fatalf("a route on a CA that is gone must not fail the render: %v", err)
	}
	v := certViewOf(t, out)
	if want := []string{"corp.example.com", "corp2.example.com"}; !reflect.DeepEqual(v.skip, want) {
		t.Errorf("automatic_https.skip = %v, want %v", v.skip, want)
	}
	for _, h := range []string{"corp.example.com", "corp2.example.com"} {
		if _, ok := v.caOf[h]; ok || slices.Contains(v.automate, h) {
			t.Errorf("%s must have no policy and no automate entry: %+v", h, v)
		}
		if idx, ok := matcherHosts(t, out)[h]; ok {
			t.Errorf("%s must be in no host matcher (routes %v)", h, idx)
		}
		for _, q := range []rdReq{{host: h, path: "/", tls: true}, {host: h, path: "/api/x", tls: true}, {host: h, path: "/"}} {
			if got := rdServe(t, out, q); got.kind != "default" {
				t.Errorf("%+v: got %s (route %d), want the default 404", q, got.kind, got.route)
			}
		}
	}
	if v.caOf["pub.example.com"] != base.ACMECA || v.caOf["api.lan"] != internalCADir {
		t.Errorf("the other subjects keep their issuers: %+v", v.caOf)
	}
	for host, dial := range map[string]string{"pub.example.com": "172.18.0.5:8080", "api.lan": "172.18.0.7:3000"} {
		if got := rdServe(t, out, rdReq{host: host, path: "/", tls: true}); got.kind != "proxy" || got.dial != dial {
			t.Errorf("%s: got %s %s, want proxy %s", host, got.kind, got.dial, dial)
		}
	}
	// Everything but the skip list is the document rendered without those routes.
	if a, b := withoutSkip(t, out), reencode(t, rdRender(t, base, keep)); !bytes.Equal(a, b) {
		t.Errorf("the document without the skip list must be the render of the other routes:\n%s\n%s", a, b)
	}
	if bytes.Contains(out, []byte("172.18.0.2")) {
		t.Errorf("an upstream of a left-out route is in the document:\n%s", out)
	}
}

// Under a namespace catch-all a host whose CA is gone still belongs to its app: it answers the claimed-host
// 404 for every path and scheme and never reaches the catch-all tenant. That 404 route names the host in
// a host matcher, so the host is in the skip list (skip stops issuance, not matching). A cert binding on a
// CA that is gone, under the same apex, is treated the same.
func TestRenderMissingCAUnderCatchAll(t *testing.T) {
	base := baseCfg()
	base.CAs = internalCA()
	base.Wildcards = []WildcardCert{{Domain: "apps.example.com", DNS01Provider: "cloudflare", DNS01Token: "tok"}}
	tenant := Route{AppID: "tenant", Hostname: "*.apps.example.com", CatchAll: true, Upstream: "web:8080", Pool: []string{"172.18.0.40:8080"}, UpstreamScheme: "http", Enabled: true}
	corp := Route{AppID: "corp", Hostname: "corp.apps.example.com", CA: "corp", Upstream: "web:8080", Pool: []string{"172.18.0.41:8080"}, UpstreamScheme: "http", Enabled: true}
	lan := Route{AppID: "lan", Hostname: "lan.apps.example.com", CA: "internal", Upstream: "web:8080", Pool: []string{"172.18.0.42:8080"}, UpstreamScheme: "http", Enabled: true}
	certOnly := []CertHost{{Hostname: "mqtt.apps.example.com", CA: "gone"}, {Hostname: "ok.apps.example.com"}}
	out := rdRender(t, base, []Route{tenant, corp, lan}, certOnly...)
	checkRedirectInvariants(t, out)
	refused := []string{"corp.apps.example.com", "mqtt.apps.example.com"}
	v := certViewOf(t, out)
	if !reflect.DeepEqual(v.skip, refused) {
		t.Errorf("automatic_https.skip = %v, want %v", v.skip, refused)
	}
	rs := rdRoutes(t, out)
	for _, h := range refused {
		if _, ok := v.caOf[h]; ok || slices.Contains(v.automate, h) {
			t.Errorf("%s must have no policy and no automate entry: %+v", h, v)
		}
		idx := matcherHosts(t, out)[h]
		if len(idx) != 1 {
			t.Fatalf("%s must be named by exactly one route, the claimed-host 404; got routes %v", h, idx)
		}
		var hd rdHandler
		if r := rs[idx[0]]; len(r.Handle) != 1 || json.Unmarshal(r.Handle[0], &hd) != nil || hd.Handler != "static_response" || hd.StatusCode != 404 {
			t.Errorf("%s: the only route naming it must be the 404 shadow, got route %d", h, idx[0])
		}
		for _, q := range []rdReq{
			{host: h, path: "/", tls: true}, {host: h, path: "/api/x", method: "POST", tls: true},
			{host: h, path: "/"}, {host: h, path: "/.well-known/acme-challenge/abc"},
		} {
			if got := rdServe(t, out, q); got.kind != "404" {
				t.Errorf("%+v: got %s %s (route %d), want the claimed-host 404, never the tenant", q, got.kind, got.dial, got.route)
			}
		}
	}
	for host, dial := range map[string]string{"x.apps.example.com": "172.18.0.40:8080", "lan.apps.example.com": "172.18.0.42:8080"} {
		if got := rdServe(t, out, rdReq{host: host, path: "/", tls: true}); got.kind != "proxy" || got.dial != dial {
			t.Errorf("%s: got %s %s, want proxy %s", host, got.kind, got.dial, dial)
		}
	}
	if v.caOf["lan.apps.example.com"] != internalCADir || !slices.Contains(v.automate, "*.apps.example.com") {
		t.Errorf("the named-CA host and the namespace wildcard keep their issuance: %+v", v)
	}
	// Every hostname a host matcher names is issued, covered by the namespace wildcard, or skipped.
	for h := range matcherHosts(t, out) {
		if _, ok := v.caOf[h]; ok || slices.Contains(v.skip, h) || h == "*.apps.example.com" || coveredByWildcard(h, "apps.example.com") {
			continue
		}
		t.Errorf("%s is in a host matcher with no certificate decision", h)
	}
}

// A cert binding whose CA is gone gets no certificate (no policy subject, no automate entry) and is in the
// skip list; the others keep theirs. A cert binding on a route's host takes the route's CA, as before.
func TestRenderMissingCACertOnlyNotIssued(t *testing.T) {
	base := baseCfg()
	base.CAs = internalCA()
	routes := []Route{{AppID: "pub", Hostname: "pub.example.com", Upstream: "web:8080", Pool: []string{"172.18.0.5:8080"}, UpstreamScheme: "http", Enabled: true}}
	certOnly := []CertHost{
		{Hostname: "MQTT.example.com", CA: "gone"},
		{Hostname: "mqtt.lan", CA: "internal"},
		{Hostname: "plain.example.com"},
		{Hostname: "pub.example.com", CA: "gone"},
	}
	out, err := Render(base, routes, certOnly)
	if err != nil {
		t.Fatalf("a cert binding on a CA that is gone must not fail the render: %v", err)
	}
	v := certViewOf(t, out)
	if want := []string{"mqtt.example.com"}; !reflect.DeepEqual(v.skip, want) {
		t.Errorf("automatic_https.skip = %v, want %v", v.skip, want)
	}
	if _, ok := v.caOf["mqtt.example.com"]; ok || slices.Contains(v.automate, "mqtt.example.com") {
		t.Errorf("mqtt.example.com must not be issued: %+v", v)
	}
	want := map[string]string{"pub.example.com": base.ACMECA, "mqtt.lan": internalCADir, "plain.example.com": base.ACMECA}
	if !reflect.DeepEqual(v.caOf, want) {
		t.Errorf("issuers = %v, want %v", v.caOf, want)
	}
	for h := range want {
		if !slices.Contains(v.automate, h) {
			t.Errorf("%s must stay in automate: %v", h, v.automate)
		}
	}
	if _, ok := matcherHosts(t, out)["mqtt.example.com"]; ok {
		t.Error("a cert binding gets no host matcher")
	}
	if got := RefusedHosts(base, routes, certOnly); !reflect.DeepEqual(got, map[string]string{"mqtt.example.com": `uses CA "gone", which is not in config.yaml edge.cas`}) {
		t.Errorf("RefusedHosts = %v", got)
	}
}

// RefusedHosts: both reasons, keys lower-case, the dashboard reason first, only enabled routes, a host's CA
// from its first enabled route, a cert binding on a route's host decided by the route, a catch-all never
// refused for its ca: (it is served by the namespace wildcard, which no named CA issues).
func TestRefusedHostsReasons(t *testing.T) {
	base := adminBase()
	base.CAs = internalCA()
	r := func(app, host, prefix, ca string, enabled bool) Route {
		return Route{AppID: app, Hostname: host, PathPrefix: prefix, CA: ca, Upstream: "web:8080", UpstreamScheme: "http", Enabled: enabled}
	}
	routes := []Route{
		r("evil", "Admin.Example.com", "/x", "", true),
		r("pub", "pub.example.com", "", "", true),
		r("corp", "CORP.example.com", "", "corp", true),
		r("corp", "corp.example.com", "/v2", "", true),
		r("lan", "api.lan", "", "internal", true),
		r("off", "off.example.com", "", "gone", false),
		r("off", "late.example.com", "", "gone", false),
		r("late", "late.example.com", "", "", true),
		r("mixed", "mixed.example.com", "", "", true),
		r("mixed", "mixed.example.com", "/y", "gone", true),
		r("evil", "admin.example.com", "", "gone", true),
		{AppID: "tenant", Hostname: "*.apps.example.com", CatchAll: true, CA: "gone", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true},
	}
	certOnly := []CertHost{
		{Hostname: "ADMIN.example.com"},
		{Hostname: " mqtt.example.com ", CA: "gone"},
		{Hostname: "mqtt.lan", CA: "internal"},
		{Hostname: "pub.example.com", CA: "gone"},
		{Hostname: "corp.example.com", CA: "internal"},
		{Hostname: "mqtt.example.com", CA: ""},
	}
	want := map[string]string{
		"admin.example.com": "is the dashboard hostname",
		"corp.example.com":  `uses CA "corp", which is not in config.yaml edge.cas`,
		"mqtt.example.com":  `uses CA "gone", which is not in config.yaml edge.cas`,
	}
	if got := RefusedHosts(base, routes, certOnly); !reflect.DeepEqual(got, want) {
		t.Errorf("RefusedHosts =\n%v\nwant\n%v", got, want)
	}
	// The dashboard hostname is compared as Render normalises it (trimmed, lower-case).
	mixed := base
	mixed.AdminHostname = " ADMIN.example.COM "
	if got := RefusedHosts(mixed, routes, certOnly); !reflect.DeepEqual(got, want) {
		t.Errorf("a mixed-case dashboard hostname: %v, want %v", got, want)
	}
	// Without a dashboard hostname nothing is refused for it: the host is decided by its first enabled
	// route, which names no CA (the later one naming "gone" doesn't count).
	noAdmin := base
	noAdmin.AdminHostname = ""
	delete(want, "admin.example.com")
	if got := RefusedHosts(noAdmin, routes, certOnly); !reflect.DeepEqual(got, want) {
		t.Errorf("without a dashboard hostname: %v, want %v", got, want)
	}
	// Nothing to refuse: empty, never nil-panicking.
	if got := RefusedHosts(baseCfg(), []Route{r("pub", "pub.example.com", "", "", true)}, nil); len(got) != 0 {
		t.Errorf("nothing refused: %v", got)
	}
	// A CA name compares exactly, as Render resolves it.
	if got := RefusedHosts(base, []Route{r("x", "x.example.com", "", "Internal", true)}, nil); got["x.example.com"] != `uses CA "Internal", which is not in config.yaml edge.cas` {
		t.Errorf("CA names compare exactly: %v", got)
	}
}

// refusedRig is a Reconciler over a real route store with a /load stub that records the last document
// and answers fail when it is set.
type refusedRig struct {
	rec  *Reconciler
	rs   *RouteStore
	mu   sync.Mutex
	body []byte
	fail bool
}

func (g *refusedRig) last() []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]byte(nil), g.body...)
}

func (g *refusedRig) setFail(v bool) {
	g.mu.Lock()
	g.fail = v
	g.mu.Unlock()
}

// rigAppIP is the container address the rig discovers for each app's routes.
var rigAppIP = map[string]string{"shop": "172.18.1.1", "evil": "172.18.1.66", "corp": "172.18.1.20", "lan": "172.18.1.7"}

func newRefusedRig(t *testing.T, base BaseConfig, routes []Route) *refusedRig {
	t.Helper()
	g := &refusedRig{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.fail {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		g.body = b
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ts.Close)
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	g.rs = NewRouteStore(db)
	for _, rt := range routes {
		if err := g.rs.Save(context.Background(), rt); err != nil {
			t.Fatal(err)
		}
	}
	g.rec = NewReconciler(g.rs, NewAdmin(ts.Listener.Addr().String()), base, quietLog())
	// Every route has a running container: what is not served is left out by the refusal alone.
	g.rec.SetPoolDiscoverer(func(_ context.Context, routes []Route, _ map[string]bool) Discovery {
		d := Discovery{OK: true, Evaluated: map[string]bool{}, Pools: map[string][]string{}}
		for _, rt := range routes {
			d.Evaluated[PoolKey(rt)] = true
			d.Pools[PoolKey(rt)] = []string{rigAppIP[rt.AppID] + ":8080"}
		}
		return d
	})
	return g
}

// A reconcile serves every other route and reports each enabled route on a refused host as RouteRefused
// with the reason (never dialed, never a 503); Refused() lists the hosts the last committed reconcile left
// out, cert bindings included, sorted, and changes only when a reconcile commits.
func TestReconcileRefusedStatusAndList(t *testing.T) {
	base := adminBase()
	base.CAs = internalCA()
	route := func(app, host, prefix, ca string) Route {
		return Route{AppID: app, Hostname: host, PathPrefix: prefix, CA: ca, Upstream: "web:8080", UpstreamScheme: "http", Enabled: true}
	}
	g := newRefusedRig(t, base, []Route{
		route("shop", "app.example.com", "", ""),
		route("evil", "admin.example.com", "/webhook", ""),
		route("corp", "corp.example.com", "", "corp"),
		route("corp", "corp.example.com", "/api", ""),
		route("lan", "api.lan", "", "internal"),
	})
	var certMu sync.Mutex
	// a.example.com is listed last but sorts first.
	certs := []CertHost{{Hostname: "mqtt.example.com", CA: "gone"}, {Hostname: "ok.example.com"}, {Hostname: "corp.example.com", CA: "gone"},
		{Hostname: "a.example.com", CA: "gone", AppID: "mail"}}
	g.rec.SetCertHosts(func() []CertHost {
		certMu.Lock()
		defer certMu.Unlock()
		return append([]CertHost(nil), certs...)
	})
	var hookMu sync.Mutex
	var told []StatusChange
	g.rec.SetStatusHook(func(c []StatusChange) {
		hookMu.Lock()
		told = append(told, c...)
		hookMu.Unlock()
	})
	if got := g.rec.Refused(); len(got) != 0 {
		t.Fatalf("before the first reconcile: %v", got)
	}
	ctx := context.Background()
	if err := g.rec.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	const caReason = `uses CA "corp", which is not in config.yaml edge.cas`
	want := []Refused{
		{Hostname: "a.example.com", AppID: "mail", CertOnly: true, Reason: `uses CA "gone", which is not in config.yaml edge.cas`},
		{Hostname: "admin.example.com", AppID: "evil", Reason: "is the dashboard hostname"},
		{Hostname: "corp.example.com", AppID: "corp", Reason: caReason},
		{Hostname: "mqtt.example.com", CertOnly: true, Reason: `uses CA "gone", which is not in config.yaml edge.cas`},
	}
	if got := g.rec.Refused(); !reflect.DeepEqual(got, want) {
		t.Errorf("Refused() =\n%+v\nwant\n%+v", got, want)
	}
	states := map[string]RouteStatus{}
	for _, st := range g.rec.RouteStatuses() {
		states[st.Hostname+st.PathPrefix] = st
	}
	for key, reason := range map[string]string{"admin.example.com/webhook": "is the dashboard hostname", "corp.example.com": caReason, "corp.example.com/api": caReason} {
		st := states[key]
		if st.State != RouteRefused || st.Reason != reason || len(st.Dials) != 0 {
			t.Errorf("%s: status %+v, want refused (%s), no dials", key, st, reason)
		}
	}
	for _, key := range []string{"app.example.com", "api.lan"} {
		if st := states[key]; st.State != RouteRoutable || len(st.Dials) != 1 {
			t.Errorf("%s: status %+v, want routable", key, st)
		}
	}
	hookMu.Lock()
	var refusedTold int
	for _, c := range told {
		if c.Cur.State == RouteRefused {
			refusedTold++
		}
	}
	hookMu.Unlock()
	if refusedTold != 3 {
		t.Errorf("the status hook was told about %d refused routes, want 3", refusedTold)
	}
	out := g.last()
	for _, gone := range []string{"\"a.example.com\"", "corp.example.com\"", "mqtt.example.com\"", rigAppIP["evil"], rigAppIP["corp"]} {
		if strings.Contains(string(withoutSkip(t, out)), gone) {
			t.Errorf("the pushed document carries %s:\n%s", gone, out)
		}
	}
	if v := certViewOf(t, out); !reflect.DeepEqual(v.skip, []string{"a.example.com", "corp.example.com", "mqtt.example.com"}) {
		t.Errorf("skip = %v", v.skip)
	}
	if got := rdServe(t, out, rdReq{host: "app.example.com", path: "/", tls: true}); got.kind != "proxy" {
		t.Errorf("app.example.com: %s", got.kind)
	}

	// A reconcile Caddy refuses commits nothing: Refused() still lists what is served now.
	certMu.Lock()
	certs = certs[1:3]
	certMu.Unlock()
	g.setFail(true)
	if err := g.rec.Reconcile(ctx); err == nil {
		t.Fatal("a refused /load must fail the reconcile")
	}
	if got := g.rec.Refused(); !reflect.DeepEqual(got, want) {
		t.Errorf("after a failed reconcile Refused() = %+v; want the committed list", got)
	}
	// Committed: the cert bindings are gone, and so is the dashboard route once its app drops it.
	g.setFail(false)
	if err := g.rs.ReplaceProject(ctx, "evil", nil); err != nil {
		t.Fatal(err)
	}
	if err := g.rec.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := g.rec.Refused(), want[2:3]; !reflect.DeepEqual(got, want) {
		t.Errorf("after the changes Refused() = %+v, want %+v", got, want)
	}
	// The returned slice is a copy.
	got := g.rec.Refused()
	got[0].Hostname = "x"
	if g.rec.Refused()[0].Hostname != "corp.example.com" {
		t.Error("Refused() must return a copy")
	}
}
