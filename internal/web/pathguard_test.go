package web

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/edge"
)

const pathGuardYAML = `apiVersion: mooring/v1
kind: App
metadata:
  slug: shop
spec:
  compose:
    source: generated
    services:
      web:
        image: ghcr.io/acme/shop:1
        ports:
          - internal: 8080
  edge:
    routes:
      - hostname: shop.example.com
        service: web
        port: 8080
      - hostname: shop.example.com
        path_prefix: /git
        service: web
        port: 8080
        path_guard: false
      - hostname: shop.example.com
        path_prefix: /files
        service: web
        port: 8080
        path_guard_allow: [/files/export.sql, /files/pub/*]
      - hostname: shop.example.com
        path_prefix: /one
        service: web
        port: 8080
        path_guard: true
        path_guard_allow: [/one/.env.example]
`

// definition route → edge route: only path_guard: false turns the guard off; the allow list is
// copied, and an empty one is none.
func TestEdgeRouteOfPathGuard(t *testing.T) {
	off, on := false, true
	cases := []struct {
		name  string
		r     definition.Route
		off   bool
		allow []string
	}{
		{"absent", definition.Route{}, false, nil},
		{"true", definition.Route{PathGuard: &on}, false, nil},
		{"false", definition.Route{PathGuard: &off}, true, nil},
		{"allow", definition.Route{PathGuardAllow: []string{"/export.sql", "/pub/*"}}, false, []string{"/export.sql", "/pub/*"}},
		{"empty allow", definition.Route{PathGuardAllow: []string{}}, false, nil},
		{"false, empty allow", definition.Route{PathGuard: &off, PathGuardAllow: []string{}}, true, nil},
	}
	for _, c := range cases {
		c.r.Hostname, c.r.Service, c.r.Port = "shop.example.com", "web", 8080
		got := edgeRouteOf(c.r)
		if got.GuardOff != c.off || !slices.Equal(got.GuardAllow, c.allow) || (got.GuardAllow == nil) != (c.allow == nil) {
			t.Errorf("%s: GuardOff %v GuardAllow %#v, want %v %#v", c.name, got.GuardOff, got.GuardAllow, c.off, c.allow)
		}
	}
	src := definition.Route{Hostname: "shop.example.com", Service: "web", PathGuardAllow: []string{"/export.sql"}}
	got := edgeRouteOf(src)
	if len(got.GuardAllow) != 1 {
		t.Fatalf("GuardAllow %v", got.GuardAllow)
	}
	got.GuardAllow[0] = "/changed"
	if src.PathGuardAllow[0] != "/export.sql" {
		t.Error("the edge route shares the definition's allow list")
	}
}

// A preview takes the guard settings from the PR head's routes, like redirect_http: the routes'
// hostnames are rewritten, their guard settings are not.
func TestPreviewKeepsPathGuard(t *testing.T) {
	d, err := definition.Parse([]byte(pathGuardYAML))
	if err != nil {
		t.Fatal(err)
	}
	applyPreviewPrefix(d, "shop-pr7", "")
	want := []struct {
		off   bool
		allow []string
	}{{false, nil}, {true, nil}, {false, []string{"/files/export.sql", "/files/pub/*"}}, {false, []string{"/one/.env.example"}}}
	for i, r := range d.Spec.Edge.Routes {
		if r.Hostname != "" || !strings.HasPrefix(r.Subdomain, "shop-pr7-") {
			t.Fatalf("route %d not rewritten: %+v", i, r)
		}
		got := edgeRouteOf(r)
		if got.GuardOff != want[i].off || !slices.Equal(got.GuardAllow, want[i].allow) {
			t.Errorf("route %d: GuardOff %v GuardAllow %v, want %v %v", i, got.GuardOff, got.GuardAllow, want[i].off, want[i].allow)
		}
	}
}

// What the definition says reaches the stored edge routes through applyRoutes, the path every
// ingest (deploy, dashboard edit, rollback, preview) takes.
func TestApplyRoutesPathGuard(t *testing.T) {
	e := redirectEnv(t)
	d, err := definition.Parse([]byte(pathGuardYAML))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyRoutes(context.Background(), "shop", d); err != nil {
		t.Fatal(err)
	}
	routes, err := e.srv.edgeRoutes.List()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]edge.Route{}
	for _, r := range routes {
		got[r.PathPrefix] = r
	}
	if len(got) != 4 || got[""].GuardOff || got[""].GuardAllow != nil || !got["/git"].GuardOff || got["/git"].GuardAllow != nil ||
		got["/files"].GuardOff || !slices.Equal(got["/files"].GuardAllow, []string{"/files/export.sql", "/files/pub/*"}) ||
		got["/one"].GuardOff || !slices.Equal(got["/one"].GuardAllow, []string{"/one/.env.example"}) {
		t.Fatalf("stored routes: %+v", routes)
	}
}

// The Path guard cell for each kind of route.
func TestPathGuardView(t *testing.T) {
	cases := []struct {
		r     edge.Route
		label string
		allow []string
	}{
		{edge.Route{}, "On", nil},
		{edge.Route{GuardOff: true}, "Off", nil},
		{edge.Route{GuardAllow: []string{"/export.sql"}}, "On, 1 path allowed", []string{"/export.sql"}},
		{edge.Route{GuardAllow: []string{"/export.sql", "/pub/*", "/.env.example"}}, "On, 3 paths allowed", []string{"/export.sql", "/pub/*", "/.env.example"}},
		// The guard is off for the whole route: nothing to allow (the definition refuses both together).
		{edge.Route{GuardOff: true, GuardAllow: []string{"/export.sql"}}, "Off", nil},
	}
	for _, c := range cases {
		label, allow := pathGuardView(c.r)
		if label != c.label || !slices.Equal(allow, c.allow) {
			t.Errorf("%+v: %q %v, want %q %v", c.r, label, allow, c.label, c.allow)
		}
	}
}

// pathGuardRow is the <tr> of the routes table whose path cell is path.
func pathGuardRow(t *testing.T, body, path string) string {
	t.Helper()
	i := strings.Index(body, `<td class="mono">`+path+`</td>`)
	if i < 0 {
		t.Fatalf("no row for %s:\n%s", path, body)
	}
	row := body[i:]
	return row[:strings.Index(row, "</tr>")]
}

// checkPathGuardColumn checks the Edge page's Path guard column for pathGuardYAML's routes.
func checkPathGuardColumn(t *testing.T, body string) {
	t.Helper()
	if !strings.Contains(body, "<th>Plain HTTP</th><th>Path guard</th>") {
		t.Fatalf("no Path guard column after Plain HTTP:\n%s", body)
	}
	for path, want := range map[string]string{
		"/":      "<td>On</td>",
		"/git":   "<td>Off</td>",
		"/files": `<td>On, 2 paths allowed<div class="mono muted small">/files/export.sql</div><div class="mono muted small">/files/pub/*</div></td>`,
		"/one":   `<td>On, 1 path allowed<div class="mono muted small">/one/.env.example</div></td>`,
	} {
		if row := pathGuardRow(t, body, path); !strings.Contains(row, want) {
			t.Errorf("row %s: want %s:\n%s", path, want, row)
		}
	}
}

// The Edge page template renders the column for each kind of route.
func TestEdgePagePathGuardColumn(t *testing.T) {
	e := redirectEnv(t)
	off := edge.Route{Hostname: "shop.example.com", PathPrefix: "/git", GuardOff: true}
	ev := &edgeView{}
	for _, rt := range []edge.Route{
		{Hostname: "shop.example.com"},
		off,
		{Hostname: "shop.example.com", PathPrefix: "/files", GuardAllow: []string{"/files/export.sql", "/files/pub/*"}},
		{Hostname: "shop.example.com", PathPrefix: "/one", GuardAllow: []string{"/one/.env.example"}},
	} {
		ev.Routes = append(ev.Routes, edgeRouteViewOf(rt))
	}
	var buf bytes.Buffer
	if err := e.srv.templates.ExecuteTemplate(&buf, "edge.html", tmplData{Edge: ev}); err != nil {
		t.Fatal(err)
	}
	checkPathGuardColumn(t, buf.String())
	// An entry is shown as text, never as markup.
	ev.Routes = []edgeRouteView{edgeRouteViewOf(edge.Route{Hostname: "shop.example.com", GuardAllow: []string{"/<b>x</b>"}})}
	buf.Reset()
	if err := e.srv.templates.ExecuteTemplate(&buf, "edge.html", tmplData{Edge: ev}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "<b>x</b>") || !strings.Contains(buf.String(), "/&lt;b&gt;x&lt;/b&gt;") {
		t.Errorf("entry not escaped:\n%s", buf.String())
	}
}

// The deployed routes on the Edge page: definition → applyRoutes → store → /edge.
func TestEdgePageShowsPathGuard(t *testing.T) {
	e := redirectEnv(t)
	d, err := definition.Parse([]byte(pathGuardYAML))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyRoutes(context.Background(), "shop", d); err != nil {
		t.Fatal(err)
	}
	sess, _ := e.authed(t)
	resp, body := e.get(t, "/edge", sess)
	if resp.StatusCode != 200 {
		t.Fatalf("/edge: %d", resp.StatusCode)
	}
	checkPathGuardColumn(t, body)
}
