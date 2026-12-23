package definition

import (
	"strings"
	"testing"
)

// dupRouteSpec is a one-service app with the given edge block (indented under spec.edge).
func dupRouteSpec(edge string) string {
	return docWith(`  compose:
    source: generated
    services:
      web:
        image: nginx:1.27
  edge:
` + edge)
}

// New input that declares one edge route twice (the same hostname on the same path, as the edge store
// compares them) is refused at the second entry: the store holds one route per hostname and path, so it
// would otherwise be refused only after the definition was stored. Two identical subdomain entries in one
// namespace are the same hostname.
func TestParseRefusesDuplicateRoute(t *testing.T) {
	refused := map[string]struct{ edge, want string }{
		"same hostname": {`    routes:
      - {hostname: shop.example.com, service: web, port: 80}
      - {hostname: shop.example.com, service: web, port: 8080}
`, `edge route "shop.example.com" is declared twice — keep one`},
		"trailing slash": {`    routes:
      - {hostname: shop.example.com, path_prefix: /api, service: web, port: 80}
      - {hostname: shop.example.com, path_prefix: /api/, service: web, port: 80}
`, `edge route "shop.example.com/api/" is declared twice — keep one`},
		"empty and root": {`    routes:
      - {hostname: shop.example.com, service: web, port: 80}
      - {hostname: shop.example.com, path_prefix: /, service: web, port: 80}
`, `edge route "shop.example.com/" is declared twice — keep one`},
		"same subdomain": {`    routes:
      - {subdomain: api, service: web, port: 80}
      - {subdomain: api, service: web, port: 80}
`, `edge route "api" is declared twice — keep one`},
		"subdomain, app namespace named on one": {`    base_domain: prod
    routes:
      - {subdomain: api, path_prefix: /v1, service: web, port: 80}
      - {subdomain: api, base_domain: prod, path_prefix: /v1, service: web, port: 80}
`, `edge route "api/v1" is declared twice — keep one`},
		"catch-all twice": {`    routes:
      - {subdomain: "*", service: web, port: 80}
      - {subdomain: "*", service: web, port: 80}
`, `edge route "*" is declared twice — keep one`},
	}
	for name, tc := range refused {
		raw := []byte(dupRouteSpec(tc.edge))
		_, err := ParseNamed(raw, "mooring.yaml")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: ParseNamed must refuse with %q, got %v", name, tc.want, err)
			continue
		}
		second := strings.Count(string(raw[:strings.LastIndex(string(raw), "      - {")]), "\n") + 1
		if d := diagOf(t, err); len(d.Problems) == 0 || d.Problems[0].Line != second {
			t.Errorf("%s: the refusal must point at the second route (line %d): %+v", name, second, d.Problems)
		}
		// ValidateForSubmit (dashboard edits, previews) refuses it too; a stored canonical still reads.
		d, perr := ParseStored(raw)
		if perr != nil {
			t.Fatalf("%s: ParseStored must keep reading a stored definition with the route twice: %v", name, perr)
		}
		if err := ValidateForSubmit(d); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: ValidateForSubmit must refuse with %q, got %v", name, tc.want, err)
		}
		if err := d.Spec.DuplicateRoute(); err == nil || err.Error() != tc.want {
			t.Errorf("%s: DuplicateRoute() = %v, want %q", name, err, tc.want)
		}
	}
	accepted := map[string]string{
		"other path": `    routes:
      - {hostname: shop.example.com, path_prefix: /api, service: web, port: 80}
      - {hostname: shop.example.com, path_prefix: /apiv2, service: web, port: 80}
      - {hostname: shop.example.com, service: web, port: 80}
`,
		"other hostname": `    routes:
      - {hostname: shop.example.com, service: web, port: 80}
      - {hostname: www.shop.example.com, service: web, port: 80}
`,
		"same subdomain, other namespaces": `    routes:
      - {subdomain: api, service: web, port: 80}
      - {subdomain: api, base_domain: staging, service: web, port: 80}
`,
		// Only known after the subdomain is expanded: the dashboard refuses it there.
		"subdomain and a hostname": `    routes:
      - {subdomain: api, service: web, port: 80}
      - {hostname: api.example.com, service: web, port: 80}
`,
	}
	for name, edge := range accepted {
		d, err := ParseNamed([]byte(dupRouteSpec(edge)), "mooring.yaml")
		if err != nil {
			t.Errorf("%s: must be accepted: %v", name, err)
			continue
		}
		if err := d.Spec.DuplicateRoute(); err != nil {
			t.Errorf("%s: DuplicateRoute() = %v, want nil", name, err)
		}
	}
}

// After expansion every route carries a full hostname: DuplicateRoute compares them in any case, with one
// trailing dot ignored, on the path without trailing slashes.
func TestDuplicateRouteExpandedHostnames(t *testing.T) {
	var s Spec
	s.Edge.Routes = []Route{
		{Hostname: "api.example.com", PathPrefix: "/v1", Service: "web"},
		{Hostname: "shop.example.com", Service: "web"},
		{Hostname: "API.Example.com.", PathPrefix: "/v1//", Service: "web"},
	}
	if err := s.DuplicateRoute(); err == nil || err.Error() != `edge route "API.Example.com./v1//" is declared twice — keep one` {
		t.Fatalf("DuplicateRoute() = %v", err)
	}
	s.Edge.Routes = s.Edge.Routes[:2]
	if err := s.DuplicateRoute(); err != nil {
		t.Fatalf("distinct routes: %v", err)
	}
}
