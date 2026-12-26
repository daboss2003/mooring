package edge

import "testing"

func TestRouteTakesPath(t *testing.T) {
	api := Route{Hostname: "a.example.com", PathPrefix: "/api"}
	root := Route{Hostname: "a.example.com"}
	for _, c := range []struct {
		r    Route
		path string
		want bool
	}{
		{root, "/", true},
		{root, "/.env", true},
		{api, "/api", true},
		{api, "/api/", true},
		{api, "/API/v1/x.sql", true},
		{api, "/x/../api/.env", true},
		{api, "/api%2f.env", true},
		{api, "/apiv2/.env", false},
		{api, "/", false},
		{api, "/.env", false},
		{root, "/a\nb", false}, // Go's server answers 400
		{api, "relative", false},
	} {
		if got := RouteTakesPath(c.r, c.path); got != c.want {
			t.Errorf("RouteTakesPath(prefix %q, %q) = %v, want %v", c.r.PathPrefix, c.path, got, c.want)
		}
		// GuardRefuses never answers for a path the route doesn't take.
		if !c.want && GuardRefuses(c.r, c.path) {
			t.Errorf("GuardRefuses(prefix %q, %q) outside the route", c.r.PathPrefix, c.path)
		}
	}
}
