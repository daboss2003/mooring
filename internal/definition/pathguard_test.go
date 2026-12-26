package definition

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
)

// path_guard defaults to on: only a file that says false turns it off. The canonical says only what
// the file said, and reads back the same.
func TestPathGuardDefault(t *testing.T) {
	cases := []struct {
		name   string
		line   string
		set    bool // the key reaches the definition (non-nil)
		guards bool
	}{
		{"absent", "", false, true},
		{"false", "path_guard: false", true, false},
		{"true", "path_guard: true", true, true},
		{"null", "path_guard: null", false, true},
		{"tilde", "path_guard: ~", false, true},
		{"empty value", "path_guard:", false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var lines []string
			if c.line != "" {
				lines = append(lines, c.line)
			}
			d, err := Parse([]byte(routeDef(lines...)))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			r := d.Spec.Edge.Routes[0]
			if (r.PathGuard != nil) != c.set || r.GuardsPaths() != c.guards {
				t.Fatalf("PathGuard=%v GuardsPaths=%v, want set=%v guards=%v", r.PathGuard, r.GuardsPaths(), c.set, c.guards)
			}
			canon, err := Canonical(d)
			if err != nil {
				t.Fatal(err)
			}
			if has := strings.Contains(string(canon), "path_guard"); has != c.set {
				t.Errorf("canonical has path_guard=%v, want %v:\n%s", has, c.set, canon)
			}
			if c.set && !strings.Contains(string(canon), fmt.Sprintf("path_guard: %v\n", c.guards)) {
				t.Errorf("canonical lost the value:\n%s", canon)
			}
			back, err := ParseStored(canon)
			if err != nil {
				t.Fatal(err)
			}
			if b := back.Spec.Edge.Routes[0]; (b.PathGuard != nil) != c.set || b.GuardsPaths() != c.guards {
				t.Errorf("canonical round trip changed the route: %v", b.PathGuard)
			}
		})
	}
}

// A quoted boolean is refused for path_guard as it is for redirect_http, and every other spelling is
// accepted or refused exactly as for security_headers (a plain bool).
func TestPathGuardAcceptsWhatABoolAccepts(t *testing.T) {
	for _, v := range []string{
		"true", "false", "True", "FALSE", "null", "~", "", "yes", "no", "on", "off", "y", "n", "0", "1",
		`"true"`, `"false"`, `'true'`, `""`, "[true]", "{a: true}", "!!bool true", "!!str true", "maybe", "0.0",
	} {
		_, plainErr := Parse([]byte(routeDef("security_headers: " + v)))
		_, ptrErr := Parse([]byte(routeDef("path_guard: " + v)))
		if (plainErr == nil) != (ptrErr == nil) {
			t.Errorf("value %q: security_headers err=%v, path_guard err=%v — acceptance must not differ", v, plainErr, ptrErr)
		}
	}
	d := diagOf(t, func() error { _, err := Parse([]byte(routeDef(`path_guard: "false"`))); return err }())
	if len(d.Problems) != 1 || d.Problems[0].Path != "spec.edge.routes[0].path_guard" || !strings.Contains(d.Problems[0].Msg, "without quotes") {
		t.Errorf("quoted path_guard: %+v", d.Problems)
	}
}

// path_guard_allow is kept in order through the canonical; an empty list is the same as none.
func TestPathGuardAllowParsed(t *testing.T) {
	d, err := Parse([]byte(routeDef("path_guard_allow:", "  - /downloads/*", "  - /export.sql")))
	if err != nil {
		t.Fatal(err)
	}
	r := d.Spec.Edge.Routes[0]
	if want := []string{"/downloads/*", "/export.sql"}; !slices.Equal(r.PathGuardAllow, want) || !r.GuardsPaths() || r.PathGuard != nil {
		t.Fatalf("route = %+v, want allow %v and the guard on", r, want)
	}
	canon, err := Canonical(d)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseStored(canon)
	if err != nil {
		t.Fatal(err)
	}
	if got := back.Spec.Edge.Routes[0].PathGuardAllow; !slices.Equal(got, r.PathGuardAllow) {
		t.Errorf("canonical round trip: %v", got)
	}
	if !strings.Contains(string(canon), "path_guard_allow:\n") || strings.Contains(string(canon), "path_guard:") {
		t.Errorf("canonical:\n%s", canon)
	}

	for _, line := range []string{"path_guard_allow: []", "path_guard_allow:", "path_guard_allow: ~"} {
		for _, guard := range []string{"", "path_guard: false", "path_guard: true"} {
			lines := []string{line}
			if guard != "" {
				lines = append(lines, guard)
			}
			d, err := Parse([]byte(routeDef(lines...)))
			if err != nil {
				t.Errorf("%s with %q: %v", line, guard, err)
				continue
			}
			if got := d.Spec.Edge.Routes[0]; len(got.PathGuardAllow) != 0 || got.GuardsPaths() != (guard != "path_guard: false") {
				t.Errorf("%s with %q: %+v", line, guard, got)
			}
			canon, err := Canonical(d)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(canon), "path_guard_allow") {
				t.Errorf("%s: an empty list must not be written:\n%s", line, canon)
			}
		}
	}
}

// path_guard: false with entries to let through is refused at the entry list, naming the route, on
// every way new input arrives: a file (Parse, so a deploy and `mooring validate`), another new
// definition (ValidateForSubmit: a dashboard edit, a preview) and the full Validate.
func TestPathGuardAllowWithGuardOffRefused(t *testing.T) {
	for _, order := range [][]string{
		{"path_guard: false", "path_guard_allow: [/export.sql]"},
		{"path_guard_allow: [/export.sql]", "path_guard: false"},
		{"path_guard: no", "path_guard_allow:", "  - /downloads/*", "  - /export.sql"},
	} {
		_, err := Parse([]byte(routeDef(order...)))
		d := diagOf(t, err)
		if len(d.Problems) != 1 {
			t.Fatalf("%v: problems %+v", order, d.Problems)
		}
		p := d.Problems[0]
		if p.Path != "spec.edge.routes[0].path_guard_allow" || !strings.Contains(p.Msg, `edge route "shop.example.com"`) ||
			!strings.Contains(p.Msg, "path_guard_allow can't be used with path_guard: false") || p.Line == 0 {
			t.Errorf("%v: %+v", order, p)
		}
	}

	// A subdomain route is named by its subdomain.
	sub := strings.Replace(routeDef("path_guard: false", "path_guard_allow: [/export.sql]"), "hostname: shop.example.com", "subdomain: shop", 1)
	if _, err := Parse([]byte(sub)); err == nil || !strings.Contains(err.Error(), `edge route "shop"`) {
		t.Errorf("subdomain route: %v", err)
	}

	// The same definition built without a file (no Parse) is refused by ValidateForSubmit and Validate.
	d := base()
	off, on := false, true
	d.Spec.Edge.Routes[0].PathGuard, d.Spec.Edge.Routes[0].PathGuardAllow = &off, []string{"/export.sql"}
	if err := ValidateForSubmit(d); err == nil || !strings.Contains(err.Error(), "path_guard_allow can't be used with path_guard: false") {
		t.Errorf("ValidateForSubmit: %v", err)
	}
	if err := Validate(d, "/run/app", compose.Env{}, nil); err == nil || !strings.Contains(err.Error(), "path_guard_allow can't be used with path_guard: false") {
		t.Errorf("Validate: %v", err)
	}
	// With the guard on, or the list empty, the route is accepted.
	for _, tc := range []struct {
		guard *bool
		allow []string
	}{{&off, nil}, {&off, []string{}}, {nil, []string{"/export.sql"}}, {&on, []string{"/export.sql"}}} {
		d := base()
		d.Spec.Edge.Routes[0].PathGuard, d.Spec.Edge.Routes[0].PathGuardAllow = tc.guard, tc.allow
		if err := Validate(d, "/run/app", compose.Env{}, nil); err != nil {
			t.Errorf("guard %v allow %v: %v", tc.guard, tc.allow, err)
		}
	}
}

// A canonical stored with both (it can't be stored now) still reads: the rule is one for new input,
// so a later change to what path_guard_allow accepts can't make a stored definition unreadable.
func TestStoredPathGuardConflictStillReads(t *testing.T) {
	d := base()
	off := false
	d.Spec.Edge.Routes[0].PathGuard, d.Spec.Edge.Routes[0].PathGuardAllow = &off, []string{"/export.sql"}
	canon, err := Canonical(d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseStored(canon); err != nil {
		t.Errorf("ParseStored: %v", err)
	}
}

// Entries the edge refuses are refused when the file is parsed, at the entry, naming the route; a
// list that is wrong only as a whole is shown at the key. Usual entries pass.
func TestPathGuardAllowEntriesChecked(t *testing.T) {
	prefixed := func(lines ...string) string {
		return routeDef(append([]string{"path_prefix: /app"}, lines...)...)
	}
	for _, good := range [][]string{
		{"path_guard_allow: [/downloads/*]"},
		{"path_guard_allow: [/export.sql, /.env.example, /backup/*]"},
	} {
		if _, err := Parse([]byte(routeDef(good...))); err != nil {
			t.Errorf("%v: %v", good, err)
		}
	}
	if _, err := Parse([]byte(prefixed("path_guard_allow: [/app/export.sql, /app/files/*]"))); err != nil {
		t.Errorf("entries inside the route's path_prefix: %v", err)
	}
	cases := []struct {
		doc  string
		path string
	}{
		{routeDef("path_guard_allow: [/export.sql, /a%2e]"), "spec.edge.routes[0].path_guard_allow[1]"},
		{routeDef("path_guard_allow: [/downloads/../x.sql]"), "spec.edge.routes[0].path_guard_allow[0]"},
		{routeDef("path_guard_allow: [/*]"), "spec.edge.routes[0].path_guard_allow[0]"},
		{routeDef("path_guard_allow: [/a*b]"), "spec.edge.routes[0].path_guard_allow[0]"},
		{routeDef("path_guard_allow: [/x;y]"), "spec.edge.routes[0].path_guard_allow[0]"},
		{routeDef(`path_guard_allow: ["/{http.request.uri}"]`), "spec.edge.routes[0].path_guard_allow[0]"},
		{routeDef("path_guard_allow: [//x.sql]"), "spec.edge.routes[0].path_guard_allow[0]"},
		{routeDef("path_guard_allow: [export.sql]"), "spec.edge.routes[0].path_guard_allow[0]"},
		{routeDef(`path_guard_allow: [""]`), "spec.edge.routes[0].path_guard_allow[0]"},
		{routeDef("path_guard_allow: [/" + strings.Repeat("a", 256) + "]"), "spec.edge.routes[0].path_guard_allow[0]"},
		{prefixed("path_guard_allow: [/app/x.sql, /other.sql]"), "spec.edge.routes[0].path_guard_allow[1]"},
		{routeDef("path_guard_allow: [" + strings.Repeat("/x.sql, ", 32) + "/y.sql]"), "spec.edge.routes[0].path_guard_allow"},
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.doc))
		if err == nil {
			t.Errorf("accepted:\n%s", c.doc)
			continue
		}
		d := diagOf(t, err)
		if len(d.Problems) != 1 || d.Problems[0].Path != c.path || !strings.Contains(d.Problems[0].Msg, `edge route "shop.example.com": `) {
			t.Errorf("%s: problems %+v", c.path, d.Problems)
		}
	}
	// A list wrong in two ways at once (too many entries, and a bad first one) is shown where the
	// reason it gives is about: the entry it names, or the key when it names none.
	_, err := Parse([]byte(routeDef("path_guard_allow: [/a%2e, " + strings.Repeat("/x.sql, ", 31) + "/y.sql]")))
	d := diagOf(t, err)
	if len(d.Problems) != 1 {
		t.Fatalf("problems %+v", d.Problems)
	}
	want := "spec.edge.routes[0].path_guard_allow"
	if strings.Contains(d.Problems[0].Msg, `"/a%2e"`) {
		want += "[0]"
	}
	if d.Problems[0].Path != want {
		t.Errorf("shown at %s, want %s: %s", d.Problems[0].Path, want, d.Problems[0].Msg)
	}
}

// A stored definition keeps path_guard: false and the allow list on every read, and a route that
// says neither is stored without the keys.
func TestStoreKeepsPathGuard(t *testing.T) {
	s, db := testStore(t)
	ctx := context.Background()
	d, err := Parse([]byte(routeDef("path_guard: false")))
	if err != nil {
		t.Fatal(err)
	}
	allow := d.Spec.Edge.Routes[0]
	allow.PathPrefix, allow.PathGuard, allow.PathGuardAllow = "/files", nil, []string{"/files/export.sql", "/files/pub/*"}
	plain := d.Spec.Edge.Routes[0]
	plain.PathPrefix, plain.PathGuard = "/api", nil
	d.Spec.Edge.Routes = append(d.Spec.Edge.Routes, allow, plain)
	id, err := s.SaveCanonical(ctx, d, "git deploy: new", "")
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := db.QueryRow(`SELECT yaml FROM definition_versions WHERE id=?`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Count(stored, "path_guard: false") != 1 || strings.Count(stored, "path_guard_allow:") != 1 || strings.Count(stored, "path_guard") != 2 {
		t.Errorf("stored canonical:\n%s", stored)
	}
	check := func(how string, got *Definition, err error) {
		t.Helper()
		if err != nil || got == nil {
			t.Fatalf("%s: %v", how, err)
		}
		rs := got.Spec.Edge.Routes
		if len(rs) != 3 || rs[0].GuardsPaths() || rs[0].PathGuardAllow != nil ||
			!rs[1].GuardsPaths() || rs[1].PathGuard != nil || !slices.Equal(rs[1].PathGuardAllow, allow.PathGuardAllow) ||
			!rs[2].GuardsPaths() || rs[2].PathGuard != nil || rs[2].PathGuardAllow != nil {
			t.Errorf("%s: routes %+v", how, rs)
		}
	}
	cur, err := s.Current("shop")
	check("Current", cur, err)
	ver, err := s.Version("shop", id)
	check("Version", ver, err)
	all, err := s.CurrentAll(ctx)
	check("CurrentAll", all["shop"], err)
	each, bad, err := s.CurrentEach(ctx)
	if len(bad) != 0 {
		t.Fatalf("CurrentEach bad: %v", bad)
	}
	check("CurrentEach", each["shop"], err)
}

// The `mooring validate` placeholder route carries the guard settings to edge.ValidateRoute.
func TestPlaceholderRouteCarriesPathGuard(t *testing.T) {
	off := false
	cases := []struct {
		r     Route
		off   bool
		allow []string
	}{
		{Route{Hostname: "shop.example.com", Service: "web"}, false, nil},
		{Route{Hostname: "shop.example.com", Service: "web", PathGuard: &off}, true, nil},
		{Route{Subdomain: "shop", Service: "web", PathGuardAllow: []string{"/export.sql"}}, false, []string{"/export.sql"}},
		{Route{Subdomain: "*", Service: "web", PathGuard: &off}, true, nil},
	}
	for _, c := range cases {
		er := placeholderEdgeRoute(c.r)
		if er.GuardOff != c.off || !slices.Equal(er.GuardAllow, c.allow) || (er.GuardAllow == nil) != (c.allow == nil) {
			t.Errorf("%+v → GuardOff %v GuardAllow %v", c.r, er.GuardOff, er.GuardAllow)
		}
	}
	src := Route{Hostname: "shop.example.com", Service: "web", PathGuardAllow: []string{"/export.sql"}}
	er := placeholderEdgeRoute(src)
	if len(er.GuardAllow) != 1 {
		t.Fatalf("GuardAllow %v", er.GuardAllow)
	}
	er.GuardAllow[0] = "/changed"
	if src.PathGuardAllow[0] != "/export.sql" {
		t.Error("the placeholder route shares the definition's allow list")
	}
}
