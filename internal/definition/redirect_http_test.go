package definition

import (
	"context"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/yamldiag"
)

// routeDef is goodDef with extra lines on its one edge route.
func routeDef(lines ...string) string {
	extra := ""
	for _, l := range lines {
		extra += "        " + l + "\n"
	}
	return strings.Replace(goodDef, "        hsts: true\n", "        hsts: true\n"+extra, 1)
}

// redirect_http defaults to true: only a file that says false opts the route out.
func TestRedirectHTTPDefault(t *testing.T) {
	cases := []struct {
		name      string
		line      string
		set       bool // the key reaches the definition (non-nil)
		redirects bool
	}{
		{"absent", "", false, true},
		{"false", "redirect_http: false", true, false},
		{"true", "redirect_http: true", true, true},
		{"null", "redirect_http: null", false, true},
		{"tilde", "redirect_http: ~", false, true},
		{"empty value", "redirect_http:", false, true},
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
			if (r.RedirectHTTP != nil) != c.set || r.RedirectsHTTP() != c.redirects {
				t.Fatalf("RedirectHTTP=%v RedirectsHTTP=%v, want set=%v redirects=%v", r.RedirectHTTP, r.RedirectsHTTP(), c.set, c.redirects)
			}
			// The canonical says only what the file said, and reads back the same.
			canon, err := Canonical(d)
			if err != nil {
				t.Fatal(err)
			}
			has := strings.Contains(string(canon), "redirect_http")
			if has != c.set {
				t.Errorf("canonical has redirect_http=%v, want %v:\n%s", has, c.set, canon)
			}
			if c.set && !strings.Contains(string(canon), "redirect_http: "+map[bool]string{true: "true", false: "false"}[c.redirects]+"\n") {
				t.Errorf("canonical lost the value:\n%s", canon)
			}
			back, err := ParseStored(canon)
			if err != nil {
				t.Fatal(err)
			}
			if b := back.Spec.Edge.Routes[0]; (b.RedirectHTTP != nil) != c.set || b.RedirectsHTTP() != c.redirects {
				t.Errorf("canonical round trip changed the route: %v", b.RedirectHTTP)
			}
		})
	}
}

// A quoted boolean is still refused with the plain message, exactly as for hsts.
func TestRedirectHTTPQuotedRefused(t *testing.T) {
	for _, v := range []string{`"false"`, `"true"`, `'false'`} {
		_, err := Parse([]byte(routeDef("redirect_http: " + v)))
		if err == nil {
			t.Errorf("redirect_http: %s must be refused", v)
			continue
		}
		d := diagOf(t, err)
		if len(d.Problems) != 1 {
			t.Fatalf("%s: problems %+v", v, d.Problems)
		}
		p := d.Problems[0]
		if p.Kind != yamldiag.KindType || p.Path != "spec.edge.routes[0].redirect_http" ||
			!strings.Contains(p.Msg, "must be true or false without quotes") || p.Hint != "remove the quotes" {
			t.Errorf("%s: %+v", v, p)
		}
	}
}

// The pointer type accepts exactly the documents the plain bool did: every spelling is accepted or
// refused for redirect_http as it is for security_headers, which is still a plain bool.
func TestRedirectHTTPAcceptsWhatABoolAccepts(t *testing.T) {
	for _, v := range []string{
		"true", "false", "True", "FALSE", "null", "~", "", "yes", "no", "on", "off", "y", "n", "0", "1",
		`"true"`, `"false"`, `'true'`, `""`, "[true]", "{a: true}", "!!bool true", "!!str true", "maybe", "0.0",
	} {
		_, plainErr := Parse([]byte(routeDef("security_headers: " + v)))
		_, ptrErr := Parse([]byte(routeDef("redirect_http: " + v)))
		if (plainErr == nil) != (ptrErr == nil) {
			t.Errorf("value %q: security_headers err=%v, redirect_http err=%v — acceptance must not differ", v, plainErr, ptrErr)
		}
	}
}

// legacyRow stores canon the way a release before redirect_http took effect did: tagged with rowMAC.
func legacyRow(t *testing.T, s *Store, slug, canon, commit string) int64 {
	t.Helper()
	res, err := s.db.Exec(`INSERT INTO definition_versions(slug, yaml, hmac, note, commit_sha, created_at) VALUES(?,?,?,?,?, unixepoch())`,
		slug, canon, s.rowMAC([]byte(canon), commit), "git deploy: old", commit)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

// legacyCanonical is the canonical an older release stored for a route whose file did not mention
// redirect_http (it wrote redirect_http: false for every such route), plus a second route that asked
// for true.
func legacyCanonical(t *testing.T) string {
	t.Helper()
	d, err := Parse([]byte(routeDef("redirect_http: false")))
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	second := d.Spec.Edge.Routes[0]
	second.PathPrefix, second.RedirectHTTP = "/api", &yes
	d.Spec.Edge.Routes = append(d.Spec.Edge.Routes, second)
	canon, err := Canonical(d)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(canon), "redirect_http: false") != 1 || strings.Count(string(canon), "redirect_http: true") != 1 {
		t.Fatalf("fixture:\n%s", canon)
	}
	return string(canon)
}

// An app deployed before this release: its stored canonical says redirect_http: false only because
// the old canonical always wrote it. Every read of such a row forgets that false, so the route
// redirects, and the version saved next no longer carries the key.
func TestStoreLegacyRowRedirects(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	canon := legacyCanonical(t)
	sha := "0123456789abcdef0123456789abcdef01234567"
	id := legacyRow(t, s, "shop", canon, sha)

	check := func(how string, d *Definition, err error) {
		t.Helper()
		if err != nil || d == nil {
			t.Fatalf("%s: %v", how, err)
		}
		rs := d.Spec.Edge.Routes
		if rs[0].RedirectHTTP != nil || !rs[0].RedirectsHTTP() {
			t.Errorf("%s: a legacy row's redirect_http: false must be forgotten, got %v", how, *rs[0].RedirectHTTP)
		}
		if rs[1].RedirectHTTP == nil || !rs[1].RedirectsHTTP() {
			t.Errorf("%s: a legacy row's redirect_http: true stays", how)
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
	// The legacy row's commit still verifies (it is a rollback target).
	if c, err := s.CommitForVersion("shop", id); err != nil || c != sha {
		t.Fatalf("CommitForVersion on a legacy row = %q, %v", c, err)
	}

	// A dashboard edit saves what was read: the new version has no redirect_http: false and redirects.
	if _, err := s.SaveCanonical(ctx, cur, "dashboard: scaling web", ""); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := s.db.QueryRow(`SELECT yaml FROM definition_versions WHERE slug='shop' ORDER BY id DESC LIMIT 1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "redirect_http: false") {
		t.Errorf("the re-saved canonical still carries the legacy false:\n%s", stored)
	}
	again, err := s.Current("shop")
	check("Current after re-save", again, err)
}

// A row saved by this release means what it says: redirect_http: false stays false on every read.
func TestStoreMeantPlainHTTPKept(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	d, err := Parse([]byte(routeDef("redirect_http: false")))
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.SaveCanonical(ctx, d, "git deploy: new", "")
	if err != nil {
		t.Fatal(err)
	}
	for how, get := range map[string]func() (*Definition, error){
		"Current": func() (*Definition, error) { return s.Current("shop") },
		"Version": func() (*Definition, error) { return s.Version("shop", id) },
		"CurrentAll": func() (*Definition, error) {
			m, err := s.CurrentAll(ctx)
			return m["shop"], err
		},
	} {
		got, err := get()
		if err != nil {
			t.Fatalf("%s: %v", how, err)
		}
		if got.Spec.Edge.Routes[0].RedirectsHTTP() {
			t.Errorf("%s: redirect_http: false saved by this release must stay false", how)
		}
	}
}

// Abuse test: a tag stays with the row it was made for. Moving a tag of either form onto the same
// YAML with another commit, or editing the YAML under a tag, gives a row that fails verification and
// is never loaded. Editing only commit_sha, and every other way of presenting one row's tag as
// another row's, is in store_tag_test.go.
func TestStoreRowTagAbuse(t *testing.T) {
	s, db := testStore(t)
	ctx := context.Background()
	canon := legacyCanonical(t)
	legacyID := legacyRow(t, s, "shop", canon, "")
	d, err := ParseStored([]byte(canon))
	if err != nil {
		t.Fatal(err)
	}
	meantID, err := s.SaveCanonical(ctx, d, "git deploy: new", "")
	if err != nil {
		t.Fatal(err)
	}
	var legacyTag, meantTag []byte
	if err := db.QueryRow(`SELECT hmac FROM definition_versions WHERE id=?`, legacyID).Scan(&legacyTag); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT hmac FROM definition_versions WHERE id=?`, meantID).Scan(&meantTag); err != nil {
		t.Fatal(err)
	}
	if string(legacyTag) == string(meantTag) {
		t.Fatal("the same canonical must get different tags under the two schemes")
	}
	// Same YAML, tags as stored: the legacy row redirects, the meant row does not.
	if got, _ := s.Version("shop", legacyID); got == nil || !got.Spec.Edge.Routes[0].RedirectsHTTP() {
		t.Fatal("legacy row must redirect")
	}
	if got, _ := s.Version("shop", meantID); got == nil || got.Spec.Edge.Routes[0].RedirectsHTTP() {
		t.Fatal("meant row must keep plain HTTP")
	}
	// A legacy row with a commit can't borrow the tag of the same YAML without one, in either scheme.
	sha := "0123456789abcdef0123456789abcdef01234567"
	for _, tag := range [][]byte{legacyTag, meantTag} {
		if _, err := db.Exec(`UPDATE definition_versions SET hmac=?, commit_sha=? WHERE id=?`, tag, sha, legacyID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Version("shop", legacyID); err != ErrTampered {
			t.Errorf("a tag moved onto another commit must be ErrTampered, got %v", err)
		}
	}
	// Editing a meant row's YAML (false → true, or anything else) breaks its tag.
	if _, err := db.Exec(`UPDATE definition_versions SET yaml=replace(yaml, 'hsts: true', 'hsts: false') WHERE id=?`, meantID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Version("shop", meantID); err != ErrTampered {
		t.Errorf("an edited meant row must be ErrTampered, got %v", err)
	}
}

// Reading a legacy row never rewrites it: its YAML and tag stay byte-identical (the forgotten false is
// applied to the value handed out, not to the stored history), and it stays readable as legacy.
func TestStoreLegacyRowLeftAsStored(t *testing.T) {
	s, db := testStore(t)
	ctx := context.Background()
	canon := legacyCanonical(t)
	id := legacyRow(t, s, "shop", canon, "")
	snapshot := func() (string, string) {
		var y string
		var m []byte
		if err := db.QueryRow(`SELECT yaml, hmac FROM definition_versions WHERE id=?`, id).Scan(&y, &m); err != nil {
			t.Fatal(err)
		}
		return y, string(m)
	}
	y0, m0 := snapshot()
	for i := 0; i < 2; i++ {
		if _, err := s.Current("shop"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Version("shop", id); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CurrentAll(ctx); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.CurrentEach(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitForVersion("shop", id); err != nil {
			t.Fatal(err)
		}
	}
	if y, m := snapshot(); y != y0 || m != m0 || y != canon {
		t.Error("a read rewrote the legacy row")
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM definition_versions`).Scan(&n); err != nil || n != 1 {
		t.Errorf("a read added rows: %d (%v)", n, err)
	}
}

// A row whose tag verifies under neither form is refused as tampered by every reader, whatever the
// tag is: empty, random, a truncated real tag, or a real tag of either form over different YAML.
func TestStoreRowUnderNeitherTagRefused(t *testing.T) {
	s, db := testStore(t)
	ctx := context.Background()
	canon := legacyCanonical(t)
	id := legacyRow(t, s, "shop", canon, "")
	other := []byte(strings.Replace(canon, "hsts: true", "hsts: false", 1))
	for name, tag := range map[string][]byte{
		"empty":                    {},
		"random":                   []byte("0123456789abcdef0123456789abcdef"),
		"truncated legacy":         s.rowMAC([]byte(canon), "")[:31],
		"legacy tag of other yaml": s.rowMAC(other, ""),
		"meant tag of other yaml":  s.rowMACMeant(other, ""),
		"unkeyed sha256-sized":     make([]byte, 32),
	} {
		if _, err := db.Exec(`UPDATE definition_versions SET hmac=? WHERE id=?`, tag, id); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Current("shop"); err != ErrTampered {
			t.Errorf("%s: Current = %v, want ErrTampered", name, err)
		}
		if _, err := s.Version("shop", id); err != ErrTampered {
			t.Errorf("%s: Version = %v, want ErrTampered", name, err)
		}
		if _, err := s.CommitForVersion("shop", id); err != ErrTampered {
			t.Errorf("%s: CommitForVersion = %v, want ErrTampered", name, err)
		}
		if _, err := s.CurrentAll(ctx); err == nil || !strings.Contains(err.Error(), ErrTampered.Error()) {
			t.Errorf("%s: CurrentAll = %v, want ErrTampered", name, err)
		}
		if defs, bad, err := s.CurrentEach(ctx); err != nil || len(defs) != 0 || bad["shop"] != ErrTampered {
			t.Errorf("%s: CurrentEach = %v %v %v", name, defs, bad, err)
		}
	}
	// A store with another key (a rotated encryption_key) refuses both forms alike.
	rotated := NewStore(db, []byte("ffffffffffffffffffffffffffffffff"))
	if _, err := db.Exec(`UPDATE definition_versions SET hmac=? WHERE id=?`, s.rowMAC([]byte(canon), ""), id); err != nil {
		t.Fatal(err)
	}
	d, err := s.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveCanonical(ctx, d, "dashboard: x", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := rotated.Version("shop", id); err != ErrTampered {
		t.Errorf("legacy row under another key: %v", err)
	}
	if _, err := rotated.Current("shop"); err != ErrTampered {
		t.Errorf("new-form row under another key: %v", err)
	}
}
