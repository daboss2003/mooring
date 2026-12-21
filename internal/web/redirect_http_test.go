package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/definition"
)

const redirectYAML = `apiVersion: mooring/v1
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
        path_prefix: /hooks
        service: web
        port: 8080
        redirect_http: false
      - hostname: shop.example.com
        path_prefix: /api
        service: web
        port: 8080
        redirect_http: true
`

func redirectEnv(t *testing.T) *testEnv {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.defStore = definition.NewStore(e.srv.db, make([]byte, 32))
	return e
}

// plainByPath lists the stored routes' opt-out by path prefix.
func plainByPath(t *testing.T, e *testEnv) map[string]bool {
	t.Helper()
	routes, err := e.srv.edgeRoutes.List()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, r := range routes {
		out[r.PathPrefix] = r.PlainHTTP
	}
	return out
}

// definition → stored route: only redirect_http: false becomes the opt-out; absent and true redirect.
func TestApplyRoutesRedirectHTTP(t *testing.T) {
	e := redirectEnv(t)
	d, err := definition.Parse([]byte(redirectYAML))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyRoutes(context.Background(), "shop", d); err != nil {
		t.Fatal(err)
	}
	got := plainByPath(t, e)
	if len(got) != 3 || got[""] || !got["/hooks"] || got["/api"] {
		t.Fatalf("PlainHTTP by path = %v, want only /hooks opted out", got)
	}
}

// legacyDefinitionRow stores canon the way a release before redirect_http took effect did: the row's
// tag is HMAC(key, yaml) with the key the definition store derives (no commit, no label).
func legacyDefinitionRow(t *testing.T, e *testEnv, slug, canon string) {
	t.Helper()
	h := sha256.New()
	h.Write([]byte("mooring/definition-hmac/v1\x00"))
	h.Write(make([]byte, 32)) // redirectEnv's encryption key
	m := hmac.New(sha256.New, h.Sum(nil))
	m.Write([]byte(canon))
	if _, err := e.srv.db.Exec(`INSERT INTO definition_versions(slug, yaml, hmac, note, commit_sha, created_at) VALUES(?,?,?,?,'', unixepoch())`,
		slug, canon, m.Sum(nil), "git deploy: old"); err != nil {
		t.Fatal(err)
	}
}

// An app deployed before this release keeps redirecting through every later re-apply of its stored
// definition (a dashboard edit, a rollback): the old canonical's redirect_http: false was written for
// every route and is not an opt-out. Once a deploy of this release says redirect_http: false, that
// choice survives the same re-applies. The exported YAML says only what is in effect.
func TestUpgradeStoredDefinitionKeepsRedirect(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	sess, _ := e.authed(t)
	export := func() string {
		t.Helper()
		resp, body := e.get(t, "/apps/shop/definition.yaml", sess)
		if resp.StatusCode != 200 {
			t.Fatalf("export: %d %s", resp.StatusCode, body)
		}
		return body
	}

	// The pre-upgrade state: the old canonical (redirect_http: false on every route that did not say
	// true) and routes stored without the opt-out column's value.
	old := strings.NewReplacer(
		"        port: 8080\n      - hostname", "        port: 8080\n        redirect_http: false\n      - hostname",
	).Replace(strings.Replace(redirectYAML, "        redirect_http: false\n", "", 1))
	oldDef, err := definition.Parse([]byte(old))
	if err != nil {
		t.Fatal(err)
	}
	oldCanon, err := definition.Canonical(oldDef)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(oldCanon), "redirect_http: false"); n != 2 {
		t.Fatalf("fixture: the old canonical should carry 2 redirect_http: false, has %d:\n%s", n, oldCanon)
	}
	legacyDefinitionRow(t, e, "shop", string(oldCanon))

	if body := export(); strings.Contains(body, "redirect_http: false") {
		t.Errorf("the export of a pre-upgrade app must not claim plain HTTP:\n%s", body)
	} else if strings.Count(body, "redirect_http: true") != 1 {
		t.Errorf("the export keeps the redirect_http: true the file had:\n%s", body)
	}
	// A dashboard edit re-applies the stored definition.
	cur, err := e.srv.defStore.Current("shop")
	if err != nil || cur == nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "shop", cur, "dashboard: scaling web", ""); err != nil {
		t.Fatal(err)
	}
	if got := plainByPath(t, e); len(got) != 3 || got[""] || got["/hooks"] || got["/api"] {
		t.Fatalf("after re-applying a pre-upgrade definition PlainHTTP = %v, want none", got)
	}
	if body := export(); strings.Contains(body, "redirect_http: false") {
		t.Errorf("the version saved from a pre-upgrade definition must not carry redirect_http: false:\n%s", body)
	}

	// A deploy of the operator's file that says redirect_http: false opts that route out.
	d, err := definition.Parse([]byte(redirectYAML))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "shop", d, "git deploy: 0123456789ab", "0123456789abcdef0123456789abcdef01234567"); err != nil {
		t.Fatal(err)
	}
	want := func(when string) {
		t.Helper()
		if got := plainByPath(t, e); len(got) != 3 || got[""] || !got["/hooks"] || got["/api"] {
			t.Fatalf("%s: PlainHTTP = %v, want only /hooks", when, got)
		}
		body := export()
		if strings.Count(body, "redirect_http: false") != 1 || strings.Count(body, "redirect_http: true") != 1 || strings.Count(body, "redirect_http") != 2 {
			t.Errorf("%s: the export must say false once, true once and nothing for the default route:\n%s", when, body)
		}
	}
	want("after the deploy")
	// ...and it survives a dashboard edit of that stored definition.
	cur, err = e.srv.defStore.Current("shop")
	if err != nil || cur == nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "shop", cur, "dashboard: scaling web", ""); err != nil {
		t.Fatal(err)
	}
	want("after a dashboard edit")
}

// The Edge page says which routes serve http:// and which redirect.
func TestEdgePageShowsHTTPHandling(t *testing.T) {
	e := redirectEnv(t)
	d, err := definition.Parse([]byte(redirectYAML))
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
	// Intentional: the header has no "http://" — table headers are shown in capitals, which turned
	// it into "HTTP://" — and the values are words that read the same in any case.
	if !strings.Contains(body, "<th>Plain HTTP</th>") {
		t.Fatalf("no Plain HTTP column:\n%s", body)
	}
	if n := strings.Count(body, "<td>Redirected</td>"); n != 2 {
		t.Errorf("want 2 redirecting routes, got %d", n)
	}
	if n := strings.Count(body, "<td>Allowed</td>"); n != 1 {
		t.Errorf("want 1 route serving http://, got %d", n)
	}
	for _, old := range []string{"<th>http://</th>", "<td>served</td>", "<td>→ https://</td>"} {
		if strings.Contains(body, old) {
			t.Errorf("the page still shows %s", old)
		}
	}
	// The opted-out cell is on the /hooks row.
	row := body[strings.Index(body, "/hooks"):]
	row = row[:strings.Index(row, "</tr>")]
	if !strings.Contains(row, "<td>Allowed</td>") {
		t.Errorf("the /hooks row should read Allowed:\n%s", row)
	}
}
