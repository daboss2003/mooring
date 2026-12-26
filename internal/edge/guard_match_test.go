package edge

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// The guard matrix: a fixed set of routes and request targets with what the edge does with each. The
// same table drives GuardRefuses, the rendered document read through rdServe, and real Caddy
// (guard_realcaddy_test.go), so the Go twin, the renderer and Caddy agree target by target.

// guardMatrixDial is the pool address of every matrix route (the real-Caddy test points it at its
// counting upstream).
const guardMatrixDial = "192.0.2.10:8080"

// guardMatrixRoutes are the matrix routes: plain, an allow list, a path prefix, the guard off, a
// catch-all, a route with no container (503), prefixes Caddy compares in escaped space ("%") or
// without merging slashes ("//"), and two hosts whose guarded "/" route has a sibling /static route
// with the guard off or an allow list.
func guardMatrixRoutes() []Route {
	r := func(host, prefix string) Route {
		return Route{AppID: "shop", Hostname: host, PathPrefix: prefix, Upstream: "web:8080", Pool: []string{guardMatrixDial}, UpstreamScheme: "http", Enabled: true}
	}
	allow := r("allow.example.com", "")
	allow.GuardAllow = []string{"/downloads/*", "/export.sql", "/.within.website/*"}
	off := r("off.example.com", "")
	off.GuardOff = true
	catchAll := r("*.apps.example.com", "")
	catchAll.CatchAll = true
	down := r("down.example.com", "")
	down.Pool = nil
	sibOff := r("sib.example.com", "/static")
	sibOff.GuardOff = true
	sibAllow := r("sib2.example.com", "/static")
	sibAllow.GuardAllow = []string{"/static/assets/*"}
	return []Route{
		r("app.example.com", ""), allow, r("pre.example.com", "/api"), off, catchAll, down,
		r("pct.example.com", "/a%2fb"), r("dbl.example.com", "/a//b"),
		r("sib.example.com", ""), sibOff, r("sib2.example.com", ""), sibAllow,
	}
}

// guardMatrixRoute is the matrix route of host that answers target: the most specific of the host's
// routes whose path set takes it (the edge orders a host's routes so), else the host's first route.
func guardMatrixRoute(t *testing.T, host, target string) Route {
	t.Helper()
	var own []Route
	for _, r := range bySpecificity(guardMatrixRoutes()) {
		if r.Hostname == host {
			own = append(own, r)
		}
	}
	if len(own) == 0 {
		t.Fatalf("no matrix route %q", host)
	}
	for _, r := range own {
		if RouteTakesPath(r, target) {
			return r
		}
	}
	return own[0]
}

// guardCase is one request: refused = the route's guard answers 404; served = otherwise the request
// reaches the route (proxy, or 503 for down.example.com) rather than falling through to the edge's
// default 404.
type guardCase struct {
	host, target    string
	refused, served bool
	// stray: outside the host's routes, and a path the host-less guard (GuardLog with the access log)
	// marks before the default 404.
	stray  bool
	h1Only bool // sent over HTTP/1.1 only: a target not in origin form (absolute form or opaque)
}

func g(host, target string) guardCase { return guardCase{host: host, target: target, refused: true} }

// g1 is a refused target not in origin form, which the matrix sends over HTTP/1.1 only: over HTTP/2
// Caddy 2.11.9 resets the stream, while 2.6.2 and 2.7.6 take it and the dot-segment block answers 404
// (TestGuardH2NonOriginFormRealCaddy).
func g1(host, target string) guardCase {
	return guardCase{host: host, target: target, refused: true, h1Only: true}
}
func p(host, target string) guardCase { return guardCase{host: host, target: target, served: true} }

// passOut: neither refused nor served by this host's route (outside its path set); strayG: the same,
// for a path the host-less guard marks.
func passOut(host, target string) guardCase { return guardCase{host: host, target: target} }
func strayG(host, target string) guardCase  { return guardCase{host: host, target: target, stray: true} }

const (
	gApp   = "app.example.com"
	gAllow = "allow.example.com"
	gPre   = "pre.example.com"
	gOff   = "off.example.com"
	gTen   = "tenant.apps.example.com"
	gDown  = "down.example.com"
	gPct   = "pct.example.com"
	gDbl   = "dbl.example.com"
	gSib   = "sib.example.com"  // "/" guarded, "/static" path_guard: false
	gSib2  = "sib2.example.com" // "/" guarded, "/static" with path_guard_allow /static/assets/*
)

var guardCases = []guardCase{
	// Hidden files and folders, every spelling Caddy cleans to one.
	g(gApp, "/.env"), g(gApp, "/.ENV"), g(gApp, "/.env.local"), g(gApp, "/.env.production"),
	g(gApp, "/%2eenv"), g(gApp, "/%2Eenv"), g(gApp, "/%2e%65nv"), g(gApp, "/%2E%65"),
	g(gApp, "/static/../.env"), g(gApp, "/static/%2e%2e/.env"), g(gApp, "/a/b/%2e%2e/%2e%2e/.env"),
	g(gApp, "/..%2f.env"), g(gApp, "/x/..%2f.env"), g(gApp, "/x/..%2F.env"),
	g(gApp, "/x/..%5c.env"), g(gApp, "/x/..%5C.env"), g(gApp, `/x\.env`), g(gApp, `/x/..\.env`),
	g(gApp, "//.env"), g(gApp, "///.git/config"), g(gApp, "/./.env"),
	g(gApp, "/.git/config"), g(gApp, "/.git"), g(gApp, "/.git/"), g(gApp, "/.Git/HEAD"), g(gApp, "/repo/.git/config"),
	g(gApp, "/.git;x=1/config"), g(gApp, "/;/.env"), g(gApp, "/.env;jsessionid=1"), g(gApp, "/foo%2f.env"),
	g(gApp, "/.aws/credentials"), g(gApp, "/.ssh/id_rsa"), g(gApp, "/.htpasswd"), g(gApp, "/.DS_Store"),
	g(gApp, "/user/repo/src/branch/main/.github/workflows/ci.yml"),
	g(gApp, "/.within.website/x/cmd/anubis/api/pass-challenge"), // guarded unless allowed (see gAllow)
	g(gApp, "/%252e%252e/.env"),                                 // decodes once to /%2e%2e/.env: a hidden segment
	// /.well-known/ is exempt, the whole subtree; only the cleaned path counts.
	p(gApp, "/.well-known/acme-challenge/abc"), p(gApp, "/.well-known/security.txt"), p(gApp, "/.WELL-KNOWN/security.txt"),
	p(gApp, "/.well-known"), p(gApp, "/.well-known/"), p(gApp, "/.well-known/.git/config"), p(gApp, "/%2ewell-known/security.txt"),
	g(gApp, "/a/../.well-known/x"), p(gApp, "//.well-known/x"),
	g(gApp, "/.well-known/../.env"), g(gApp, "/.well-known/%2e%2e/.env"), g(gApp, "/.well-known%2f..%2f.env"),
	g(gApp, "/.well-knownx/.env"), g(gApp, "/.well-known.env"), g(gApp, "/x/.well-known/y"),
	// A "." or ".." segment with ";" parameters or a "\" after it is refused on every route, under
	// /.well-known/ and allow entries too: Caddy reads "..;" as a name, a backend that drops ";…"
	// (Tomcat) or splits at "\" reads "..". Matched on the target as sent, so a segment Caddy's
	// cleaning takes out (".;/..") counts as well.
	g(gApp, "/.well-known/..;/.env"), g(gApp, "/.well-known/..;/dump.sql"), g(gApp, "/.well-known/..;/.git/config"),
	g(gApp, "/.well-known/.;/../.env"), g(gApp, "/.well-known/%2e%2e;/.env"), g(gApp, "/.well-known/%2E%2E;/.env"),
	g(gApp, "/.WELL-KNOWN/..;/.env"), g(gApp, "/.well-known/acme-challenge/..;/..;/.env"), g(gApp, "/.well-known/..;x=1/.env"),
	g(gApp, "/.well-known/..%3b/.env"), g(gApp, "/.well-known/%2e%2e%3B/.env"), g(gApp, "/.well-known/.%3b/../.env"),
	g(gApp, `/.well-known/..\.env`), g(gApp, `/.well-known/..\..\.env`), g(gApp, "/.well-known/..%5c.env"), g(gApp, "/.well-known/%2e%2e%5C.env"),
	g(gApp, `/.well-known\..\.env`), g(gApp, "/.well-known%2f..;/.env"), g(gApp, "/.well-known/x/..;/../.env"), g(gApp, "/.well-known/.;"),
	g(gApp, "/static/..;/index.html"), g(gApp, "/a/.;/b"), g(gApp, "//..;/x"),
	// A segment that is only ";" parameters (Tomcat drops it, so ".." then climbs above /.well-known/), and a
	// "." or ".." segment after a "\" that ends the path or a "/" (a backend splitting at "\" reads "..").
	g(gApp, "/.well-known/;/../.env"), g(gApp, "/.well-known/;x=1/../.env"), g(gApp, "/.well-known/%3b/../.env"),
	g(gApp, "/.well-known/%3B/../.env"), g(gApp, "/.well-known/acme-challenge/;/../../.env"), g(gApp, "/a/;"),
	g(gApp, "/.well-known/x%5c../../.env"), g(gApp, "/.well-known/x%5C../../.env"), g(gApp, `/.well-known/x\../../.env`),
	g(gApp, "/.well-known/x%5c%2e%2e/../.env"), g(gApp, "/.well-known/x%5c.."), g(gApp, "/.well-known/x%5c..?q=1"),
	g(gApp, "/.well-known/x%5c.%2f../.env"),
	p(gApp, "/a%5cb/c"), p(gApp, `/a\b`), p(gApp, "/a/x;/b"), p(gApp, "/a/b;c"),
	p(gApp, "/a..;/x"), p(gApp, "/x.;y"), p(gApp, "/a;b/c"), p(gApp, "/index.html;jsessionid=1"), p(gApp, "/.well-known/security.txt;x"),
	p(gApp, "/x?p=/..;/.env"), p(gApp, "/%252e%252e;/x"), g(gApp, "/.well-known/..;/x?{http.request.host}"),
	{host: gApp, target: "http://app.example.com/.well-known/..;/.env", refused: true, h1Only: true},
	// A target not in origin form: Go parses "x:dump.sql" with an empty path, which no path matcher sees,
	// and the proxy would send "GET dump.sql" on. Refused on every host and route, whatever follows.
	g1(gApp, "x:dump.sql"), g1(gApp, "http:.env"), g1(gApp, "HTTP:.git/config"), g1(gApp, "x:index.html"), g1(gApp, "x:downloads/..;/.env"),
	g1(gApp, "http:%2e%2e;/.env"), g1(gApp, "x:.evil.example/"), g1(gApp, "x:*a"), g1(gApp, "a+b.c-d:x?y=1"), g1(gApp, `x:a\..\b`),
	g1(gAllow, "x:downloads/export.sql"), g1(gPre, "x:api/.env"), g1(gPre, "x:.evil.example/"), g1(gOff, "x:.env"), g1(gOff, "http:x"),
	g1(gTen, "x:.env"), g1(gDown, "x:.env"), g1(gSib, "x:static/..;/.env"), g1(gSib2, "x:static/assets/x.sql"),
	// "x:" alone is the target "/" to Go; "*" goes on as before (Go answers "OPTIONS *" itself).
	{host: gApp, target: "x:", served: true, h1Only: true}, {host: gApp, target: "*", served: true, h1Only: true},
	{host: gApp, target: "x:*", served: true, h1Only: true}, g1(gApp, "x:%zz"), g1(gApp, "x:*?"),
	// Dumps, backups, editor leftovers, databases.
	g(gApp, "/dump.sql"), g(gApp, "/DUMP.SQL"), g(gApp, "/backup/db.sql.gz"), g(gApp, "/db.sql.zst"), g(gApp, "/db.sql.7z"),
	g(gApp, "/db.sql.bz2"), g(gApp, "/db.sql.xz"), g(gApp, "/db.SQL.ZIP"),
	g(gApp, "/db.sql;x"), g(gApp, "/db.sql/"), g(gApp, "/db.sql/x"), g(gApp, "/db.sql%00.png"), g(gApp, "/db.sql%00"),
	p(gApp, "/db.sql.txt"), p(gApp, "/sql"), p(gApp, "/db.sqlx"), p(gApp, "/db.sql.tar"),
	g(gApp, "/x.dump"), g(gApp, "/wp-config.php.bak"), g(gApp, "/site.backup"), g(gApp, "/index.php~"), g(gApp, "/index.php~/"),
	p(gApp, "/~user/"), p(gApp, "/~"), p(gApp, "/a~b"), p(gApp, "/~~"),
	g(gApp, "/a.swp"), g(gApp, "/.index.html.swp"), g(gApp, "/a.swo"), g(gApp, "/db.sqlite3"), g(gApp, "/db.sqlite"),
	g(gApp, "/data.db"), g(gApp, "/data.DB"), g(gApp, "/x.old"), g(gApp, "/x.orig"), p(gApp, "/x.old.txt"), p(gApp, "/x.dbx"),
	// Definition files.
	g(gApp, "/mooring.yaml"), g(gApp, "/mooring.yml"), g(gApp, "/mooring.prod.yaml"), g(gApp, "/sub/mooring.yaml"), g(gApp, "/MOORING.YAML"),
	g(gApp, "/docker-compose.yml"), g(gApp, "/docker-compose.override.yaml"), g(gApp, "/compose.yaml"), g(gApp, "/compose.yml"),
	g(gApp, "/Docker-Compose.YML"), g(gApp, "/compose.prod.yaml;x"),
	// mooring*.y(a)ml, docker-compose*.y(a)ml and compose*.y(a)ml: "*" is any run of characters in the name.
	g(gApp, "/docker-compose-dev.yml"), g(gApp, "/compose-prod.yaml"), g(gApp, "/mooring-staging.yaml"), g(gApp, "/mooring_prod.yml"),
	g(gApp, "/docker-compose_test.yaml"), g(gApp, "/compose_x.yml"), g(gApp, "/mooringx.yaml"), g(gApp, "/composer.yaml"),
	g(gApp, "/mooring%20copy.yaml"), g(gApp, "/Docker-Compose-Dev.YML"), g(gApp, "/compose-prod.yaml;x"), g(gApp, "/mooring-x.yml/"),
	g(gApp, "/sub/docker-compose.dev.yml"), g(gApp, "/mooring+ci.yaml"), g(gApp, `/x\mooring.yaml`), g(gApp, "/x%5ccompose-a.yml"),
	p(gApp, "/my-mooring.yaml"), p(gApp, "/x-compose.yml"), p(gApp, "/compose.yaml.txt"), p(gApp, "/compose-prod.yaml.txt"), p(gApp, "/config.yaml"),
	p(gApp, "/mooring-staging.json"), p(gApp, "/composeyaml"), p(gApp, "/mooring/config.yaml"), p(gApp, "/docker-compose"),
	// Private key names (not *.pem / *.key: owner decision).
	g(gApp, "/id_rsa"), g(gApp, "/keys/id_ed25519"), g(gApp, "/id_ecdsa"), g(gApp, "/id_dsa"), g(gApp, "/ID_RSA"),
	p(gApp, "/id_rsa.pub"), p(gApp, "/server.pem"), p(gApp, "/server.key"),
	// ";" parameters and "\" after a guarded name.
	g(gApp, "/id_rsa;x"), g(gApp, "/x.bak;v=1"), g(gApp, "/mooring.yaml;"), g(gApp, `/x\id_rsa`), g(gApp, `/x\db.sql`), g(gApp, `/a\b\.git\config`),
	// Intentional: /%252eenv passes. Caddy decodes the target once (/%2eenv), which names no hidden
	// file; a backend that decodes a second time is out of scope.
	p(gApp, "/%252eenv"), p(gApp, "/%252Eenv"),
	// Ordinary paths.
	p(gApp, "/"), p(gApp, "/index.html"), p(gApp, "/assets/app.js"), p(gApp, "/api/v1/users"), p(gApp, "/img/logo.png"),
	p(gApp, "/robots.txt"), p(gApp, "/a/b/c/"), p(gApp, "/search?q=.env"), p(gApp, "/x?file=dump.sql"),
	p(gApp, "/releases/app-1.0.zip"), p(gApp, "/a.b.c"), p(gApp, "/v1.2/x"), p(gApp, "/x..y"), p(gApp, "/x."),
	// "." segments are resolved before the pattern sees the path; a ".." segment as sent is refused by the
	// dot-segment block whatever it names (browsers and HTTP clients resolve ".." before sending).
	p(gApp, "/./"), p(gApp, "/x/./y"), p(gApp, "/x/y.."), p(gOff, "/x/.../y"), p(gOff, "/x/..y"), p(gOff, "/x/y../z"),
	g(gApp, "/x/../index.html"), g(gApp, "/a/.."), g(gApp, "/.git/.."), g(gApp, "/static/%2e%2e/app.js"),
	g(gApp, "/.env/../index.html"), g(gApp, "/x/..?q=1"), g(gApp, "/x/%2E%2E/y"), g(gApp, "/x/.%2e/y"),
	g(gApp, "/.well-known/%5c/../.env"), g(gApp, "/.well-known/%5c%5c/../.env"), g(gApp, "/.well-known//../.env"),
	// Absolute form: the path is what counts.
	{host: gApp, target: "http://app.example.com/.env", refused: true, h1Only: true},
	{host: gApp, target: "http://app.example.com/index.html", served: true, h1Only: true},

	// An allow list: exact entries and subtrees, compared with the cleaned path, case-insensitively.
	p(gAllow, "/downloads/export.sql"), p(gAllow, "/downloads/a/b.sql"), p(gAllow, "/DOWNLOADS/x.sql"), p(gAllow, "/downloads/.env"),
	p(gAllow, "/export.sql"), p(gAllow, "/EXPORT.SQL"), p(gAllow, "//export.sql"), p(gAllow, "/./export.sql"),
	p(gAllow, "/.within.website/x/cmd/anubis/api/pass-challenge"), p(gAllow, "/downloads"),
	g(gAllow, "/downloads/../x.sql"), g(gAllow, "/downloads/%2e%2e/x.sql"), g(gAllow, "/downloads%2f..%2fx.sql"),
	g(gAllow, "/downloads.sql"), g(gAllow, "/export.sql/"), g(gAllow, "/x/export.sql"), g(gAllow, "/export.sql.gz"),
	g(gAllow, "/.env"), g(gAllow, "/.within.website"), g(gAllow, "/downloadsx/a.sql"),
	// No allow entry lets a "." or ".." segment with ";" or "\" through.
	g(gAllow, "/downloads/..;/.env"), g(gAllow, "/downloads/..;/dump.sql"), g(gAllow, "/downloads/.;/../.env"), g(gAllow, "/downloads/%2e%2e;/.env"),
	g(gAllow, "/DOWNLOADS/..;/.env"), g(gAllow, `/downloads/..\.env`), g(gAllow, "/downloads/..%5c.env"), g(gAllow, "/downloads/a/..;/..;/x.sql"),
	g(gAllow, "/.within.website/..;/.env"), g(gAllow, "/export.sql/..;/..;/.env"),
	g(gAllow, "/downloads/;/../dump.sql"), g(gAllow, "/downloads/;x=1/../.env"), g(gAllow, "/downloads/x%5c../../dump.sql"),
	g(gAllow, "/downloads/%5c/../dump.sql"),
	p(gAllow, "/downloads/a;b.sql"), p(gAllow, "/downloads/x.;y.sql"),

	// A path prefix: only its own path set; the rest is another route's (here: none, the default 404).
	g(gPre, "/api/.env"), g(gPre, "/api/x/dump.sql"), g(gPre, "/API/.env"), g(gPre, "/api%2f.env"), g(gPre, "/x/../api/.env"),
	g(gPre, "/api/..;/.env"), g(gPre, "/api/.;/../x"),
	p(gPre, "/api"), p(gPre, "/api/users"), p(gPre, "/api/"),
	strayG(gPre, "/.env"), strayG(gPre, "/apiv2/.env"), g(gPre, "/api/../.env"), passOut(gPre, "/"),
	g(gPre, "/.well-known/..;/.env"), g(gPre, "/x/..;/api/.env"), // the dot-segment block covers every path of every host

	// path_guard: false turns off the file list, not the ";" / "\" dot-segment block.
	p(gOff, "/.env"), p(gOff, "/dump.sql"), p(gOff, "/.git/config"), p(gOff, "/"),
	g(gOff, "/.well-known/..;/.env"), g(gOff, "/static/..;/.env"), g(gOff, "/..;/.env"), g(gOff, "/x/.;/../.env"), g(gOff, `/x/..\.env`),
	g(gOff, "/x/%2e%2e%3b/.env"), g(gOff, "/x/.%3B/y"), g(gOff, "/X/%2E;/y"), g(gOff, `/x\..\y`),
	g(gOff, "/x/../.env"), p(gOff, "/...;/x"), p(gOff, "/..x;/y"), p(gOff, "/a;b"), p(gOff, `/x\.env`), g(gOff, "/x/..%2f.env"),
	p(gOff, "/x.;/y"), p(gOff, "/x?p=/..;/"),

	// A catch-all and a route with no container are guarded like any route.
	g(gTen, "/.env"), g(gTen, "/%2e%65nv"), p(gTen, "/"), p(gTen, "/.well-known/security.txt"), g(gTen, "/.well-known/..;/.env"),
	g(gDown, "/.env"), g(gDown, "/dump.sql"), p(gDown, "/"), p(gDown, "/index.html"), g(gDown, "/.well-known/..;/.env"),

	// A sibling route ("/static" with the guard off or an allow list) opens no way into the guarded "/"
	// route next to it.
	g(gSib, "/static/..;/.env"), g(gSib, "/static/..;/.git/config"), g(gSib, "/static/.;/../.env"), g(gSib, "/static/%2e%2e;/dump.sql"),
	g(gSib, `/static/..\.env`), g(gSib, "/STATIC/..;/.env"), g(gSib, "/.env"), g(gSib, "/.well-known/..;/.env"),
	g(gSib, "/static/;/../.env"), g(gSib, "/static/%3b/../dump.sql"), g(gSib, "/static/x%5c../../.env"),
	p(gSib, "/static/a%5c..b"), p(gSib, "/static/a%5c.b/c"), p(gSib, "/static/a/x;/b"),
	p(gSib, "/static/.env"), p(gSib, "/static/app.js"), p(gSib, "/"), g(gSib, "/static/../index.html"), g(gSib, "/static/%5c/../.env"),
	g(gSib2, "/static/assets/..;/.env"), g(gSib2, "/static/assets/..;/..;/dump.sql"), g(gSib2, "/static/x.sql"), g(gSib2, "/static/..;/.env"),
	p(gSib2, "/static/assets/x.sql"), p(gSib2, "/static/app.js"), p(gSib2, "/"),

	// Prefixes Caddy matches in escaped space (a "%" in the pattern) or without merging slashes.
	g(gPct, "/a%2fb/.env"), g(gPct, "/a%2Fb/.env"), p(gPct, "/a%2fb/x"), p(gPct, "/a%2fb"),
	strayG(gPct, "/a/b/.env"), passOut(gPct, "/a/b/x"),
	g(gDbl, "/a//b/.env"), p(gDbl, "/a//b/x"), strayG(gDbl, "/a/b/.env"), passOut(gDbl, "/a/b/x"),
}

// A target Go's server can't parse is answered 400 by Go before any route: GuardRefuses says false.
var guardUnparsable = []string{"/%zz", "/%", "/x%2", "/.env%", "", "x/.env", "*x", "1x:dump.sql", ":dump.sql"}

func TestGuardRefusesMatrix(t *testing.T) {
	for _, c := range guardCases {
		r := guardMatrixRoute(t, guardRouteHost(c.host), c.target)
		if got := GuardRefuses(r, c.target); got != c.refused {
			t.Errorf("GuardRefuses(%s, %q) = %v, want %v", c.host, c.target, got, c.refused)
		}
	}
	for _, target := range guardUnparsable {
		if GuardRefuses(guardMatrixRoute(t, gApp, "/"), target) {
			t.Errorf("GuardRefuses(%q): a target Go answers 400 itself must not count as refused", target)
		}
	}
}

// guardRouteHost maps a request host to its matrix route's hostname (a catch-all serves the tenant).
func guardRouteHost(host string) string {
	if strings.HasSuffix(host, ".apps.example.com") {
		return "*.apps.example.com"
	}
	return host
}

// The rendered document, read the way Caddy reads it (rdServe), answers every matrix target as
// GuardRefuses says, over https and http, with and without the access-log marker.
func TestGuardRenderedAgreesWithGuardRefuses(t *testing.T) {
	for _, guardLog := range []bool{false, true} {
		base := baseCfg()
		base.AccessLog, base.GuardLog = true, guardLog
		var routes []Route
		for _, r := range guardMatrixRoutes() {
			if r.Hostname == "pct.example.com" || r.Hostname == "dbl.example.com" {
				continue // rdMatches models patterns without "%" or "//" only
			}
			routes = append(routes, r)
		}
		out := rdRender(t, base, routes)
		for _, c := range guardCases {
			if c.host == gPct || c.host == gDbl {
				continue
			}
			for _, tls := range []bool{true, false} {
				got := rdServe(t, out, rdReq{host: rdTargetHost(t, c.target, c.host), path: c.target, tls: tls})
				switch {
				case c.refused:
					if got.kind != "404" || !got.guard || got.marked != guardLog {
						t.Errorf("guardLog=%v tls=%v %s%s: got %s guard=%v marked=%v (route %d), want the guard's 404", guardLog, tls, c.host, c.target, got.kind, got.guard, got.marked, got.route)
					}
				case c.served && !tls && regexp.MustCompile(acmeChallengeURI).MatchString(c.target):
					if got.kind != "proxy" {
						t.Errorf("guardLog=%v http %s%s: got %s (route %d), want the route (an ACME fetch is not redirected)", guardLog, c.host, c.target, got.kind, got.route)
					}
				case c.served && !tls:
					if got.kind != "redirect" {
						t.Errorf("guardLog=%v http %s%s: got %s (route %d), want the route's redirect", guardLog, c.host, c.target, got.kind, got.route)
					}
				case c.served:
					want := "proxy"
					if c.host == gDown {
						want = "503"
					}
					if got.kind != want || got.guard {
						t.Errorf("guardLog=%v https %s%s: got %s guard=%v (route %d), want %s", guardLog, c.host, c.target, got.kind, got.guard, got.route, want)
					}
				case c.stray && guardLog:
					// Intentional: http too. rdServe does not model the redirects Caddy inserts after the
					// last route with a host matcher; real Caddy answers those with its 308 (see
					// guard_realcaddy_test.go).
					if got.kind != "404" || !got.guard || !got.marked || got.route != len(rdRoutes(t, out))-2 {
						t.Errorf("tls=%v %s%s: got %s guard=%v marked=%v (route %d), want the host-less guard", tls, c.host, c.target, got.kind, got.guard, got.marked, got.route)
					}
				default:
					if got.kind != "default" || got.guard {
						t.Errorf("guardLog=%v tls=%v %s%s: got %s guard=%v (route %d), want the default 404", guardLog, tls, c.host, c.target, got.kind, got.guard, got.route)
					}
				}
			}
		}
	}
}

// The patterns are RE2 (what Caddy compiles), have no capture group (a capture would set placeholders
// on every match) and are case-insensitive as a whole: path_regexp does not lower-case the path, and
// the target as sent may hold %2E or %3B.
func TestGuardPatternCompiles(t *testing.T) {
	for name, pat := range map[string]string{"GuardPattern": GuardPattern, "GuardTraversalPattern": GuardTraversalPattern} {
		re, err := regexp.Compile(pat)
		if err != nil {
			t.Fatal(err)
		}
		if re.NumSubexp() != 0 {
			t.Errorf("%s has %d capture groups, want 0", name, re.NumSubexp())
		}
		if !strings.HasPrefix(pat, "(?i)") {
			t.Errorf("%s must start with (?i)", name)
		}
	}
}

// guardDotSegmentRe is the dot-segment block in decoded form: a "." or ".." segment followed by ";"
// or "\", a segment that starts with ";", or a "." or ".." segment after a "\" that ends the path or a "/".
var guardDotSegmentRe = regexp.MustCompile(`[/\\]\.\.?[;\\]|[/\\];|\\\.\.?(?:/|$)|[/\\]\.\.(?:/|$)`)

// guardTraversalAgrees checks GuardTraversalPattern, matched on the target as Caddy's
// {http.request.uri} holds it, against what it means: the target is not in origin form (Go keeps the
// part after the scheme opaque), or the decoded path, before any cleaning, has a dot segment with ";"
// or "\" after it. That also covers every such segment left in the cleaned path (what a path_regexp
// would see), and the query never counts.
func guardTraversalAgrees(t *testing.T, target string) {
	u, err := url.ParseRequestURI(target)
	if err != nil {
		return
	}
	got := guardTraversalRe.MatchString(u.RequestURI())
	// An opaque "*" is the request "*" (Go's RequestURI is the same).
	if want := (u.Opaque != "" && u.RequestURI() != "*") || guardDotSegmentRe.MatchString(u.Path); got != want {
		t.Fatalf("%q (opaque %q, path %q, uri %q): GuardTraversalPattern=%v, opaque or decoded path has a dot segment with ; or \\ = %v", target, u.Opaque, u.Path, u.RequestURI(), got, want)
	}
	if guardDotSegmentRe.MatchString(caddyCleanPath(u.Path)) && !got {
		t.Fatalf("%q: the cleaned path has the dot segment, the target does not match", target)
	}
}

func TestGuardTraversalPatternMeaning(t *testing.T) {
	segs := []string{"", ".", "..", ".;", "..;", "..;x", "%2e", "%2E%2e", "%2e%2e%3b", ".%3B", "..%5c", "..%5C", `..\`, `\..\`, "%2f..;", "x", "x.;", "a..;", "...;", ";", "%3b", "%252e%252e;", "?q=/..;", "%5c.%5c"}
	for _, a := range segs {
		for _, b := range segs {
			for _, c := range segs {
				guardTraversalAgrees(t, "/"+a+"/"+b+"/"+c)
				guardTraversalAgrees(t, "/"+a+b+"/"+c)
			}
		}
	}
	for _, c := range guardCases {
		guardTraversalAgrees(t, c.target)
	}
	for _, scheme := range []string{"x:", "http:", "HTTP:", "a+b.c-d:", "x:/", "http://h", "http://h/"} {
		for _, a := range segs {
			for _, b := range segs {
				guardTraversalAgrees(t, scheme+a+"/"+b)
				guardTraversalAgrees(t, scheme+a+b)
			}
		}
	}
	for _, target := range []string{"*", "x:", "x:?", "x:?q", "x:*", "x:*a", "x:%2e", "x:a?/..;/"} {
		guardTraversalAgrees(t, target)
	}
}

// The "\" alternatives of GuardTraversalPattern: {http.request.uri} never holds a raw "\" in the path
// part (Go shows it as %5C) and an opaque target is refused by the first alternative, so through Caddy
// 2.6 to 2.11 only %5C reaches them. They are kept for a reading of the target as sent byte for byte.
func TestGuardTraversalPatternRawBackslash(t *testing.T) {
	for _, s := range []string{`/a/..\b`, `/a\..;b`, `/a\.\b`, `\..;`, `/x\..\..\.env`} {
		if !guardTraversalRe.MatchString(s) {
			t.Errorf("%q: not matched", s)
		}
	}
	for _, s := range []string{`/a/..b`, `/a\..b`, `/a\x\b`, `/a?\..\b`} {
		if guardTraversalRe.MatchString(s) {
			t.Errorf("%q: matched", s)
		}
	}
	// Go never hands Caddy a raw "\" in the path part.
	for _, target := range []string{`/a/..\b`, `/x\..;/y`, `/\`} {
		u, err := url.ParseRequestURI(target)
		if err != nil || strings.Contains(strings.SplitN(u.RequestURI(), "?", 2)[0], `\`) {
			t.Errorf("%q: RequestURI %q", target, u.RequestURI())
		}
	}
}

// FuzzGuardTraversal: for any request target Go's server accepts, GuardTraversalPattern on the target
// as sent says exactly whether it is not in origin form or the decoded path has a "." or ".." segment
// followed by ";" or "\".
func FuzzGuardTraversal(f *testing.F) {
	for _, s := range []string{
		"/.well-known/..;/.env", "/a/.%3b/../b", "/x/%2E%2E%5Cy", "/x?y=/..;/", `/a\..\b`, "/%2f..;/x", "/%252e%252e;/x", "/a..;/b",
		"x:dump.sql", "http:.env", "*", "x:", "x:*a", "http://h/..;/x", "a+b:c?d",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, target string) { guardTraversalAgrees(t, target) })
}
