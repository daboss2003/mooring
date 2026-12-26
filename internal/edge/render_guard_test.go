package edge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// The path guard in the rendered document: its exact shape, where it sits, which routes get one, and
// what it leaves alone. guard_match_test.go holds the request matrix.

// wantGuardJSON is the guard route for a matcher's host/path part (e.g. `"host":["a.example.com"]`):
// the file list with its exemptions.
func wantGuardJSON(t *testing.T, hostPath string, allow []string, marked bool) string {
	t.Helper()
	not := `{"path":["/.well-known","/.well-known/*"]}`
	if len(allow) > 0 {
		b, _ := json.Marshal(allow)
		not += `,{"path":` + string(b) + `}`
	}
	files := `{` + hostPath + rdSep(hostPath) + `"path_regexp":{"pattern":` + rdJSONString(GuardPattern) + `},"not":[` + not + `]}`
	return `{"match":[` + files + `],"handle":[` + wantGuardHandleJSON(marked) + `],"terminal":true}`
}

// wantDotJSON is the dot-segment block: one route for every host, GuardTraversalPattern on the target
// as sent, without exemptions.
func wantDotJSON(marked bool) string {
	return `{"match":[{"expression":` + rdJSONString(rdCELMatches(GuardTraversalPattern)) + `}],"handle":[` + wantGuardHandleJSON(marked) + `],"terminal":true}`
}

// rdCELMatches is the expression matcher the renderer emits for a pattern, built independently of
// uriMatches: Go's quoting of a printable-ASCII string is a CEL string literal.
func rdCELMatches(re string) string {
	return "{http.request.uri}.matches(" + strconv.Quote(re) + ")"
}

func wantGuardHandleJSON(marked bool) string {
	handle := `{"handler":"static_response","status_code":404}`
	if marked {
		handle = `{"handler":"log_append","key":"mooring_guard","value":"1"},` + handle
	}
	return handle
}

func rdSep(hostPath string) string {
	if hostPath == "" {
		return ""
	}
	return ","
}

// rawRoutes returns the edge server's routes as compact JSON strings.
func rawRoutes(t *testing.T, out []byte) []string {
	t.Helper()
	var doc struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []json.RawMessage `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	var rs []string
	for _, r := range doc.Apps.HTTP.Servers["edge"].Routes {
		rs = append(rs, compact(t, r))
	}
	return rs
}

// isGuardRoute reports whether a compact route is a guard route: its first matcher set is the file
// list or the dot-segment block.
func isGuardRoute(raw string) bool {
	var r struct {
		Match []map[string]any `json:"match"`
	}
	return json.Unmarshal([]byte(raw), &r) == nil && len(r.Match) > 0 && isGuardMatchSet(r.Match[0])
}

// guardCounts counts the file-list and the dot-segment matcher sets in a document.
func guardCounts(out []byte) (files, traversal int) {
	return bytes.Count(out, []byte(`"path_regexp"`)), bytes.Count(out, []byte(rdJSONString(rdCELMatches(GuardTraversalPattern))))
}

// rdJSONString is s as a JSON string.
func rdJSONString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// stripGuards returns out without its guard routes.
func stripGuards(t *testing.T, out []byte) []string {
	t.Helper()
	var kept []string
	for _, r := range rawRoutes(t, out) {
		if !isGuardRoute(r) {
			kept = append(kept, r)
		}
	}
	return kept
}

func allGuardOff(routes []Route) []Route {
	out := append([]Route(nil), routes...)
	for i := range out {
		out[i].GuardOff, out[i].GuardAllow = true, nil
	}
	return out
}

// The guard route, exactly, for every route kind: first in the route's own routes (before its http://
// redirect and before the proxy or 503), with the route's host and path set, /.well-known exempt, the
// allow list as given, the marker only with GuardLog. A route with path_guard: false has none. The
// dot-segment block is one host-less route before every other route but the ACME flag.
func TestRenderGuardRouteShape(t *testing.T) {
	type kind struct {
		name     string
		route    Route
		hostPath string // the guard's host/path matcher part
		redirect bool   // the route's own redirect follows the guard
	}
	plain := rdRoute1("app.example.com", "", "172.18.0.5:8080")
	prefix := rdRoute1("app.example.com", "/api/", "172.18.0.6:8080")
	slash := rdRoute1("slash.example.com", "/", "172.18.0.7:8080")
	catchAll := rdRoute1("*.apps.example.com", "", "172.18.0.8:8080")
	catchAll.CatchAll = true
	down := Route{AppID: "down", Hostname: "down.example.com", Upstream: "web:80", UpstreamScheme: "http", Enabled: true, SecurityHeaders: true, HSTS: true}
	unroutable := rdRoute1("gone.example.com", "", "172.18.0.9:8080")
	unroutable.Unroutable = true
	plainHTTP := rdRoute1("plain.example.com", "", "172.18.0.10:8080")
	plainHTTP.PlainHTTP = true
	allow := rdRoute1("allow.example.com", "/files", "172.18.0.11:8080")
	allow.GuardAllow = []string{"/files/export.sql", "/files/dl/*"}
	off := rdRoute1("off.example.com", "", "172.18.0.12:8080")
	off.GuardOff = true
	offPrefix := rdRoute1("off.example.com", "/static", "172.18.0.13:8080")
	offPrefix.GuardOff, offPrefix.PlainHTTP = true, true
	offDown := Route{AppID: "down", Hostname: "offdown.example.com", Upstream: "web:80", UpstreamScheme: "http", Enabled: true, GuardOff: true}
	kinds := []kind{
		{"plain", plain, `"host":["app.example.com"]`, true},
		{"path prefix", prefix, `"host":["app.example.com"],"path":["/api","/api/*"]`, true},
		{"prefix /", slash, `"host":["slash.example.com"],"path":["/*"]`, true},
		{"catch-all", catchAll, `"host":["*.apps.example.com"]`, true},
		{"no container", down, `"host":["down.example.com"]`, true},
		{"unroutable", unroutable, `"host":["gone.example.com"]`, true},
		{"redirect_http false", plainHTTP, `"host":["plain.example.com"]`, false},
		{"allow list", allow, `"host":["allow.example.com"],"path":["/files","/files/*"]`, true},
		{"path_guard false", off, `"host":["off.example.com"]`, true},
		{"path_guard false, prefix, redirect_http false", offPrefix, `"host":["off.example.com"],"path":["/static","/static/*"]`, false},
		{"path_guard false, no container", offDown, `"host":["offdown.example.com"]`, true},
	}
	for _, trusted := range []bool{false, true} {
		for _, guardLog := range []bool{false, true} {
			base := adminBase()
			base.Wildcards = []WildcardCert{{Domain: "apps.example.com", DNS01Provider: "cloudflare", DNS01Token: "tok"}}
			base.Blocked = prefixes("198.51.100.9/32")
			base.GuardLog = guardLog
			if trusted {
				base.TrustedProxies = []string{"198.51.100.0/24"}
				base.Blocked = prefixes("192.0.2.77/32")
			}
			for _, k := range kinds {
				t.Run(fmt.Sprintf("%s/trusted=%v/log=%v", k.name, trusted, guardLog), func(t *testing.T) {
					rs := rawRoutes(t, rdRender(t, base, []Route{k.route}))
					at, dot, deny := -1, -1, -1
					for i, r := range rs {
						switch {
						case r == wantDotJSON(guardLog):
							if dot >= 0 {
								t.Fatalf("two dot-segment blocks (%d, %d)", dot, i)
							}
							dot = i
						case isGuardRoute(r):
							if at >= 0 {
								t.Fatalf("two guard routes (%d, %d) for one route", at, i)
							}
							at = i
						case strings.Contains(r, `"status_code":403`):
							deny = i
						}
					}
					// The dot-segment block first (after the ACME flag), before the dashboard's routes and the
					// block route; then the API deploy and webhook routes and every app route.
					if dot != dotBlockAt(t, rs, guardLog) || deny < dot || !strings.Contains(rs[dot+1], `"admin.example.com"`) {
						t.Fatalf("dot-segment block at %d, block route at %d: want it first, before the dashboard:\n%s", dot, deny, strings.Join(rs, "\n"))
					}
					first := -1
					for i, r := range rs {
						if strings.HasPrefix(r, `{"match":[{`+k.hostPath+`,`) || strings.HasPrefix(r, `{"match":[{`+k.hostPath+`}`) {
							first = i
							break
						}
					}
					if first < dot {
						t.Fatalf("the route's own routes start at %d, before the dot-segment block (%d)", first, dot)
					}
					next := first
					if k.route.GuardOff {
						if at >= 0 {
							t.Fatalf("path_guard: false rendered a guard route: %s", rs[at])
						}
					} else {
						if at != first {
							t.Fatalf("guard route at %d, the route's first own route at %d", at, first)
						}
						if want := wantGuardJSON(t, k.hostPath, k.route.GuardAllow, guardLog); rs[at] != want {
							t.Fatalf("guard route =\n%s\nwant\n%s", rs[at], want)
						}
						next++
					}
					if k.redirect {
						if !strings.Contains(rs[next], `"protocol":"http"`) || !strings.Contains(rs[next], `"status_code":308`) {
							t.Fatalf("route after the guard must be the route's redirect: %s", rs[next])
						}
						next++
					}
					if !strings.HasPrefix(rs[next], `{"match":[{`+k.hostPath+`}],`) {
						t.Fatalf("route %d after the guard must be the route itself: %s", next, rs[next])
					}
					if strings.Contains(rs[next], `"path_regexp"`) || strings.Contains(rs[next], `"expression"`) {
						t.Fatalf("the serving route must not carry a guard matcher: %s", rs[next])
					}
				})
			}
		}
	}
}

// Taking the guard routes out of a document gives exactly the document rendered with every guard off:
// the dashboard, its webhook and API deploy routes, the block route, the redirects, the proxies, the
// claimed-host 404s and the default 404 are what they were.
func TestRenderGuardLeavesEverythingElse(t *testing.T) {
	apex := "apps.example.com"
	base := adminBase()
	base.Wildcards = []WildcardCert{{Domain: apex, DNS01Provider: "cloudflare", DNS01Token: "tok"}}
	base.Blocked = prefixes("198.51.100.9/32")
	base.APIDeployRanges = prefixes("192.0.2.0/24")
	base.AccessLog = true
	catchAll := rdRoute1("*."+apex, "", "172.18.0.11:8080")
	catchAll.CatchAll = true
	plain := rdRoute1("plain.example.com", "", "172.18.0.6:8080")
	plain.PlainHTTP = true
	allow := rdRoute1("allow.example.com", "", "172.18.0.7:8080")
	allow.GuardAllow = []string{"/export.sql"}
	off := rdRoute1("off.example.com", "", "172.18.0.8:8080")
	off.GuardOff = true
	routes := []Route{
		rdRoute1("app.example.com", "", "172.18.0.5:8080"), rdRoute1("app.example.com", "/api", "172.18.0.9:8080"),
		plain, allow, off, catchAll, rdRoute1("api."+apex, "/v1", "172.18.0.12:8080"),
		{AppID: "down", Hostname: "down.example.com", Upstream: "web:80", UpstreamScheme: "http", Enabled: true},
	}
	for _, trusted := range []bool{false, true} {
		for _, guardLog := range []bool{false, true} {
			b := base
			b.GuardLog = guardLog
			if trusted {
				b.TrustedProxies = []string{"198.51.100.0/24"}
				b.Blocked = prefixes("192.0.2.77/32")
			}
			out := rdRender(t, b, routes)
			without := stripGuards(t, rdRender(t, b, allGuardOff(routes)))
			if got := stripGuards(t, out); !reflect.DeepEqual(got, without) {
				t.Errorf("trusted=%v log=%v: without its guard routes the document differs from the guard-off render:\n%s\n---\n%s", trusted, guardLog, strings.Join(got, "\n"), strings.Join(without, "\n"))
			}
			// One file list per guarded route, plus the host-less guard's with the marker, and one
			// dot-segment block for every route.
			wantFiles, wantTraversal := 7, 1
			if guardLog {
				wantFiles++
			}
			if files, traversal := guardCounts(out); files != wantFiles || traversal != wantTraversal {
				t.Errorf("trusted=%v log=%v: %d file lists and %d dot-segment blocks, want %d and %d", trusted, guardLog, files, traversal, wantFiles, wantTraversal)
			}
			if !guardLog && bytes.Contains(out, []byte("log_append")) {
				t.Errorf("GuardLog off must render no log_append")
			}
			// No file list covers the dashboard hostname; the dot-segment block, which has no host, comes
			// before its routes.
			rdDashboardInvariants(t, out, "admin.example.com", "127.0.0.1:9001")
			checkRedirectInvariants(t, out)
			for _, r := range rdRoutes(t, out) {
				for _, m := range r.sets {
					if rdIsGuardSet(m) && slicesAny(m.Host, func(h string) bool { return h == "admin.example.com" }) {
						t.Errorf("a guard on the dashboard hostname: %+v", m)
					}
				}
			}
		}
	}
}

// With GuardLog and the access log on, one host-less guard sits right before the default 404, so a
// probe to an unknown host or the bare address is marked too. Without either, nothing is rendered
// there (the default 404 answers anyway).
func TestRenderGuardHostless(t *testing.T) {
	routes := []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")}
	for _, c := range []struct{ guardLog, accessLog, want bool }{
		{true, true, true}, {true, false, false}, {false, true, false}, {false, false, false},
	} {
		base := adminBase()
		base.GuardLog, base.AccessLog = c.guardLog, c.accessLog
		out := rdRender(t, base, routes)
		rs := rawRoutes(t, out)
		hostless := wantGuardJSON(t, "", nil, true)
		got := rs[len(rs)-2] == hostless
		if got != c.want {
			t.Errorf("guardLog=%v accessLog=%v: host-less guard before the default 404 = %v, want %v:\n%s", c.guardLog, c.accessLog, got, c.want, strings.Join(rs, "\n"))
		}
		if rs[len(rs)-1] != `{"handle":[{"handler":"static_response","status_code":404}]}` {
			t.Errorf("the default 404 must stay last: %s", rs[len(rs)-1])
		}
		if files, traversal := guardCounts(out); (c.want && files != 2) || (!c.want && files != 1) || traversal != 1 {
			t.Errorf("guardLog=%v accessLog=%v: %d file lists, %d dot-segment blocks", c.guardLog, c.accessLog, files, traversal)
		}
		for _, q := range []rdReq{
			{host: "nobody.example.net", path: "/.env"},
			{host: "nobody.example.net", path: "/.env", tls: true},
			{host: "203.0.113.5", path: "/backup.sql"},
			{host: "nobody.example.net", path: "/.git/config", peer: "198.51.100.77"},
		} {
			res := rdServe(t, out, q)
			if c.want && (res.kind != "404" || !res.guard || !res.marked) {
				t.Errorf("%s%s: got %s guard=%v marked=%v, want the marked host-less guard", q.host, q.path, res.kind, res.guard, res.marked)
			}
			if !c.want && res.kind != "default" {
				t.Errorf("%s%s: got %s, want the default 404", q.host, q.path, res.kind)
			}
		}
		// The dot-segment block answers for every host before any of this (route 1, after the ACME flag),
		// marked with GuardLog alone.
		for _, q := range []rdReq{
			{host: "nobody.example.net", path: "/.well-known/..;/.env"},
			{host: "203.0.113.5", path: "/.well-known/.;/../.env", tls: true},
			{host: "nobody.example.net", path: "x:dump.sql"},
		} {
			if res := rdServe(t, out, q); res.kind != "404" || !res.guard || res.marked != c.guardLog || res.route != 1 {
				t.Errorf("%s%s: got %s guard=%v marked=%v (route %d), want the dot-segment block", q.host, q.path, res.kind, res.guard, res.marked, res.route)
			}
		}
		for _, q := range []rdReq{
			{host: "nobody.example.net", path: "/"},
			{host: "nobody.example.net", path: "/.well-known/acme-challenge/x"},
			{host: "nobody.example.net", path: "/x/./.envx/x", tls: true},
		} {
			res := rdServe(t, out, q)
			if q.path == "/x/./.envx/x" {
				if c.want != res.guard {
					t.Errorf("%s: guard=%v, want %v", q.path, res.guard, c.want)
				}
				continue
			}
			if res.kind != "default" || res.guard {
				t.Errorf("%s%s: got %s guard=%v, want the default 404", q.host, q.path, res.kind, res.guard)
			}
		}
		// A blocked address still gets its 403 first.
		blocked := base
		blocked.Blocked = prefixes("198.51.100.9/32")
		if res := rdServe(t, rdRender(t, blocked, routes), rdReq{host: "app.example.com", path: "/.env", peer: "198.51.100.9", tls: true}); res.kind != "403" {
			t.Errorf("a blocked address on a guarded path got %s, want 403", res.kind)
		}
	}
}

// dotBlockAt returns the index of the dot-segment block in rs (rawRoutes) and fails unless there is
// exactly one, as the document's first route that can answer: the first route, or the second after the
// ACME flag (which sets a variable and answers nothing).
func dotBlockAt(t *testing.T, rs []string, marked bool) int {
	t.Helper()
	at, n := -1, 0
	for i, r := range rs {
		if r == wantDotJSON(marked) {
			at = i
		}
		if r == wantDotJSON(!marked) || r == wantDotJSON(marked) {
			n++
		}
	}
	want := 0
	if len(rs) > 0 && rs[0] == rdACMEFlag {
		want = 1
	}
	if n != 1 || at != want {
		t.Fatalf("%d dot-segment blocks, marked=%v one at %d; want one at %d (the first route, after the ACME flag):\n%s", n, marked, at, want, strings.Join(rs, "\n"))
	}
	return at
}

// Abuse test: the dot-segment block (a target not in origin form, or a "." or ".." segment followed by
// ";" or "\") is in every document, as its first route that can answer: the boot floor with and without
// the dashboard, an edge with the dashboard only or with nothing at all, and a full document with or
// without trusted proxies. Every peer gets its 404 on every host over http:// and https://: an
// allowlisted dashboard peer, a blocked address and a peer inside the API deploy ranges included. Before,
// the dashboard's http:// redirect answered an allowlisted peer first, and an edge without app routes had
// no such route, so a redirect copied GET x:.evil.example/ into its Location
// (https://admin.example.com.evil.example/). Everything else on the dashboard hostname is answered as
// before.
func TestRenderTargetFormNoExemption(t *testing.T) {
	const allowed, outside, blocked, apiPeer = "203.0.113.7", "192.0.2.200", "198.51.100.9", "198.51.100.77"
	type doc struct {
		name          string
		out           []byte
		marked, admin bool
	}
	routes := []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")}
	var docs []doc
	for _, guardLog := range []bool{false, true} {
		for _, accessLog := range []bool{false, true} {
			b := apiBase()
			b.Blocked = prefixes(blocked + "/32")
			b.GuardLog, b.AccessLog = guardLog, accessLog
			n := baseCfg()
			n.GuardLog, n.AccessLog = guardLog, accessLog
			tp := b
			tp.TrustedProxies = []string{"2001:db8:dd::/48"}
			tag := fmt.Sprintf(" log=%v access=%v", guardLog, accessLog)
			docs = append(docs,
				doc{"boot floor" + tag, rdRender(t, BootFloor(b), nil), false, true},
				doc{"boot floor without the dashboard" + tag, rdRender(t, BootFloor(n), nil), false, false},
				doc{"dashboard only" + tag, rdRender(t, b, nil), guardLog, true},
				doc{"nothing to serve" + tag, rdRender(t, n, nil), guardLog, false},
				doc{"full" + tag, rdRender(t, b, routes), guardLog, true},
				doc{"full, trusted proxies" + tag, rdRender(t, tp, routes), guardLog, true},
			)
		}
	}
	targets := []string{
		"x:.evil.example/", "x:@evil.example/", "http:.evil.example/x", "x:dump.sql", "HTTP:.git/config", "x:webhook/" + rdTok,
		"/x/..;/y", "/.well-known/..;/.env", "/.well-known/acme-challenge/..;/..;/x", "/webhook/" + rdTok + "/..;/x",
		"/api/v1/apps/shop/deploy/..;/x", `/x/..\y`, "/x/%2e%2e%3b/y",
	}
	for _, d := range docs {
		t.Run(d.name, func(t *testing.T) {
			at := dotBlockAt(t, rawRoutes(t, d.out), d.marked)
			checkRedirectInvariants(t, d.out)
			if d.admin {
				rdDashboardInvariants(t, d.out, "admin.example.com", "127.0.0.1:9001")
			}
			for _, host := range []string{"admin.example.com", "app.example.com", "nobody.example.net", "203.0.113.5"} {
				for _, peer := range []string{allowed, outside, blocked, apiPeer} {
					for _, method := range []string{"GET", "POST"} {
						for _, tls := range []bool{false, true} {
							for _, target := range targets {
								q := rdReq{host: host, path: target, method: method, tls: tls, peer: peer}
								if res := rdServe(t, d.out, q); res.kind != "404" || !res.guard || res.route != at || res.marked != d.marked {
									t.Fatalf("%s %s%s from %s (tls=%v): got %s guard=%v marked=%v (route %d), want the dot-segment block (route %d)",
										method, host, target, peer, tls, res.kind, res.guard, res.marked, res.route, at)
								}
							}
						}
					}
				}
			}
			// "*" alone passes, from every peer.
			for _, peer := range []string{allowed, outside} {
				if res := rdServe(t, d.out, rdReq{host: "admin.example.com", path: "*", peer: peer}); res.guard {
					t.Errorf("* from %s: answered by the guard (route %d)", peer, res.route)
				}
			}
			if !d.admin {
				return
			}
			// The dashboard hostname answers everything else as before.
			for _, c := range []struct {
				q          rdReq
				kind, dial string
			}{
				{rdReq{host: "admin.example.com", path: "/login", peer: allowed}, "redirect", ""},
				{rdReq{host: "admin.example.com", path: "*", peer: allowed}, "redirect", ""},
				{rdReq{host: "admin.example.com", path: "/login", peer: allowed, tls: true}, "proxy", "127.0.0.1:9001"},
				{rdReq{host: "admin.example.com", path: "/apps/shop", peer: allowed, tls: true}, "proxy", "127.0.0.1:9001"},
				{rdReq{host: "admin.example.com", path: "/webhook/" + rdTok, method: "POST", peer: allowed, tls: true}, "proxy", "127.0.0.1:9001"},
				{rdReq{host: "admin.example.com", path: "/webhook/" + rdTok, method: "POST", peer: outside, tls: true}, "proxy", "127.0.0.1:9001"},
				{rdReq{host: "admin.example.com", path: "/webhook/" + rdTok, method: "POST", peer: outside}, "redirect", ""},
				{rdReq{host: "admin.example.com", path: "/login", peer: outside, tls: true}, "default", ""},
				{rdReq{host: "admin.example.com", path: "/login", peer: outside}, "default", ""},
			} {
				if got := rdServe(t, d.out, c.q); got.kind != c.kind || got.dial != c.dial || got.guard {
					t.Errorf("%s %s from %s (tls=%v): got %s %s guard=%v (route %d), want %s %s", c.q.method, c.q.path, c.q.peer, c.q.tls, got.kind, got.dial, got.guard, got.route, c.kind, c.dial)
				}
			}
			// The floor has no block list and no API deploy route; the other documents keep both.
			floor := strings.HasPrefix(d.name, "boot floor")
			wantBlocked, wantAPI, wantAPIDial := "403", "proxy", "127.0.0.1:9001"
			if floor {
				wantBlocked, wantAPI, wantAPIDial = "default", "default", ""
			}
			if got := rdServe(t, d.out, rdReq{host: "admin.example.com", path: "/login", peer: blocked, tls: true}); got.kind != wantBlocked {
				t.Errorf("blocked address: got %s (route %d), want %s", got.kind, got.route, wantBlocked)
			}
			if got := rdServe(t, d.out, rdReq{host: "admin.example.com", path: "/api/v1/apps/shop/deploy", method: "POST", peer: apiPeer, tls: true}); got.kind != wantAPI || got.dial != wantAPIDial {
				t.Errorf("API deploy: got %s %s (route %d), want %s %s", got.kind, got.dial, got.route, wantAPI, wantAPIDial)
			}
		})
	}
}

// The boot floor marks nothing: a relaunched Caddy may be any version until serve has checked it, and
// log_append in an older Caddy's document fails the whole load. It has the dot-segment block, unmarked,
// first after the ACME flag, with the dashboard hostname or without; no file list (it has no app route).
func TestRenderGuardBootFloor(t *testing.T) {
	base := adminBase()
	base.GuardLog, base.AccessLog = true, true
	floor := BootFloor(base)
	if floor.GuardLog {
		t.Fatal("BootFloor must clear GuardLog")
	}
	if !base.GuardLog {
		t.Fatal("BootFloor must not change its argument")
	}
	bare := baseCfg()
	bare.GuardLog, bare.AccessLog = true, true
	for _, out := range [][]byte{rdRender(t, floor, nil), rdRender(t, BootFloor(bare), nil)} {
		if files, traversal := guardCounts(out); bytes.Contains(out, []byte("log_append")) || files != 0 || traversal != 1 {
			t.Errorf("the boot floor renders a file list or a marker, or no dot-segment block:\n%s", out)
		}
		dotBlockAt(t, rawRoutes(t, out), false)
	}
	// The floor with app routes (it never has any) would guard them without a marker.
	if out := rdRender(t, floor, []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")}); bytes.Contains(out, []byte("log_append")) {
		t.Errorf("floor + routes renders a marker")
	}
}

// path_guard: false renders no file list for that route; the dot-segment block still covers it,
// another route of the same host keeps its own guard, and the route with the guard off opens no way
// into it.
func TestRenderGuardOff(t *testing.T) {
	off := rdRoute1("app.example.com", "", "172.18.0.5:8080")
	off.GuardOff = true
	api := rdRoute1("app.example.com", "/api", "172.18.0.6:8080")
	static := rdRoute1("app.example.com", "/static", "172.18.0.7:8080")
	static.GuardOff = true
	for _, guardLog := range []bool{false, true} {
		base := baseCfg()
		base.GuardLog = guardLog
		out := rdRender(t, base, []Route{off, api, static})
		if files, traversal := guardCounts(out); files != 1 || traversal != 1 {
			t.Fatalf("%d file lists (want 1, the /api route's) and %d dot-segment blocks (want 1, for every route)", files, traversal)
		}
		for _, c := range []struct {
			path, kind, dial string
		}{
			{"/.env", "proxy", "172.18.0.5:8080"}, {"/dump.sql", "proxy", "172.18.0.5:8080"}, {"/x/./.env", "proxy", "172.18.0.5:8080"},
			{"/x/../.env", "404", ""}, {"/static/%5c/../api/.env", "404", ""},
			{"/static/.env", "proxy", "172.18.0.7:8080"}, {"/static/a;b", "proxy", "172.18.0.7:8080"},
			{"/api/.env", "404", ""}, {"/api/..;/x", "404", ""}, {"/static/../api/.env", "404", ""},
			{"/.well-known/..;/.env", "404", ""}, {"/..;/.env", "404", ""}, {"/static/..;/api/.env", "404", ""},
			{"/static/.;/../api/.env", "404", ""}, {`/static/..\api\.env`, "404", ""}, {"/static/%2e%2e%3b/x", "404", ""},
			{"x:.env", "404", ""}, {"http:static/..;/api/.env", "404", ""},
		} {
			for _, tls := range []bool{true, false} {
				res := rdServe(t, out, rdReq{host: "app.example.com", path: c.path, tls: tls})
				want, dial := c.kind, c.dial
				if want == "proxy" && !tls {
					want, dial = "redirect", ""
				}
				if res.kind != want || res.dial != dial || res.guard != (c.kind == "404") || (res.guard && res.marked != guardLog) {
					t.Errorf("log=%v tls=%v %s: got %s %s guard=%v marked=%v, want %s %s", guardLog, tls, c.path, res.kind, res.dial, res.guard, res.marked, want, dial)
				}
				r := off
				for _, own := range []Route{static, api} {
					if RouteTakesPath(own, c.path) {
						r = own
					}
				}
				if got := GuardRefuses(r, c.path); got != (c.kind == "404") {
					t.Errorf("GuardRefuses(%q %s) = %v", r.PathPrefix, c.path, got)
				}
			}
		}
	}
}

// Abuse test: an allow list the parser would refuse never renders, and path_guard: false with an allow
// list is refused too. A route that renders carries its allow list exactly.
func TestRenderGuardRefusesBadAllowList(t *testing.T) {
	for _, bad := range [][]string{
		{"/a/../.env"}, {"/*"}, {"/{http.request.uri}"}, {"/x%2e"}, {"*"}, {"/a\\b"}, {"/a;b"}, {"/a?b"},
		{`/x"],"Location":["https://evil.example.net`}, {"/outside"},
	} {
		r := rdRoute1("app.example.com", "/api", "172.18.0.5:8080")
		r.GuardAllow = bad
		if _, err := Render(baseCfg(), []Route{r}, nil); err == nil {
			t.Errorf("allow list %q rendered", bad)
		}
		if err := ValidateRoute(r); err == nil {
			t.Errorf("ValidateRoute accepted allow list %q", bad)
		}
	}
	r := rdRoute1("app.example.com", "", "172.18.0.5:8080")
	r.GuardOff, r.GuardAllow = true, []string{"/export.sql"}
	if _, err := Render(baseCfg(), []Route{r}, nil); err == nil {
		t.Error("path_guard: false with an allow list rendered")
	}
	err := ValidateRoute(r)
	if err == nil || !strings.Contains(err.Error(), "path_guard") {
		t.Errorf("ValidateRoute(GuardOff + allow) = %v, want a path_guard error", err)
	}
	r.GuardAllow = nil
	if err := ValidateRoute(r); err != nil {
		t.Errorf("path_guard: false alone: %v", err)
	}
}

func TestValidateGuardAllow(t *testing.T) {
	long := "/" + strings.Repeat("a", 255)
	many := make([]string, 32)
	for i := range many {
		many[i] = fmt.Sprintf("/f%d.sql", i)
	}
	ok := []struct {
		prefix string
		allow  []string
	}{
		{"", nil},
		{"", []string{}},
		{"", []string{"/downloads/*", "/export.sql", "/.within.website/*", "/.vite/manifest.json"}},
		{"", []string{"/a/b/c", "/x/", "/~user/*", "/name~", "/a b.sql", "/", "/.well-known/x", "/a-b_c.d!$&'()+=:@"}},
		{"", []string{"/caf\u00e9/*", "/\u65e5\u672c/x.sql", "/a\u00a0b.sql", "/\u0440\u0443/x"}},
		{"/", []string{"/anything.sql"}},
		{"/p", []string{"/p", "/p/x.sql", "/p/dl/*", "/P/x.sql", "/p/", "/p/a/*"}},
		{"/p/", []string{"/p/x.sql", "/p/q/*"}},
		{"/a/b", []string{"/a/b/c/*", "/a/b"}},
		// ZWNJ and ZWJ are part of real words (Persian, Indic scripts) and emoji sequences.
		{"", []string{"/\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645/*", "/\U0001F469\u200d\U0001F4BB.sql"}},
		{"", many},
		{"", []string{long}},
	}
	for _, c := range ok {
		if err := ValidateGuardAllow(c.prefix, c.allow); err != nil {
			t.Errorf("ValidateGuardAllow(%q, %q) = %v, want nil", c.prefix, c.allow, err)
		}
	}
	bad := []struct {
		prefix, entry string
	}{
		{"", ""}, {"", "downloads/*"}, {"", "*"}, {"", "x.sql"},
		{"", "/a%2e"}, {"", "/a{b"}, {"", "/a}b"}, {"", "/a?b"}, {"", "/a[b"}, {"", "/a]b"}, {"", `/a\b`}, {"", "/a;b"}, {"", "/a,b"},
		{"", "/a//b"}, {"", "//a"}, {"", "/a//"}, {"", "/a/./b"}, {"", "/a/../b"}, {"", "/.."}, {"", "/."}, {"", "/a/."}, {"", "/a/.."}, {"", "/./"},
		{"", "/*"}, {"", "/a*"}, {"", "/a/*b"}, {"", "/a/**"}, {"", "/*/a"}, {"", "/a/*/"}, {"", "/**"},
		{"", "/a*/*"}, {"", "/*/x/*"}, {"", "/a/*/*"}, {"", "/*/*"},
		{"", "/a\x00"}, {"", "/a\nb"}, {"", "/a\tb"}, {"", "/a\x7f"}, {"", "/\xff.sql"},
		// Unicode controls and invisible format characters (bidi overrides, zero-width).
		{"", "/a\u0085b"}, {"", "/a\u0080"}, {"", "/a\u009f"}, {"", "/a\u2028b"}, {"", "/a\u2029b"},
		{"", "/a\u200eb"}, {"", "/a\u200fb"}, {"", "/\u202ex.sql"}, {"", "/a\u202ab"}, {"", "/a\u202db"},
		{"", "/a\u2066b"}, {"", "/a\u2069b"}, {"", "/a\u061cb"}, {"", "/a\u200bb"}, {"", "/a\ufeffb"}, {"", "/a\u00adb"},
		{"", "/dl/\U000e0041/*"}, {"", "/a\u2060b"}, {"", "/\u0600x"},
		{"", long + "a"},
		{"/p", "/q/x.sql"}, {"/p", "/px.sql"}, {"/p", "/"}, {"/p", "/p.sql"}, {"/p/", "/pp/x"}, {"/api", "/*"},
		// "<prefix>/*" lets every path of the route through: path_guard: false says that.
		{"/p", "/p/*"}, {"/p", "/P/*"}, {"/p/", "/p/*"}, {"/api/v1", "/API/V1/*"},
	}
	for _, c := range bad {
		err := ValidateGuardAllow(c.prefix, []string{strings.TrimRight(c.prefix, "/") + "/fine.sql", c.entry})
		if err == nil {
			t.Errorf("ValidateGuardAllow(%q, %q) accepted", c.prefix, c.entry)
			continue
		}
		if !strings.Contains(err.Error(), "path_guard_allow") || (len(c.entry) < 64 && !strings.Contains(err.Error(), fmt.Sprintf("%q", c.entry))) {
			t.Errorf("ValidateGuardAllow(%q, %q) = %q: the error must name path_guard_allow and the entry", c.prefix, c.entry, err)
		}
	}
	if err := ValidateGuardAllow("", append(many, "/one-more.sql")); err == nil || !strings.Contains(err.Error(), "32") {
		t.Errorf("33 entries: %v", err)
	}
	for _, c := range []struct{ prefix, entry, msg string }{
		{"/p", "/p/*", "path_guard: false"}, {"", "/*", "path_guard: false"}, {"/", "/*", "path_guard: false"},
		{"", "/a\u202eb", "U+202E"}, {"", "/a\u0085", "U+0085"}, {"", "/a\u2028", "U+2028"},
	} {
		if err := ValidateGuardAllow(c.prefix, []string{c.entry}); err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("ValidateGuardAllow(%q, %q) = %v, want an error naming %s", c.prefix, c.entry, err, c.msg)
		}
	}
	// The entry is quoted with Go escapes: a bidi override never reaches a log line or page raw.
	if err := ValidateGuardAllow("", []string{"/a\u202eb"}); err == nil || strings.ContainsRune(err.Error(), '\u202e') {
		t.Errorf("error carries the raw character: %q", err)
	}
}

// FuzzRenderGuard: arbitrary routes and allow lists either fail the render (and then ValidateRoute
// refuses the route) or render valid JSON with one dot-segment block first after the ACME flag, in
// which every route's first own route is its guard (none with path_guard: false), carrying exactly the
// route's allow list, every allow entry ValidateGuardAllow accepts, and the document without its guard
// routes is the guard-off render. Nothing panics.
func FuzzRenderGuard(f *testing.F) {
	f.Add("app.example.com", "", "/downloads/*\n/export.sql", byte(0))
	f.Add("app.example.com", "/api", "/api/x.sql", byte(1))
	f.Add("*.apps.example.com", "/", "/.within.website/*", byte(2|4|8))
	f.Add("app.example.com", "/p", "/p/../x\n/*", byte(16))
	f.Add("app.example.com", "", "/x\"],\"terminal\":false,\"x\":[\"", byte(32))
	f.Add("app.example.com", "/a%2fb", "", byte(64|128))
	f.Add("app.example.com", "/static", "", byte(16|4|8))
	f.Add("app.example.com", "/p", "/p/dl/*\n/P/*", byte(0))
	f.Add("app.example.com", "", "/a\u202e/*", byte(0))
	f.Fuzz(func(t *testing.T, host, prefix, allowText string, flags byte) {
		base := adminBase()
		base.GuardLog, base.AccessLog = flags&4 != 0, flags&8 != 0
		if flags&128 != 0 {
			base.TrustedProxies = []string{"198.51.100.0/24"}
		}
		base.Blocked = prefixes("192.0.2.77/32")
		var allow []string
		if allowText != "" {
			allow = strings.Split(allowText, "\n")
		}
		r := Route{
			AppID: "shop", Hostname: host, PathPrefix: prefix, Upstream: "web:8080", UpstreamScheme: "http", Enabled: true,
			PlainHTTP: flags&1 != 0, CatchAll: flags&2 != 0, GuardOff: flags&16 != 0, Unroutable: flags&32 != 0, GuardAllow: allow,
		}
		if flags&64 == 0 {
			r.Pool = []string{"172.18.0.5:8080"}
		}
		if r.CatchAll {
			if apex, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(host)), "*."); ok {
				base.Wildcards = []WildcardCert{{Domain: apex, DNS01Provider: "cloudflare", DNS01Token: "tok"}}
			}
		}
		other := rdRoute1("other.example.org", "/o", "172.18.0.9:8080")
		other.GuardAllow = []string{"/o/x.sql"}
		routes := []Route{r, other}
		out, err := Render(base, routes, nil)
		if err != nil {
			if ValidateRoute(r) == nil && strings.ToLower(strings.TrimSpace(host)) != "other.example.org" {
				t.Fatalf("render failed for a route ValidateRoute accepts: %v", err)
			}
			return
		}
		if !json.Valid(out) {
			t.Fatalf("invalid JSON:\n%s", out)
		}
		if ValidateRoute(r) != nil {
			t.Fatalf("rendered a route ValidateRoute refuses: %+v", r)
		}
		rdDashboardInvariants(t, out, "admin.example.com", "127.0.0.1:9001")
		checkRedirectInvariants(t, out)
		h := strings.ToLower(strings.TrimSpace(host))
		if h == "other.example.org" {
			return // collides with the fixed route; the store never allows it
		}
		if got, want := stripGuards(t, out), stripGuards(t, rdRender(t, base, allGuardOff(routes))); !reflect.DeepEqual(got, want) {
			t.Fatalf("without its guard routes the document differs from the guard-off render")
		}
		if !base.GuardLog && bytes.Contains(out, []byte("log_append")) {
			t.Fatal("log_append without GuardLog")
		}
		rs := rdRoutes(t, out)
		hostless := -1
		if base.GuardLog && base.AccessLog {
			hostless = len(rs) - 2
		}
		fileLists, dots, deny := 0, 0, -1
		for i, rt := range rs {
			var hd0 rdHandler
			if len(rt.Handle) > 0 {
				_ = json.Unmarshal(rt.Handle[0], &hd0)
			}
			if hd0.StatusCode == 403 {
				deny = i
			}
			var files *rdMatch
			isDot := false
			for j, m := range rt.sets {
				switch {
				case m.PathRegexp != nil:
					files = &rt.sets[j]
				case rdIsGuardSet(m):
					isDot = true
				}
			}
			if files == nil && !isDot {
				continue
			}
			// A guard route: one matcher set, terminal, the 404 after the marker only with GuardLog.
			if len(rt.sets) != 1 || !rt.Terminal {
				t.Fatalf("route %d: guard route with %d matcher sets: %+v", i, len(rt.sets), rt.sets)
			}
			var hs []string
			for _, raw := range rt.Handle {
				var hd rdHandler
				if err := json.Unmarshal(raw, &hd); err != nil {
					t.Fatal(err)
				}
				hs = append(hs, fmt.Sprintf("%s %d %s=%s", hd.Handler, hd.StatusCode, hd.Key, hd.Value))
			}
			wantHs := []string{"static_response 404 ="}
			if base.GuardLog {
				wantHs = append([]string{"log_append 0 mooring_guard=1"}, wantHs...)
			}
			if !reflect.DeepEqual(hs, wantHs) {
				t.Fatalf("route %d: guard handlers %q, want %q", i, hs, wantHs)
			}
			if isDot {
				// The dot-segment block: GuardTraversalPattern alone, for every host, first after the ACME
				// flag (the dashboard's redirect reads it), before the dashboard and the block route.
				dots++
				if !reflect.DeepEqual(rt.sets[0], rdMatch{Expression: rdCELMatches(GuardTraversalPattern)}) || i != 1 || deny >= 0 {
					t.Fatalf("route %d: dot-segment block %+v (block route at %d)", i, rt.sets[0], deny)
				}
				continue
			}
			fileLists++
			m := *files
			var allowed []string
			if m.PathRegexp.Pattern != GuardPattern || m.Expression != "" {
				t.Fatalf("route %d: guard matcher %+v", i, m)
			}
			if len(m.Not) < 1 || !reflect.DeepEqual(m.Not[0], rdMatch{Path: []string{"/.well-known", "/.well-known/*"}}) || len(m.Not) > 2 {
				t.Fatalf("route %d: guard exemptions %+v", i, m.Not)
			}
			if len(m.Not) == 2 {
				allowed = m.Not[1].Path
				if len(allowed) == 0 || !reflect.DeepEqual(m.Not[1], rdMatch{Path: allowed}) {
					t.Fatalf("route %d: allow exemption %+v", i, m.Not[1])
				}
			}
			var rp string
			if len(m.Path) > 0 {
				rp = strings.TrimSuffix(m.Path[0], "/*")
			}
			if err := ValidateGuardAllow(rp, allowed); err != nil {
				t.Fatalf("route %d: rendered allow list %q: %v", i, allowed, err)
			}
			switch {
			case len(m.Host) == 0:
				if i != hostless || allowed != nil || len(m.Path) != 0 {
					t.Fatalf("route %d: a host-less guard %+v", i, rt.sets)
				}
			case m.Host[0] == "other.example.org":
				if !reflect.DeepEqual(allowed, other.GuardAllow) {
					t.Fatalf("other route's allow list %q", allowed)
				}
			default:
				if r.GuardOff || !reflect.DeepEqual(allowed, nonEmpty(r.GuardAllow)) {
					t.Fatalf("route %d: file list, allow list %q, route %+v", i, allowed, r)
				}
			}
			// The guard is the first of its route's own routes: the route before it is no part of the
			// same route (another host or path set, or no host at all), and the one after it is.
			if len(m.Host) > 0 {
				for _, pm := range rs[i-1].sets {
					if reflect.DeepEqual(pm.Host, m.Host) && reflect.DeepEqual(pm.Path, m.Path) {
						t.Fatalf("route %d: the guard follows route %d of the same route", i, i-1)
					}
				}
				if nm := rs[i+1].sets[0]; !reflect.DeepEqual(nm.Host, m.Host) || !reflect.DeepEqual(nm.Path, m.Path) {
					t.Fatalf("route %d: the guard is not followed by its own route: %+v", i, nm)
				}
			}
		}
		// One file list per route but the path_guard: false one and the host-less guard's; one
		// dot-segment block (the fixed route always renders).
		wantFiles := 1
		if h != "admin.example.com" && !r.GuardOff {
			wantFiles++
		}
		if base.GuardLog && base.AccessLog {
			wantFiles++
		}
		if dots != 1 || fileLists != wantFiles {
			t.Fatalf("%d dot-segment blocks and %d file lists, want 1 and %d:\n%s", dots, fileLists, wantFiles, out)
		}
		// Where the matcher can be read by rdMatches, the document and GuardRefuses agree on targets
		// built from the allow list and the prefix, the dot-segment forms included.
		if h == "admin.example.com" || strings.ContainsAny(prefix, "%*") || strings.Contains(prefix, "//") {
			return
		}
		reqHost := strings.Replace(h, "*", "tenant", 1)
		p := strings.TrimRight(prefix, "/")
		for _, e := range append(append([]string(nil), r.GuardAllow...), p+"/.env", p+"/.well-known/x", p+"/x") {
			for _, target := range []string{
				strings.TrimSuffix(e, "*") + "x.sql", e, e + "/../.env", strings.TrimSuffix(e, "/*"),
				strings.TrimSuffix(e, "*") + "..;/.env", e + "/.;/../.env", strings.TrimSuffix(e, "*") + `..\x`, e + "/%2e%2e%3b/x",
				"x:" + strings.TrimPrefix(e, "/"), "http:" + strings.TrimPrefix(e, "/") + "/..;/.env",
			} {
				if _, err := url.ParseRequestURI(target); err != nil {
					continue
				}
				res := rdServe(t, out, rdReq{host: reqHost, path: target, tls: true})
				guarded := res.guard && res.kind == "404" && res.route != hostless
				if guarded != GuardRefuses(r, target) {
					t.Fatalf("%s%s: rendered guard=%v (route %d), GuardRefuses=%v", reqHost, target, guarded, res.route, !guarded)
				}
			}
		}
	})
}

func nonEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}
