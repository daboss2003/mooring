package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"math/rand"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/daboss2003/mooring/internal/provision"
)

// apiRanges are the API deploy ranges of apiBase: a peer inside one is an API token's address.
var apiRanges = []string{"198.51.100.0/24", "2001:db8:cc::/48"}

// apiBase is adminBase (allowlist 203.0.113.0/24, 2001:db8:aaaa::/48, 192.0.2.5) with API deploy ranges.
func apiBase() BaseConfig {
	b := adminBase()
	b.APIDeployRanges = prefixes(apiRanges...)
	return b
}

// rdAPIDeployURI is the only request target the API deploy route takes: the dashboard's
// POST /api/v1/apps/{project}/deploy for an app slug, compared with the target as sent.
const rdAPIDeployURI = `^/api/v1/apps/[a-z][a-z0-9-]{1,30}/deploy$`

const rdAPIDeployMatch = `{http.request.uri}.matches("` + rdAPIDeployURI + `")`

// apiDeployTargets are request targets on the dashboard hostname, with whether the API deploy route
// passes a POST over HTTPS for them on from a peer inside the API ranges: only
// /api/v1/apps/<slug>/deploy, exactly, as sent.
var apiDeployTargets = []struct {
	target  string
	proxied bool
}{
	{"/api/v1/apps/shop/deploy", true},
	{"/api/v1/apps/ab/deploy", true},                                // the shortest slug
	{"/api/v1/apps/a" + strings.Repeat("b", 30) + "/deploy", true},  // the longest (31)
	{"/api/v1/apps/my-app-2/deploy", true},                          // digits and '-'
	{"/api/v1/apps/a--/deploy", true},                               // the slug rule allows a trailing '-'
	{"https://admin.example.com/api/v1/apps/shop/deploy", true},     // absolute form, same host: the same request
	{"/api/v1/apps/a" + strings.Repeat("b", 31) + "/deploy", false}, // 32
	{"/api/v1/apps/s/deploy", false},                                // 1
	{"/api/v1/apps//deploy", false},                                 // empty
	{"/api/v1/apps/Shop/deploy", false},                             // upper case
	{"/api/v1/apps/1shop/deploy", false},                            // a digit first
	{"/api/v1/apps/-shop/deploy", false},                            // '-' first
	{"/api/v1/apps/shop_x/deploy", false},                           // '_'
	{"/api/v1/apps/shop.x/deploy", false},                           // '.'
	{"/api/v1/apps/sh%6fp/deploy", false},                           // an escape, even of a letter
	{"/api/v1/apps/{http.request.header.X}/deploy", false},          // a placeholder
	{"/api/v1/apps/shop/deploy?x=1", false},                         // no query string
	{"/api/v1/apps/shop/deploy?", false},                            // not even an empty one
	{"/api/v1/apps/shop/deploy?/api/v1/apps/shop/deploy", false},
	{"/api/v1/apps/shop/deploy/", false},  // no trailing slash
	{"/api/v1/apps/shop/deploy/x", false}, // nothing after deploy
	{"/api/v1/apps/shop/deployx", false},
	{"/api/v1/apps/shop/deploy#f", false},
	{"/api/v1/apps/shop/deploy%00", false},
	{"/api/v1/apps/shop/deploy%2F", false},
	{"/api/v1/apps/shop/deploy;x", false},
	{"/api/v1/apps/shop;x/deploy", false},
	{`/api/v1/apps/shop/deploy\..\x`, false},
	{"/api/v1/apps/%2e%2e/deploy", false}, // encoded traversal
	{"/api/v1/apps/..%2F..%2Ftokens/deploy", false},
	{"/api/v1/apps/shop/..%2F..%2Ftokens/deploy", false},
	{"/api/v1/apps/shop%2Fdeploy", false},
	{"/api/v1/apps%2Fshop/deploy", false},
	{"/api/v1/apps/%252e%252e/deploy", false},
	{"/api/v1/apps/../apps/shop/deploy", false}, // unclean
	{"/api/v1/apps/./shop/deploy", false},
	{"/x/../api/v1/apps/shop/deploy", false},
	{"//api/v1/apps/shop/deploy", false}, // doubled slashes
	{"/api//v1/apps/shop/deploy", false},
	{"/api/v1//apps/shop/deploy", false},
	{"/api/v1/apps/shop//deploy", false},
	{"/API/v1/apps/shop/deploy", false}, // another case
	{"/api/V1/apps/shop/deploy", false},
	{"/api/v1/apps/shop/DEPLOY", false},
	{"/api/v1/apps/shop/git/deploy", false}, // another endpoint
	{"/api/v1/apps/shop", false},
	{"/api/v1/apps", false},
	{"/api/v1/status", false},
	{"/api/v1/tokens", false},
	{"/apps/shop/deploy", false}, // the session-cookie deploy
	{"/login", false},
	{"/", false},
	{"https://evil.example.net/api/v1/apps/shop/deploy", false}, // another authority is another host
	{"https://admin.example.com@evil.example.net/api/v1/apps/shop/deploy", false},
	{"https://admin.example.com.evil.example.net/api/v1/apps/shop/deploy", false},
}

// apiDeployRoute returns the index of the API deploy route for adminHost (-1 when there is none) after
// checking every route that names adminHost with a remote_ip matcher: it carries the allowlist (the
// dashboard's own routes) or is the API deploy route, exactly — POST, HTTPS, the API ranges as the TCP
// peer, the deploy target as sent, proxied to adminUpstream with X-Forwarded-For overwritten by the peer —
// at most once, after the block route and before the webhook routes.
func apiDeployRoute(t *testing.T, out []byte, adminHost, adminUpstream string, allow []string) int {
	t.Helper()
	api, deny, firstHook := -1, -1, -1
	for i, r := range rdRoutes(t, out) {
		var hd rdHandler
		if len(r.Handle) > 0 {
			_ = json.Unmarshal(r.Handle[0], &hd)
		}
		if len(r.sets) == 1 && len(r.sets[0].Host) == 0 && hd.StatusCode == 403 {
			deny = i
		}
		for _, m := range r.sets {
			if !slicesAny(m.Host, func(h string) bool { return h == adminHost }) {
				continue
			}
			if firstHook < 0 && m.Expression == rdWebhookMatch {
				firstHook = i
			}
			if m.RemoteIP == nil || reflect.DeepEqual(m.RemoteIP.Ranges, allow) {
				continue
			}
			if api >= 0 {
				t.Fatalf("routes %d and %d: more than one API deploy route", api, i)
			}
			api = i
			if len(m.Host) != 1 || len(r.sets) != 1 || !r.Terminal || len(m.Path) != 0 || m.ClientIP != nil || len(m.Header) != 0 || len(m.Not) != 0 ||
				!reflect.DeepEqual(m.Method, []string{"POST"}) || m.Protocol != "https" || m.Expression != rdAPIDeployMatch {
				t.Fatalf("route %d: API deploy matcher %+v", i, m)
			}
			for _, s := range m.RemoteIP.Ranges {
				if p, err := netip.ParsePrefix(s); err != nil || p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() || p.String() != s {
					t.Fatalf("route %d: API deploy range %q", i, s)
				}
			}
			if len(r.Handle) != 1 || hd.Handler != "reverse_proxy" || len(hd.Upstreams) != 1 || hd.Upstreams[0].Dial != adminUpstream {
				t.Fatalf("route %d: the API deploy route must only proxy to the dashboard upstream", i)
			}
			if sets := proxyRequestSets(t, r.Handle); len(sets) != 1 || !reflect.DeepEqual(sets[0], map[string][]string{"X-Forwarded-For": {"{http.request.remote.host}"}}) {
				t.Fatalf("route %d: the API deploy route must overwrite X-Forwarded-For with the TCP peer, got %v", i, sets)
			}
		}
	}
	if api >= 0 && (api < deny || (firstHook >= 0 && api > firstHook)) {
		t.Fatalf("API deploy route at %d: want it after the block route (%d) and before the webhook routes (%d)", api, deny, firstHook)
	}
	return api
}

// The route, exactly, and where it sits: after the dashboard's allowlisted routes and the block route,
// right before the webhook pair.
func TestRenderAPIDeployRouteShape(t *testing.T) {
	base := apiBase()
	base.Blocked = prefixes("198.51.100.9/32")
	out := rdRender(t, base, []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")})
	rs := rdRoutes(t, out) // ACME flag, dot-segment block, dashboard redirect, dashboard, deny, API deploy, webhook redirect, webhook, app…
	want := `{"match":[{"host":["admin.example.com"],"remote_ip":{"ranges":["198.51.100.0/24","2001:db8:cc::/48"]},` +
		`"method":["POST"],"protocol":"https","expression":"{http.request.uri}.matches(\"^/api/v1/apps/[a-z][a-z0-9-]{1,30}/deploy$\")"}],` +
		`"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:9001"}],` +
		`"headers":{"request":{"set":{"X-Forwarded-For":["{http.request.remote.host}"]}}}}],"terminal":true}`
	if got := toJSON(rs[5]); got != want {
		t.Errorf("API deploy route =\n%s\nwant\n%s", got, want)
	}
	if got := apiDeployRoute(t, out, "admin.example.com", "127.0.0.1:9001", []string{"203.0.113.0/24", "2001:db8:aaaa::/48", "192.0.2.5/32"}); got != 5 {
		t.Errorf("API deploy route at %d, want 5", got)
	}
	rdDashboardInvariants(t, out, "admin.example.com", "127.0.0.1:9001")
	checkRedirectInvariants(t, out)
	if _, err := regexp.Compile(rdAPIDeployURI); err != nil {
		t.Fatalf("the API deploy pattern is not RE2: %v", err)
	}
	// The rest of the document is the one without API ranges.
	plain := base
	plain.APIDeployRanges = nil
	without := rdRoutes(t, rdRender(t, plain, []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")}))
	if a, b := toJSON(append(rs[:5:5], rs[6:]...)), toJSON(without); a != b {
		t.Errorf("the API ranges must add one route and change nothing else:\n%s\n%s", a, b)
	}
}

// Abuse test: from a peer inside the API ranges the dashboard receives exactly a POST over HTTPS for
// /api/v1/apps/<slug>/deploy as sent; any other method, target, scheme, or a peer outside the ranges is
// answered as before (the edge's 404, or for plain http Caddy's own redirect; the dot-segment block's 404
// for a target it matches, from every peer). A blocked address gets its 403 first; forwarded headers and a
// trusted proxy's client address change nothing (the TCP peer decides).
func TestRenderAPIDeployAbusePaths(t *testing.T) {
	const allowed, outside, blocked = "203.0.113.7", "192.0.2.200", "198.51.100.9"
	for _, trusted := range []bool{false, true} {
		base := apiBase()
		base.Blocked = prefixes(blocked + "/32")
		if trusted {
			base.TrustedProxies = []string{"2001:db8:dd::/48"}
		}
		out := rdRender(t, base, []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")})
		rdDashboardInvariants(t, out, "admin.example.com", "127.0.0.1:9001")
		checkRedirectInvariants(t, out)
		api := apiDeployRoute(t, out, "admin.example.com", "127.0.0.1:9001", []string{"203.0.113.0/24", "2001:db8:aaaa::/48", "192.0.2.5/32"})
		proxied := 0
		for _, c := range apiDeployTargets {
			host := rdTargetHost(t, c.target, "admin.example.com")
			other := "default"
			if guardTraversalRe.MatchString(rdRequestURI(t, c.target)) {
				other = "404" // the dot-segment block, before the API deploy route
			}
			for _, peer := range []string{"198.51.100.77", "2001:db8:cc::5"} {
				q := rdReq{host: host, path: c.target, method: "POST", tls: true, peer: peer}
				got := rdServe(t, out, q)
				if c.proxied != (got.kind == "proxy") || (c.proxied && (got.route != api || got.dial != "127.0.0.1:9001")) || (!c.proxied && got.kind != other) {
					t.Errorf("trusted=%v POST %s from %s: got %s %s (route %d), proxied want %v", trusted, c.target, peer, got.kind, got.dial, got.route, c.proxied)
				}
				// Plain http: no route of its own, so the answer is the one without the API ranges.
				q.tls = false
				if got := rdServe(t, out, q); got.kind != other {
					t.Errorf("trusted=%v http POST %s from %s: got %s (route %d), want the default answer", trusted, c.target, peer, got.kind, got.route)
				}
				q.tls = true
				// Another method reaches nothing.
				for _, method := range []string{"GET", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "post"} {
					q.method = method
					if got := rdServe(t, out, q); got.kind != other {
						t.Errorf("trusted=%v %s %s: got %s (route %d)", trusted, method, c.target, got.kind, got.route)
					}
				}
				q.method = "POST"
				// Forwarding headers from the peer change nothing.
				q.hdr = map[string]string{"X-Forwarded-For": allowed, "X-Forwarded-Proto": "https", "X-Real-IP": allowed}
				if got := rdServe(t, out, q); (got.kind == "proxy") != c.proxied {
					t.Errorf("trusted=%v POST %s with forwarding headers: got %s", trusted, c.target, got.kind)
				}
			}
			if c.proxied {
				proxied++
			}
			// A peer outside the ranges, and outside ip_allowlist: never the dashboard, whatever it forwards.
			for _, client := range []string{"", "198.51.100.77"} {
				q := rdReq{host: host, path: c.target, method: "POST", tls: true, peer: outside, client: client}
				if trusted {
					q.peer = "2001:db8:dd::1" // a trusted proxy reporting a client inside the ranges
				}
				if got := rdServe(t, out, q); got.kind != other {
					t.Errorf("trusted=%v POST %s from %s (client %q): got %s (route %d)", trusted, c.target, q.peer, client, got.kind, got.route)
				}
			}
			// A blocked address inside the ranges gets its 403 first, over both schemes; a target the
			// dot-segment block takes gets its 404, which comes before every other route.
			wantBlocked := "403"
			if other == "404" {
				wantBlocked = "404"
			}
			for _, tls := range []bool{true, false} {
				if got := rdServe(t, out, rdReq{host: host, path: c.target, method: "POST", tls: tls, peer: blocked}); got.kind != wantBlocked {
					t.Errorf("trusted=%v tls=%v blocked POST %s: got %s, want %s", trusted, tls, c.target, got.kind, wantBlocked)
				}
			}
			// The allowlisted peer keeps the allowlisted route (its own hostname only), after the ACME flag
			// and the dot-segment block.
			if host == "admin.example.com" {
				got := rdServe(t, out, rdReq{host: host, path: c.target, method: "POST", tls: true, peer: allowed})
				if (other == "404" && (got.kind != "404" || got.route != 1)) || (other != "404" && (got.kind != "proxy" || got.route != 3)) {
					t.Errorf("trusted=%v allowlisted POST %s: got %s (route %d), want the allowlisted route or the dot-segment block", trusted, c.target, got.kind, got.route)
				}
			}
		}
		if proxied != 6 {
			t.Errorf("%d targets are passed on; the table lists 6", proxied)
		}
		// A peer in the ranges whose client address (through a trusted proxy) is outside them is the TCP
		// peer for this route: still passed on.
		if got := rdServe(t, out, rdReq{host: "admin.example.com", path: "/api/v1/apps/shop/deploy", method: "POST", tls: true, peer: "198.51.100.77", client: outside}); got.kind != "proxy" || got.route != api {
			t.Errorf("trusted=%v: the TCP peer decides: got %s (route %d)", trusted, got.kind, got.route)
		}
		// App hosts are not affected.
		if got := rdServe(t, out, rdReq{host: "app.example.com", path: "/api/v1/apps/shop/deploy", method: "POST", tls: true, peer: "198.51.100.77"}); got.kind != "proxy" || got.dial != "172.18.0.5:8080" {
			t.Errorf("trusted=%v app host: got %s %s", trusted, got.kind, got.dial)
		}
	}
}

// The slug part of the pattern is the app slug rule (provision.Spec.Validate): every slug an app can have
// is passed on, nothing else is.
func TestRenderAPIDeploySlugMatchesTheAppRule(t *testing.T) {
	re := regexp.MustCompile(rdAPIDeployURI)
	if re.String() != apiDeployURI {
		t.Fatalf("the test pattern %q is not the rendered one %q", rdAPIDeployURI, apiDeployURI)
	}
	candidates := []string{"", "a", "ab", "shop", "a-", "a--", "Shop", "1ab", "-ab", "a_b", "a.b", "a b", "a/b", "ab\n", "é", "ab%41",
		"a" + strings.Repeat("b", 29), "a" + strings.Repeat("b", 30), "a" + strings.Repeat("b", 31)}
	const alphabet = "abcz09-_./AZ%é"
	rng := rand.New(rand.NewSource(38))
	for range 5000 {
		n := rng.Intn(34)
		b := make([]rune, n)
		letters := []rune(alphabet)
		for i := range b {
			b[i] = letters[rng.Intn(len(letters))]
		}
		candidates = append(candidates, string(b))
	}
	accepted := 0
	for _, s := range candidates {
		err := provision.Spec{Slug: s}.Validate()
		appSlug := err == nil || !strings.Contains(err.Error(), "app id must match")
		if got := re.MatchString("/api/v1/apps/" + s + "/deploy"); got != appSlug {
			t.Errorf("slug %q: passed on=%v, an app slug=%v (%v)", s, got, appSlug, err)
		}
		if appSlug {
			accepted++
		}
	}
	if accepted < 10 {
		t.Fatalf("only %d candidates were app slugs; the comparison checks nothing", accepted)
	}
}

// No ranges, an empty list, a list of only refused entries, or no dashboard hostname: the document is
// byte-identical to the one without the field.
func TestRenderAPIDeployEmptyIsByteIdentical(t *testing.T) {
	routes := []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")}
	want := rdRender(t, adminBase(), routes)
	for _, ranges := range [][]netip.Prefix{nil, {}, prefixes("0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96"), {netip.Prefix{}}} {
		base := adminBase()
		base.APIDeployRanges = ranges
		if got := rdRender(t, base, routes); !bytes.Equal(got, want) {
			t.Errorf("ranges %v changed the document:\n%s", ranges, got)
		}
	}
	noAdmin := apiBase()
	noAdmin.AdminHostname, noAdmin.AdminAllowlist, noAdmin.AdminUpstream = "", nil, ""
	plain := noAdmin
	plain.APIDeployRanges = nil
	if a, b := rdRender(t, noAdmin, routes), rdRender(t, plain, routes); !bytes.Equal(a, b) {
		t.Errorf("without a dashboard hostname API ranges must render nothing:\n%s", a)
	}
	// The golden document (no ranges) is unchanged.
	base, gr, gc := goldenFixture()
	base.APIDeployRanges = nil
	full, err := Render(base, gr, gc)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(full, []byte("/api/v1/")) {
		t.Error("the golden fixture renders an API deploy route")
	}
}

// A range that admits every address (0.0.0.0/0, ::/0, ::ffff:0.0.0.0/96, which is all of IPv4) and an
// invalid entry are left out; the rest are rendered masked, IPv4-mapped ranges as IPv4, sorted, once each.
func TestRenderAPIDeployRangesFiltered(t *testing.T) {
	base := adminBase()
	base.APIDeployRanges = []netip.Prefix{
		netip.MustParsePrefix("2001:db8:cc::/48"), netip.MustParsePrefix("0.0.0.0/0"), {}, netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("::ffff:0.0.0.0/96"), netip.MustParsePrefix("198.51.100.77/24"),
		netip.MustParsePrefix("::ffff:198.51.100.0/120"), netip.MustParsePrefix("2001:db8:cc::/48"),
		netip.PrefixFrom(netip.MustParseAddr("::ffff:192.0.2.1"), 95), netip.MustParsePrefix("192.0.2.128/25"),
	}
	in := slices.Clone(base.APIDeployRanges)
	out := rdRender(t, base, nil)
	if !reflect.DeepEqual(base.APIDeployRanges, in) {
		t.Error("Render must not modify APIDeployRanges")
	}
	idx := apiDeployRoute(t, out, "admin.example.com", "127.0.0.1:9001", []string{"203.0.113.0/24", "2001:db8:aaaa::/48", "192.0.2.5/32"})
	if idx < 0 {
		t.Fatalf("no API deploy route:\n%s", out)
	}
	var m rdMatch
	_ = json.Unmarshal(rdRoutes(t, out)[idx].Match[0], &m)
	if want := []string{"192.0.2.128/25", "198.51.100.0/24", "2001:db8:cc::/48"}; !reflect.DeepEqual(m.RemoteIP.Ranges, want) {
		t.Errorf("ranges = %v, want %v", m.RemoteIP.Ranges, want)
	}
	if got := rdServe(t, out, rdReq{host: "admin.example.com", path: "/api/v1/apps/shop/deploy", method: "POST", tls: true, peer: "192.0.2.77"}); got.kind != "default" {
		t.Errorf("an address the /0 entries named got %s", got.kind)
	}
	_, dropped := filterAPIDeployRanges(base.APIDeployRanges)
	why := map[string]string{}
	for _, d := range dropped {
		why[d.p.String()] = d.why
	}
	if len(dropped) != 5 || why["0.0.0.0/0"] == "" || why["::/0"] == "" || why["::ffff:0.0.0.0/96"] == "" || why["invalid Prefix"] == "" {
		t.Errorf("left out: %v", dropped)
	}
}

// The boot floor has no API deploy route: it has no block list, and the ranges follow the tokens.
func TestBootFloorDropsAPIDeployRanges(t *testing.T) {
	if f := BootFloor(apiBase()); f.APIDeployRanges != nil {
		t.Errorf("BootFloor kept the API ranges: %v", f.APIDeployRanges)
	}
	a, b := rdRender(t, BootFloor(apiBase()), nil), rdRender(t, BootFloor(adminBase()), nil)
	if !bytes.Equal(a, b) {
		t.Errorf("the floor must not depend on API ranges:\n%s", a)
	}
}

// The reconciler renders the ranges hook's list on every reconcile, pushes a changed list, skips an
// unchanged one, and logs each left-out entry once (Warn) while it stays left out.
func TestReconcilerAPIDeployRanges(t *testing.T) {
	rec, body, loads, done := newRecWithRoute(t, "172.18.0.5:8080", "http")
	defer done()
	rec.base = adminBase()
	var logMu sync.Mutex
	var logBuf bytes.Buffer
	rec.log = slog.New(slog.NewTextHandler(&lockedWriter{mu: &logMu, w: &logBuf}, nil))
	logged := func() string { logMu.Lock(); defer logMu.Unlock(); return logBuf.String() }
	var list atomic.Pointer[[]netip.Prefix]
	set := func(ps ...string) { l := prefixes(ps...); list.Store(&l) }
	set("198.51.100.0/24", "0.0.0.0/0")
	rec.SetAPIDeployRanges(func() []netip.Prefix { return *list.Load() })
	ctx := context.Background()
	if err := rec.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if s := string(*body); !strings.Contains(s, `"198.51.100.0/24"`) || strings.Contains(s, "0.0.0.0/0") || !strings.Contains(s, "/api/v1/apps/") {
		t.Fatalf("pushed config must carry the API route for 198.51.100.0/24 only:\n%s", s)
	}
	const msg = `level=WARN msg="edge: an API deploy address range is left out of the edge" prefix=0.0.0.0/0`
	if err := rec.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadInt32(loads); n != 1 {
		t.Errorf("an unchanged list must not /load again (%d loads)", n)
	}
	if got := logged(); strings.Count(got, msg) != 1 {
		t.Errorf("a left-out range must be logged once at Warn:\n%s", got)
	}
	set("198.51.100.0/25", "0.0.0.0/0")
	if err := rec.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadInt32(loads); n != 2 || !strings.Contains(string(*body), `"198.51.100.0/25"`) {
		t.Errorf("a changed list must be pushed (%d loads):\n%s", n, *body)
	}
	set()
	if err := rec.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(*body), "/api/v1/") {
		t.Errorf("no ranges: no API deploy route:\n%s", *body)
	}
	set("0.0.0.0/0")
	_ = rec.Reconcile(ctx)
	if got := logged(); strings.Count(got, msg) != 2 {
		t.Errorf("a range left out again after it was gone must be logged again:\n%s", got)
	}
	// Without a hook nothing is rendered.
	rec.SetAPIDeployRanges(nil)
	_ = rec.Reconcile(ctx)
	if strings.Contains(string(*body), "/api/v1/") {
		t.Errorf("no hook: no API deploy route:\n%s", *body)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// FuzzRenderAPIDeploy: arbitrary API ranges and block list entries never fail the render; the dashboard
// hostname keeps its invariants (only the allowlisted routes, the exact API deploy route, the webhook pair
// and a claimed-host 404 name it), every redirect is guarded, every rendered range is canonical, not /0,
// and one that was asked for.
func FuzzRenderAPIDeploy(f *testing.F) {
	f.Add([]byte{0, 198, 51, 100, 0, 28}, []byte{0, 198, 51, 100, 9, 36})
	f.Add([]byte{0, 0, 0, 0, 0, 4, 1, 0x20, 0x01, 0x0d, 0xb8, 0, 0xcc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 54}, []byte{})
	f.Add([]byte{2, 0, 0, 0, 0, 0, 2, 198, 51, 100, 0, 24}, []byte{0, 203, 0, 113, 7, 36})
	f.Fuzz(func(t *testing.T, ranges, blocked []byte) {
		base := adminBase()
		asked := fuzzPrefixes(ranges)
		base.APIDeployRanges = asked
		base.Blocked = fuzzPrefixes(blocked)
		out, err := Render(base, []Route{pooledRoute("app.example.com")}, nil)
		if err != nil {
			t.Fatalf("render failed: %v", err)
		}
		checkRedirectInvariants(t, out)
		rdDashboardInvariants(t, out, "admin.example.com", "127.0.0.1:9001")
		idx := apiDeployRoute(t, out, "admin.example.com", "127.0.0.1:9001", []string{"203.0.113.0/24", "2001:db8:aaaa::/48", "192.0.2.5/32"})
		canon := map[netip.Prefix]bool{}
		for _, p := range asked {
			if c, ok := canonicalPrefix(p); ok {
				canon[c] = true
			}
		}
		if idx < 0 {
			for c := range canon {
				if c.Bits() > 0 {
					t.Fatalf("asked for %s, no API deploy route", c)
				}
			}
			return
		}
		var m rdMatch
		_ = json.Unmarshal(rdRoutes(t, out)[idx].Match[0], &m)
		for _, s := range m.RemoteIP.Ranges {
			if !canon[netip.MustParsePrefix(s)] {
				t.Fatalf("rendered %s, which was not asked for", s)
			}
		}
	})
}

// canonicalPrefix is p as Caddy compares a peer with it: masked, IPv4-mapped reduced to IPv4.
func canonicalPrefix(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}
