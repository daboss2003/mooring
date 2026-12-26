package edge

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"net/url"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/gitstore"
)

// The tests here read the rendered document the way Caddy does: rdServe walks the edge server's
// routes for one request and reports which route answers it. It models exactly the matchers the
// renderer emits (a matcher it does not know fails the test), so a table of requests checks what the
// document does, not only what it contains.

type rdRanges struct {
	Ranges []string `json:"ranges"`
}

type rdMatch struct {
	Host       []string            `json:"host"`
	Path       []string            `json:"path"`
	PathRegexp *rdRegexp           `json:"path_regexp"`
	RemoteIP   *rdRanges           `json:"remote_ip"`
	ClientIP   *rdRanges           `json:"client_ip"`
	Method     []string            `json:"method"`
	Protocol   string              `json:"protocol"`
	Header     map[string][]string `json:"header"`
	Expression string              `json:"expression"`
	Vars       map[string][]string `json:"vars"`
	Not        []rdMatch           `json:"not"`
}

type rdRegexp struct {
	Pattern string `json:"pattern"`
}

// rdACMEExemption is the one matcher a redirect leaves ACME HTTP-01 fetches out with: the variable the
// ACME flag route (rdACMEFlag, the server's first route) sets.
var rdACMEExemption = rdMatch{Vars: map[string][]string{"mooring_acme_challenge": {"1"}}}

// rdACMEFlag is the ACME flag route, exactly: a plain-HTTP request whose target as sent is the
// challenge directory and one token gets the variable; nothing is answered.
const rdACMEFlag = `{"match":[{"protocol":"http","expression":"{http.request.uri}.matches(\"^/\\\\.well-known/acme-challenge/[A-Za-z0-9_-]+$\")"}],` +
	`"handle":[{"handler":"vars","mooring_acme_challenge":"1"}]}`

// rdWebhookURI is the only request target the dashboard hostname takes from an address outside
// ip_allowlist: /webhook/<token> or /webhook/pr/<token>, compared with the target as sent.
const rdWebhookURI = `^/webhook/(pr/)?[A-Za-z0-9_-]{16,128}$`

// rdWebhookMatch is the expression both webhook routes carry.
const rdWebhookMatch = `{http.request.uri}.matches("` + rdWebhookURI + `")`

// rdExprRe is the one form of expression the renderer emits (uriMatches): the request target as sent
// against one regular expression, in a CEL string literal whose only escapes are \\ and \".
var rdExprRe = regexp.MustCompile(`^\{http\.request\.uri\}\.matches\(("(?:[^"\\]|\\[\\"])*")\)$`)

// rdExprPattern is the regular expression of an expression matcher; ok is false for any other form.
func rdExprPattern(expr string) (string, bool) {
	m := rdExprRe.FindStringSubmatch(expr)
	if m == nil {
		return "", false
	}
	re, err := strconv.Unquote(m[1]) // only \\ and \" escapes, which Go reads as CEL does
	return re, err == nil
}

// rdTok has the form of a URL token gitstore issues: unpadded URL-safe base64 of 32 bytes.
const rdTok = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE"

// rdTargetHost is the host a request for target is for: the target's own authority when it is in
// absolute form (it overrides the Host header), else host.
func rdTargetHost(t *testing.T, target, host string) string {
	t.Helper()
	u, err := url.ParseRequestURI(target)
	if err != nil {
		t.Fatalf("request target %q: %v", target, err)
	}
	if u.Host != "" {
		return u.Hostname()
	}
	return host
}

// rdRequestURI is the value of Caddy's {http.request.uri} for a request target (Caddy 2.11
// replacer.go: req.URL.RequestURI()): the path as sent when it is a valid encoding, else re-encoded
// ("\" → %5C, "{" → %7B), plus the query. Nothing is decoded or cleaned.
func rdRequestURI(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.ParseRequestURI(raw)
	if err != nil {
		t.Fatalf("request target %q: %v", raw, err)
	}
	return u.RequestURI()
}

type rdRoute struct {
	Match    []json.RawMessage `json:"match"`
	Handle   []json.RawMessage `json:"handle"`
	Terminal bool              `json:"terminal"`

	sets []rdMatch
}

type rdHandler struct {
	Handler    string          `json:"handler"`
	StatusCode int             `json:"status_code"`
	Headers    json.RawMessage `json:"headers"`
	Routes     []*rdRoute      `json:"routes"`
	Response   *struct {
		Set map[string][]string `json:"set"`
	} `json:"response"`
	Upstreams []struct {
		Dial string `json:"dial"`
	} `json:"upstreams"`
	Key   string `json:"key"` // log_append
	Value string `json:"value"`
}

// rdReq is one request: tls false = it arrived on port 80. client is the address Caddy derives
// through trusted proxies ("" = the TCP peer). path is the request target as sent (it may be
// percent-encoded or unclean); method "" is GET.
type rdReq struct {
	host, path   string
	method       string
	tls          bool
	peer, client string
	hdr          map[string]string
	vars         map[string]string // set by a vars handler of a route before (rdServe, rdWithVars)
}

// rdResult is what answered: kind is "redirect", "proxy", "403", "404", "503" or "default" (the
// final matcher-less 404, before which Caddy puts its own redirect for an http:// request). route is
// the index of the answering route.
type rdResult struct {
	kind     string
	route    int
	dial     string
	location string
	set      map[string][]string // response headers the route sets
	guard    bool                // answered by a path-guard matcher set (rdIsGuardSet)
	marked   bool                // the answer carries the guard's access-log field (log_append)
}

func (r *rdRoute) decode(t *testing.T) {
	t.Helper()
	for _, raw := range r.Match {
		var m rdMatch
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields() // a matcher rdMatches does not model must fail, not be skipped
		if err := dec.Decode(&m); err != nil {
			t.Fatalf("matcher set %s: %v", raw, err)
		}
		r.sets = append(r.sets, m)
	}
}

func rdRoutes(t *testing.T, out []byte) []*rdRoute {
	t.Helper()
	var doc struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []*rdRoute `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	rs := doc.Apps.HTTP.Servers["edge"].Routes
	for _, r := range rs {
		r.decode(t)
	}
	return rs
}

func rdInRanges(t *testing.T, ranges []string, addr string) bool {
	t.Helper()
	a, err := netip.ParseAddr(addr)
	if err != nil {
		t.Fatalf("request address %q: %v", addr, err)
	}
	for _, s := range ranges {
		if netip.MustParsePrefix(s).Contains(a) {
			return true
		}
	}
	return false
}

func rdHostMatches(pattern, host string) bool {
	if label, ok := strings.CutSuffix(host, strings.TrimPrefix(pattern, "*")); ok && strings.HasPrefix(pattern, "*.") {
		return label != "" && !strings.Contains(label, ".") // a wildcard label is exactly one label
	}
	return pattern == host
}

// rdCleanPath is the path Caddy's path matcher compares (Caddy 2.11 matchers.go MatchPath, for a
// pattern without "%" or "//"): the percent-decoded path, lower-cased, cleaned (".." resolved,
// doubled slashes merged), keeping a trailing slash.
func rdCleanPath(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.ParseRequestURI(raw)
	if err != nil {
		t.Fatalf("request target %q: %v", raw, err)
	}
	p := strings.ToLower(u.Path)
	c := path.Clean(p)
	if strings.HasSuffix(p, "/") && c != "/" {
		c += "/"
	}
	return c
}

// rdRegexpPath is the path Caddy's path_regexp matcher compares (Caddy 2.11 MatchPathRE): the
// percent-decoded path, cleaned like rdCleanPath but NOT lower-cased.
func rdRegexpPath(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.ParseRequestURI(raw)
	if err != nil {
		t.Fatalf("request target %q: %v", raw, err)
	}
	c := path.Clean(u.Path)
	if strings.HasSuffix(u.Path, "/") && c != "/" {
		c += "/"
	}
	return c
}

func rdPathMatches(pattern, cleaned string) bool {
	pattern = strings.ToLower(pattern) // Caddy lower-cases a pattern without a placeholder when it loads it
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(cleaned, prefix)
	}
	return pattern == cleaned
}

func rdMatches(t *testing.T, m rdMatch, q rdReq) bool {
	t.Helper()
	if len(m.Host) > 0 && !slicesAny(m.Host, func(p string) bool { return rdHostMatches(p, q.host) }) {
		return false
	}
	if len(m.Path) > 0 {
		cleaned := rdCleanPath(t, q.path)
		if !slicesAny(m.Path, func(p string) bool { return rdPathMatches(p, cleaned) }) {
			return false
		}
	}
	if m.PathRegexp != nil && !regexp.MustCompile(m.PathRegexp.Pattern).MatchString(rdRegexpPath(t, q.path)) {
		return false
	}
	if len(m.Method) > 0 {
		method := q.method
		if method == "" {
			method = "GET"
		}
		if !slicesAny(m.Method, func(want string) bool { return want == method }) {
			return false
		}
	}
	if m.RemoteIP != nil && !rdInRanges(t, m.RemoteIP.Ranges, q.peer) {
		return false
	}
	if m.ClientIP != nil {
		c := q.client
		if c == "" {
			c = q.peer
		}
		if !rdInRanges(t, m.ClientIP.Ranges, c) {
			return false
		}
	}
	switch m.Protocol {
	case "":
	case "http":
		if q.tls {
			return false
		}
	case "https":
		if !q.tls {
			return false
		}
	default:
		t.Fatalf("unknown protocol matcher %q", m.Protocol)
	}
	for name, vals := range m.Header {
		v, ok := q.hdr[name]
		if !ok || !slicesAny(vals, func(want string) bool { return want == v }) {
			return false
		}
	}
	for name, vals := range m.Vars {
		v, ok := q.vars[name]
		if !ok || !slices.Contains(vals, v) {
			return false
		}
	}
	if m.Expression != "" {
		re, ok := rdExprPattern(m.Expression)
		if !ok {
			t.Fatalf("expression %q is not modelled", m.Expression)
		}
		if !regexp.MustCompile(re).MatchString(rdRequestURI(t, q.path)) {
			return false
		}
	}
	for _, n := range m.Not {
		if rdMatches(t, n, q) {
			return false
		}
	}
	return true
}

// rdIsGuardSet reports whether m is a path-guard matcher set: the file list (path_regexp) or the
// dot-segment block (GuardTraversalPattern on the target as sent).
func rdIsGuardSet(m rdMatch) bool {
	re, _ := rdExprPattern(m.Expression)
	return m.PathRegexp != nil || re == GuardTraversalPattern
}

func slicesAny(ss []string, f func(string) bool) bool {
	for _, s := range ss {
		if f(s) {
			return true
		}
	}
	return false
}

func (r *rdRoute) matches(t *testing.T, q rdReq) bool {
	t.Helper()
	if len(r.sets) == 0 {
		return true
	}
	for _, m := range r.sets {
		if rdMatches(t, m, q) {
			return true
		}
	}
	return false
}

// rdVarsHandler returns the variables a vars handler sets, or nil for another handler.
func rdVarsHandler(t *testing.T, raw json.RawMessage) map[string]string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["handler"] != "vars" {
		return nil
	}
	vars := map[string]string{}
	for k, v := range m {
		if k == "handler" {
			continue
		}
		s, ok := v.(string)
		if !ok {
			t.Fatalf("vars handler %s: %q is not a string", raw, k)
		}
		vars[k] = s
	}
	return vars
}

// rdSetVars runs route r's handlers when they are all vars handlers (a non-terminal route that answers
// nothing) and reports whether it did.
func rdSetVars(t *testing.T, r *rdRoute, q *rdReq) bool {
	t.Helper()
	set := map[string]string{}
	for _, raw := range r.Handle {
		vs := rdVarsHandler(t, raw)
		if vs == nil {
			return false
		}
		for k, v := range vs {
			set[k] = v
		}
	}
	if r.Terminal || len(set) == 0 {
		t.Fatalf("a vars route must be non-terminal and set something: %+v", r)
	}
	vars := map[string]string{}
	for k, v := range q.vars {
		vars[k] = v
	}
	for k, v := range set {
		vars[k] = v
	}
	q.vars = vars
	return true
}

// rdWithVars is q with the variables the document's vars routes set for it, for tests that run one
// matcher on its own.
func rdWithVars(t *testing.T, out []byte, q rdReq) rdReq {
	t.Helper()
	for _, r := range rdRoutes(t, out) {
		if r.matches(t, q) {
			rdSetVars(t, r, &q)
		}
	}
	return q
}

// rdServe returns what the document answers q with.
func rdServe(t *testing.T, out []byte, q rdReq) rdResult {
	t.Helper()
	if q.peer == "" {
		q.peer = "192.0.2.200"
	}
	for i, r := range rdRoutes(t, out) {
		if !r.matches(t, q) {
			continue
		}
		if rdSetVars(t, r, &q) {
			continue
		}
		res := rdResult{route: i, set: map[string][]string{}}
		for _, m := range r.sets {
			if rdIsGuardSet(m) && rdMatches(t, m, q) {
				res.guard = true
			}
		}
		for _, raw := range r.Handle {
			var h rdHandler
			if err := json.Unmarshal(raw, &h); err != nil {
				t.Fatal(err)
			}
			switch h.Handler {
			case "headers":
				for k, v := range h.Response.Set {
					res.set[k] = v
				}
			case "subroute":
				for _, sub := range h.Routes {
					sub.decode(t)
					if !sub.matches(t, q) {
						continue
					}
					for _, sraw := range sub.Handle {
						var sh rdHandler
						if err := json.Unmarshal(sraw, &sh); err != nil {
							t.Fatal(err)
						}
						if sh.Handler != "headers" {
							t.Fatalf("subroute handler %q is not modelled", sh.Handler)
						}
						for k, v := range sh.Response.Set {
							res.set[k] = v
						}
					}
				}
			case "static_response":
				switch {
				case h.StatusCode == 308:
					var hdr map[string][]string
					if err := json.Unmarshal(h.Headers, &hdr); err != nil || len(hdr["Location"]) != 1 {
						t.Fatalf("redirect without one Location: %s", raw)
					}
					res.kind, res.location = "redirect", hdr["Location"][0]
				case len(r.sets) == 0:
					res.kind = "default"
				default:
					res.kind = map[int]string{403: "403", 404: "404", 503: "503"}[h.StatusCode]
				}
				return res
			case "reverse_proxy":
				res.kind, res.dial = "proxy", h.Upstreams[0].Dial
				return res
			case "log_append":
				if h.Key != "mooring_guard" || h.Value != "1" {
					t.Fatalf("log_append %s", raw)
				}
				res.marked = true
			default:
				t.Fatalf("handler %q is not modelled", h.Handler)
			}
		}
		t.Fatalf("route %d matched and answered nothing", i)
	}
	t.Fatal("no route matched (the default 404 is missing)")
	return rdResult{}
}

// serveOnly returns out without the http:// → https:// redirect routes and the path-guard routes, for
// tests that pin the order and count of the routes that serve content. The tests in this file pin
// where the redirects sit, render_guard_test.go where the guard routes sit.
func serveOnly(t *testing.T, out []byte) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	srv := doc["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["edge"].(map[string]any)
	var kept []any
	for _, r := range srv["routes"].([]any) {
		if ms, _ := r.(map[string]any)["match"].([]any); len(ms) == 1 && ms[0].(map[string]any)["protocol"] == "http" {
			continue
		}
		if ms, _ := r.(map[string]any)["match"].([]any); len(ms) > 0 && isGuardMatchSet(ms[0].(map[string]any)) {
			continue
		}
		kept = append(kept, r)
	}
	srv["routes"] = kept
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// isGuardMatchSet reports whether a decoded matcher set is a path-guard set (see rdIsGuardSet).
func isGuardMatchSet(m map[string]any) bool {
	if m["path_regexp"] != nil {
		return true
	}
	expr, _ := m["expression"].(string)
	re, _ := rdExprPattern(expr)
	return re == GuardTraversalPattern
}

func rdRender(t *testing.T, base BaseConfig, routes []Route, certOnly ...CertHost) []byte {
	t.Helper()
	out, err := Render(base, routes, certOnly)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	return out
}

func rdRoute1(host, prefix, dial string) Route {
	return Route{AppID: "shop", Hostname: host, PathPrefix: prefix, Upstream: "web:8080", Pool: []string{dial}, UpstreamScheme: "http", Enabled: true}
}

const rdSTS = "Strict-Transport-Security"

// The redirect route, exactly: the serving route's host and path set, requests without TLS only, an
// ACME challenge fetch (the challenge directory and one token, as sent) left out, a 308 to Caddy's own host and URI placeholders, terminal, and placed
// right before the route it belongs to (after the dot-segment block and the route's path guard,
// render_guard_test.go).
func TestRenderHTTPSRedirectRouteShape(t *testing.T) {
	out := rdRender(t, baseCfg(), []Route{rdRoute1("app.example.com", "/api", "172.18.0.5:8080")})
	srv := edgeServer(t, out)
	if len(srv.Routes) != 6 {
		t.Fatalf("want the ACME flag, the dot-segment block, guard, redirect, route, default 404; got %d routes:\n%s", len(srv.Routes), out)
	}
	var route0 json.RawMessage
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
	if got := compact(t, doc.Apps.HTTP.Servers["edge"].Routes[0]); got != rdACMEFlag {
		t.Errorf("ACME flag route =\n%s\nwant\n%s", got, rdACMEFlag)
	}
	route0 = doc.Apps.HTTP.Servers["edge"].Routes[3]
	want := `{"match":[{"host":["app.example.com"],"path":["/api","/api/*"],"protocol":"http",` +
		`"not":[{"vars":{"mooring_acme_challenge":["1"]}}]}],` +
		`"handle":[{"handler":"static_response","status_code":308,` +
		`"headers":{"Location":["https://{http.request.host}{http.request.uri}"]}}],"terminal":true}`
	if got := compact(t, route0); got != want {
		t.Errorf("redirect route =\n%s\nwant\n%s", got, want)
	}
	// The serving route right after it is unchanged: same host and path, no protocol matcher.
	if got, want := compact(t, srv.Routes[4].Match[0]["host"]), `["app.example.com"]`; got != want {
		t.Errorf("route after the redirect has host %s", got)
	}
	if _, ok := srv.Routes[4].Match[0]["protocol"]; ok {
		t.Error("the serving route must not be limited to one protocol (HTTPS, and the requests the redirect leaves out, reach it)")
	}
}

// The request matrix for app routes without trusted proxies.
func TestRenderHTTPRedirectMatrix(t *testing.T) {
	apex := "apps.example.com"
	base := baseCfg()
	base.Wildcards = []WildcardCert{{Domain: apex, DNS01Provider: "cloudflare", DNS01Token: "tok"}}
	base.Blocked = prefixes("198.51.100.9/32")
	plain := rdRoute1("plain.example.com", "", "172.18.0.6:8080")
	plain.PlainHTTP = true
	mixedAPI := rdRoute1("mixed.example.com", "/api", "172.18.0.8:8080")
	mixedAPI.PlainHTTP = true
	down := Route{AppID: "down", Hostname: "down.example.com", Upstream: "web:80", UpstreamScheme: "http", Enabled: true}
	off := rdRoute1("off.example.com", "", "172.18.0.10:8080")
	off.Enabled = false
	catchAll := rdRoute1("*."+apex, "", "172.18.0.11:8080")
	catchAll.CatchAll = true
	claimed := rdRoute1("api."+apex, "/v1", "172.18.0.12:8080")
	out := rdRender(t, base, []Route{
		rdRoute1("app.example.com", "", "172.18.0.5:8080"),
		plain,
		rdRoute1("scoped.example.com", "/api", "172.18.0.7:8080"),
		mixedAPI,
		rdRoute1("mixed.example.com", "/", "172.18.0.9:8080"),
		down, off, catchAll, claimed,
	})
	const blocked = "198.51.100.9"
	cases := []struct {
		name string
		q    rdReq
		kind string
		dial string
	}{
		{"default route, http", rdReq{host: "app.example.com", path: "/login"}, "redirect", ""},
		{"default route, https", rdReq{host: "app.example.com", path: "/login", tls: true}, "proxy", "172.18.0.5:8080"},
		{"default route, http, ACME challenge path", rdReq{host: "app.example.com", path: "/.well-known/acme-challenge/tok"}, "proxy", "172.18.0.5:8080"},
		{"default route, http, a sibling of the ACME path", rdReq{host: "app.example.com", path: "/.well-known/acme-challengex"}, "redirect", ""},
		{"default route, http, X-Forwarded-Proto https without trusted proxies", rdReq{host: "app.example.com", path: "/", hdr: map[string]string{"X-Forwarded-Proto": "https"}}, "redirect", ""},
		{"redirect_http false, http", rdReq{host: "plain.example.com", path: "/"}, "proxy", "172.18.0.6:8080"},
		{"redirect_http false, https", rdReq{host: "plain.example.com", path: "/", tls: true}, "proxy", "172.18.0.6:8080"},
		{"path route, http, served path", rdReq{host: "scoped.example.com", path: "/api/x"}, "redirect", ""},
		{"path route, http, the prefix itself", rdReq{host: "scoped.example.com", path: "/api"}, "redirect", ""},
		{"path route, http, a path it does not serve", rdReq{host: "scoped.example.com", path: "/other"}, "default", ""},
		{"path route, http, a sibling prefix", rdReq{host: "scoped.example.com", path: "/apiv2"}, "default", ""},
		{"path route, https, served path", rdReq{host: "scoped.example.com", path: "/api/x", tls: true}, "proxy", "172.18.0.7:8080"},
		{"one host, /api opted out, http", rdReq{host: "mixed.example.com", path: "/api/x"}, "proxy", "172.18.0.8:8080"},
		{"one host, / redirects, http", rdReq{host: "mixed.example.com", path: "/home"}, "redirect", ""},
		{"one host, / over https", rdReq{host: "mixed.example.com", path: "/home", tls: true}, "proxy", "172.18.0.9:8080"},
		{"no container, http", rdReq{host: "down.example.com", path: "/"}, "redirect", ""},
		{"no container, https", rdReq{host: "down.example.com", path: "/", tls: true}, "503", ""},
		{"disabled route, http", rdReq{host: "off.example.com", path: "/"}, "default", ""},
		{"unknown host, http", rdReq{host: "nobody.example.net", path: "/"}, "default", ""},
		{"catch-all, http", rdReq{host: "tenant1." + apex, path: "/x"}, "redirect", ""},
		{"catch-all, https", rdReq{host: "tenant1." + apex, path: "/x", tls: true}, "proxy", "172.18.0.11:8080"},
		{"catch-all, http, two labels under the apex", rdReq{host: "a.b." + apex, path: "/"}, "default", ""},
		{"catch-all, http, the apex itself", rdReq{host: apex, path: "/"}, "default", ""},
		{"claimed host under the catch-all, http, its own path", rdReq{host: "api." + apex, path: "/v1/x"}, "redirect", ""},
		{"claimed host under the catch-all, http, a path it does not serve", rdReq{host: "api." + apex, path: "/other"}, "404", ""},
		{"claimed host under the catch-all, https, a path it does not serve", rdReq{host: "api." + apex, path: "/other", tls: true}, "404", ""},
		{"blocked address, http", rdReq{host: "app.example.com", path: "/", peer: blocked}, "403", ""},
		{"blocked address, https", rdReq{host: "app.example.com", path: "/", tls: true, peer: blocked}, "403", ""},
		{"blocked address, http, opted-out route", rdReq{host: "plain.example.com", path: "/", peer: blocked}, "403", ""},
		{"blocked address, http, catch-all", rdReq{host: "tenant1." + apex, path: "/", peer: blocked}, "403", ""},
		// A target not in origin form gets the dot-segment block's 404 before any redirect, Caddy's own
		// included (Location would be https://<host>.evil.example/), and never reaches an app.
		{"opaque target, http", rdReq{host: "app.example.com", path: "x:.evil.example/"}, "404", ""},
		{"opaque target, https", rdReq{host: "app.example.com", path: "x:.evil.example/", tls: true}, "404", ""},
		{"opaque target, http, redirect_http false", rdReq{host: "plain.example.com", path: "x:dump.sql"}, "404", ""},
		{"opaque target, http, a host with a path route only", rdReq{host: "scoped.example.com", path: "x:.evil.example/"}, "404", ""},
		{"opaque target, http, catch-all", rdReq{host: "tenant1." + apex, path: "http:.env"}, "404", ""},
		{"opaque target, http, unknown host", rdReq{host: "nobody.example.net", path: "x:.evil.example/"}, "404", ""},
		// The dot-segment block comes before the block route too.
		{"opaque target, blocked address", rdReq{host: "app.example.com", path: "x:dump.sql", peer: blocked}, "404", ""},
		{"asterisk, http", rdReq{host: "app.example.com", path: "*"}, "redirect", ""},
		{"asterisk, https", rdReq{host: "app.example.com", path: "*", tls: true}, "proxy", "172.18.0.5:8080"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := rdServe(t, out, c.q)
			if got.kind != c.kind || got.dial != c.dial {
				t.Fatalf("got %s %s (route %d), want %s %s", got.kind, got.dial, got.route, c.kind, c.dial)
			}
			if strings.HasPrefix(c.q.path, "x:") || strings.HasPrefix(c.q.path, "http:") {
				if c.kind == "404" && !got.guard {
					t.Fatalf("answered by route %d, not the dot-segment block", got.route)
				}
			}
			if got.kind == "redirect" && got.location != "https://{http.request.host}{http.request.uri}" {
				t.Errorf("Location = %q", got.location)
			}
		})
	}
}

// Each redirect sits immediately before the route it belongs to, with the same host and path set, and
// only routes that redirect have one.
func TestRenderHTTPSRedirectPlacement(t *testing.T) {
	base := adminBase()
	base.Blocked = prefixes("198.51.100.9/32")
	plain := rdRoute1("plain.example.com", "", "172.18.0.6:8080")
	plain.PlainHTTP = true
	out := rdRender(t, base, []Route{
		rdRoute1("app.example.com", "", "172.18.0.5:8080"),
		plain,
		rdRoute1("app.example.com", "/api/", "172.18.0.7:8080"),
	})
	rs := rdRoutes(t, out)
	type row struct {
		host, path string
		redirect   bool
		deny       bool
		hook       bool // matched on the request target as sent (rdWebhookURI), no path matcher
		guard      bool // the route's path guard (render_guard_test.go pins its shape)
		dot        bool // the dot-segment block (GuardTraversalPattern), for every host
		flag       bool // the ACME flag route (rdACMEFlag)
	}
	var got []row
	for _, r := range rs {
		if len(r.sets) == 0 {
			continue
		}
		m := r.sets[0]
		flag := m.Expression == rdCELMatches(acmeChallengeURI)
		got = append(got, row{
			host: strings.Join(m.Host, ","), path: strings.Join(m.Path, ","),
			redirect: m.Protocol == "http" && !flag, deny: len(m.Host) == 0 && m.RemoteIP != nil,
			hook: m.Expression == rdWebhookMatch, guard: m.PathRegexp != nil, dot: rdIsGuardSet(m) && m.PathRegexp == nil,
			flag: flag,
		})
	}
	want := []row{
		{flag: true},
		{dot: true},
		{host: "admin.example.com", redirect: true},
		{host: "admin.example.com"},
		{deny: true},
		{host: "admin.example.com", hook: true, redirect: true},
		{host: "admin.example.com", hook: true},
		{host: "app.example.com", path: "/api,/api/*", guard: true},
		{host: "app.example.com", path: "/api,/api/*", redirect: true},
		{host: "app.example.com", path: "/api,/api/*"},
		{host: "app.example.com", guard: true},
		{host: "app.example.com", redirect: true},
		{host: "app.example.com"},
		{host: "plain.example.com", guard: true},
		{host: "plain.example.com"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("routes =\n%+v\nwant\n%+v", got, want)
	}
	for i, r := range rs {
		if len(r.sets) == 1 && r.sets[0].Protocol == "http" && !r.Terminal && i != 0 {
			t.Errorf("redirect route %d is not terminal", i)
		}
	}
}

// The dashboard hostname: an allowlisted peer is redirected on http:// and proxied on https://; any
// other peer reaches no dashboard route over either. The ACME challenge path is left as it was.
func TestRenderDashboardAlwaysRedirected(t *testing.T) {
	base := adminBase() // allowlist 203.0.113.0/24, 2001:db8:aaaa::/48, 192.0.2.5
	base.Blocked = prefixes("198.51.100.9/32")
	out := rdRender(t, base, []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")})
	const allowed, other = "203.0.113.7", "198.51.100.77"
	cases := []struct {
		name string
		q    rdReq
		kind string
		dial string
	}{
		{"allowlisted, http", rdReq{host: "admin.example.com", path: "/login", peer: allowed}, "redirect", ""},
		{"allowlisted IPv6, http", rdReq{host: "admin.example.com", path: "/", peer: "2001:db8:aaaa::1"}, "redirect", ""},
		{"allowlisted, https", rdReq{host: "admin.example.com", path: "/login", tls: true, peer: allowed}, "proxy", "127.0.0.1:9001"},
		{"allowlisted, http, ACME challenge path", rdReq{host: "admin.example.com", path: "/.well-known/acme-challenge/t", peer: allowed}, "proxy", "127.0.0.1:9001"},
		{"not allowlisted, http", rdReq{host: "admin.example.com", path: "/login", peer: other}, "default", ""},
		{"not allowlisted, https", rdReq{host: "admin.example.com", path: "/login", tls: true, peer: other}, "default", ""},
		{"blocked, http", rdReq{host: "admin.example.com", path: "/login", peer: "198.51.100.9"}, "403", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := rdServe(t, out, c.q); got.kind != c.kind || got.dial != c.dial {
				t.Fatalf("got %s %s (route %d), want %s %s", got.kind, got.dial, got.route, c.kind, c.dial)
			}
		})
	}
	// The dashboard redirect has no opt-out and is matched on the TCP peer, like the route it guards.
	rs := rdRoutes(t, out)
	m := rs[2].sets[0] // after the ACME flag route and the dot-segment block
	if m.Protocol != "http" || m.RemoteIP == nil || m.ClientIP != nil || !reflect.DeepEqual(m.RemoteIP.Ranges, rs[3].sets[0].RemoteIP.Ranges) {
		t.Errorf("dashboard redirect must match http + the allowlist on remote_ip: %+v", m)
	}
	if !reflect.DeepEqual(m.Not, []rdMatch{rdACMEExemption}) {
		t.Errorf("dashboard redirect exempts only an ACME challenge fetch, got %+v", m.Not)
	}
	// Same for the redirect of the webhook path (any peer), after the block route.
	if w := rs[5].sets[0]; w.Protocol != "http" || w.RemoteIP != nil || !reflect.DeepEqual(w.Not, m.Not) || len(w.Path) != 0 || w.Expression != rdWebhookMatch {
		t.Errorf("webhook redirect = %+v", w)
	}
}

// Under a catch-all apex, the dashboard hostname from an address outside the allowlist still ends at
// the claimed-host 404 over http://, never at the tenant and never at the tenant's redirect.
func TestRenderDashboardUnderCatchAllHTTP(t *testing.T) {
	apex := "apps.example.com"
	base := baseCfg()
	base.Wildcards = []WildcardCert{{Domain: apex, DNS01Provider: "cloudflare", DNS01Token: "tok"}}
	base.AdminHostname, base.AdminAllowlist, base.AdminUpstream = "admin."+apex, []string{"203.0.113.0/24"}, "127.0.0.1:9001"
	catchAll := rdRoute1("*."+apex, "", "172.18.0.11:8080")
	catchAll.CatchAll = true
	out := rdRender(t, base, []Route{catchAll})
	for _, tls := range []bool{false, true} {
		if got := rdServe(t, out, rdReq{host: "admin." + apex, path: "/", tls: tls, peer: "198.51.100.77"}); got.kind != "404" {
			t.Errorf("tls=%v: a denied dashboard request got %s (route %d), want the claimed-host 404", tls, got.kind, got.route)
		}
	}
	if got := rdServe(t, out, rdReq{host: "admin." + apex, path: "/", peer: "203.0.113.7"}); got.kind != "redirect" {
		t.Errorf("allowlisted http got %s, want redirect", got.kind)
	}
}

// Behind a CDN that connects over plain HTTP: a trusted peer that says the visitor used HTTPS is not
// redirected (it would loop); everything else is.
func TestRenderHTTPSRedirectTrustedProxy(t *testing.T) {
	base := adminBase()
	base.TrustedProxies = []string{"cloudflare", "198.51.100.0/24"}
	hsts := rdRoute1("app.example.com", "", "172.18.0.5:8080")
	hsts.HSTS = true
	out := rdRender(t, base, []Route{hsts})
	const cdn, proxy = "173.245.48.10", "198.51.100.20" // a Cloudflare range address; the listed CIDR
	https := map[string]string{"X-Forwarded-Proto": "https"}
	cases := []struct {
		name string
		q    rdReq
		kind string
	}{
		{"preset peer, X-Forwarded-Proto https", rdReq{host: "app.example.com", path: "/", peer: cdn, client: "192.0.2.50", hdr: https}, "proxy"},
		{"listed peer, X-Forwarded-Proto https", rdReq{host: "app.example.com", path: "/", peer: proxy, client: "192.0.2.50", hdr: https}, "proxy"},
		{"trusted peer, X-Forwarded-Proto http", rdReq{host: "app.example.com", path: "/", peer: cdn, hdr: map[string]string{"X-Forwarded-Proto": "http"}}, "redirect"},
		{"trusted peer, no header", rdReq{host: "app.example.com", path: "/", peer: cdn}, "redirect"},
		{"trusted peer, https to the edge", rdReq{host: "app.example.com", path: "/", tls: true, peer: cdn}, "proxy"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := rdServe(t, out, c.q); got.kind != c.kind {
				t.Fatalf("got %s (route %d), want %s", got.kind, got.route, c.kind)
			}
		})
	}
	// The exemption is the TCP peer (remote_ip) in exactly the trusted ranges, with the header.
	trusted, err := trustedProxyRanges(base.TrustedProxies)
	if err != nil {
		t.Fatal(err)
	}
	var app rdMatch
	for _, r := range rdRoutes(t, out) {
		if len(r.sets) == 1 && r.sets[0].Protocol == "http" && reflect.DeepEqual(r.sets[0].Host, []string{"app.example.com"}) {
			app = r.sets[0]
		}
	}
	want := []rdMatch{
		rdACMEExemption,
		{RemoteIP: &rdRanges{Ranges: trusted}, Header: map[string][]string{"X-Forwarded-Proto": {"https"}}},
	}
	if !reflect.DeepEqual(app.Not, want) {
		t.Errorf("app redirect exemptions = %+v, want %+v", app.Not, want)
	}
}

// Abuse test: X-Forwarded-Proto is client-written. From a peer outside edge.trusted_proxies it never
// stops the redirect — also when the client claims a trusted address in X-Forwarded-For (client_ip),
// and also when no proxy is trusted at all (then the header is not consulted anywhere).
func TestRenderHTTPSRedirectAbuseForgedForwardedProto(t *testing.T) {
	https := map[string]string{"X-Forwarded-Proto": "https"}
	base := baseCfg()
	base.TrustedProxies = []string{"198.51.100.0/24"}
	out := rdRender(t, base, []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")})
	for name, q := range map[string]rdReq{
		"untrusted peer":                           {host: "app.example.com", path: "/login", peer: "192.0.2.66", hdr: https},
		"untrusted peer naming a trusted client":   {host: "app.example.com", path: "/login", peer: "192.0.2.66", client: "198.51.100.20", hdr: https},
		"untrusted peer next to the trusted range": {host: "app.example.com", path: "/login", peer: "198.51.101.1", hdr: https},
	} {
		if got := rdServe(t, out, q); got.kind != "redirect" {
			t.Errorf("%s: got %s (route %d), want redirect", name, got.kind, got.route)
		}
	}
	plain := rdRender(t, baseCfg(), []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")})
	if bytes.Contains(plain, []byte("X-Forwarded-Proto")) || bytes.Contains(plain, []byte(`"header"`)) {
		t.Errorf("without trusted proxies nothing may read X-Forwarded-Proto:\n%s", plain)
	}
}

// Abuse test: the dashboard hostname is never exempted by X-Forwarded-Proto, even when the peer is
// both allowlisted and a trusted proxy.
func TestRenderDashboardAbuseForwardedProtoNeverExempts(t *testing.T) {
	base := adminBase()
	base.AdminAllowlist = []string{"198.51.100.0/24"}
	base.TrustedProxies = []string{"198.51.100.0/24"}
	out := rdRender(t, base, []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")})
	q := rdReq{host: "admin.example.com", path: "/login", peer: "198.51.100.20", hdr: map[string]string{"X-Forwarded-Proto": "https"}}
	if got := rdServe(t, out, q); got.kind != "redirect" {
		t.Fatalf("dashboard over http from a trusted, allowlisted peer claiming https: got %s (route %d), want redirect", got.kind, got.route)
	}
	// The same request to the app is the supported CDN case.
	q.host = "app.example.com"
	if got := rdServe(t, out, q); got.kind != "proxy" {
		t.Fatalf("control: the app route should be proxied, got %s", got.kind)
	}
}

// Strict-Transport-Security goes only on a response the visitor gets over HTTPS. The other security
// headers are not tied to the scheme.
func TestRenderHSTSOnlyOnTLS(t *testing.T) {
	plain := rdRoute1("plain.example.com", "", "172.18.0.6:8080")
	plain.PlainHTTP, plain.HSTS, plain.SecurityHeaders = true, true, true
	app := rdRoute1("app.example.com", "", "172.18.0.5:8080")
	app.HSTS = true
	down := Route{AppID: "down", Hostname: "down.example.com", Upstream: "web:80", UpstreamScheme: "http", Enabled: true, HSTS: true}
	nohsts := rdRoute1("nohsts.example.com", "", "172.18.0.7:8080")
	nohsts.SecurityHeaders = true
	routes := []Route{plain, app, down, nohsts}

	out := rdRender(t, baseCfg(), routes)
	sts := func(out []byte, q rdReq) (bool, rdResult) {
		res := rdServe(t, out, q)
		v, ok := res.set[rdSTS]
		if ok && !reflect.DeepEqual(v, []string{"max-age=31536000; includeSubDomains"}) {
			t.Errorf("%s = %v", rdSTS, v)
		}
		return ok, res
	}
	if ok, res := sts(out, rdReq{host: "plain.example.com", path: "/", tls: true}); !ok || res.kind != "proxy" {
		t.Errorf("https on an hsts route must carry %s (kind %s)", rdSTS, res.kind)
	}
	if ok, res := sts(out, rdReq{host: "plain.example.com", path: "/"}); ok || res.kind != "proxy" {
		t.Errorf("plain http (redirect_http: false) must not carry %s (kind %s)", rdSTS, res.kind)
	} else if !reflect.DeepEqual(res.set["X-Content-Type-Options"], []string{"nosniff"}) {
		t.Errorf("the other security headers must stay on plain http: %v", res.set)
	}
	if ok, res := sts(out, rdReq{host: "app.example.com", path: "/.well-known/acme-challenge/t"}); ok || res.kind != "proxy" {
		t.Errorf("the plain-http ACME path must not carry %s (kind %s)", rdSTS, res.kind)
	}
	if ok, res := sts(out, rdReq{host: "app.example.com", path: "/"}); ok || res.kind != "redirect" {
		t.Errorf("the redirect itself must not carry %s (kind %s)", rdSTS, res.kind)
	}
	if ok, res := sts(out, rdReq{host: "down.example.com", path: "/", tls: true}); !ok || res.kind != "503" {
		t.Errorf("https 503 on an hsts route must carry %s (kind %s)", rdSTS, res.kind)
	}
	if ok, _ := sts(out, rdReq{host: "nohsts.example.com", path: "/", tls: true}); ok {
		t.Errorf("a route without hsts must never carry %s", rdSTS)
	}
	if bytes.Contains(rdRender(t, baseCfg(), []Route{nohsts}), []byte(rdSTS)) {
		t.Errorf("a document without an hsts route must not mention %s", rdSTS)
	}

	// With trusted proxies: a trusted peer forwarding an HTTPS visitor gets it, a forged header does not.
	base := baseCfg()
	base.TrustedProxies = []string{"198.51.100.0/24"}
	out = rdRender(t, base, routes)
	https := map[string]string{"X-Forwarded-Proto": "https"}
	if ok, res := sts(out, rdReq{host: "app.example.com", path: "/", peer: "198.51.100.20", hdr: https}); !ok || res.kind != "proxy" {
		t.Errorf("a trusted proxy forwarding https must carry %s (kind %s)", rdSTS, res.kind)
	}
	if ok, res := sts(out, rdReq{host: "plain.example.com", path: "/", peer: "192.0.2.66", hdr: https}); ok || res.kind != "proxy" {
		t.Errorf("abuse: a forged X-Forwarded-Proto on plain http must not earn %s (kind %s)", rdSTS, res.kind)
	}
	if ok, _ := sts(out, rdReq{host: "plain.example.com", path: "/", peer: "198.51.100.20"}); ok {
		t.Errorf("a trusted peer over http without the header must not carry %s", rdSTS)
	}
}

// Abuse test: nothing a route carries can steer the redirect. Every 3xx in any document has exactly
// one Location, the constant built from Caddy's own request placeholders, and its route keeps a host
// matcher (so the placeholder host is one the route serves), is limited to requests without TLS and
// leaves the ACME path alone.
func TestRenderHTTPSRedirectAbuseLocationIsFixed(t *testing.T) {
	apex := "apps.example.com"
	base := adminBase()
	base.Wildcards = []WildcardCert{{Domain: apex, DNS01Provider: "cloudflare", DNS01Token: "tok"}}
	base.TrustedProxies = []string{"cloudflare"}
	catchAll := rdRoute1("*."+apex, "", "172.18.0.11:8080")
	catchAll.CatchAll = true
	weird := rdRoute1("app.example.com", "/a;b=c/@evil.example.net/%2f%2fevil.example.net", "172.18.0.5:8080")
	out := rdRender(t, base, []Route{weird, catchAll, rdRoute1("xn--evil-9ra.example.com", "/Location", "172.18.0.6:8080")})
	checkRedirectInvariants(t, out)
	if n := bytes.Count(out, []byte(`"Location"`)); n != 5 {
		t.Errorf("want 5 redirects (dashboard, its webhook path, 3 routes), got %d", n)
	}
	// A hostname or path prefix that could carry a Caddy placeholder or break out of its JSON string
	// never renders at all.
	for _, bad := range []Route{
		rdRoute1("app.example.com", "/{http.request.header.X}", "172.18.0.5:8080"),
		rdRoute1("app.example.com", "/x\n/y", "172.18.0.5:8080"),
		rdRoute1("app.example.com", `/x"],"Location":["https://evil.example.net`, "172.18.0.5:8080"),
		rdRoute1("{http.request.header.Host}.example.com", "", "172.18.0.5:8080"),
		rdRoute1("evil.example.net/x", "", "172.18.0.5:8080"),
	} {
		if _, err := Render(baseCfg(), []Route{bad}, nil); err == nil {
			t.Errorf("route %q %q must fail the render", bad.Hostname, bad.PathPrefix)
		}
	}
}

// acmeTargets are request targets at and around the ACME challenge directory, with whether an http://
// request for them is redirected. Each was sent to Caddy 2.11.9 running a Render document
// (2026-11-26): the three not redirected reached the app with the target as sent; every other one
// got a 308.
var acmeTargets = []struct {
	target     string
	redirected bool
}{
	{"/.well-known/acme-challenge/tok_EXAMPLE-0123", false},
	{"/.well-known/acme-challenge/x", false},
	{"/.well-known/acme-challenge/0", false},
	{"/.well-known/acme-challenge/", true},
	{"/.well-known/acme-challenge", true},
	{"/.well-known/acme-challengex", true},
	{"/.well-known/acme-challenge/x/", true},
	{"/.well-known/acme-challenge/x/y", true},
	{"/.well-known/acme-challenge/..", true},
	{"/.well-known/acme-challenge/.", true},
	{"/.well-known/acme-challenge/x.y", true},
	{"/.well-known/acme-challenge/x/../..", true},
	{"/.well-known/acme-challenge/x/../y", true},
	{"/.well-known/acme-challenge/a/b/../../../../etc", true},
	{"/.well-known/acme-challenge/..;/..;/admin", true},
	{"/.well-known/acme-challenge/x;a=b", true},
	{"/.well-known/acme-challenge/;", true},
	{`/.well-known/acme-challenge/..\..\admin`, true},
	{`/.well-known/acme-challenge/x\y`, true},
	{"/.well-known/acme-challenge/..%5c..%5cadmin", true},
	{"/.well-known/acme-challenge/..%5C..%5Cadmin", true},
	{"/.well-known/acme-challenge/%2e%2e/%2e%2e/admin", true},
	{"/.well-known/acme-challenge/%252e%252e/%252e%252e/admin", true},
	{"/.well-known/acme-challenge/x%2fy", true},
	{"/.well-known/acme-challenge/%41bc", true},
	{"/.well-known/acme-challenge/x%00", true},
	{"/.well-known/acme-challenge/x%20", true},
	{"/.well-known/acme-challenge/x%0a", true},
	{"/.well-known/acme-challenge/x?a=1", true},
	{"/.well-known/acme-challenge/x?", true},
	{"/.well-known/acme-challenge/x?..//admin", true},
	{"/.well-known/acme-challenge/x+y", true},
	{"/.well-known/acme-challenge/x~y", true},
	{"/.well-known/acme-challenge/x=y", true},
	{"/.well-known/acme-challenge/x:y", true},
	{"/.well-known/acme-challenge/x@y", true},
	{"/.well-known/acme-challenge/x*", true},
	{"/.well-known/acme-challenge/x$", true},
	{"/.well-known/acme-challenge/[x]", true},
	{"/.well-known/acme-challenge/{http.request.header.T}", true},
	{"/.well-known/acme-challenge/x{y}", true},
	{"/.well-known/acme-challenge/\u00e9", true},
	{"/.well-known/acme-challenge/%C3%A9", true},
	{"/.WELL-KNOWN/ACME-CHALLENGE/x", true},
	{"/.well-known/Acme-Challenge/x", true},
	{"//.well-known/acme-challenge/x", true},
	{"/.well-known//acme-challenge/x", true},
	{"/.well-known/acme-challenge//x", true},
	{"/./.well-known/acme-challenge/x", true},
	{"/a/../.well-known/acme-challenge/x", true},
	{"/%2ewell-known/acme-challenge/x", true},
	{"/.well-known/acme-challenge%2fx", true},
}

// acmeGuarded are the acmeTargets an app route's path guard answers 404 for, over http:// and
// https://, before any redirect: a ".." segment, a "." segment with ";" or "\" after it, or a segment
// that starts with ";" (GuardTraversalPattern).
var acmeGuarded = map[string]bool{
	"/.well-known/acme-challenge/..;/..;/admin": true, `/.well-known/acme-challenge/..\..\admin`: true,
	"/.well-known/acme-challenge/..%5c..%5cadmin": true, "/.well-known/acme-challenge/..%5C..%5Cadmin": true,
	"/.well-known/acme-challenge/;":  true,
	"/.well-known/acme-challenge/..": true, "/.well-known/acme-challenge/x/../..": true, "/.well-known/acme-challenge/x/../y": true,
	"/.well-known/acme-challenge/a/b/../../../../etc": true, "/.well-known/acme-challenge/%2e%2e/%2e%2e/admin": true,
	"/a/../.well-known/acme-challenge/x": true,
}

// Abuse test: under the ACME challenge directory only a single token is left to the app over plain
// HTTP. Forms an app could read as another path ("..;", a backslash, an encoded byte, more segments,
// a query) are redirected like any other http:// request, on an app route, a catch-all, the dashboard
// hostname and with trusted proxies configured; over HTTPS they go to the route as before, and a route
// with redirect_http: false serves them over HTTP as it serves everything. The dot-segment block comes
// first on every host: the acmeGuarded forms get its 404 over both, on the dashboard hostname too (from
// an allowlisted peer as well).
func TestRenderHTTPSRedirectAbuseACMEExemption(t *testing.T) {
	apex := "apps.example.com"
	plain := rdRoute1("plain.example.com", "", "172.18.0.6:8080")
	plain.PlainHTTP = true
	catchAll := rdRoute1("*."+apex, "", "172.18.0.11:8080")
	catchAll.CatchAll = true
	routes := []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080"), plain, catchAll}
	const allowed = "203.0.113.7"
	for _, trusted := range []bool{false, true} {
		base := adminBase()
		base.Wildcards = []WildcardCert{{Domain: apex, DNS01Provider: "cloudflare", DNS01Token: "tok"}}
		if trusted {
			base.TrustedProxies = []string{"198.51.100.0/24"}
		}
		out := rdRender(t, base, routes)
		for _, c := range acmeTargets {
			for _, h := range []struct{ host, peer, dial string }{
				{"app.example.com", "", "172.18.0.5:8080"},
				{"tenant1." + apex, "", "172.18.0.11:8080"},
				{"admin.example.com", allowed, "127.0.0.1:9001"},
			} {
				// The dot-segment block comes before the dashboard's routes too.
				guarded := acmeGuarded[c.target]
				got := rdServe(t, out, rdReq{host: h.host, path: c.target, peer: h.peer})
				wantKind, wantDial := "proxy", h.dial
				if c.redirected {
					wantKind, wantDial = "redirect", ""
				}
				if guarded {
					wantKind, wantDial = "404", ""
				}
				if got.kind != wantKind || got.dial != wantDial || got.guard != guarded {
					t.Errorf("trusted=%v http %s%s: got %s %s guard=%v, want %s %s", trusted, h.host, c.target, got.kind, got.dial, got.guard, wantKind, wantDial)
				}
				wantKind, wantDial = "proxy", h.dial
				if guarded {
					wantKind, wantDial = "404", ""
				}
				if got := rdServe(t, out, rdReq{host: h.host, path: c.target, peer: h.peer, tls: true}); got.kind != wantKind || got.dial != wantDial {
					t.Errorf("trusted=%v https %s%s: got %s %s, want %s %s", trusted, h.host, c.target, got.kind, got.dial, wantKind, wantDial)
				}
			}
			wantKind, wantDial := "proxy", "172.18.0.6:8080"
			if acmeGuarded[c.target] {
				wantKind, wantDial = "404", ""
			}
			if got := rdServe(t, out, rdReq{host: "plain.example.com", path: c.target}); got.kind != wantKind || got.dial != wantDial {
				t.Errorf("trusted=%v http plain.example.com%s (redirect_http: false): got %s %s, want %s %s", trusted, c.target, got.kind, got.dial, wantKind, wantDial)
			}
			if got := GuardRefuses(routes[0], c.target); got != acmeGuarded[c.target] {
				t.Errorf("GuardRefuses(%s) = %v", c.target, got)
			}
			// The dashboard hostname from an address outside the allowlist: no dashboard route, whatever the path.
			wantKind = "default"
			if acmeGuarded[c.target] {
				wantKind = "404"
			}
			if got := rdServe(t, out, rdReq{host: "admin.example.com", path: c.target, peer: "192.0.2.66"}); got.kind != wantKind || got.dial != "" {
				t.Errorf("trusted=%v http admin%s from another address: got %s %s", trusted, c.target, got.kind, got.dial)
			}
		}
	}
}

// checkRedirectInvariants fails when any redirect in out could go anywhere but https:// on the
// request's own host and URI, or lacks a guard.
func checkRedirectInvariants(t *testing.T, out []byte) {
	t.Helper()
	n := 0
	for i, r := range rdRoutes(t, out) {
		for _, raw := range r.Handle {
			var h rdHandler
			if err := json.Unmarshal(raw, &h); err != nil {
				t.Fatal(err)
			}
			if h.Handler != "static_response" || h.StatusCode < 300 || h.StatusCode > 399 {
				continue
			}
			n++
			var hdr map[string][]string
			if err := json.Unmarshal(h.Headers, &hdr); err != nil {
				t.Fatalf("route %d: redirect headers %s: %v", i, h.Headers, err)
			}
			if !reflect.DeepEqual(hdr, map[string][]string{"Location": {"https://{http.request.host}{http.request.uri}"}}) {
				t.Fatalf("route %d: redirect headers = %v", i, hdr)
			}
			if h.StatusCode != 308 || !r.Terminal || len(r.sets) != 1 {
				t.Fatalf("route %d: a redirect must be one terminal 308 with one matcher set", i)
			}
			m := r.sets[0]
			if len(m.Host) != 1 || m.Host[0] == "" || m.Host[0] == "*" || m.Protocol != "http" {
				t.Fatalf("route %d: redirect matcher %+v must have one host and protocol http", i, m)
			}
			if len(m.Not) == 0 || !reflect.DeepEqual(m.Not[0], rdACMEExemption) {
				t.Fatalf("route %d: redirect does not exempt exactly an ACME challenge fetch: %+v", i, m.Not)
			}
			// Nothing else is left out: at most the trusted-proxy exemption, which has no path in it.
			for _, n := range m.Not[1:] {
				if n.RemoteIP == nil || len(n.RemoteIP.Ranges) == 0 || !reflect.DeepEqual(n.Header, map[string][]string{"X-Forwarded-Proto": {"https"}}) ||
					len(n.Path) != 0 || n.Expression != "" || len(n.Host) != 0 || len(n.Not) != 0 {
					t.Fatalf("route %d: unexpected redirect exemption %+v", i, n)
				}
			}
			if len(m.Not) > 2 {
				t.Fatalf("route %d: %d redirect exemptions", i, len(m.Not))
			}
			// What the redirect matcher does with requests under the challenge directory, on its own
			// host and path set: one token goes on, every other form is redirected.
			q := rdReq{host: strings.Replace(m.Host[0], "*", "tenant", 1), peer: "192.0.2.200"}
			if m.RemoteIP != nil {
				q.peer = netip.MustParsePrefix(m.RemoteIP.Ranges[0]).Addr().String()
			}
			m.Path = nil // the route's own path set is checked by the placement tests
			if m.Expression != "" {
				// Only the dashboard's webhook redirect is matched on the target as sent; that matcher is
				// checked by rdDashboardInvariants, the exemption next to it here.
				if m.Expression != rdWebhookMatch || m.RemoteIP != nil {
					t.Fatalf("route %d: redirect matched on an unexpected regular expression: %+v", i, m)
				}
				m.Expression = ""
			}
			for _, c := range acmeTargets {
				q.path = c.target
				if got := rdMatches(t, m, rdWithVars(t, out, q)); got != c.redirected {
					t.Fatalf("route %d: http %s redirected=%v, want %v (matcher %+v)", i, c.target, got, c.redirected, m)
				}
			}
		}
	}
	if got := bytes.Count(out, []byte(`"Location"`)); got != n {
		t.Fatalf("%d Location headers outside a checked redirect", got-n)
	}
}

// FuzzRenderRedirect: arbitrary route hostnames, path prefixes and flags either fail the render or
// produce valid JSON whose redirects all pass checkRedirectInvariants; a route that opts out or is
// disabled never gets one; nothing panics.
func FuzzRenderRedirect(f *testing.F) {
	f.Add("app.example.com", "/api", byte(0))
	f.Add("app.example.com", "", byte(1))
	f.Add("*.apps.example.com", "/", byte(2|8))
	f.Add("app.example.com", "/.well-known/acme-challenge/", byte(4|16))
	f.Add("evil.example.net/{http.request.uri}", "/x", byte(32))
	f.Add("app.example.com", "/{http.request.header.Location}\"],\"Location\":[\"https://evil.example.net", byte(4))
	f.Fuzz(func(t *testing.T, host, prefix string, flags byte) {
		base := adminBase()
		if flags&4 != 0 {
			base.TrustedProxies = []string{"cloudflare", "198.51.100.0/24"}
		}
		if flags&32 != 0 {
			base.Blocked = prefixes("198.51.100.9/32")
			if flags&4 != 0 {
				base.Blocked = prefixes("192.0.2.77/32")
			}
		}
		r := Route{
			AppID: "shop", Hostname: host, PathPrefix: prefix, Upstream: "web:8080", UpstreamScheme: "http",
			PlainHTTP: flags&1 != 0, CatchAll: flags&2 != 0, HSTS: flags&16 != 0, Enabled: flags&64 == 0,
		}
		if flags&8 == 0 {
			r.Pool = []string{"172.18.0.5:8080"}
		}
		if r.CatchAll {
			if apex, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(host)), "*."); ok {
				base.Wildcards = []WildcardCert{{Domain: apex, DNS01Provider: "cloudflare", DNS01Token: "tok"}}
			}
		}
		out, err := Render(base, []Route{r, rdRoute1("other.example.org", "", "172.18.0.9:8080")}, nil)
		if err != nil {
			return
		}
		if !json.Valid(out) {
			t.Fatalf("invalid JSON:\n%s", out)
		}
		checkRedirectInvariants(t, out)
		rdDashboardInvariants(t, out, "admin.example.com", "127.0.0.1:9001")
		h := strings.ToLower(strings.TrimSpace(host))
		if h == "other.example.org" {
			return // collides with the fixed route; the store never allows it
		}
		if h == "admin.example.com" {
			// Left out (RefusedHosts): the dashboard's own redirects are the only ones on its hostname.
			if bytes.Contains(out, []byte("172.18.0.5")) {
				t.Fatalf("a route on the dashboard hostname was rendered:\n%s", out)
			}
			return
		}
		redirects := 0
		for _, rt := range rdRoutes(t, out) {
			if len(rt.sets) == 1 && rt.sets[0].Protocol == "http" && len(rt.sets[0].Host) == 1 && rt.sets[0].Host[0] == h {
				redirects++
			}
		}
		want := 1
		if r.PlainHTTP || !r.Enabled {
			want = 0
		}
		if redirects != want {
			t.Fatalf("route %+v has %d redirects, want %d:\n%s", r, redirects, want, out)
		}
	})
}

// webhookTargets are request targets on the dashboard hostname, with whether the edge passes a POST
// for them on to the dashboard from an address outside ip_allowlist. Only /webhook/<token> and
// /webhook/pr/<token> are, compared with the target as sent. Each was sent to Caddy 2.11.9 running a
// Render document (2026-11-26), over HTTP/1.1 and HTTP/2: the forwarded ones reached the dashboard
// with X-Forwarded-For = the peer, every other one got the edge's 404 and the dashboard saw nothing.
var webhookTargets = []struct {
	target    string
	forwarded bool
}{
	// The two shapes the dashboard serves.
	{"/webhook/" + rdTok, true},
	{"/webhook/pr/" + rdTok, true},
	{"/webhook/0123456789abcdef", true},                    // 16: the shortest token taken
	{"/webhook/pr/" + rdTok + rdTok + rdTok[:42], true},    // 128: the longest
	{"https://admin.example.com/webhook/" + rdTok, true},   // absolute form, same host: the same request
	{"http://admin.example.com/webhook/pr/" + rdTok, true}, // (the upstream gets the origin form)
	// Forms the path matcher took for /webhook/* (it compares the decoded, cleaned path) while the
	// dashboard's mux routed the escaped path to an ordinary route.
	{"/apps/..%2Fwebhook%2Fx/deploy", false},
	{"/apps/..%2Fwebhook%2F" + rdTok + "/deploy", false},
	{"/api/v1/apps/..%2F..%2F..%2F..%2Fwebhook%2Fx/deploy", false},
	{"/api/v1/apps/..%2F..%2F..%2F..%2Fwebhook%2F" + rdTok + "/deploy", false},
	{"/webhook%2Fx", false},
	{"/webhook%2F" + rdTok, false},
	{"/webhook%2fpr%2f" + rdTok, false},
	{"/login/..%2Fwebhook%2Fx", false},
	{"/login/..%2Fwebhook%2F" + rdTok, false},
	{"/apps/%2e%2e%2fwebhook%2fx/deploy", false},
	{"/apps/%2e%2e%2fwebhook%2f" + rdTok + "/deploy", false},
	{"/apps/..%252Fwebhook%252F" + rdTok + "/deploy", false},
	{"/webhook%252F" + rdTok, false},
	{"/apps/%252e%252e%252fwebhook%252f" + rdTok, false},
	// One token and nothing else: no further segment, slash, query, fragment, parameter or escape.
	{"/webhook/x/extra", false},
	{"/webhook/" + rdTok + "/extra", false},
	{"/webhook/x/", false},
	{"/webhook/" + rdTok + "/", false},
	{"/webhook//x", false},
	{"/webhook//" + rdTok, false},
	{"//webhook/" + rdTok, false},
	{"/./webhook/" + rdTok, false},
	{"/x/../webhook/" + rdTok, false},
	{"/webhook/./" + rdTok, false},
	{"/webhook/x?y=1", false},
	{"/webhook/" + rdTok + "?y=1", false},
	{"/webhook/" + rdTok + "?ref=main", false},
	{"/webhook/" + rdTok + "?", false},
	{"/webhook/x#f", false},
	{"/webhook/" + rdTok + "#f", false},
	{"/webhook/" + rdTok + "%23f", false},
	{"/webhook/x;y", false},
	{"/webhook/" + rdTok + ";y", false},
	{"/webhook/" + rdTok + ";/../login", false},
	{"/webhook/x%00", false},
	{"/webhook/" + rdTok + "%00", false},
	{"/webhook/" + rdTok + "%0a", false},
	{"/webhook/" + rdTok + "%20", false},
	{"/webhook/" + rdTok[:42] + "%41", false},
	{"/webhook/" + rdTok + ".", false},
	{"/webhook/" + rdTok + "..", false},
	{"/webhook/" + rdTok + `\..\login`, false},
	{"/webhook/" + rdTok + "{http.request.header.T}", false},
	{"/WEBHOOK/x", false},
	{"/WEBHOOK/" + rdTok, false},
	{"/Webhook/pr/" + rdTok, false},
	{"/webhook/PR/" + rdTok, false},
	{"/webhook/pr/x/extra", false},
	{"/webhook/pr/" + rdTok + "/extra", false},
	{"/webhook/pr/" + rdTok + "/", false},
	{"/webhook/pr/pr/" + rdTok, false},
	{"/webhook/px/" + rdTok, false},
	{"/webhook/prx/" + rdTok, false},
	{"/webhook/apps/" + rdTok, false},
	{"/webhook/pr//" + rdTok, false},
	{"/webhook/pr%2F" + rdTok, false},
	{"/webhook/..%2f..%2flogin", false},
	{"/webhook/..%2F..%2Flogin", false},
	{"/webhook/../login", false},
	{"/webhook/%2e%2e/login", false},
	{"/webhook/%252e%252e/login", false},
	{"/webhook/" + rdTok + "/../../login", false},
	{"/webhook/" + rdTok + "/..", false},
	{"/webhook/%2e%2e%2fapi/v1/x", false},
	{"/.well-known/acme-challenge/../../webhook/" + rdTok, false},
	// Not a token: too short, too long, empty.
	{"/webhook/x", false},
	{"/webhook/tok", false},
	{"/webhook/pr/x", false},
	{"/webhook/0123456789abcde", false},          // 15
	{"/webhook/" + rdTok + rdTok + rdTok, false}, // 129
	{"/webhook/pr", false},
	{"/webhook/pr/", false},
	{"/webhook/", false},
	{"/webhook", false},
	{"/webhookx/" + rdTok, false},
	{"/xwebhook/" + rdTok, false},
	{"/x/webhook/" + rdTok, false},
	// Any other dashboard path.
	{"/", false},
	{"/login", false},
	{"/api/v1/apps", false},
	{"/login?next=/webhook/" + rdTok, false},
	{"/apps/shop/deploy", false},
	// Absolute form: the same host with a hostile path; another host (its authority is the request's host).
	{"https://admin.example.com/apps/..%2Fwebhook%2F" + rdTok + "/deploy", false},
	{"https://admin.example.com/webhook/" + rdTok + "?y=1", false},
	{"https://admin.example.com/webhook/" + rdTok + "/", false},
	{"http://admin.example.com/webhook%2F" + rdTok, false},
	{"https://evil.example.net/webhook/" + rdTok, false},
	{"http://evil.example.net/webhook/pr/" + rdTok, false},
	{"https://evil.example.net/apps/..%2Fwebhook%2F" + rdTok + "/deploy", false},
	{"https://admin.example.com.evil.example.net/webhook/" + rdTok, false},
	{"https://admin.example.com@evil.example.net/webhook/" + rdTok, false},
}

// rdDashboardInvariants fails when the document lets anything but a webhook call reach the dashboard
// hostname without the allowlist: every route for adminHost without a remote_ip matcher is either a
// fixed 404 (the claimed-host shadow) or one of the webhook pair — a redirect for http:// and,
// right after it, one POST-only proxy to adminUpstream with X-Forwarded-For overwritten by the TCP
// peer. Both are matched on the request target as sent (rdWebhookURI) with no path matcher, and
// both treat every target of webhookTargets as recorded there.
func rdDashboardInvariants(t *testing.T, out []byte, adminHost, adminUpstream string) {
	t.Helper()
	open, redirect, lastAllowlisted := -1, -1, -1
	for i, r := range rdRoutes(t, out) {
		for _, m := range r.sets {
			if !slicesAny(m.Host, func(h string) bool { return h == adminHost }) {
				continue
			}
			if m.RemoteIP != nil {
				lastAllowlisted = i
				continue
			}
			if len(m.Host) != 1 || m.ClientIP != nil {
				t.Fatalf("route %d: dashboard matcher %+v", i, m)
			}
			var h rdHandler
			if len(r.Handle) != 1 || json.Unmarshal(r.Handle[0], &h) != nil {
				t.Fatalf("route %d: dashboard route without the allowlist must have one handler", i)
			}
			if h.Handler == "static_response" && h.StatusCode == 404 && len(m.Path) == 0 {
				continue // the claimed-host shadow under a catch-all
			}
			if len(m.Path) != 0 || m.Expression != rdWebhookMatch {
				t.Fatalf("route %d: dashboard hostname open to any address on path %v, target %v", i, m.Path, m.Expression)
			}
			if len(m.Header) != 0 || !r.Terminal || len(r.sets) != 1 {
				t.Fatalf("route %d: webhook matcher %+v", i, m)
			}
			switch h.Handler {
			case "static_response":
				if h.StatusCode != 308 || m.Protocol != "http" || redirect >= 0 {
					t.Fatalf("route %d: unexpected static response %d on the webhook path", i, h.StatusCode)
				}
				redirect = i
			case "reverse_proxy":
				if open >= 0 {
					t.Fatalf("routes %d and %d: more than one webhook proxy route", open, i)
				}
				open = i
				if !reflect.DeepEqual(m.Method, []string{"POST"}) || m.Protocol != "" || len(m.Not) != 0 {
					t.Fatalf("route %d: webhook matcher %+v, want host + the webhook target + POST only", i, m)
				}
				if len(h.Upstreams) != 1 || h.Upstreams[0].Dial != adminUpstream {
					t.Fatalf("route %d: webhook route must proxy to the pinned dashboard upstream only", i)
				}
				sets := proxyRequestSets(t, r.Handle)
				if len(sets) != 1 || !reflect.DeepEqual(sets[0], map[string][]string{"X-Forwarded-For": {"{http.request.remote.host}"}}) {
					t.Fatalf("route %d: webhook route must overwrite X-Forwarded-For with the TCP peer, got %v", i, sets)
				}
			default:
				t.Fatalf("route %d: handler %q on the dashboard hostname", i, h.Handler)
			}
			// What the matcher does with each recorded target, from an address outside the allowlist.
			for _, c := range webhookTargets {
				q := rdReq{host: rdTargetHost(t, c.target, adminHost), path: c.target, method: "POST", tls: m.Protocol != "http", peer: "198.51.100.77"}
				if got, want := rdMatches(t, m, q), c.forwarded && q.host == adminHost; got != want {
					t.Fatalf("route %d: POST %s matched=%v, want %v (matcher %+v)", i, c.target, got, want, m)
				}
			}
		}
	}
	if adminHost == "" {
		if open >= 0 || redirect >= 0 {
			t.Fatalf("webhook routes %d, %d without a dashboard hostname", redirect, open)
		}
		return
	}
	if redirect < 0 || open != redirect+1 || redirect < lastAllowlisted {
		t.Fatalf("webhook routes: redirect at %d, proxy at %d, last allowlisted dashboard route at %d; want one pair, after the allowlisted routes", redirect, open, lastAllowlisted)
	}
}

// The webhook pair, exactly as rendered.
func TestRenderDashboardWebhookRouteShape(t *testing.T) {
	out := rdRender(t, adminBase(), []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")})
	rs := rdRoutes(t, out) // ACME flag, dot-segment block, dashboard redirect, dashboard, webhook redirect, webhook, app…
	const uri = `"expression":"{http.request.uri}.matches(\"^/webhook/(pr/)?[A-Za-z0-9_-]{16,128}$\")"`
	wantRedirect := `{"match":[{"host":["admin.example.com"],"protocol":"http",` + uri + `,` +
		`"not":[{"vars":{"mooring_acme_challenge":["1"]}}]}],` +
		`"handle":[{"handler":"static_response","status_code":308,"headers":{"Location":["https://{http.request.host}{http.request.uri}"]}}],"terminal":true}`
	wantProxy := `{"match":[{"host":["admin.example.com"],"method":["POST"],` + uri + `}],` +
		`"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:9001"}],` +
		`"headers":{"request":{"set":{"X-Forwarded-For":["{http.request.remote.host}"]}}}}],"terminal":true}`
	if got := toJSON(rs[4]); got != wantRedirect {
		t.Errorf("webhook redirect route =\n%s\nwant\n%s", got, wantRedirect)
	}
	if got := toJSON(rs[5]); got != wantProxy {
		t.Errorf("webhook route =\n%s\nwant\n%s", got, wantProxy)
	}
	if _, err := regexp.Compile(rdWebhookURI); err != nil {
		t.Fatalf("the webhook pattern is not RE2: %v", err)
	}
}

// Every URL token gitstore issues is a target the edge passes on: the length range in the pattern
// has to cover the generator's.
func TestRenderWebhookURIAdmitsIssuedTokens(t *testing.T) {
	re := regexp.MustCompile(rdWebhookURI)
	issued := 0
	for n := 1; n <= 128; n++ {
		tok := crypto.RandomToken(n)
		if !gitstore.WebhookTokenShaped(tok) {
			continue
		}
		issued++
		for _, target := range []string{"/webhook/" + tok, "/webhook/pr/" + tok} {
			if !re.MatchString(target) {
				t.Errorf("a %d-character token gitstore issues is refused by the edge: %s", len(tok), target)
			}
		}
	}
	if issued == 0 {
		t.Fatal("no candidate has the form gitstore issues")
	}
	if !gitstore.WebhookTokenShaped(rdTok) {
		t.Error("rdTok no longer has the form of an issued token")
	}
}

// The dashboard hostname passes a POST for /webhook/<token> or /webhook/pr/<token> from any address
// to the dashboard; every other request on it still needs ip_allowlist. Order: the dot-segment block,
// the allowlisted routes, the block route, then the webhook routes, then apps.
func TestRenderDashboardWebhookRoute(t *testing.T) {
	base := adminBase() // allowlist 203.0.113.0/24, 2001:db8:aaaa::/48, 192.0.2.5
	base.Blocked = prefixes("198.51.100.9/32")
	out := rdRender(t, base, []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")})
	rdDashboardInvariants(t, out, "admin.example.com", "127.0.0.1:9001")
	const allowed, other, blocked = "203.0.113.7", "198.51.100.77", "198.51.100.9"
	const hook, prHook = "/webhook/" + rdTok, "/webhook/pr/" + rdTok
	cases := []struct {
		name string
		q    rdReq
		kind string
		dial string
	}{
		{"any address, POST webhook, https", rdReq{host: "admin.example.com", path: hook, method: "POST", tls: true, peer: other}, "proxy", "127.0.0.1:9001"},
		{"any address, POST PR webhook, https", rdReq{host: "admin.example.com", path: prHook, method: "POST", tls: true, peer: other}, "proxy", "127.0.0.1:9001"},
		{"any address, POST webhook, http", rdReq{host: "admin.example.com", path: hook, method: "POST", peer: other}, "redirect", ""},
		{"any address, POST PR webhook, http", rdReq{host: "admin.example.com", path: prHook, method: "POST", peer: other}, "redirect", ""},
		{"any address, GET webhook, https", rdReq{host: "admin.example.com", path: hook, tls: true, peer: other}, "default", ""},
		{"any address, PUT webhook, https", rdReq{host: "admin.example.com", path: hook, method: "PUT", tls: true, peer: other}, "default", ""},
		{"any address, GET /, https", rdReq{host: "admin.example.com", path: "/", tls: true, peer: other}, "default", ""},
		{"any address, POST /login, https", rdReq{host: "admin.example.com", path: "/login", method: "POST", tls: true, peer: other}, "default", ""},
		{"any address, POST webhook with a query, https", rdReq{host: "admin.example.com", path: hook + "?ref=main", method: "POST", tls: true, peer: other}, "default", ""},
		{"any address, POST webhook with a query, http", rdReq{host: "admin.example.com", path: hook + "?ref=main", method: "POST", peer: other}, "default", ""},
		{"allowlisted, POST webhook, https", rdReq{host: "admin.example.com", path: hook, method: "POST", tls: true, peer: allowed}, "proxy", "127.0.0.1:9001"},
		{"allowlisted, GET /, https", rdReq{host: "admin.example.com", path: "/", tls: true, peer: allowed}, "proxy", "127.0.0.1:9001"},
		{"blocked, POST webhook, https", rdReq{host: "admin.example.com", path: hook, method: "POST", tls: true, peer: blocked}, "403", ""},
		{"blocked, POST webhook, http", rdReq{host: "admin.example.com", path: hook, method: "POST", peer: blocked}, "403", ""},
		{"app host, POST /webhook/x, https", rdReq{host: "app.example.com", path: "/webhook/x", method: "POST", tls: true, peer: other}, "proxy", "172.18.0.5:8080"},
		{"app host, POST webhook, https", rdReq{host: "app.example.com", path: hook, method: "POST", tls: true, peer: other}, "proxy", "172.18.0.5:8080"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := rdServe(t, out, c.q); got.kind != c.kind || got.dial != c.dial {
				t.Fatalf("got %s %s (route %d), want %s %s", got.kind, got.dial, got.route, c.kind, c.dial)
			}
		})
	}
	// After the ACME flag (0) and the dot-segment block (1), the allowlisted peer's webhook call is
	// answered by the allowlisted route (2 redirect, 3 proxy), any other peer's by the webhook route
	// after the block route (4).
	if got := rdServe(t, out, rdReq{host: "admin.example.com", path: hook, method: "POST", tls: true, peer: allowed}); got.route != 3 {
		t.Errorf("allowlisted webhook answered by route %d, want 3", got.route)
	}
	if got := rdServe(t, out, rdReq{host: "admin.example.com", path: hook, method: "POST", tls: true, peer: other}); got.route != 6 {
		t.Errorf("webhook answered by route %d, want 6 (after the block route and the webhook redirect)", got.route)
	}
	if got := rdServe(t, out, rdReq{host: "admin.example.com", path: hook, method: "POST", peer: other}); got.route != 5 {
		t.Errorf("http webhook answered by route %d, want 5 (the webhook redirect, after the block route)", got.route)
	}

	// Without a dashboard hostname there is no webhook route, and app routes render as they do with one.
	noAdmin := base
	noAdmin.AdminHostname, noAdmin.AdminAllowlist, noAdmin.AdminUpstream = "", nil, ""
	plain := rdRender(t, noAdmin, []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")})
	if bytes.Contains(plain, []byte("webhook")) || bytes.Contains(plain, []byte("9001")) {
		t.Errorf("no dashboard hostname must render no webhook route:\n%s", plain)
	}
	rdDashboardInvariants(t, plain, "", "")
	with, without := rdRoutes(t, out), rdRoutes(t, plain)
	// with: ACME flag, dot-segment block, admin redirect, admin, deny, webhook redirect, webhook, app...;
	// without: ACME flag, dot-segment block, deny, app...
	if a, b := toJSON(with[7:]), toJSON(without[3:]); a != b {
		t.Errorf("app routes differ with a dashboard hostname:\n%s\n%s", a, b)
	}
}

// Abuse test: from an address outside ip_allowlist the dashboard receives a request only when its
// target, as sent, is exactly /webhook/<token> or /webhook/pr/<token>. The edge used to compare the
// decoded, cleaned path (Caddy's path matcher), so /apps/..%2Fwebhook%2Fx/deploy counted as
// /webhook/x/deploy and was passed on with the target as sent, which the dashboard routed as
// /apps/{id}/deploy. Nothing of that kind matches now, with a blocked address, with trusted proxies,
// over http:// or with another method either.
func TestRenderDashboardWebhookAbusePaths(t *testing.T) {
	const other, allowed, blocked = "198.51.100.77", "203.0.113.7", "198.51.100.9"
	for _, trusted := range []bool{false, true} {
		base := adminBase()
		base.Blocked = prefixes(blocked + "/32")
		if trusted {
			base.TrustedProxies = []string{"198.51.100.64/26"} // the calling peer is one; the blocked address is not
		}
		out := rdRender(t, base, []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")})
		rdDashboardInvariants(t, out, "admin.example.com", "127.0.0.1:9001")
		forwarded := 0
		for _, c := range webhookTargets {
			host := rdTargetHost(t, c.target, "admin.example.com")
			q := rdReq{host: host, path: c.target, method: "POST", tls: true, peer: other}
			got := rdServe(t, out, q)
			notServed := "default"
			if guardTraversalRe.MatchString(rdRequestURI(t, c.target)) {
				notServed = "404" // the dot-segment block, before every other route
			}
			want := notServed
			if c.forwarded {
				want = "proxy"
				forwarded++
			}
			if got.kind != want || (c.forwarded && (got.dial != "127.0.0.1:9001" || got.route != 6)) {
				t.Errorf("trusted=%v POST %s: got %s %s (route %d), want %s", trusted, c.target, got.kind, got.dial, got.route, want)
			}
			// Over http:// nothing is passed on: a webhook target is redirected, any other is not served.
			q.tls = false
			want = notServed
			if c.forwarded {
				want = "redirect"
			}
			if got := rdServe(t, out, q); got.kind != want {
				t.Errorf("trusted=%v http POST %s: got %s (route %d), want %s", trusted, c.target, got.kind, got.route, want)
			}
			// A header an untrusted peer writes changes nothing, and neither does a forged client address.
			// Forwarding headers change nothing, from any peer: with trusted proxies configured this
			// peer is one of them, and the dashboard hostname still goes by the connection alone.
			q.hdr = map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-For": allowed}
			if got := rdServe(t, out, q); got.kind != want {
				t.Errorf("trusted=%v http POST %s with forwarding headers: got %s, want %s", trusted, c.target, got.kind, want)
			}
			q.tls = true
			if got := rdServe(t, out, q); (got.kind == "proxy") != c.forwarded {
				t.Errorf("trusted=%v POST %s with forwarding headers: got %s", trusted, c.target, got.kind)
			}
			q.hdr = nil
			// Another method reaches nothing, whatever the target.
			for _, method := range []string{"GET", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "post"} {
				q.method = method
				if got := rdServe(t, out, q); got.kind != notServed {
					t.Errorf("trusted=%v %s %s: got %s (route %d)", trusted, method, c.target, got.kind, got.route)
				}
			}
			q.method = "POST"
			// A blocked address gets its 403 before the webhook routes; a target the dot-segment block takes
			// gets its 404, which comes before every other route.
			wantBlocked := "403"
			if notServed == "404" {
				wantBlocked = "404"
			}
			q.peer = blocked
			for _, tls := range []bool{false, true} {
				q.tls = tls
				if got := rdServe(t, out, q); got.kind != wantBlocked {
					t.Errorf("trusted=%v tls=%v blocked POST %s: got %s, want %s", trusted, tls, c.target, got.kind, wantBlocked)
				}
			}
			// The allowlisted peer is served by the allowlisted route, as before (its own hostname only),
			// after the dot-segment block.
			if host == "admin.example.com" {
				got := rdServe(t, out, rdReq{host: host, path: c.target, method: "POST", tls: true, peer: allowed})
				if (notServed == "404" && (got.kind != "404" || got.route != 1)) || (notServed != "404" && (got.kind != "proxy" || got.route != 3)) {
					t.Errorf("trusted=%v allowlisted POST %s: got %s (route %d), want the allowlisted route or the dot-segment block", trusted, c.target, got.kind, got.route)
				}
			}
		}
		if forwarded != 6 {
			t.Errorf("%d targets are passed on; the table lists 6", forwarded)
		}
	}
	// A route of an app that claims the dashboard hostname is left out (RefusedHosts): the render does not
	// fail, and is the one without that route.
	claimed, err := Render(adminBase(), []Route{rdRoute1("admin.example.com", "/webhook", "172.18.0.5:8080")}, nil)
	if err != nil {
		t.Fatalf("an app route on the dashboard hostname must be left out, not fail the render: %v", err)
	}
	if plain := rdRender(t, adminBase(), nil); !bytes.Equal(claimed, plain) {
		t.Errorf("an app route on the dashboard hostname must render nothing:\n%s", claimed)
	}
}

// A new ip_allowlist re-renders with exactly one webhook route, unchanged; a list that admits every
// address is still refused.
func TestRenderDashboardWebhookAcrossAllowlistChange(t *testing.T) {
	routes := []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080")}
	base := adminBase()
	first := rdRender(t, base, routes)
	base.AdminAllowlist = []string{"192.0.2.44"}
	second := rdRender(t, base, routes)
	rdDashboardInvariants(t, first, "admin.example.com", "127.0.0.1:9001")
	rdDashboardInvariants(t, second, "admin.example.com", "127.0.0.1:9001")
	a, b := rdRoutes(t, first), rdRoutes(t, second) // the ACME flag, the dot-segment block, the two allowlisted routes, the rest
	if toJSON(a[:2]) != toJSON(b[:2]) || toJSON(a[4:]) != toJSON(b[4:]) {
		t.Errorf("an allowlist change must alter only the two allowlisted dashboard routes")
	}
	if toJSON(a[2:4]) == toJSON(b[2:4]) {
		t.Error("control: the allowlisted routes should carry the new list")
	}
	if got := rdServe(t, second, rdReq{host: "admin.example.com", path: "/", tls: true, peer: "203.0.113.7"}); got.kind != "default" {
		t.Errorf("an address dropped from ip_allowlist got %s", got.kind)
	}
	base.AdminAllowlist = []string{"0.0.0.0/0"}
	if _, err := Render(base, routes, nil); err == nil {
		t.Error("a /0 allowlist must still fail the render")
	}
}
