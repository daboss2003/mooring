package edge

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The regular expressions the edge matches on the request target as sent go to Caddy as expression
// matchers (CEL), never as vars_regexp: Caddy before 2.11 expands placeholders in the value a
// vars_regexp reads, so a query of "{http.request.uri}" copies grew one request to hundreds of MB.

// uriPatterns are the patterns the renderer matches on {http.request.uri}.
var uriPatterns = map[string]string{
	"GuardTraversalPattern": GuardTraversalPattern,
	"acmeChallengeURI":      acmeChallengeURI,
	"webhookURI":            webhookURI,
	"apiDeployURI":          apiDeployURI,
}

// Each expression is exactly {http.request.uri}.matches("<pattern>") and reads back as the Go
// constant; the pattern holds nothing Caddy would rewrite (a "{" followed by a letter is a placeholder
// to Caddy anywhere in the expression, inside a string literal too) or CEL would read as an escape.
func TestURIMatchesExpression(t *testing.T) {
	for name, pat := range uriPatterns {
		expr := uriMatches(pat)
		if expr != rdCELMatches(pat) {
			t.Errorf("%s: expression %s, want %s", name, expr, rdCELMatches(pat))
		}
		if got, ok := rdExprPattern(expr); !ok || got != pat {
			t.Errorf("%s: expression %s reads back as %q (%v), want %q", name, expr, got, ok, pat)
		}
		if regexp.MustCompile(`\{[a-zA-Z]`).MatchString(pat) {
			t.Errorf("%s: %q has a placeholder-like \"{\"", name, pat)
		}
		for _, c := range []byte(pat) {
			if c < 0x20 || c > 0x7e {
				t.Errorf("%s: byte %#x is not printable ASCII", name, c)
			}
		}
		if _, err := regexp.Compile(pat); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The escaping itself: "\" and `"` are escaped, nothing else changes.
	if got, want := celString(`a\b"c{1,2}`), `"a\\b\"c{1,2}"`; got != want {
		t.Errorf("celString = %s, want %s", got, want)
	}
}

// Every matcher in every document the renderer emits is one Caddy evaluates without expanding a
// placeholder in a request value: no vars_regexp, a vars matcher only for the ACME flag's variable
// (Caddy compares the variable's value as set, expanding only its own "1"), header values without
// placeholders, and each expression one of uriMatches' for a known pattern.
func TestRenderNoPlaceholderExpandingMatchers(t *testing.T) {
	apex := "apps.example.com"
	catchAll := rdRoute1("*."+apex, "", "172.18.0.11:8080")
	catchAll.CatchAll = true
	plain := rdRoute1("plain.example.com", "", "172.18.0.6:8080")
	plain.PlainHTTP = true
	off := rdRoute1("off.example.com", "/static", "172.18.0.8:8080")
	off.GuardOff = true
	allow := rdRoute1("allow.example.com", "", "172.18.0.7:8080")
	allow.GuardAllow = []string{"/export.sql"}
	hsts := rdRoute1("hsts.example.com", "", "172.18.0.9:8080")
	hsts.HSTS, hsts.SecurityHeaders = true, true
	routes := []Route{rdRoute1("app.example.com", "", "172.18.0.5:8080"), plain, off, allow, hsts, catchAll,
		{AppID: "down", Hostname: "down.example.com", Upstream: "web:80", UpstreamScheme: "http", Enabled: true}}
	for _, trusted := range []bool{false, true} {
		for _, guardLog := range []bool{false, true} {
			base := apiBase()
			base.Wildcards = []WildcardCert{{Domain: apex, DNS01Provider: "cloudflare", DNS01Token: "tok"}}
			base.Blocked = prefixes("198.51.100.9/32")
			base.GuardLog, base.AccessLog = guardLog, true
			if trusted {
				base.TrustedProxies = []string{"2001:db8:dd::/48"}
			}
			for name, out := range map[string][]byte{
				"full":  rdRender(t, base, routes),
				"floor": rdRender(t, BootFloor(base), nil),
				"empty": rdRender(t, baseCfg(), nil),
			} {
				if bytes.Contains(out, []byte(`"vars_regexp"`)) {
					t.Fatalf("%s: vars_regexp in the document", name)
				}
				var doc map[string]any
				if err := json.Unmarshal(out, &doc); err != nil {
					t.Fatal(err)
				}
				seen := map[string]int{}
				for _, srv := range doc["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any) {
					checkMatchers(t, name, srv.(map[string]any)["routes"], seen)
				}
				if name == "full" {
					// Each pattern once (the webhook's twice: its redirect and its route), however many routes:
					// Caddy builds a CEL environment for every expression matcher.
					want := map[string]int{"GuardTraversalPattern": 1, "acmeChallengeURI": 1, "webhookURI": 2, "apiDeployURI": 1}
					delete(seen, "vars")
					if !reflect.DeepEqual(seen, want) {
						t.Errorf("%s: expressions %v, want %v", name, seen, want)
					}
				}
			}
		}
	}
}

// matcherKeys are the matchers the renderer may emit: none expands a placeholder in a request value.
var matcherKeys = []string{"host", "path", "path_regexp", "remote_ip", "client_ip", "method", "protocol", "header", "expression", "vars", "not"}

func checkMatchers(t *testing.T, doc string, routes any, seen map[string]int) {
	t.Helper()
	rs, _ := routes.([]any)
	for _, r := range rs {
		route := r.(map[string]any)
		sets, _ := route["match"].([]any)
		for _, s := range sets {
			checkMatcherSet(t, doc, s.(map[string]any), seen)
		}
		hs, _ := route["handle"].([]any)
		for _, h := range hs {
			if sub, ok := h.(map[string]any)["routes"]; ok {
				checkMatchers(t, doc, sub, seen)
			}
		}
	}
}

func checkMatcherSet(t *testing.T, doc string, m map[string]any, seen map[string]int) {
	t.Helper()
	for k, v := range m {
		if !slices.Contains(matcherKeys, k) {
			t.Fatalf("%s: matcher %q", doc, k)
		}
		switch k {
		case "header":
			for f, vals := range v.(map[string]any) {
				for _, val := range vals.([]any) {
					if strings.Contains(val.(string), "{") {
						t.Fatalf("%s: header matcher %s: %q has a placeholder", doc, f, val)
					}
				}
			}
		case "expression":
			expr := v.(string)
			re, ok := rdExprPattern(expr)
			found := ""
			for name, pat := range uriPatterns {
				if ok && re == pat && expr == uriMatches(pat) {
					found = name
				}
			}
			if found == "" {
				t.Fatalf("%s: expression %s is none of uriMatches'", doc, expr)
			}
			seen[found]++
		case "vars":
			// Only the ACME flag's variable, read by name (a "{" key would be a placeholder).
			if !reflect.DeepEqual(v, map[string]any{acmeChallengeVar: []any{"1"}}) {
				t.Fatalf("%s: vars matcher %v", doc, v)
			}
			seen["vars"]++
		case "not":
			for _, n := range v.([]any) {
				checkMatcherSet(t, doc, n.(map[string]any), seen)
			}
		}
	}
}

// The number of expression matchers does not grow with the routes, and the ACME flag route is the
// server's first, non-terminal, with exactly one variable handler, whenever a redirect reads it.
func TestRenderExpressionCountIsFixed(t *testing.T) {
	var routes []Route
	for i := 0; i < 40; i++ {
		routes = append(routes, rdRoute1("h"+strings.Repeat("x", i%3)+string(rune('a'+i%26))+".example.com", "/p"+string(rune('a'+i/26)), "172.18.0.5:8080"))
	}
	for _, n := range []int{1, 40} {
		out := rdRender(t, apiBase(), routes[:n])
		if got := bytes.Count(out, []byte(`"expression"`)); got != 5 {
			t.Errorf("%d routes: %d expression matchers, want 5", n, got)
		}
		rs := rawRoutes(t, out)
		if rs[0] != rdACMEFlag {
			t.Errorf("%d routes: first route %s, want the ACME flag", n, rs[0])
		}
		if got := bytes.Count(out, []byte(`"handler":"vars"`)) + bytes.Count(out, []byte(`"handler": "vars"`)); got != 1 {
			t.Errorf("%d routes: %d vars handlers", n, got)
		}
	}
	// No redirect, no flag: every route redirect_http: false and no dashboard.
	plain := rdRoute1("plain.example.com", "", "172.18.0.5:8080")
	plain.PlainHTTP = true
	if out := rdRender(t, baseCfg(), []Route{plain}); bytes.Contains(out, []byte(acmeChallengeVar)) {
		t.Errorf("an ACME flag without a redirect to read it:\n%s", out)
	}
}
