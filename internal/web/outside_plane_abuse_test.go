package web

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/apitoken"
	"github.com/daboss2003/mooring/internal/gitstore"
)

// Abuse tests for what a client outside ip_allowlist can reach. Such a client is let past the
// allowlist only as a webhook call (POST /webhook/<token>, POST /webhook/pr/<token>) or, from an
// API token's CIDR set, as an /api/v1 call. http.ServeMux routes on the ESCAPED path, segment by
// segment, so every decision here must be made on that text: /apps/..%2Fwebhook%2Fx/deploy
// decodes and cleans to /webhook/x/deploy and is routed to POST /apps/{project}/deploy.

const (
	planeTokenCIDR = "198.51.100.0/24" // the API token's CIDR set; outside ip_allowlist
	planeAPIPeer   = "198.51.100.5"
	planeOperator  = "203.0.113.7" // inside ip_allowlist
)

// planeOutsider is the n-th address that is outside ip_allowlist and every token CIDR.
func planeOutsider(n int) string { return fmt.Sprintf("100.64.%d.%d", n/250, n%250+1) }

// canary counts requests served by routes a test added to the full mux.
type canary struct{ hits atomic.Int64 }

func (c *canary) register(mux *http.ServeMux) {
	h := func(w http.ResponseWriter, _ *http.Request) {
		c.hits.Add(1)
		w.WriteHeader(299)
	}
	mux.HandleFunc("/canary/", h)
	mux.HandleFunc("POST /apps/{project}/canary", h)
	mux.HandleFunc("POST /webhook/{token}/canary/hit", h)
	mux.HandleFunc("GET /api/v1/canary", h)
	mux.HandleFunc("POST /api/v1/apps/{project}/canary", h)
}

type planeEnv struct {
	*testEnv
	token, secret string // the app "shop"'s webhook URL token and signing secret
	bearer        string // an API token valid from planeTokenCIDR with status:read
	canary        *canary
	h             http.Handler // the server's handler with the canary routes on the full mux
}

// newPlaneEnv is a server with the given ip_allowlist (203.0.113.0/24 when none is given), one
// connected app "shop" with a webhook, one API token bound to planeTokenCIDR, and canary routes.
// The outside-audit total budget is lifted so that a test can count one row per refusal; tests of
// the budget set it back.
func newPlaneEnv(t *testing.T, allowlist ...string) *planeEnv {
	t.Helper()
	if len(allowlist) == 0 {
		allowlist = []string{"203.0.113.0/24"}
	}
	e := buildServer(t, allowlist, false, nil, "")
	pe := &planeEnv{testEnv: e, canary: &canary{}}
	if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{
		Project: "shop", RepoURL: "https://github.com/o/shop.git", Ref: "refs/heads/main",
		ComposePath: "docker-compose.yml", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	var err error
	if pe.token, pe.secret, err = e.srv.gitStore.RotateWebhook(context.Background(), "shop"); err != nil {
		t.Fatal(err)
	}
	ts := apitoken.NewStore(e.srv.db)
	now := time.Now()
	m, err := apitoken.Mint([]string{"status:read"}, []string{planeTokenCIDR}, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Insert(context.Background(), m.Record, "test", now); err != nil {
		t.Fatal(err)
	}
	pe.bearer = m.Plaintext
	e.srv.apiTokens = ts
	sec := *e.srv.security()
	sec.tokenCIDRUnion = e.srv.activeTokenUnion(context.Background())
	if len(sec.tokenCIDRUnion) == 0 {
		t.Fatal("setup: no token CIDR union")
	}
	e.srv.sec.Store(&sec)
	e.srv.outsideAudit.total.limit = 1 << 20
	e.srv.outsideLimiter.limit = 1 << 20
	pe.h = e.srv.handler(pe.canary.register)
	return pe
}

type planeReq struct {
	method, target, client string
	viaEdge                bool // on the edge listener, the client in X-Forwarded-For
	hdr                    map[string]string
	body                   string
	cookies                []*http.Cookie
}

func (pe *planeEnv) do(q planeReq) *http.Response {
	r := httptest.NewRequest(q.method, q.target, strings.NewReader(q.body))
	if q.viaEdge {
		r.RemoteAddr = "127.0.0.1:40000"
		r.Header.Set("X-Forwarded-For", q.client)
		r = r.WithContext(withFromEdge(r.Context()))
	} else {
		r.RemoteAddr = net.JoinHostPort(q.client, "40000")
	}
	for k, v := range q.hdr {
		r.Header.Set(k, v)
	}
	for _, c := range q.cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	pe.h.ServeHTTP(rec, r)
	return rec.Result()
}

func (pe *planeEnv) rows(t *testing.T, action string) int {
	t.Helper()
	return len(secAuditRows(t, pe.testEnv, action))
}

// signedPushHdr is the header set of a correctly signed push-webhook call.
func signedPushHdr(secret, nonce string) map[string]string {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	return map[string]string{"X-Mooring-Timestamp": ts, "X-Mooring-Nonce": nonce, "X-Mooring-Signature": whSign(secret, ts, nonce)}
}

// signedPRHdr is the header set GitHub sends for body, signed with secret.
func signedPRHdr(secret, body, event string) map[string]string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(body))
	return map[string]string{"Content-Type": "application/json", "X-GitHub-Event": event, "X-Hub-Signature-256": "sha256=" + hex.EncodeToString(m.Sum(nil))}
}

// hostileWebhookTargets are request targets that are not a webhook path but that some reading of
// them (decoded, cleaned, case-folded, prefix-matched) takes for one. x is the token segment.
func hostileWebhookTargets(x string) []string {
	return []string{
		"/apps/..%2Fwebhook%2F" + x + "/deploy",
		"/apps/..%2Fwebhook%2F" + x + "/canary",
		"/apps/shop/services/..%2F..%2F..%2F..%2Fwebhook%2F" + x + "/restart",
		"/api/v1/apps/..%2F..%2F..%2F..%2Fwebhook%2F" + x + "/deploy",
		"/api/v1/apps/..%2F..%2F..%2F..%2Fwebhook%2F" + x + "/canary",
		"/canary/..%2Fwebhook%2F" + x,
		"/webhook%2F" + x,
		"/webhook/pr%2F" + x,
		"/login/..%2Fwebhook%2F" + x,
		"/apps/%2e%2e%2fwebhook%2f" + x + "/deploy",
		"/webhook/" + x + "/..%2f..%2flogin",
		"/webhook/%2e%2e/login",
		"/webhook/%2E%2E/login",
		"/webhook/" + x + "%2fy",
		"/webhook/" + x + "/",
		"/webhook/pr/" + x + "/",
		"/webhook//" + x,
		"//webhook/" + x,
		"/webhook/./" + x,
		"/./webhook/" + x,
		"/webhook/" + x + ";y",
		"/webhook/" + x + "%00",
		"/webhook/" + x + "%20",
		"/webhook/" + x + ".",
		"/webhook/%" + fmt.Sprintf("%02X", x[0]) + x[1:], // the token with its first byte encoded
		"/WEBHOOK/" + x,
		"/Webhook/pr/" + x,
		"/webhook/PR/" + x,
		"/webhook/pr/" + x + "/extra",
		"/webhook/" + x + "/extra",
		"/webhook/" + x + "/canary/hit",
		"/webhook/pr/pr/" + x,
		"/webhook/",
		"/webhook",
		"/webhook/pr/",
		"/webhook/pr",
		"/webhookx/" + x,
		"/apps/..%252Fwebhook%252F" + x + "/deploy", // double-encoded
		"/webhook%252F" + x,
		"/webhook/%252e%252e/login",
		"/webhook/../login", // raw, unencoded
		"/webhook/" + x + "/../../login",
		"/x/../webhook/" + x,
		"http://dash.example/webhook/" + x, // absolute-form
		"http://dash.example/apps/..%2Fwebhook%2F" + x + "/deploy",
		"/login", "/", "/apps", "/apps/shop/deploy", "/static/app.css", "/session/status", "/canary/x",
	}
}

// hostileAPITargets are request targets that are not under /api/v1/ on the mux but that some
// reading of them takes for it.
func hostileAPITargets() []string {
	return []string{
		"/apps/..%2Fapi%2Fv1%2Fx",
		"/apps/..%2Fapi%2Fv1%2Fx/deploy",
		"/apps/..%2Fapi%2Fv1%2Fx/canary",
		"/canary/..%2Fapi%2Fv1%2Fstatus",
		"/login/..%2Fapi%2Fv1%2Fstatus",
		"/api%2Fv1/status",
		"/api/v1%2Fstatus",
		"/api/v1/../login",
		"/api/v1/..%2Flogin",
		"/api/v1/%2e%2e/login",
		"/api/v1/apps/..%2F..%2F..%2Flogin",
		"/api/v1/apps/x%2Fy/deploy",
		"/api/v1/apps/..%2Fx/canary",
		"/api/v1/status%00",
		"/api/v1/status;x",
		"/api/v1/status/",
		"/api/v1//status",
		"/api//v1/status",
		"//api/v1/status",
		"/api/v1/./status",
		"/api/v1/",
		"/api/v1",
		"/API/V1/status",
		"/api/v1x/status",
		"/apps/..%252Fapi%252Fv1%252Fx",
		"/api/v1/%73tatus", // "status" with its first byte encoded
		"http://dash.example/api/v1/status",
		"/login", "/", "/apps", "/apps/shop", "/apps/shop/deploy", "/static/app.css", "/session/status", "/canary/x",
	}
}

// ABUSE: from outside ip_allowlist, every hostile target gets the allowlist's 404 and an
// allowlist_deny row, and reaches no handler: not the canary, not a webhook handler (no
// git_webhook row), not the API (no api_request row), not the session loader.
func TestAbuseOutsiderHostileTargetsNeverReachAHandler(t *testing.T) {
	pe := newPlaneEnv(t)
	bogus := &http.Cookie{Name: pe.srv.cookieName(), Value: "no-such-session"}
	n := 0
	for _, x := range []string{"x", pe.token} {
		for _, target := range hostileWebhookTargets(x) {
			for _, method := range []string{"POST", "GET"} {
				for _, viaEdge := range []bool{false, true} {
					n++
					before := pe.rows(t, "allowlist_deny")
					resp := pe.do(planeReq{method: method, target: target, client: planeOutsider(n), viaEdge: viaEdge, cookies: []*http.Cookie{bogus},
						hdr: map[string]string{"Authorization": "Bearer " + pe.bearer}})
					if resp.StatusCode != http.StatusNotFound || readBody(resp) != "404 page not found\n" {
						t.Errorf("%s %s (edge=%v) from outside ip_allowlist: status %d, want the allowlist's 404", method, target, viaEdge, resp.StatusCode)
					}
					if got := pe.rows(t, "allowlist_deny") - before; got != 1 {
						t.Errorf("%s %s (edge=%v): %d allowlist_deny rows, want 1", method, target, viaEdge, got)
					}
					if sc := resp.Header.Values("Set-Cookie"); len(sc) != 0 {
						t.Errorf("%s %s: answered Set-Cookie %v", method, target, sc)
					}
				}
			}
		}
	}
	if hits := pe.canary.hits.Load(); hits != 0 {
		t.Errorf("%d requests from outside ip_allowlist reached a canary route", hits)
	}
	if got := pe.rows(t, "git_webhook") + pe.rows(t, "api_request"); got != 0 {
		t.Errorf("%d rows written by a webhook or API handler", got)
	}
	if keys := limiterKeys(pe.srv.webhookRL); len(keys) != 0 {
		t.Errorf("%d per-token limiter keys", len(keys))
	}
	// Control: the real webhook paths do reach their handlers (known token, no signature: 401;
	// previews off: the PR handler's 404, recorded as such), with a query string too.
	for _, target := range []string{"/webhook/" + pe.token, "/webhook/" + pe.token + "?x=1"} {
		if resp := pe.do(planeReq{method: "POST", target: target, client: planeOutsider(n + 1)}); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("POST %s: status %d, want the handler's 401", target, resp.StatusCode)
		}
	}
	before := pe.rows(t, "allowlist_deny")
	if resp := pe.do(planeReq{method: "POST", target: "/webhook/pr/" + pe.token, client: planeOutsider(n + 2)}); resp.StatusCode != http.StatusNotFound {
		t.Errorf("POST /webhook/pr/<token>: status %d, want the handler's 404", resp.StatusCode)
	}
	if pe.rows(t, "allowlist_deny") != before || pe.rows(t, "git_webhook") != 3 {
		t.Errorf("the real webhook paths did not reach their handlers: %d git_webhook rows", pe.rows(t, "git_webhook"))
	}
}

// ABUSE: the same for the /api/v1 gate. A client inside an API token's CIDR set but outside
// ip_allowlist gets the allowlist's 404 for every target that the mux does not route under
// /api/v1/, including every webhook-shaped one, even with a valid bearer.
func TestAbuseTokenCIDRPeerHostileTargetsNeverReachAHandler(t *testing.T) {
	pe := newPlaneEnv(t)
	bogus := &http.Cookie{Name: pe.srv.cookieName(), Value: "no-such-session"}
	targets := append(hostileAPITargets(), hostileWebhookTargets("x")...)
	for i, target := range targets {
		for _, method := range []string{"GET", "POST"} {
			if method == "POST" && strings.HasPrefix(target, "/webhook/") && webhookPathText(target) {
				continue
			}
			for _, viaEdge := range []bool{false, true} {
				client := fmt.Sprintf("198.51.100.%d", i%200+1)
				before := pe.rows(t, "allowlist_deny")
				resp := pe.do(planeReq{method: method, target: target, client: client, viaEdge: viaEdge, cookies: []*http.Cookie{bogus},
					hdr: map[string]string{"Authorization": "Bearer " + pe.bearer}})
				if resp.StatusCode != http.StatusNotFound || readBody(resp) != "404 page not found\n" {
					t.Errorf("%s %s (edge=%v) from a token CIDR: status %d (Location %q), want the allowlist's 404", method, target, viaEdge, resp.StatusCode, resp.Header.Get("Location"))
				}
				if got := pe.rows(t, "allowlist_deny") - before; got != 1 {
					t.Errorf("%s %s (edge=%v): %d allowlist_deny rows, want 1", method, target, viaEdge, got)
				}
				if sc := resp.Header.Values("Set-Cookie"); len(sc) != 0 {
					t.Errorf("%s %s: answered Set-Cookie %v", method, target, sc)
				}
			}
		}
	}
	if hits := pe.canary.hits.Load(); hits != 0 {
		t.Errorf("%d requests from a token CIDR reached a canary route", hits)
	}
	if got := pe.rows(t, "git_webhook") + pe.rows(t, "api_request") + pe.rows(t, "api_token_use"); got != 0 {
		t.Errorf("%d rows written by a webhook or API handler", got)
	}
	// Control: the API itself is served from that address — and not from an address outside
	// every token CIDR.
	if resp := pe.do(planeReq{method: "GET", target: "/api/v1/status", client: planeAPIPeer, hdr: map[string]string{"Authorization": "Bearer " + pe.bearer}}); resp.StatusCode != http.StatusOK {
		t.Errorf("GET /api/v1/status with a valid bearer from its CIDR: status %d, want 200", resp.StatusCode)
	}
	if resp := pe.do(planeReq{method: "GET", target: "/api/v1/status?x=1", client: planeAPIPeer}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /api/v1/status with no bearer from a token CIDR: status %d, want 401", resp.StatusCode)
	}
	if resp := pe.do(planeReq{method: "GET", target: "/api/v1/status", client: planeOutsider(1), hdr: map[string]string{"Authorization": "Bearer " + pe.bearer}}); resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /api/v1/status from outside every token CIDR: status %d, want 404", resp.StatusCode)
	}
}

var webhookRouteRe = regexp.MustCompile(`^/webhook/(pr/)?[^/]+$`)

// webhookPathText reports whether target, taken literally, is /webhook/<x> or /webhook/pr/<x>
// with one plain segment (used only to skip the legitimate shape in a hostile table).
func webhookPathText(target string) bool {
	rest := strings.TrimPrefix(strings.TrimPrefix(target, "/webhook/"), "pr/")
	return rest != "" && !strings.ContainsAny(rest, "/%;.?")
}

// ABUSE: the barrier does not depend on the path predicates. A request that carries the webhook
// plane — however it got it — is served by a mux that holds the two webhook routes and nothing
// else: every other target, on every method, is answered by that mux (404, or its 405 / path
// redirect), never by a page, the login, a static file, the API, /healthz or a canary route, and
// never with a session loaded.
func TestAbuseWebhookPlaneReachesOnlyTheTwoWebhookHandlers(t *testing.T) {
	pe := newPlaneEnv(t, "127.0.0.1/32", "203.0.113.0/24")
	sess, _ := pe.detLogin(t, "operator")
	bogus := &http.Cookie{Name: pe.srv.cookieName(), Value: "no-such-session"}
	old := time.Now().Add(-90 * time.Second).Unix()
	if _, err := pe.srv.db.ExecContext(context.Background(), `UPDATE sessions SET last_seen_at = ?`, old); err != nil {
		t.Fatal(err)
	}
	router := pe.srv.planeRouter(pe.canary.register)
	send := func(p plane, method, target string) *http.Response {
		r := httptest.NewRequest(method, target, strings.NewReader(""))
		r.Header.Set("Authorization", "Bearer "+pe.bearer)
		r.AddCookie(sess)
		r.AddCookie(bogus)
		ctx := withPlane(withClientIP(r.Context(), netip.MustParseAddr(planeAPIPeer)), p)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, r.WithContext(ctx))
		return rec.Result()
	}
	muxOwn := map[int]bool{http.StatusNotFound: true, http.StatusMethodNotAllowed: true, http.StatusMovedPermanently: true, http.StatusTemporaryRedirect: true}

	targets := append(hostileWebhookTargets("x"), hostileWebhookTargets(pe.token)...)
	targets = append(targets, hostileAPITargets()...)
	targets = append(targets, "/healthz", "/api/v1/status", "/api/v1/canary", "/api/v1/apps/shop/deploy", "/api/v1/apps/shop/canary",
		"/logout", "/settings/api-tokens", "/apps/shop/canary", "/static/theme.css")
	methods := []string{"GET", "POST", "HEAD", "PUT", "DELETE"}

	// Control: the same requests on the full plane do reach those handlers, so the checks below
	// can see a breach.
	if resp := send(planeFull, "GET", "/"); resp.StatusCode != http.StatusOK {
		t.Fatalf("control: GET / on the full plane: status %d", resp.StatusCode)
	}
	if resp := send(planeFull, "POST", "/apps/..%2Fwebhook%2Fx/canary"); resp.StatusCode != 299 || pe.canary.hits.Load() != 1 {
		t.Fatalf("control: the canary route is not reachable on the full plane (status %d)", resp.StatusCode)
	}
	pe.canary.hits.Store(0)
	if _, err := pe.srv.db.ExecContext(context.Background(), `UPDATE sessions SET last_seen_at = ?`, old); err != nil {
		t.Fatal(err)
	}

	for _, target := range targets {
		for _, method := range methods {
			// The webhook plane.
			// decoded is the path as a handler reads it. The two webhook routes are the only ones
			// whose decoded path is /webhook/<one segment> or /webhook/pr/<one segment>.
			decoded := httptest.NewRequest(method, target, nil).URL.Path
			resp := send(planeWebhook, method, target)
			if !muxOwn[resp.StatusCode] && !webhookRouteRe.MatchString(decoded) {
				t.Errorf("webhook plane: %s %s: status %d — served by a handler other than the two webhook handlers", method, target, resp.StatusCode)
			}
			if sc := resp.Header.Values("Set-Cookie"); len(sc) != 0 {
				t.Errorf("webhook plane: %s %s: Set-Cookie %v", method, target, sc)
			}
			// The API plane: anything a handler answers is under /api/v1/ on the mux.
			resp = send(planeAPI, method, target)
			if !muxOwn[resp.StatusCode] && !strings.HasPrefix(decoded, "/api/v1/") {
				t.Errorf("API plane: %s %s: status %d — served by a handler outside /api/v1", method, target, resp.StatusCode)
			}
			if sc := resp.Header.Values("Set-Cookie"); len(sc) != 0 {
				t.Errorf("API plane: %s %s: Set-Cookie %v", method, target, sc)
			}
			// The health plane serves GET /healthz only; a request with no plane, nothing.
			resp = send(planeHealth, method, target)
			if !muxOwn[resp.StatusCode] && !(target == "/healthz" && (method == "GET" || method == "HEAD")) {
				t.Errorf("health plane: %s %s: status %d", method, target, resp.StatusCode)
			}
			if resp = send(planeNone, method, target); resp.StatusCode != http.StatusNotFound {
				t.Errorf("no plane: %s %s: status %d, want 404", method, target, resp.StatusCode)
			}
			if resp = send(plane(99), method, target); resp.StatusCode != http.StatusNotFound {
				t.Errorf("unknown plane: %s %s: status %d, want 404", method, target, resp.StatusCode)
			}
		}
	}
	if hits := pe.canary.hits.Load(); hits != 0 {
		t.Errorf("%d requests outside the full plane reached a canary route", hits)
	}
	if got := sessionLastSeen(t, pe.testEnv); got != old {
		t.Errorf("a request outside the full plane advanced the session's last_seen by %ds", got-old)
	}
	// The two webhook handlers are what the webhook plane serves.
	if resp := send(planeWebhook, "POST", "/webhook/"+pe.token); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("webhook plane: POST /webhook/<token>: status %d, want the handler's 401", resp.StatusCode)
	}
	if err := pe.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
		t.Fatal(err)
	}
	if resp := send(planeWebhook, "POST", "/webhook/pr/"+pe.token); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("webhook plane: POST /webhook/pr/<token>: status %d, want the PR handler's 401", resp.StatusCode)
	}
	// The API plane serves the API (a session cookie is refused there, never loaded).
	if resp := send(planeAPI, "GET", "/api/v1/status"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("API plane: GET /api/v1/status with a session cookie: status %d, want 401", resp.StatusCode)
	}
}

// ABUSE: nothing a client normalises can hide a case. The same targets, written byte for byte on a
// TCP connection to a real HTTP server, from a peer outside ip_allowlist: 404 from the allowlist
// (or 400 from net/http itself for a target it cannot parse), never a handler.
func TestAbuseHostileTargetsOverRawTCP(t *testing.T) {
	pe := newPlaneEnv(t)                        // the test's peer, 127.0.0.1, is outside 203.0.113.0/24
	pe.srv.outsideAudit.perAddr.limit = 1 << 20 // every request here is from one address
	srv := httptest.NewServer(pe.h)
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	status := func(method, target string) int {
		t.Helper()
		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: dash.example\r\nAuthorization: Bearer %s\r\nCookie: %s=no-such-session\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			method, target, pe.bearer, pe.srv.cookieName()); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatalf("%s %q: no status line: %v", method, target, err)
		}
		parts := strings.SplitN(line, " ", 3)
		if len(parts) < 2 {
			t.Fatalf("%s %q: status line %q", method, target, line)
		}
		code, _ := strconv.Atoi(parts[1])
		return code
	}
	rawOnly := []string{
		"/webhook/../login", "/webhook/x/../../login", "/webhook/" + pe.token + "/..", "/webhook/" + pe.token + "/.",
		"/webhook/\x00", "/webhook/" + pe.token + "\x00", "/webhook/x y", "/webhook/" + pe.token + "#frag", "/webhook/" + pe.token + "\\",
		"/webhook/" + pe.token + "%", "/webhook/%zz", "*", "dash.example:443", "webhook/" + pe.token,
		"//dash.example/webhook/" + pe.token, "https://dash.example/webhook/" + pe.token + "?x",
		"/webhook/" + pe.token + "/%2e%2e/%2e%2e/login", "/apps/..%2fwebhook%2f" + pe.token + "/deploy",
		"/api/v1/../login", "/api/v1/status/..%2f..%2f..%2flogin",
	}
	run := func(what string, targets []string) {
		for _, target := range targets {
			for _, method := range []string{"POST", "GET"} {
				before := pe.rows(t, "allowlist_deny")
				code := status(method, target)
				if code != http.StatusNotFound && code != http.StatusBadRequest {
					t.Errorf("%s: %s %q over TCP: status %d, want 404 (or net/http's 400)", what, method, target, code)
				}
				if code == http.StatusNotFound && pe.rows(t, "allowlist_deny") != before+1 {
					t.Errorf("%s: %s %q over TCP: 404 without an allowlist_deny row", what, method, target)
				}
			}
		}
	}
	all := append(hostileWebhookTargets("x"), hostileWebhookTargets(pe.token)...)
	all = append(all, rawOnly...)
	run("outside every gate", all)
	if code := status("POST", "/webhook/"+pe.token); code != http.StatusUnauthorized {
		t.Errorf("control: POST /webhook/<token> over TCP: status %d, want the handler's 401", code)
	}
	gw := pe.rows(t, "git_webhook")

	// The same peer inside a token CIDR: the API is served, nothing else is.
	sec := *pe.srv.security()
	sec.tokenCIDRUnion = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	pe.srv.sec.Store(&sec)
	var apiSet []string
	for _, target := range append(append(hostileAPITargets(), all...), rawOnly...) {
		if target != "/webhook/"+pe.token && target != "/webhook/pr/"+pe.token {
			apiSet = append(apiSet, target)
		}
	}
	run("inside a token CIDR", apiSet)
	if code := status("GET", "/api/v1/status"); code != http.StatusUnauthorized { // the request carries a cookie
		t.Errorf("control: GET /api/v1/status over TCP from a token CIDR: status %d, want the API's 401", code)
	}
	if hits := pe.canary.hits.Load(); hits != 0 {
		t.Errorf("%d raw requests reached a canary route", hits)
	}
	if pe.rows(t, "git_webhook") != gw || pe.rows(t, "api_request") != 1 {
		t.Errorf("hostile raw requests wrote handler rows: git_webhook +%d, api_request %d (want 0 and the control's 1)", pe.rows(t, "git_webhook")-gw, pe.rows(t, "api_request"))
	}
}

// The predicates decide on the escaped path, the text the mux routes on. Each request here sets
// URL.Path and URL.RawPath explicitly.
func TestStrictPathPredicates(t *testing.T) {
	tok := strings.Repeat("a", 42) + "_"
	req := func(method, decoded, raw, requestURI string) *http.Request {
		r := httptest.NewRequest(method, "/", nil)
		r.URL.Path, r.URL.RawPath, r.RequestURI = decoded, raw, requestURI
		return r
	}
	for _, c := range []struct {
		decoded, raw, uri string
		webhook, api      bool
	}{
		{"/webhook/" + tok, "", "/webhook/" + tok, true, false},
		{"/webhook/pr/" + tok, "", "/webhook/pr/" + tok, true, false},
		{"/webhook/" + tok, "", "/webhook/" + tok + "?a=b", true, false},
		{"/webhook/" + tok, "", "", true, false}, // no RequestURI: not through the HTTP server
		{"/api/v1/status", "", "/api/v1/status", false, true},
		{"/api/v1/apps/shop/deploy", "", "/api/v1/apps/shop/deploy?x", false, true},
		// The decoded path looks right; the escaped one is what the mux routes.
		{"/apps/../webhook/" + tok, "/apps/..%2Fwebhook%2F" + tok, "/apps/..%2Fwebhook%2F" + tok, false, false},
		{"/webhook/" + tok, "/webhook/%61" + tok[1:], "/webhook/%61" + tok[1:], false, false},
		{"/webhook/" + tok, "/webhook%2F" + tok, "/webhook%2F" + tok, false, false},
		{"/apps/../api/v1/x", "/apps/..%2Fapi%2Fv1%2Fx", "/apps/..%2Fapi%2Fv1%2Fx", false, false},
		{"/api/v1/status", "/api/v1/%73tatus", "/api/v1/%73tatus", false, false},
		// The same with no RequestURI to compare: the escaped path alone decides.
		{"/webhook/" + tok, "/webhook/%61" + tok[1:], "", false, false},
		{"/api/v1/status", "/api/v1/%73tatus", "", false, false},
		{"/api/v1/apps/x/y/deploy", "/api/v1/apps/x%2Fy/deploy", "/api/v1/apps/x%2Fy/deploy", false, false},
		// Not clean.
		{"/webhook/" + tok + "/", "", "/webhook/" + tok + "/", false, false},
		{"/webhook//" + tok, "", "/webhook//" + tok, false, false},
		{"/webhook/./" + tok, "", "/webhook/./" + tok, false, false},
		{"/x/../webhook/" + tok, "", "/x/../webhook/" + tok, false, false},
		{"/api/v1/../login", "", "/api/v1/../login", false, false},
		{"/api/v1/status/", "", "/api/v1/status/", false, false},
		{"/api/v1//status", "", "/api/v1//status", false, false},
		{"/api/v1/", "", "/api/v1/", false, false},
		{"/api/v1", "", "/api/v1", false, false},
		// Bytes outside the plain set.
		{"/webhook/" + tok + ";y", "", "/webhook/" + tok + ";y", false, false},
		{"/api/v1/status;x", "", "/api/v1/status;x", false, false},
		{"/api/v1/st atus", "", "/api/v1/st atus", false, false},
		{"/api/v1/status\x00", "", "/api/v1/status\x00", false, false},
		// The token's form.
		{"/webhook/" + tok[:42], "", "/webhook/" + tok[:42], false, false},
		{"/webhook/" + tok + "a", "", "/webhook/" + tok + "a", false, false},
		{"/webhook/" + tok[:42] + ".", "", "/webhook/" + tok[:42] + ".", false, false},
		{"/webhook/pr/" + tok + "/extra", "", "/webhook/pr/" + tok + "/extra", false, false},
		{"/webhook/pr/pr/" + tok, "", "/webhook/pr/pr/" + tok, false, false},
		{"/webhook/", "", "/webhook/", false, false},
		{"/WEBHOOK/" + tok, "", "/WEBHOOK/" + tok, false, false},
		{"/API/v1/status", "", "/API/v1/status", false, false},
		// The request target is not that path.
		{"/webhook/" + tok, "", "/login", false, false},
		{"/webhook/" + tok, "", "/webhook/" + tok + "x", false, false},
		{"/webhook/" + tok, "", "http://dash.example/webhook/" + tok, false, false},
		{"/api/v1/status", "", "/api/v1/statusx", false, false},
		{"/api/v1/status", "", "/apps/..%2Fapi%2Fv1%2Fstatus", false, false},
		{"", "", "", false, false},
		{"webhook/" + tok, "", "webhook/" + tok, false, false},
	} {
		r := req("POST", c.decoded, c.raw, c.uri)
		if got := webhookPath(r); got != c.webhook {
			t.Errorf("webhookPath(Path %q, RawPath %q, RequestURI %q) = %v, want %v", c.decoded, c.raw, c.uri, got, c.webhook)
		}
		if got := apiPath(r); got != c.api {
			t.Errorf("apiPath(Path %q, RawPath %q, RequestURI %q) = %v, want %v", c.decoded, c.raw, c.uri, got, c.api)
		}
	}
	// An absolute-form URL is refused whatever RequestURI says.
	r := req("POST", "/webhook/"+tok, "", "")
	r.URL.Scheme, r.URL.Host = "http", "dash.example"
	if webhookPath(r) {
		t.Error("webhookPath accepted a URL with a scheme and host")
	}
	r = req("GET", "/api/v1/status", "", "")
	r.URL.Host = "dash.example"
	if apiPath(r) {
		t.Error("apiPath accepted a URL with a host")
	}
}

// ABUSE: a client outside ip_allowlist that is admitted to the API by a token's CIDR set never
// has a session loaded: a live cookie is not kept alive, a dead one is not answered with a
// clearing Set-Cookie. The same holds on /healthz, which every address may call.
func TestAbuseNoSessionOutsideTheAllowlist(t *testing.T) {
	pe := newPlaneEnv(t, "127.0.0.1/32", "203.0.113.0/24")
	sess, _ := pe.detLogin(t, "operator")
	bogus := &http.Cookie{Name: pe.srv.cookieName(), Value: "no-such-session"}
	old := time.Now().Add(-90 * time.Second).Unix()
	setOld := func() {
		if _, err := pe.srv.db.ExecContext(context.Background(), `UPDATE sessions SET last_seen_at = ?`, old); err != nil {
			t.Fatal(err)
		}
	}
	// Control: from inside ip_allowlist both effects exist.
	setOld()
	if resp := pe.do(planeReq{method: "GET", target: "/", client: "127.0.0.1", cookies: []*http.Cookie{sess}}); resp.StatusCode != http.StatusOK || sessionLastSeen(t, pe.testEnv) == old {
		t.Fatalf("control: GET / from inside ip_allowlist: status %d, last_seen advanced = %v", resp.StatusCode, sessionLastSeen(t, pe.testEnv) != old)
	}
	if resp := pe.do(planeReq{method: "GET", target: "/login", client: "127.0.0.1", cookies: []*http.Cookie{bogus}}); len(resp.Header.Values("Set-Cookie")) == 0 {
		t.Fatal("control: a dead cookie from inside ip_allowlist was not cleared")
	}
	for _, c := range []struct {
		method, target, client string
		want                   int
	}{
		{"GET", "/api/v1/status", planeAPIPeer, http.StatusUnauthorized},
		{"POST", "/api/v1/apps/shop/deploy", planeAPIPeer, http.StatusUnauthorized},
		{"GET", "/api/v1/nothing", planeAPIPeer, http.StatusNotFound},
		{"GET", "/healthz", planeOutsider(1), http.StatusOK},
		{"POST", "/healthz", planeOutsider(2), http.StatusMethodNotAllowed},
		{"GET", "/healthz", planeAPIPeer, http.StatusOK},
		{"GET", "/healthz", "127.0.0.1", http.StatusOK},
		{"POST", "/webhook/" + pe.token, planeOutsider(3), http.StatusUnauthorized},
		{"POST", "/webhook/" + pe.token, "127.0.0.1", http.StatusUnauthorized},
	} {
		setOld()
		for _, ck := range []*http.Cookie{sess, bogus} {
			resp := pe.do(planeReq{method: c.method, target: c.target, client: c.client, cookies: []*http.Cookie{ck}})
			if resp.StatusCode != c.want {
				t.Errorf("%s %s from %s: status %d, want %d", c.method, c.target, c.client, resp.StatusCode, c.want)
			}
			if sc := resp.Header.Values("Set-Cookie"); len(sc) != 0 {
				t.Errorf("%s %s from %s: answered Set-Cookie %v", c.method, c.target, c.client, sc)
			}
		}
		if got := sessionLastSeen(t, pe.testEnv); got != old {
			t.Errorf("%s %s from %s advanced the session's last_seen by %ds", c.method, c.target, c.client, got-old)
		}
	}
}

// ABUSE: every audit row a client outside ip_allowlist can cause without valid credentials comes
// out of the outside-audit budget: at most outsideAuditPerAddr a minute for one address.
func TestAbuseUnauthenticatedOutsiderAuditRowsAreBudgeted(t *testing.T) {
	const flood = 120
	prBody := `{"action":"opened","number":1}`
	for _, c := range []struct {
		name    string
		action  string
		detail  string
		status  int
		prepare func(t *testing.T, pe *planeEnv)
		req     func(pe *planeEnv, i int) planeReq
	}{
		{name: "push webhook, no signature", action: "git_webhook", detail: "bad signature", status: http.StatusUnauthorized,
			req: func(pe *planeEnv, _ int) planeReq {
				return planeReq{method: "POST", target: "/webhook/" + pe.token, client: planeOutsider(1)}
			}},
		{name: "push webhook, wrong signature", action: "git_webhook", detail: "bad signature", status: http.StatusUnauthorized,
			req: func(pe *planeEnv, i int) planeReq {
				return planeReq{method: "POST", target: "/webhook/" + pe.token, client: planeOutsider(1), hdr: signedPushHdr("not-the-signing-value", fmt.Sprint("n", i))}
			}},
		{name: "push webhook, replayed signature", action: "git_webhook", detail: "replayed nonce", status: http.StatusConflict,
			prepare: func(t *testing.T, pe *planeEnv) {
				holdGitGate(t, pe.testEnv)
				hdr := signedPushHdr(pe.secret, "captured")
				if resp := pe.do(planeReq{method: "POST", target: "/webhook/" + pe.token, client: planeOutsider(9), hdr: hdr}); resp.StatusCode != http.StatusAccepted {
					t.Fatalf("the signed call: status %d, want 202", resp.StatusCode)
				}
			},
			req: func(pe *planeEnv, _ int) planeReq {
				return planeReq{method: "POST", target: "/webhook/" + pe.token, client: planeOutsider(1), hdr: signedPushHdr(pe.secret, "captured")}
			}},
		{name: "PR webhook, previews off", action: "git_webhook", detail: "previews not enabled", status: http.StatusNotFound,
			req: func(pe *planeEnv, _ int) planeReq {
				return planeReq{method: "POST", target: "/webhook/pr/" + pe.token, client: planeOutsider(1), body: prBody, hdr: signedPRHdr("not-the-signing-value", prBody, "pull_request")}
			}},
		{name: "PR webhook, wrong signature", action: "git_webhook", detail: "bad signature", status: http.StatusUnauthorized,
			prepare: func(t *testing.T, pe *planeEnv) {
				if err := pe.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
					t.Fatal(err)
				}
			},
			req: func(pe *planeEnv, _ int) planeReq {
				return planeReq{method: "POST", target: "/webhook/pr/" + pe.token, client: planeOutsider(1), body: prBody, hdr: signedPRHdr("not-the-signing-value", prBody, "pull_request")}
			}},
		{name: "unknown webhook token", action: "git_webhook", detail: "unknown token", status: http.StatusNotFound,
			req: func(_ *planeEnv, i int) planeReq {
				return planeReq{method: "POST", target: "/webhook/" + fmt.Sprintf("%043d", i), client: planeOutsider(1)}
			}},
		{name: "API, no bearer", action: "api_request", detail: "missing or malformed bearer", status: http.StatusUnauthorized,
			req: func(_ *planeEnv, _ int) planeReq {
				return planeReq{method: "GET", target: "/api/v1/status", client: planeAPIPeer}
			}},
		{name: "API, malformed bearer", action: "api_request", detail: "missing or malformed bearer", status: http.StatusUnauthorized,
			req: func(_ *planeEnv, _ int) planeReq {
				return planeReq{method: "POST", target: "/api/v1/apps/shop/deploy", client: planeAPIPeer, hdr: map[string]string{"Authorization": "Bearer nonsense"}}
			}},
		{name: "API, session cookie", action: "api_request", detail: "session cookie presented", status: http.StatusUnauthorized,
			req: func(pe *planeEnv, _ int) planeReq {
				return planeReq{method: "GET", target: "/api/v1/status", client: planeAPIPeer, cookies: []*http.Cookie{{Name: pe.srv.cookieName(), Value: "anything"}}}
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			pe := newPlaneEnv(t)
			pe.srv.outsideAudit.total.limit = outsideAuditTotal
			if c.prepare != nil {
				c.prepare(t, pe)
			}
			before := pe.rows(t, c.action)
			for i := 0; i < flood; i++ {
				if resp := pe.do(c.req(pe, i)); resp.StatusCode != c.status {
					t.Fatalf("request %d: status %d, want %d", i, resp.StatusCode, c.status)
				}
			}
			rows := secAuditRows(t, pe.testEnv, c.action)[before:]
			if len(rows) == 0 || len(rows) > outsideAuditPerAddr {
				t.Fatalf("%d refused requests from one address wrote %d %s rows, want 1..%d", flood, len(rows), c.action, outsideAuditPerAddr)
			}
			for _, r := range rows {
				if !strings.Contains(r.Detail, c.detail) || r.Outcome != "deny" {
					t.Errorf("row %+v, want a deny with %q", r, c.detail)
				}
			}
			if last := rows[len(rows)-1].Detail; !strings.Contains(last, "not recorded for up to a minute") {
				t.Errorf("the last row does not say that later ones are missing: %q", last)
			}
			// Many addresses share the total budget.
			for i := 0; i < flood; i++ {
				q := c.req(pe, flood+i)
				if c.action == "api_request" {
					q.client = fmt.Sprintf("198.51.100.%d", i+10)
				} else {
					q.client = planeOutsider(100 + i)
				}
				pe.do(q)
			}
			total := pe.rows(t, "git_webhook") + pe.rows(t, "api_request") + pe.rows(t, "allowlist_deny")
			if total-before > outsideAuditTotal+1 { // +1: the prepared, signed call's own row
				t.Errorf("refusals from %d addresses left %d rows, want at most the total budget %d", flood+1, total-before, outsideAuditTotal)
			}
		})
	}
}

// Events of callers inside ip_allowlist, and of callers that did authenticate, are recorded as
// before: one row per refusal, one per accepted call. The exception is a valid API token's own
// denials (wrong scope, outside its CIDR set): one row per token and kind of denial per window,
// like its successes (TestAbuse_ValidTokenDenialsAreDeduplicated).
func TestAllowlistedAndAuthenticatedEventsAreAllRecorded(t *testing.T) {
	pe := newPlaneEnv(t)
	pe.srv.outsideAudit.total.limit = outsideAuditTotal
	holdGitGate(t, pe.testEnv)
	const n = 12
	for i := 0; i < n; i++ {
		// An operator's address: unsigned webhook calls and API calls with no bearer.
		if resp := pe.do(planeReq{method: "POST", target: "/webhook/" + pe.token, client: planeOperator}); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("allowlisted unsigned webhook call: status %d", resp.StatusCode)
		}
		if resp := pe.do(planeReq{method: "GET", target: "/api/v1/status", client: planeOperator}); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("allowlisted API call with no bearer: status %d", resp.StatusCode)
		}
		// An outside sender with the secret: every accepted call is recorded.
		if resp := pe.do(planeReq{method: "POST", target: "/webhook/" + pe.token, client: planeOutsider(1), hdr: signedPushHdr(pe.secret, fmt.Sprint("ok", i))}); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("signed webhook call %d: status %d", i, resp.StatusCode)
		}
		// An outside API caller with a valid bearer and no scope for the route: recorded once.
		if resp := pe.do(planeReq{method: "GET", target: "/api/v1/audit", client: planeAPIPeer, hdr: map[string]string{"Authorization": "Bearer " + pe.bearer}}); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("valid bearer without the scope: status %d, want 403", resp.StatusCode)
		}
	}
	var badSig, accepted int
	for _, r := range secAuditRows(t, pe.testEnv, "git_webhook") {
		switch {
		case strings.HasPrefix(r.Detail, "bad signature"):
			badSig++
		case r.Outcome == "ok":
			accepted++
		}
	}
	var noBearer, noScope int
	for _, r := range secAuditRows(t, pe.testEnv, "api_request") {
		switch {
		case strings.HasPrefix(r.Detail, "missing or malformed bearer"):
			noBearer++
		case strings.HasPrefix(r.Detail, "token lacks scope"):
			noScope++
		}
	}
	if badSig != n || accepted != n || noBearer != n || noScope != 1 {
		t.Errorf("rows: bad signature %d, accepted %d, no bearer %d, no scope %d; want %d each and 1 for the scope denials", badSig, accepted, noBearer, noScope, n)
	}
}

// ABUSE: knowing only the webhook URL does not let anyone spend the sender's budget. Unsigned and
// wrongly signed calls are not counted against the 30-a-minute budget of the token; replays of a
// captured signed call are refused and not counted either.
func TestAbuseUnsignedFloodDoesNotLimitTheSignedSender(t *testing.T) {
	pe := newPlaneEnv(t)
	holdGitGate(t, pe.testEnv)
	if err := pe.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
		t.Fatal(err)
	}
	const attacker, ci = "100.64.9.9", "100.64.8.8"
	prBody := `{"zen":"x","hook_id":1}`
	push, pr := "/webhook/"+pe.token, "/webhook/pr/"+pe.token

	// One signed call of each kind, which the attacker captures.
	captured := signedPushHdr(pe.secret, "captured")
	if resp := pe.do(planeReq{method: "POST", target: push, client: ci, hdr: captured}); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("signed push: status %d, want 202", resp.StatusCode)
	}
	nonces := len(pe.srv.webhookSeen.seen)
	for i := 0; i < 100; i++ {
		if resp := pe.do(planeReq{method: "POST", target: push, client: attacker}); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unsigned push %d: status %d, want 401", i, resp.StatusCode)
		}
		if resp := pe.do(planeReq{method: "POST", target: push, client: attacker, hdr: signedPushHdr("not-the-signing-value", fmt.Sprint("a", i))}); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrongly signed push %d: status %d, want 401", i, resp.StatusCode)
		}
		if resp := pe.do(planeReq{method: "POST", target: push, client: attacker, hdr: captured}); resp.StatusCode != http.StatusConflict {
			t.Fatalf("replayed push %d: status %d, want 409", i, resp.StatusCode)
		}
		if resp := pe.do(planeReq{method: "POST", target: pr, client: attacker, body: prBody, hdr: signedPRHdr("not-the-signing-value", prBody, "ping")}); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrongly signed PR call %d: status %d, want 401", i, resp.StatusCode)
		}
		if resp := pe.do(planeReq{method: "POST", target: pr, client: attacker, body: prBody}); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unsigned PR call %d: status %d, want 401", i, resp.StatusCode)
		}
	}
	if got := len(pe.srv.webhookSeen.seen); got != nonces {
		t.Errorf("the flood added %d entries to the replay cache", got-nonces)
	}
	if keys := limiterKeys(pe.srv.webhookRL); len(keys) != 1 {
		t.Errorf("the flood made per-token limiter keys: %d, want the signed push's one", len(keys))
	}
	// The signed sender still has its whole budget: 29 more pushes and 30 PR calls are served,
	// the next of each is 429.
	for i := 0; i < 29; i++ {
		if resp := pe.do(planeReq{method: "POST", target: push, client: ci, hdr: signedPushHdr(pe.secret, fmt.Sprint("ci", i))}); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("signed push %d after the flood: status %d, want 202", i+2, resp.StatusCode)
		}
	}
	over := signedPushHdr(pe.secret, "over")
	if resp := pe.do(planeReq{method: "POST", target: push, client: ci, hdr: over}); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("31st signed push: status %d, want 429", resp.StatusCode)
	}
	// A call refused by the budget did not use up its nonce, and added nothing to the replay cache.
	if pe.srv.webhookSeen.has(pe.token + ":over") {
		t.Error("a call refused by the budget recorded its nonce")
	}
	for i := 0; i < 30; i++ {
		if resp := pe.do(planeReq{method: "POST", target: pr, client: ci, body: prBody, hdr: signedPRHdr(pe.secret, prBody, "ping")}); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("signed PR ping %d after the flood: status %d, want 204", i+1, resp.StatusCode)
		}
	}
	if resp := pe.do(planeReq{method: "POST", target: pr, client: ci, body: prBody, hdr: signedPRHdr(pe.secret, prBody, "ping")}); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("31st signed PR call: status %d, want 429", resp.StatusCode)
	}
	// While the token is over its budget, an unsigned call still gets 401 and a replay 409.
	if resp := pe.do(planeReq{method: "POST", target: push, client: attacker}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unsigned push while the token is limited: status %d, want 401", resp.StatusCode)
	}
	if resp := pe.do(planeReq{method: "POST", target: push, client: attacker, hdr: captured}); resp.StatusCode != http.StatusConflict {
		t.Errorf("replay while the token is limited: status %d, want 409", resp.StatusCode)
	}
}

// The PR webhook reads the body only for a token that exists on an app with previews on, and
// never more than prWebhookBodyLimit of it.
func TestPRWebhookBodyReadOnlyForAKnownToken(t *testing.T) {
	pe := newPlaneEnv(t)
	big := strings.Repeat("x", prWebhookBodyLimit+4096)
	send := func(target string) (status int, read int) {
		body := &countingReader{r: strings.NewReader(big)}
		r := httptest.NewRequest("POST", target, body)
		r.RemoteAddr = net.JoinHostPort(planeOutsider(1), "40000")
		rec := httptest.NewRecorder()
		pe.h.ServeHTTP(rec, r)
		return rec.Code, body.n
	}
	if code, n := send("/webhook/pr/" + fmt.Sprintf("%043d", 7)); code != http.StatusNotFound || n != 0 {
		t.Errorf("unknown token: status %d, %d body bytes read; want 404 and none", code, n)
	}
	if code, n := send("/webhook/pr/" + pe.token); code != http.StatusNotFound || n != 0 {
		t.Errorf("previews off: status %d, %d body bytes read; want 404 and none", code, n)
	}
	if err := pe.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
		t.Fatal(err)
	}
	if code, n := send("/webhook/pr/" + pe.token); code != http.StatusUnauthorized || n == 0 || n > prWebhookBodyLimit+1 {
		t.Errorf("previews on, no signature: status %d, %d body bytes read; want 401 and at most %d", code, n, prWebhookBodyLimit)
	}
}

type countingReader struct {
	r interface{ Read([]byte) (int, error) }
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// The signed webhooks work end to end from outside ip_allowlist, through the edge listener, and an
// operator inside ip_allowlist is served as before.
func TestSignedWebhooksAndOperatorRoutesStillWork(t *testing.T) {
	pe := newPlaneEnv(t, "127.0.0.1/32", "203.0.113.0/24")
	holdGitGate(t, pe.testEnv)
	if err := pe.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
		t.Fatal(err)
	}
	prBody := `{"zen":"x","hook_id":1}`
	for _, viaEdge := range []bool{false, true} {
		nonce := fmt.Sprint("n-", viaEdge)
		hdr := signedPushHdr(pe.secret, nonce)
		if resp := pe.do(planeReq{method: "POST", target: "/webhook/" + pe.token, client: planeOutsider(1), viaEdge: viaEdge, hdr: hdr}); resp.StatusCode != http.StatusAccepted {
			t.Errorf("signed push (edge=%v): status %d, want 202", viaEdge, resp.StatusCode)
		}
		if resp := pe.do(planeReq{method: "POST", target: "/webhook/" + pe.token, client: planeOutsider(1), viaEdge: viaEdge, hdr: hdr}); resp.StatusCode != http.StatusConflict {
			t.Errorf("replayed push (edge=%v): status %d, want 409", viaEdge, resp.StatusCode)
		}
		if resp := pe.do(planeReq{method: "POST", target: "/webhook/pr/" + pe.token, client: planeOutsider(1), viaEdge: viaEdge, body: prBody, hdr: signedPRHdr(pe.secret, prBody, "ping")}); resp.StatusCode != http.StatusNoContent {
			t.Errorf("signed PR ping (edge=%v): status %d, want 204", viaEdge, resp.StatusCode)
		}
		if resp := pe.do(planeReq{method: "POST", target: "/webhook/" + fmt.Sprintf("%043d", 1), client: planeOutsider(1), viaEdge: viaEdge}); resp.StatusCode != http.StatusNotFound {
			t.Errorf("unknown token (edge=%v): status %d, want 404", viaEdge, resp.StatusCode)
		}
	}
	// The operator: pages, static files, the login flow, a session, and the same webhook and API
	// routes, all on the full mux.
	sess, _ := pe.detLogin(t, "operator")
	for _, c := range []struct {
		method, target string
		want           int
	}{
		{"GET", "/login", http.StatusSeeOther}, // signed in already
		{"GET", "/", http.StatusOK},
		{"GET", "/apps", http.StatusOK},
		{"GET", "/static/theme.css", http.StatusOK},
		{"GET", "/healthz", http.StatusOK},
		{"GET", "/session/status", http.StatusNoContent},
		{"GET", "/canary/x", 299},
		{"POST", "/apps/..%2Fwebhook%2Fx/canary", 299}, // the full mux, routed as the mux routes it
		{"GET", "/no-such-page", http.StatusNotFound},
	} {
		if resp := pe.do(planeReq{method: c.method, target: c.target, client: "127.0.0.1", cookies: []*http.Cookie{sess}}); resp.StatusCode != c.want {
			t.Errorf("operator %s %s: status %d, want %d", c.method, c.target, resp.StatusCode, c.want)
		}
	}
	if resp := pe.do(planeReq{method: "POST", target: "/webhook/" + pe.token, client: planeOperator, hdr: signedPushHdr(pe.secret, "op")}); resp.StatusCode != http.StatusAccepted {
		t.Errorf("signed push from inside ip_allowlist: status %d, want 202", resp.StatusCode)
	}
	if resp := pe.do(planeReq{method: "POST", target: "/webhook/not-a-token", client: planeOperator}); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a malformed token from inside ip_allowlist: status %d, want the handler's 404", resp.StatusCode)
	}
	if resp := pe.do(planeReq{method: "GET", target: "/api/v1/status", client: planeOperator}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("API with no bearer from inside ip_allowlist: status %d, want 401", resp.StatusCode)
	}
	if got := pe.rows(t, "allowlist_deny"); got != 0 {
		t.Errorf("%d allowlist_deny rows", got)
	}
}

// ABUSE: one IPv6 /48 is one key of the outsiders' limiter and of the outside-audit budget, so one
// holder of a /48 cannot fill the table with its 65,536 /64s; the operators' key stays the /64.
func TestAbuseOutsideLimiterKeyIsSlash48(t *testing.T) {
	key := func(s string) string { return outsideLimiterKey(netip.MustParseAddr(s)) }
	if key("2001:db8:1:2::1") != key("2001:db8:1:ffff:ffff:ffff:ffff:ffff") {
		t.Error("two /64s of one IPv6 /48 have different outsider keys")
	}
	if key("2001:db8:1::1") == key("2001:db8:2::1") {
		t.Error("two IPv6 /48s share an outsider key")
	}
	if got := key("2001:db8:1:2::1"); got != "2001:db8:1::/48" {
		t.Errorf("outsider key = %q", got)
	}
	if key("198.51.100.1") == key("198.51.100.2") || key("::ffff:198.51.100.1") != "198.51.100.1" {
		t.Error("IPv4 outsider keys are not one per address")
	}
	if got := limiterKey(netip.MustParseAddr("2001:db8:1:2::1")); got != "2001:db8:1:2::/64" {
		t.Errorf("operator key = %q, want the /64", got)
	}

	pe := newPlaneEnv(t, "203.0.113.0/24", "2001:db8:aaaa::/48")
	pe.srv.outsideLimiter.limit = 300
	pe.srv.outsideAudit.total.limit = outsideAuditTotal
	unknown := "/webhook/" + strings.Repeat("a", 43)
	// 2,000 /64s of one /48: one table entry, one budget of 300, one audit budget.
	served := 0
	for i := 0; i < 2000; i++ {
		switch resp := pe.do(planeReq{method: "POST", target: unknown, client: fmt.Sprintf("2001:db8:1:%x::1", i)}); resp.StatusCode {
		case http.StatusNotFound:
			served++
		case http.StatusTooManyRequests:
		default:
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	if served != 300 {
		t.Errorf("2000 /64s of one /48 were served %d requests, want one budget of 300", served)
	}
	if keys := limiterKeys(pe.srv.outsideLimiter); len(keys) != 1 || keys[0] != "2001:db8:1::/48" {
		t.Errorf("outsiders' table keys: %v", keys)
	}
	if got := pe.rows(t, "git_webhook"); got != outsideAuditPerAddr {
		t.Errorf("one /48 wrote %d audit rows, want one address budget of %d", got, outsideAuditPerAddr)
	}
	// Operators are keyed by /64 in their own table.
	for i := 0; i < 3; i++ {
		pe.do(planeReq{method: "GET", target: "/login", client: fmt.Sprintf("2001:db8:aaaa:%x::1", i)})
	}
	if keys := limiterKeys(pe.srv.limiter); len(keys) != 3 {
		t.Errorf("three operator /64s made %d keys in the operators' table", len(keys))
	}
}

// ABUSE: with the outsiders' table full of live keys, a key it holds is still served and still
// counted (it cannot get a new budget), a new key is refused, and refusing does not read the whole
// table each time: a flood of refused calls forces at most one sweep a second.
func TestAbuseFullOutsideTableRefusesCheaplyAndKeepsExistingKeys(t *testing.T) {
	rl := newRateLimiter(3, time.Minute)
	held := outsideLimiterKey(netip.MustParseAddr("2001:db8:ffff::1"))
	if !rl.allow(held) {
		t.Fatal("first call refused")
	}
	for i := 0; len(rl.windows) < rl.max; i++ {
		rl.allow(outsideLimiterKey(netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::1", i))))
	}
	if len(rl.windows) != maxWindows {
		t.Fatalf("table holds %d keys, want it full at %d", len(rl.windows), maxWindows)
	}
	sweeps := rl.sweeps
	start := time.Now()
	const refused = 20000
	for i := 0; i < refused; i++ {
		if rl.allow(fmt.Sprintf("198.51.%d.%d", i/250, i%250)) {
			t.Fatalf("new key %d admitted to a full table", i)
		}
	}
	elapsed := time.Since(start)
	if got, most := rl.sweeps-sweeps, int(elapsed/fullSweepEvery)+1; got > most {
		t.Errorf("%d refused calls in %s forced %d sweeps of the table, want at most %d", refused, elapsed, got, most)
	}
	if len(rl.windows) != maxWindows {
		t.Errorf("table holds %d keys after the flood", len(rl.windows))
	}
	// The key the table holds: served up to its limit, then refused — no new budget.
	for call := 2; call <= 3; call++ { // call 1 was made before the table filled
		if !rl.allow(held) {
			t.Errorf("call %d of a key the full table holds was refused within its budget of 3", call)
		}
	}
	if rl.allow(held) {
		t.Error("a key the full table holds got more than its budget")
	}
	// Once entries have expired, the next forced sweep (at most a second later) makes room.
	rl.mu.Lock()
	for k, w := range rl.windows {
		if k != held {
			w.reset = time.Now().Add(-time.Second)
		}
	}
	rl.lastFull = time.Now().Add(-2 * fullSweepEvery)
	rl.mu.Unlock()
	if !rl.allow("198.51.100.1") {
		t.Error("a new key was refused although the table's entries had expired and a sweep was due")
	}
	if rl.allow(held) {
		t.Error("the sweep gave the limited key a new budget")
	}
	if len(rl.windows) != 2 {
		t.Errorf("table holds %d keys after the sweep, want 2", len(rl.windows))
	}
}
