package web

import (
	"net"
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/session"
)

// The request pipeline, in the exact order the security model mandates (plan §5):
//
//	1 IP allowlist  →  2 trusted-proxy/XFF resolve  →  3 security headers
//	→ 4 rate limiter → 5 session loader → 6 auth → 7 CSRF + Origin → 8 router → 9 audit
//
// Steps 1–2 are fused (the XFF resolve is meaningless without the peer check).
// Steps 6–7 are applied per-route inside the router (auth gates protected routes;
// CSRF gates state-changers including the unauthenticated /login POST), so auth
// always precedes CSRF where both apply. Step 9 (audit) is emitted by handlers
// for the specific privileged actions the plan enumerates.
//
// The allowlist middleware gives every request it lets through exactly one plane (context.go), and
// planeRouter (server.go) serves each plane from its own mux:
//
//   - planeFull: the client is inside ip_allowlist. Session loader, then the full mux.
//   - planeWebhook: the client is outside ip_allowlist and the request is POST to a webhook path
//     (webhookPath). Path-length limit and the exemption (step 1; a refusal is audited within the
//     outside-audit budget) → security headers → the outsiders' own rate-limit table (step 4) → a
//     mux that holds only the two webhook routes, with no session load → capBody → the handler,
//     which checks the token's form, looks it up, verifies the signature, and only then charges
//     the per-token limiter.
//   - planeAPI: the client is outside ip_allowlist but inside an active API token's CIDR set and
//     the path is under /api/v1/ (apiPath). Same steps, then a mux that holds only the /api/v1
//     routes, with no session load (the API is bearer-only).
//   - planeHealth: GET /healthz, from any address. No rate limit, no session, its own mux.
//
// Intentional: the plane decides the mux, not the path. A request from outside ip_allowlist can
// therefore reach nothing but the handlers of its plane even if a path predicate here is wrong.

// allowlistMiddleware is the FIRST middleware. It enforces the IP allowlist on
// the unspoofable TCP peer, resolving a single overwritten XFF only when the
// peer is a configured trusted proxy (plan §5.2 XFF invariant). Non-allowlisted
// requests get a bare 404 (notfound) — never an auth prompt that confirms the
// service exists. /healthz is exempt so a loopback liveness probe always works.
func (s *Server) allowlistMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r.WithContext(withPlane(r.Context(), planeHealth)))
			return
		}
		peer, ok := peerAddr(r)
		if !ok {
			notFound(w)
			return
		}
		sec := s.security()
		client := peer

		// A request on the dedicated managed-edge listener is ALWAYS behind our own
		// supervised Caddy (a loopback peer): require the XFF and gate the real client,
		// regardless of the global trust_proxy config (the tunnel listener keeps its own
		// peer-allowlisting). This is what lets the two access paths coexist safely.
		//
		// Only a loopback peer is that Caddy (admin.edge_listen is always a loopback address and
		// Caddy dials it from loopback). Any other peer on this listener reached host loopback some
		// other way — an app container can, with crafted packets, on a host with Docker's userland
		// proxy off — and its X-Forwarded-For is its own claim: refused before it is read.
		edge := fromEdge(r.Context())
		if edge && !peer.IsLoopback() {
			s.auditDeny(r, peer, peer, "; request on the edge listener not from loopback")
			notFound(w)
			return
		}
		trusted := (sec.trustProxy && prefixesContain(sec.trustedProxies, peer)) || edge
		if trusted {
			// The peer IS a trusted edge: REQUIRE exactly one valid overwritten
			// XFF value. Missing, malformed, or an appended chain fails closed
			// EXPLICITLY (deny) — we do not fall back to allowlisting the peer, so
			// the guarantee holds even if the edge IP is mistakenly in the
			// allowlist (review #15).
			single, ok := singleXFF(r.Header.Values("X-Forwarded-For"))
			if !ok {
				s.auditDeny(r, peer, peer, "; no single valid X-Forwarded-For from the trusted proxy")
				notFound(w)
				return
			}
			ip, err := netip.ParseAddr(single)
			if err != nil {
				s.auditDeny(r, peer, peer, "; no single valid X-Forwarded-For from the trusted proxy")
				notFound(w)
				return
			}
			client = ip.Unmap()
		}
		// If the peer is NOT trusted, XFF is ignored entirely and the peer itself
		// is allowlisted — a hostile container forging XFF cannot get in.

		// A path this long matches no route. Refuse it here, for every address, so nothing after
		// this point (path cleaning, the mux, a handler) works on attacker-sized text.
		if len(r.URL.Path) > maxRequestPath {
			s.auditDeny(r, peer, client, "; request path over "+strconv.Itoa(maxRequestPath)+" bytes")
			notFound(w)
			return
		}

		// The webhook endpoint is allowlist-EXEMPT (CI runners have arbitrary
		// egress IPs) but NOT unprotected: it is HMAC-gated, replay-protected,
		// rate-limited per webhook, and can at most start a deploy of the branch's head when
		// auto-deploy is on. We still resolve and stamp the client IP so the per-address rate
		// limiter has a real key.
		//
		// Intentional: this gate does not rely on the edge. The edge forwards only the exact
		// webhook targets (its matcher is a regexp on the raw request target), and this gate
		// applies its own rule (webhookPath) to whatever arrives: another case, an encoded or
		// unclean path, or a token of another length gets the allowlist's 404 here too.
		p := planeFull
		if !prefixesContain(sec.allowlist, client) {
			switch {
			case r.Method == http.MethodPost && webhookPath(r):
				p = planeWebhook
			// The scoped-API surface (/api/v1) may ALSO be reached from any IP inside
			// the precomputed union of active token CIDRs — a bounded, reload-scoped
			// exception so a CI runner's egress IP passes the network gate. This is
			// decided WITHOUT parsing the bearer (no enumeration oracle / no
			// unauthenticated DB lookup): the union is precomputed. Such a request is
			// served by a mux that holds only the /api/v1 routes (planeAPI), with no
			// session load, and the presented token is re-bound to its OWN CIDR at auth
			// time (the union is a coarse gate).
			case apiPath(r) && prefixesContain(sec.tokenCIDRUnion, client):
				p = planeAPI
			default:
				s.auditDeny(r, peer, client, "")
				notFound(w)
				return
			}
		}

		// The User-Agent rides in the context so every audit event of this request records it.
		ctx := audit.WithUserAgent(withClientIP(r.Context(), client), r.UserAgent())
		next.ServeHTTP(w, r.WithContext(withPlane(ctx, p)))
	})
}

// maxRequestPath is the longest request path served, in bytes. The longest route (an app, a
// service and a few fixed segments) is far shorter; long values travel in the query or the body.
const maxRequestPath = 1024

// strictPath returns the request's path when it is in the one form the gates for clients outside
// ip_allowlist accept, and ok=false for every other form.
//
// The path examined is r.URL.EscapedPath(): the text http.ServeMux routes on. The mux splits that
// text into segments and only then unescapes each one, so a decision made on the decoded
// r.URL.Path can differ from the route taken (/apps/..%2Fwebhook%2Fx/deploy decodes and cleans to
// /webhook/x/deploy, and is routed to /apps/{project}/deploy). Accepted is only a path that
//   - has no '%' (nothing is encoded, so the escaped and the decoded path are the same text),
//   - is made of ASCII letters, digits, '-', '_', '.', '~' and '/' only,
//   - equals its own path.Clean (no empty, "." or ".." segment, no trailing slash),
//   - arrived as an origin-form request target (RequestURI is that path, or it and a query).
func strictPath(r *http.Request) (p string, ok bool) {
	p = r.URL.EscapedPath()
	if p == "" || p[0] != '/' || p != r.URL.Path || r.URL.Opaque != "" || r.URL.Scheme != "" || r.URL.Host != "" {
		return "", false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '/' || c == '-' || c == '_' || c == '.' || c == '~') {
			return "", false
		}
	}
	if path.Clean(p) != p {
		return "", false
	}
	// RequestURI is empty only on a request that did not come through the HTTP server.
	if u := r.RequestURI; u != "" && u != p && !strings.HasPrefix(u, p+"?") {
		return "", false
	}
	return p, true
}

// webhookPath reports whether the request's path is a webhook path: a strictPath that is exactly
// /webhook/<token> or /webhook/pr/<token>, the token in the form RotateWebhook issues. It is the
// one predicate for the allowlist exemption (with the method POST) and for the session skip.
func webhookPath(r *http.Request) bool {
	p, ok := strictPath(r)
	if !ok {
		return false
	}
	rest, ok := strings.CutPrefix(p, "/webhook/")
	if !ok {
		return false
	}
	rest = strings.TrimPrefix(rest, "pr/")
	return gitstore.WebhookTokenShaped(rest)
}

// apiPath reports whether the request's path is a strictPath under /api/v1/. It is the path half
// of the token-CIDR gate.
func apiPath(r *http.Request) bool {
	p, ok := strictPath(r)
	return ok && strings.HasPrefix(p, "/api/v1/")
}

// securityHeadersMiddleware sets the fixed strict admin-plane headers (plan §5.4).
func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// form-action is enforced on the REDIRECT target of a form POST, not just its
		// action. The "Connect with GitHub" button POSTs to /github/connect, which
		// 303-redirects to https://github.com/login/oauth/authorize — so when GitHub
		// OAuth is configured we must allow github.com as a form target, else the
		// browser blocks the redirect ("violates form-action 'self'"). The return hop
		// (github.com -> /github/callback) is a top-level GET navigation, not covered
		// by form-action. Kept off unless GitHub is enabled (smallest surface).
		formAction := "form-action 'self'"
		if s.cfg.GitHub.Enabled() {
			formAction = "form-action 'self' https://github.com"
		}
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
				"object-src 'none'; frame-ancestors 'none'; base-uri 'none'; "+formAction)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		// same-origin (NOT no-referrer): with no-referrer the browser sends `Origin:
		// null` even on a same-origin POST (Fetch spec), which the CSRF origin check
		// rejects — making login unwinnable. same-origin sends the real Origin on
		// same-origin requests and nothing cross-origin (no off-site leak).
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		// HSTS is safe to assert: the admin plane is only ever reached over the
		// TLS edge or a loopback tunnel.
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		// Strip any Server header Go might add downstream.
		h.Del("Server")
		if planeOf(r.Context()) != planeFull {
			w = &bareNotFoundWriter{ResponseWriter: w}
		}
		next.ServeHTTP(w, r)
	})
}

// dashboardOnlyHeaders are the headers above that the allowlist's own 404 (written before this
// middleware runs) does not carry.
var dashboardOnlyHeaders = []string{
	"Content-Security-Policy", "X-Frame-Options", "Referrer-Policy", "Cross-Origin-Opener-Policy", "Strict-Transport-Security",
}

// bareNotFoundWriter makes a 404 written on an outside plane (webhook, API, health) the same
// response as the allowlist's 404: without the dashboard's headers. A client outside ip_allowlist
// then cannot tell "no such webhook token" from "nothing is served here", nor learn from a 404's
// headers what is listening. Every other status keeps the headers.
type bareNotFoundWriter struct {
	http.ResponseWriter
	wrote bool
}

func (b *bareNotFoundWriter) WriteHeader(code int) {
	if !b.wrote && code == http.StatusNotFound {
		h := b.Header()
		for _, k := range dashboardOnlyHeaders {
			h.Del(k)
		}
	}
	b.wrote = true
	b.ResponseWriter.WriteHeader(code)
}

func (b *bareNotFoundWriter) Write(p []byte) (int, error) {
	b.wrote = true
	return b.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the underlying writer (flush, deadlines).
func (b *bareNotFoundWriter) Unwrap() http.ResponseWriter { return b.ResponseWriter }

// rateLimitMiddleware applies the general per-address limiter (pipeline step 4). The key of a
// client inside ip_allowlist is its IPv4 address or IPv6 /64 (limiterKey); the key of a client
// outside it is its IPv4 address or IPv6 /48 (outsideLimiterKey).
func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if planeOf(r.Context()) == planeHealth {
			next.ServeHTTP(w, r)
			return
		}
		// A client outside ip_allowlist (a webhook caller, or an API caller admitted by a token
		// CIDR) is counted in a table of its own, so no number of such addresses can use up the
		// table the operators are counted in.
		lim, key := s.limiter, limiterKey(ClientIP(r.Context()))
		if fromOutside(r.Context()) {
			lim, key = s.outsideLimiter, outsideLimiterKey(ClientIP(r.Context()))
		}
		if !lim.allow(key) {
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sessionMiddleware loads the session cookie into context (pipeline step 5). It
// never fails the request; requireAuth (step 6) enforces presence on protected
// routes.
//
// It serves planeFull only: a request from outside ip_allowlist is routed around it (planeRouter),
// so such a request never loads a session (it would advance last_seen, so a stolen cookie could
// be kept alive from outside ip_allowlist) and never gets a clearing Set-Cookie (it would tell
// the sender whether a cookie is valid). A webhook path (webhookPath) from an allowlisted address
// skips the session too.
func (s *Server) sessionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if webhookPath(r) {
			next.ServeHTTP(w, r)
			return
		}
		if c, err := r.Cookie(s.cookieName()); err == nil && c.Value != "" {
			// The focus-loss watchdog's status probe must NOT advance last_seen — else an
			// unfocused tab polling "am I still logged in?" would keep its own session
			// alive forever. Peek there; Load (which refreshes) everywhere else.
			load := s.sessions.Load
			if r.URL.Path == sessionStatusPath {
				load = s.sessions.Peek
			}
			if sess, err := load(r.Context(), c.Value); err == nil {
				r = r.WithContext(withSession(r.Context(), sess))
			} else if err == session.ErrNotFound {
				// Stale/expired cookie: clear it so the browser stops sending it.
				s.clearSessionCookie(w)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// --- helpers ---

func peerAddr(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	// strip IPv6 zone if present
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// singleXFF returns the lone XFF token, or ok=false if there is not exactly one
// (none, or an appended chain — both fail closed).
func singleXFF(values []string) (string, bool) {
	var tokens []string
	for _, v := range values {
		for _, t := range strings.Split(v, ",") {
			if t = strings.TrimSpace(t); t != "" {
				tokens = append(tokens, t)
			}
		}
	}
	if len(tokens) != 1 {
		return "", false
	}
	return tokens[0], true
}

func prefixesContain(prefixes []netip.Prefix, ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func notFound(w http.ResponseWriter) {
	http.Error(w, "404 page not found", http.StatusNotFound)
}

// capBody bounds a request body before any handler (or requireCSRF) reads it, so
// an oversized form can't buffer unbounded memory (review #11). An over-limit
// body makes the subsequent ParseForm/FormValue fail, which the handlers map to
// 400/403.
func capBody(max int64, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, max)
		next(w, r)
	}
}
