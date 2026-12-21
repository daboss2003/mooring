package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daboss2003/mooring/internal/apitoken"
	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/crypto"
)

// The scoped machine API (/api/v1, plan §17.1) is a SEPARATE auth surface from the
// browser admin plane: bearer-ONLY, cookie-REJECTING, and CSRF-EXEMPT (it carries no
// ambient credential, so there is nothing for a cross-site request to abuse). It
// authenticates strictly LESS than a session — a token can express only the read
// scopes + deploy:write:<slug>, never a Tier-1 / reveal / setup / mint capability
// (the grammar has no symbol for them). Every route is registered WITHOUT requireAuth
// and WITHOUT requireCSRF; requireToken is the only gate, applied per-route.

// apiErr writes a minimal JSON error. It never echoes the bearer or distinguishes
// "no such token" from "wrong secret" (no enumeration oracle).
func apiErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func apiJSON(w http.ResponseWriter, v any) { apiJSONStatus(w, http.StatusOK, v) }

// apiJSONStatus writes v as JSON with the given status.
func apiJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// bearerToken extracts the credential from an "Authorization: Bearer <token>"
// header (case-insensitive scheme), or "" if absent/malformed.
func bearerToken(h string) string {
	const scheme = "bearer "
	if len(h) <= len(scheme) || !strings.EqualFold(h[:len(scheme)], scheme) {
		return ""
	}
	return strings.TrimSpace(h[len(scheme):])
}

// fixedScope adapts a constant scope to the scopeFn signature requireToken expects.
func fixedScope(scope string) func(*http.Request) string {
	return func(*http.Request) string { return scope }
}

// requireToken is the /api/v1 gate (pipeline step 6, the bearer analogue of
// requireAuth). scopeFn computes the capability THIS request needs (constant for
// read routes; deploy:write:<project> for the deploy route). It:
//   - 404s when the API is disabled (no store) — never reveals the route exists;
//   - REJECTS any request bearing the admin session cookie (a confused-deputy: a
//     browser must never drive the machine API with its ambient credential);
//   - parses the bearer, looks the token up BY ID (one indexed row → at most one
//     argon2id verify, bounded by verifySem), and constant-time-verifies the secret;
//   - re-binds the presented token to its OWN CIDR set (the IP-gate union is a coarse
//     admit; the grant requires the client to be inside THIS token's declared range);
//   - enforces the scope. Any failure is a uniform 401/403 with an audit line.
func (s *Server) requireToken(scopeFn func(*http.Request) string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.apiTokens == nil {
			notFound(w)
			return
		}
		// A machine client never carries the admin session cookie; its presence means
		// a browser is being used as a confused deputy → refuse outright.
		if c, err := r.Cookie(s.cookieName()); err == nil && c.Value != "" {
			s.auditAPIUnauth(r, "", "session cookie presented to the API")
			apiErr(w, http.StatusUnauthorized, "the API does not accept session cookies")
			return
		}
		id, secret, ok := apitoken.SplitBearer(bearerToken(r.Header.Get("Authorization")))
		if !ok {
			s.auditAPIUnauth(r, "", "missing or malformed bearer")
			apiErr(w, http.StatusUnauthorized, "a valid bearer token is required")
			return
		}
		rec, err := s.apiTokens.Get(r.Context(), id)
		if err != nil {
			// ErrNotFound and any store error must be INDISTINGUISHABLE from a wrong
			// secret — including by latency. Pay one decoy argon2id verify (same params
			// a real token uses) so a present-and-active id can't be told from an
			// unknown/expired/revoked one by timing (mirrors the login dummy-hash
			// parity; M19 review). VerifySecret itself always runs argon2 before the
			// active check, so expired/revoked existing ids cost the same too.
			if !s.apiVerifySlot(r.Context()) {
				apiVerifyBusy(w)
				return
			}
			_, _ = crypto.VerifyPassword(s.apiDummyHash, []byte(secret))
			<-s.apiVerifySem
			s.auditAPIUnauth(r, id, "unknown token")
			apiErr(w, http.StatusUnauthorized, "invalid token")
			return
		}
		now := time.Now()
		// Bound concurrent argon2id verifications (its OWN pool, never starves login) so
		// a flood of known-id/wrong-secret attempts from an admitted IP can't exhaust
		// memory.
		if !s.apiVerifySlot(r.Context()) {
			apiVerifyBusy(w)
			return
		}
		valid := rec.VerifySecret(secret, now.Unix())
		<-s.apiVerifySem
		if !valid {
			s.auditAPIUnauth(r, id, "invalid or expired token")
			apiErr(w, http.StatusUnauthorized, "invalid token")
			return
		}
		// The IP union admitted SOME active token's network at the gate; the presented
		// token must itself be valid from this client's network.
		if !prefixesContain(rec.CIDRs, ClientIP(r.Context())) {
			s.auditAPIDenied(r, id, "cidr", "token used outside its CIDR set", now)
			apiErr(w, http.StatusForbidden, "token is not valid from this network")
			return
		}
		scope := scopeFn(r)
		if !apitoken.ValidScope(scope) || !rec.Allows(scope) {
			s.auditAPIDenied(r, id, "scope", "token lacks scope "+scope, now)
			apiErr(w, http.StatusForbidden, "token lacks the required scope")
			return
		}
		s.apiTokens.TouchLastUsed(r.Context(), id, now)
		ip := ClientIP(r.Context()).String()
		if apiTokenUseSeen.first(id+"|"+ip, now) {
			_ = s.audit.Log(r.Context(), audit.Event{
				Actor: "api:" + id, IP: ip, Action: "api_token_use", Target: r.Method + " " + r.URL.Path,
				Outcome: audit.OK, Level: audit.Info, UA: r.UserAgent(),
			})
		}
		r = r.WithContext(withTokenID(r.Context(), id))
		h(w, r)
	}
}

// auditAPI records an API auth/authorization decision (token id as actor, never the
// secret).
func (s *Server) auditAPI(r *http.Request, tokenID string, outcome audit.Outcome, detail string) {
	actor := "api"
	if tokenID != "" {
		actor = "api:" + tokenID
	}
	_ = s.audit.Log(r.Context(), audit.Event{
		Actor: actor, IP: ClientIP(r.Context()).String(), Action: "api_request",
		Outcome: outcome, Level: audit.Security, Target: r.Method + " " + r.URL.Path, Detail: detail,
		UA: r.UserAgent(),
	})
}

// The API's argon2 pool admits apiVerifyConcurrency verifications at a time. A request that finds
// it full waits at most apiVerifyWait (or until its own context ends) and at most
// apiVerifyMaxWaiters requests wait at once; past either bound the answer is 503 with
// Retry-After, so the queue in front of the pool is bounded in both time and size.
var (
	apiVerifyWait       = 2 * time.Second
	apiVerifyMaxWaiters = int32(64)
	apiVerifyWaiting    atomic.Int32 // process-wide, like apiTokenUseSeen (one Server per process)
)

// apiVerifySlot takes a slot in the API's argon2 pool; the caller releases it (<-s.apiVerifySem).
// It reports false when no slot came free within the bounds above.
func (s *Server) apiVerifySlot(ctx context.Context) bool {
	select {
	case s.apiVerifySem <- struct{}{}:
		return true
	default:
	}
	if apiVerifyWaiting.Add(1) > apiVerifyMaxWaiters {
		apiVerifyWaiting.Add(-1)
		return false
	}
	defer apiVerifyWaiting.Add(-1)
	t := time.NewTimer(apiVerifyWait)
	defer t.Stop()
	select {
	case s.apiVerifySem <- struct{}{}:
		return true
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}

// apiVerifyBusy answers a request the verify pool had no room for. Nothing about the token has
// been decided, so the answer is the same for a valid, a wrong and an unknown one.
func apiVerifyBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "2")
	apiErr(w, http.StatusServiceUnavailable, "the API is busy; retry shortly")
}

// apiTokenDenySeen de-duplicates the audit rows of a VALID token's denials (wrong scope, or used
// from outside its own CIDR set), as apiTokenUseSeen does for its successes.
var apiTokenDenySeen = newSeenWindow(tokenUseWindow, tokenUseMaxKeys)

// auditAPIDenied records a valid token's denial at most once per token and reason per
// tokenUseWindow; the first one is always written.
// Intentional: the key is the token and the KIND of denial (reason: "scope" or "cidr"), not the
// detail. The scope in the detail comes from the request path, so a key that included it would
// let the holder of one token write a row per request by varying the path.
func (s *Server) auditAPIDenied(r *http.Request, tokenID, reason, detail string, now time.Time) {
	if !apiTokenDenySeen.first(tokenID+"|"+reason, now) {
		return
	}
	s.auditAPI(r, tokenID, audit.Deny, detail+" (further denials of this kind for this token are not recorded for "+tokenUseWindow.String()+")")
}

// auditAPIUnauth records an API request refused before a bearer verified (a session cookie, no
// bearer, an unknown or wrong one). A caller outside ip_allowlist (admitted by a token's CIDR set)
// can cause these without any credential, so its rows are written within the address's
// outside-audit budget; a caller inside ip_allowlist gets a row for every refusal.
func (s *Server) auditAPIUnauth(r *http.Request, tokenID, detail string) {
	if fromOutside(r.Context()) {
		ok, note := s.outsideAudit.admit(ClientIP(r.Context()))
		if !ok {
			return
		}
		detail += note
	}
	s.auditAPI(r, tokenID, audit.Deny, detail)
}

// A successful bearer request is audited (api_token_use) at most once per token and client
// address per tokenUseWindow. Intentional: CI deploys and pollers would otherwise write a row per
// request. The map is process-wide like apiDeployLimiter (one Server per process, token ids are
// unique) and holds at most tokenUseMaxKeys entries.
const (
	tokenUseWindow  = 5 * time.Minute
	tokenUseMaxKeys = 10000
)

var apiTokenUseSeen = newSeenWindow(tokenUseWindow, tokenUseMaxKeys)

// seenWindow remembers when each key was last recorded.
type seenWindow struct {
	mu     sync.Mutex
	seen   map[string]time.Time
	window time.Duration
	max    int
}

func newSeenWindow(window time.Duration, max int) *seenWindow {
	return &seenWindow{seen: map[string]time.Time{}, window: window, max: max}
}

// first reports whether key was not recorded within the window before now, and records it if so.
func (sw *seenWindow) first(key string, now time.Time) bool {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	at, ok := sw.seen[key]
	// A recording "in the future" (the clock stepped back) doesn't suppress the key.
	if d := now.Sub(at); ok && d >= 0 && d < sw.window {
		return false
	}
	if !ok && len(sw.seen) >= sw.max {
		for k, t := range sw.seen {
			if d := now.Sub(t); d < 0 || d >= sw.window {
				delete(sw.seen, k)
			}
		}
		if len(sw.seen) >= sw.max {
			// Intentional: still full of live keys, so forget them all. That costs some duplicate
			// rows, never a missing one, and keeps the map bounded.
			clear(sw.seen)
		}
	}
	sw.seen[key] = now
	return true
}

// --- read endpoints ---

type apiStatusService struct {
	Service string `json:"service"`
	State   string `json:"state"`
	Health  string `json:"health,omitempty"`
}

type apiStatusApp struct {
	Project  string             `json:"project"`
	Services []apiStatusService `json:"services"`
}

// handleAPIStatus (status:read) returns a curated per-app health summary — never the
// internal Snapshot struct (no working dirs, images, or other operational detail).
func (s *Server) handleAPIStatus(w http.ResponseWriter, r *http.Request) {
	out := struct {
		OK       bool           `json:"ok"`
		DockerOK bool           `json:"docker_ok"`
		Apps     []apiStatusApp `json:"apps"`
	}{OK: true}
	if s.mon != nil {
		if snap := s.mon.Snapshot(); snap != nil {
			out.DockerOK = snap.DockerOK
			for _, a := range snap.Apps {
				app := apiStatusApp{Project: a.Project}
				for _, svc := range a.Services {
					app.Services = append(app.Services, apiStatusService{Service: svc.Service, State: svc.State, Health: svc.Health})
				}
				out.Apps = append(out.Apps, app)
			}
		}
	}
	apiJSON(w, out)
}

// handleAPIMetrics (metrics:read) returns the host resource sample.
func (s *Server) handleAPIMetrics(w http.ResponseWriter, r *http.Request) {
	out := struct {
		CPUPercent float64 `json:"cpu_percent"`
		Load1      float64 `json:"load1"`
		MemTotal   uint64  `json:"mem_total"`
		MemUsed    uint64  `json:"mem_used"`
		DiskTotal  uint64  `json:"disk_total"`
		DiskUsed   uint64  `json:"disk_used"`
		Available  bool    `json:"available"`
	}{}
	if s.mon != nil {
		if snap := s.mon.Snapshot(); snap != nil && snap.HostOK {
			h := snap.Host
			out.CPUPercent, out.Load1 = h.CPUPercent, h.Load1
			out.MemTotal, out.MemUsed = h.MemTotal, h.MemUsed
			out.DiskTotal, out.DiskUsed = h.DiskTotal, h.DiskUsed
			out.Available = true
		}
	}
	apiJSON(w, out)
}

// handleAPIEvents (events:read) returns recent info-level events.
func (s *Server) handleAPIEvents(w http.ResponseWriter, r *http.Request) {
	s.writeAPIEvents(w, r, "info")
}

// handleAPIAudit (audit:read) returns recent security-level events (the audit trail).
func (s *Server) handleAPIAudit(w http.ResponseWriter, r *http.Request) {
	s.writeAPIEvents(w, r, "security")
}

type apiEvent struct {
	Seq     int64  `json:"seq"`
	TS      int64  `json:"ts"`
	Actor   string `json:"actor,omitempty"`
	IP      string `json:"ip,omitempty"`
	Action  string `json:"action"`
	Target  string `json:"target,omitempty"`
	Outcome string `json:"outcome"`
	Level   string `json:"level"`
	Detail  string `json:"detail,omitempty"`
}

func (s *Server) writeAPIEvents(w http.ResponseWriter, r *http.Request, level string) {
	rows, err := s.db.QueryContext(r.Context(),
		`SELECT seq, ts, actor, ip, action, target, outcome, level, detail
		 FROM events WHERE level = ? ORDER BY seq DESC LIMIT 100`, level)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	defer rows.Close()
	out := []apiEvent{}
	for rows.Next() {
		var e apiEvent
		if err := rows.Scan(&e.Seq, &e.TS, &e.Actor, &e.IP, &e.Action, &e.Target, &e.Outcome, &e.Level, &e.Detail); err != nil {
			apiErr(w, http.StatusInternalServerError, "scan failed")
			return
		}
		out = append(out, e)
	}
	apiJSON(w, struct {
		Events []apiEvent `json:"events"`
	}{Events: out})
}

// deployScope derives the per-project scope a deploy request requires. The deploy
// handler itself is handleAPIDeploy (api_deploy.go).
func deployScope(r *http.Request) string { return "deploy:write:" + r.PathValue("project") }
