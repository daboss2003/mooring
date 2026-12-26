package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daboss2003/mooring/internal/webhookpath"
)

// Admin talks to the child Caddy's admin API — the SINGLE source of truth for its
// config (SBD-2). It is reached ONLY over a unix socket (preferred) or loopback
// :2019; there is no on-disk config Caddy auto-loads. /load is transactional:
// Caddy validates + atomically swaps, and REJECTS a bad document while keeping the
// running config — so a failed apply never takes the edge down (SBD-8 floor).
type Admin struct {
	base   string // http base, e.g. "http://127.0.0.1:2019" or "http://localhost" (unix socket)
	origin string // value for the Origin header — its host MUST be in Caddy's admin
	// origin allow-list (render.go: 127.0.0.1/::1/localhost, no port). Caddy's
	// enforce_origin checks BOTH the Host AND the Origin header; a request with no
	// Origin is rejected 403 "client is not allowed to access from origin ''".
	client *http.Client
}

// NewAdmin builds an admin client for a Caddy admin listen address:
// "unix//run/mooring/caddy-admin.sock" (dialed over the socket) or "127.0.0.1:2019".
func NewAdmin(listen string) *Admin {
	if strings.HasPrefix(listen, "unix/") {
		sock := strings.TrimPrefix(listen, "unix/") // "unix//x" → "/x"
		d := &net.Dialer{Timeout: 5 * time.Second}
		return &Admin{
			// "localhost", NOT "unix": the DialContext below always dials the socket
			// (it ignores the URL host), so this only sets the request's Host header —
			// and Caddy's admin endpoint enforces an origin allow-list (enforce_origin:
			// 127.0.0.1/::1/localhost, see render.go). "http://unix" → Host: unix →
			// 403 "host not allowed: unix"; "localhost" is allowed and is Caddy's own
			// unix-admin convention (curl --unix-socket … http://localhost/…).
			base:   "http://localhost",
			origin: "http://localhost",
			client: &http.Client{
				Timeout:       15 * time.Second,
				CheckRedirect: noRedirect,
				Transport: &http.Transport{
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						return d.DialContext(ctx, "unix", sock)
					},
				},
			},
		}
	}
	// TCP path. Caddy's admin origin allow-list holds BARE hosts (no port), so the
	// Origin header must carry the host without the admin port (the Host header keeps
	// the port for dialing).
	host := listen
	if h, _, err := net.SplitHostPort(listen); err == nil {
		host = h
	}
	originHost := host
	if strings.Contains(originHost, ":") { // IPv6 literal needs brackets in a URL
		originHost = "[" + originHost + "]"
	}
	return &Admin{base: "http://" + listen, origin: "http://" + originHost, client: &http.Client{Timeout: 15 * time.Second, CheckRedirect: noRedirect}}
}

// noRedirect refuses to follow any redirect (consistent with every other Mooring
// outbound client) — a compromised child Caddy must not be able to 307 the config
// POST (which carries the whole edge config) to an attacker endpoint.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Load POSTs the WHOLE config document to /load (declarative, never incremental).
// A non-2xx response means Caddy rejected it (the previous config keeps running).
func (a *Admin) Load(ctx context.Context, configJSON []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/load", bytes.NewReader(configJSON))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", a.origin) // Caddy enforce_origin rejects an empty Origin
	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("edge: admin /load unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return &ConfigRejectedError{Status: resp.StatusCode, Body: strings.TrimSpace(string(body))}
	}
	return nil
}

// ConfigRejectedError is Caddy refusing a config at /load — as opposed to its admin API being
// unreachable (a transport error).
type ConfigRejectedError struct {
	Status int
	Body   string
}

func (e *ConfigRejectedError) Error() string {
	return fmt.Sprintf("edge: admin rejected config (status %d): %s", e.Status, e.Body)
}

// AllowlistDroppedError is Reconcile's error when the edge config IS applied — this reconcile's routes,
// pools and wildcards are what Caddy serves, with the dashboard allowlist that was in force before —
// and the list set by SetAdminAllowlist was given up: Err is why (Render's refusal of the list, or
// Caddy's *ConfigRejectedError for the render that carried it, which errors.As still finds). It is
// never returned when nothing was applied.
type AllowlistDroppedError struct{ Err error }

func (e *AllowlistDroppedError) Error() string {
	return "edge: config applied with the previous ip_allowlist; the new list was refused: " + e.Err.Error()
}

func (e *AllowlistDroppedError) Unwrap() error { return e.Err }

// AllowlistPendingError is Reconcile's error when the edge config IS applied with the dashboard
// allowlist that was in force before, and the list set by SetAdminAllowlist is still pending: Caddy
// refused its render once and accepted the previous list's, and the second try (Err, never a
// *ConfigRejectedError) didn't reach Caddy. The next reconcile tries the list again.
type AllowlistPendingError struct{ Err error }

func (e *AllowlistPendingError) Error() string {
	return "edge: config applied with the previous ip_allowlist; the new list is still pending: " + e.Err.Error()
}

func (e *AllowlistPendingError) Unwrap() error { return e.Err }

// ConfigApplied reports whether a Reconcile that returned err left Caddy serving that reconcile's
// config: err is nil, an *AllowlistDroppedError or an *AllowlistPendingError (only the new dashboard
// allowlist is missing from it). Any other error means the edge serves what it served before.
func ConfigApplied(err error) bool {
	return err == nil || errors.As(err, new(*AllowlistDroppedError)) || errors.As(err, new(*AllowlistPendingError))
}

// Discovery is one container-discovery pass over the route set (see SetPoolDiscoverer).
type Discovery struct {
	// Pools maps PoolKey(route) → the sorted ip:port endpoints of the running containers behind it.
	// An Evaluated key with no entry means discovery ran and found no routable running container.
	Pools map[string][]string
	// Evaluated is the set of PoolKeys the pass looked up. A route saved after the pass took its route
	// snapshot is absent — it gets its pool on the next reconcile (the save triggers one).
	Evaluated map[string]bool
	// OK is false when discovery itself failed (socket-proxy down, list error): no container
	// information at all, as opposed to "listed fine, nothing running".
	OK bool
}

// RouteState is how the edge currently serves a route.
type RouteState string

const (
	RouteRoutable   RouteState = "routable"   // proxies to discovered container addresses
	RouteLastKnown  RouteState = "last_known" // discovery unavailable: proxies to the addresses it last confirmed (≤ lkgTTL old)
	RouteUnroutable RouteState = "unroutable" // no running container, or discovery unavailable past lkgTTL: answers 503
	RoutePending    RouteState = "pending"    // saved after this pass's discovery ran: 503 until the next reconcile
	RouteRefused    RouteState = "refused"    // not served at all (RefusedHosts): Reason says why
)

// Refused is a hostname the last committed reconcile left out (RefusedHosts): a route's or a cert
// binding's (CertOnly). AppID is the app that declared it, "" when none is known.
type Refused struct {
	Hostname string
	AppID    string
	CertOnly bool
	Reason   string
}

// Refused returns the hostnames the last committed reconcile left out, sorted by Hostname. Empty
// when none (or before the first committed reconcile).
func (r *Reconciler) Refused() []Refused {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Refused(nil), r.refusedHosts...)
}

// refusedList is Refused for one render: one entry per refused host (lower case), from its first enabled
// route (AppID) or, for a host no enabled route names, its first cert-only entry (CertOnly), sorted by
// Hostname. nil when nothing is refused.
func refusedList(routes []Route, certOnly []CertHost, refused map[string]string) []Refused {
	if len(refused) == 0 {
		return nil
	}
	byHost := map[string]Refused{}
	add := func(host string, e Refused) {
		h := strings.ToLower(strings.TrimSpace(host))
		why, ok := refused[h]
		if _, dup := byHost[h]; !ok || dup {
			return
		}
		e.Hostname, e.Reason = h, why
		byHost[h] = e
	}
	for _, rt := range routes {
		if rt.Enabled {
			add(rt.Hostname, Refused{AppID: rt.AppID})
		}
	}
	for _, ch := range certOnly {
		add(ch.Hostname, Refused{AppID: ch.AppID, CertOnly: true})
	}
	out := make([]Refused, 0, len(byHost))
	for _, e := range byHost {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out
}

// SetAPIDeployRanges registers the source of BaseConfig.APIDeployRanges, read on every reconcile
// under the reconcile lock: fn must be lock-free and quick, and the slice it returns is never
// modified.
func (r *Reconciler) SetAPIDeployRanges(fn func() []netip.Prefix) {
	r.hooksMu.Lock()
	r.apiDeployRanges = fn
	r.hooksMu.Unlock()
}

// RouteStatus is the served state of one enabled route after the last committed reconcile.
type RouteStatus struct {
	Hostname   string
	PathPrefix string
	AppID      string
	Upstream   string // the service:port selector
	State      RouteState
	Dials      []string // what Caddy was given (routable / last_known only)
	Reason     string
	Since      time.Time // when the route entered State
	Streak     int       // consecutive committed reconciles in State
}

// StatusChange is a route whose State changed in a committed reconcile. Prev is the zero value for a
// route seen for the first time.
type StatusChange struct{ Prev, Cur RouteStatus }

const (
	// lkgTTL bounds how long a route keeps dialing its last-confirmed addresses while discovery is down:
	// a container recreated meanwhile gets a new IP the edge can't learn, and its old IP can be reused by
	// another container on the same network. Past this the route answers 503 instead.
	lkgTTL = 5 * time.Minute
	// drainTTL bounds how long a container marked for removal stays excluded from discovery.
	drainTTL = 2 * time.Minute
)

type lkgPool struct {
	dials     []string
	confirmed time.Time
}

// Reconciler renders the WHOLE edge config from the declarative route set and
// pushes it via the admin API. It retains the last-known-good document so a
// caller can revert (SBD-8).
type Reconciler struct {
	store     *RouteStore
	admin     *Admin
	base      BaseConfig
	log       *slog.Logger
	certHosts func() []CertHost // cert-only ACME subjects (spec.cert_bindings) + their CA; may be nil
	// poolFn discovers the running container endpoints behind each route from the read-only container
	// list, excluding the given (draining) container ids. It runs OUTSIDE the reconcile lock (slow
	// socket-proxy I/O) — see Reconcile. Routes are only ever dialed at discovered addresses: with no
	// poolFn a route whose upstream is a service name has nothing to dial and answers 503.
	poolFn func(ctx context.Context, routes []Route, exclude map[string]bool) Discovery
	// accessLog reports whether the edge should emit the per-request access log this render (turned
	// on only while some enabled scaling policy uses a source:edge metric, so an edge with no such
	// metric pays nothing). Consulted per reconcile so it reacts to a deploy WITHOUT a restart. nil
	// = never (the default). See BaseConfig.AccessLog.
	accessLog func() bool
	// caps reports what the running Caddy takes (CaddyCaps). Consulted per reconcile because the
	// binary can change at a relaunch. nil = the base as given, without the path guard's marker.
	caps func() CaddyCaps
	// catchAllOK reports whether a namespace apex STILL has operator consent (+ dns01) for a catch-all
	// route, right now. Consulted per reconcile so revoking consent (`catch_all: false`) or dropping
	// dns01 drops a STORED catch-all at the next cycle WITHOUT a redeploy — the gate at apply time only
	// covers when a route is (re)applied, so without this a stored catch-all would keep serving after
	// the operator revoked it (fail-open). nil = don't re-check (every catch-all kept).
	catchAllOK func(apex string) bool
	// wildcards, when set, returns the DNS-01 wildcards to render THIS cycle — only the namespaces
	// whose DNS plugin is in the running Caddy. Consulted per reconcile so a plugin installed after
	// Mooring started (a background install + edge restart) brings its wildcard in without restarting
	// Mooring. A wildcard whose module the binary lacks would make Caddy reject the whole /load, so it
	// must never be rendered early. nil = base.Wildcards as built at start.
	wildcards func() []WildcardCert
	// onWildcardReject, when set, is told about each wildcard Caddy refused (and its error, with every
	// dns01 token redacted) — see loadWithoutWildcards. Called UNDER r.mu, so the owner's wildcards hook
	// already leaves the refused one out of the next reconcile; it must not call back into the Reconciler.
	onWildcardReject func(w WildcardCert, err error)
	// onStatus receives the routes whose served state changed in a committed reconcile. Called after
	// the lock is released; it must not call back into the Reconciler synchronously.
	onStatus func([]StatusChange)
	// onRefusalCleared is called when a reconcile ends a refusal LoadRefused reported (see
	// SetRefusalCleared). Called after the lock is released.
	onRefusalCleared func()
	now              func() time.Time // test clock; nil = time.Now
	// blocklist returns the block list to render this cycle (BaseConfig.Blocked); onBlockDrop is told
	// about each entry the render leaves out (see SetBlocklist, SetBlockDrop).
	blocklist   func() []netip.Prefix
	onBlockDrop func(p netip.Prefix, why string)
	// apiDeployRanges returns BaseConfig.APIDeployRanges for this cycle (SetAPIDeployRanges).
	apiDeployRanges func() []netip.Prefix

	// hooksMu guards poolFn, onStatus, blocklist, onBlockDrop and apiDeployRanges: they are wired after the Caddy
	// supervisor has started, and a Caddy launch reconciles from its own goroutine.
	hooksMu sync.RWMutex
	// pendingAllow is a dashboard allowlist set by SetAdminAllowlist that no accepted render carries
	// yet (nil: none); base.AdminAllowlist stays the list Caddy last accepted. Guarded by hooksMu.
	pendingAllow *[]string
	// onAllowAccepted is told each dashboard allowlist Caddy accepted (see SetAdminAllowlistAccepted).
	// Guarded by hooksMu.
	onAllowAccepted func(list []string)
	// allowCbMu serializes onAllowAccepted calls; allowTold (guarded by it) is the allowSeq last told.
	allowCbMu sync.Mutex
	allowTold uint64

	gen atomic.Uint64 // discovery generation, taken before each discovery starts

	mu       sync.Mutex // serializes the render→Load→lastGood commit (atomic, last-wins)
	lastGood []byte
	// applied is the config Caddy last accepted. Unlike lastGood, a Caddy restart doesn't clear it
	// (ReloadAfterRestart clears lastGood only to force the next /load).
	applied []byte
	// allowSeq counts the dashboard allowlist changes committed to base.AdminAllowlist.
	allowSeq uint64
	// refused is Caddy's error (tokens redacted) for the latest render it refused — not one namespace's
	// wildcard, which is left out instead — while no render has been accepted since; "" otherwise.
	// refusedCfg is that render, byte for byte (nil when refused is "").
	refused      string
	refusedCfg   []byte
	committedGen uint64                  // generation of the discovery behind the committed render
	lkg          map[string]lkgPool      // PoolKey → last confirmed endpoints
	status       map[string]RouteStatus  // routeKey → served state
	refusedHosts []Refused               // the hosts the committed render left out (RefusedHosts), sorted
	blockDropped map[netip.Prefix]string // block list entries the last render left out, and why
	apiDropped   map[netip.Prefix]string // API deploy ranges the last render left out, and why

	dmu      sync.Mutex
	draining map[string]time.Time // container id → exclusion expiry
}

func (r *Reconciler) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// routeKey identifies a route for status tracking (hostnames are unique per path prefix).
func routeKey(rt Route) string {
	return strings.ToLower(strings.TrimSpace(rt.Hostname)) + "\x00" + rt.PathPrefix
}

// upstreamService is the service half of a service:port selector.
func upstreamService(up string) string {
	if host, _, err := net.SplitHostPort(up); err == nil {
		return host
	}
	return up
}

// PoolKey identifies the upstream a route's replica pool is computed for — its owning
// app plus its service:port selector. Routes that share an upstream share a pool.
func PoolKey(rt Route) string { return rt.AppID + "|" + rt.Upstream }

// NewReconciler builds a Reconciler.
func NewReconciler(store *RouteStore, admin *Admin, base BaseConfig, log *slog.Logger) *Reconciler {
	return &Reconciler{store: store, admin: admin, base: base, log: log}
}

// SetCertHosts registers a provider for cert-only ACME subjects (hostnames Mooring
// must obtain a cert for without a proxy route — spec.cert_bindings).
func (r *Reconciler) SetCertHosts(fn func() []CertHost) { r.certHosts = fn }

// SetPoolDiscoverer registers the container-endpoint discoverer. Each reconcile asks fn for every
// route's running container endpoints (ip:port) and dials exactly those (a pool of >1 gets least-conn +
// passive health, via Render). fn must skip the excluded (draining) container ids and return only
// endpoints that are safe to dial; Render re-validates every member regardless (SBD-4 backstop).
func (r *Reconciler) SetPoolDiscoverer(fn func(ctx context.Context, routes []Route, exclude map[string]bool) Discovery) {
	r.hooksMu.Lock()
	r.poolFn = fn
	r.hooksMu.Unlock()
}

// SetStatusHook registers fn to receive the routes whose served state changed in a committed
// reconcile (e.g. to log the transition and raise/resolve an alert). fn runs after the reconcile lock
// is released and must not call back into the Reconciler synchronously.
func (r *Reconciler) SetStatusHook(fn func([]StatusChange)) {
	r.hooksMu.Lock()
	r.onStatus = fn
	r.hooksMu.Unlock()
}

// hooks returns the currently wired discoverer and status hook.
func (r *Reconciler) hooks() (func(ctx context.Context, routes []Route, exclude map[string]bool) Discovery, func([]StatusChange)) {
	r.hooksMu.RLock()
	defer r.hooksMu.RUnlock()
	return r.poolFn, r.onStatus
}

// RouteStatuses returns the served state of every enabled route as of the last committed reconcile,
// sorted by hostname then path prefix.
func (r *Reconciler) RouteStatuses() []RouteStatus {
	r.mu.Lock()
	out := make([]RouteStatus, 0, len(r.status))
	for _, st := range r.status {
		cp := st
		cp.Dials = append([]string(nil), st.Dials...)
		out = append(out, cp)
	}
	r.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hostname != out[j].Hostname {
			return out[i].Hostname < out[j].Hostname
		}
		return out[i].PathPrefix < out[j].PathPrefix
	})
	return out
}

// DrainContainers stops the edge dialing the given containers ahead of their removal, and re-applies
// the config now. The exclusion lives inside the Reconciler (so a concurrent reconcile can't put the
// containers back) and expires after drainTTL.
func (r *Reconciler) DrainContainers(ctx context.Context, ids []string) error {
	r.dmu.Lock()
	if r.draining == nil {
		r.draining = map[string]time.Time{}
	}
	exp := r.clock().Add(drainTTL)
	for _, id := range ids {
		if id != "" {
			r.draining[id] = exp
		}
	}
	r.dmu.Unlock()
	return r.Reconcile(ctx)
}

// UndrainContainers puts containers back into discovery (a removal that was drained for failed, so the
// copy is still running and should serve again) and re-applies the config now.
func (r *Reconciler) UndrainContainers(ctx context.Context, ids []string) error {
	r.dmu.Lock()
	for _, id := range ids {
		delete(r.draining, id)
	}
	r.dmu.Unlock()
	return r.Reconcile(ctx)
}

// drainingSet is the current, unexpired draining set (expired entries are pruned).
func (r *Reconciler) drainingSet() map[string]bool {
	r.dmu.Lock()
	defer r.dmu.Unlock()
	if len(r.draining) == 0 {
		return nil
	}
	now := r.clock()
	out := make(map[string]bool, len(r.draining))
	for id, exp := range r.draining {
		if now.After(exp) {
			delete(r.draining, id)
			continue
		}
		out[id] = true
	}
	return out
}

// LastApplied returns a copy of the config Caddy last accepted from this Reconciler (nil before the
// first accepted /load). It carries the dns01 tokens of the wildcards it renders.
func (r *Reconciler) LastApplied() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.applied == nil {
		return nil
	}
	return append([]byte(nil), r.applied...)
}

// LoadRefused reports whether Caddy refused the current render at /load — for a reason other than one
// namespace's wildcard, which is left out and the rest loaded — with Caddy's error, every rendered dns01
// token redacted, and a copy of the render it refused (it carries the dns01 tokens of the wildcards it
// renders). The edge keeps serving the config it accepted before (LastApplied), but a restarted Caddy
// boots on the startup config and is fed the current render again: unless the new binary accepts it,
// every app answers 404 until the render is fixed. It is cleared when a reconcile's render is accepted,
// or is the config Caddy already serves. A /load that didn't reach Caddy, a render error and
// RevertToLastGood leave it as it is.
func (r *Reconciler) LoadRefused() (refused bool, reason string, render []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refused == "" {
		return false, "", nil
	}
	return true, r.refused, append([]byte(nil), r.refusedCfg...)
}

// ReloadAfterRestart re-feeds a freshly (re)launched Caddy. A relaunched child boots on the route-less
// base config while lastGood still holds the full document, so an unchanged render would be skipped as
// already applied and every app host would answer 404 until something changed. Clearing lastGood forces
// the next render to /load; the new admin API takes a moment to answer, so this retries for up to a
// minute (the periodic refresher keeps trying after that).
func (r *Reconciler) ReloadAfterRestart(ctx context.Context) {
	r.mu.Lock()
	r.lastGood = nil
	r.mu.Unlock()
	deadline := time.Now().Add(time.Minute)
	for {
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := r.Reconcile(rctx)
		cancel()
		if err == nil {
			return
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			if r.log != nil {
				r.log.Warn("edge: could not re-apply the config after a Caddy restart; the refresher will retry", "err", err)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// SetAccessLog registers the predicate that decides, per reconcile, whether to render the edge's
// per-request access log (STDOUT JSON, consumed in-process for edge-measured autoscaling). It is
// consulted on every reconcile so enabling a source:edge metric takes effect on the next cycle
// (≤ the refresh cadence) with no restart. nil (the default) means never emit it.
func (r *Reconciler) SetAccessLog(fn func() bool) { r.accessLog = fn }

// CaddyCaps is what the running Caddy child takes, from its version, read at each launch.
type CaddyCaps struct {
	// Known: the running Caddy's version has been read. Until then a render asks for nothing a
	// version may refuse, and serves no HTTP/3 while 0-RTT is to be refused.
	Known bool
	// GuardLog: at least GuardLogMinCaddy, so the path guard's answers carry the GuardLogField marker
	// (an older Caddy refuses a document with log_append as a whole).
	GuardLog bool
	// Refuse0RTT: at least MinCaddyVersion, so the edge server takes allow_0rtt.
	Refuse0RTT bool
}

// SetCaddyCaps registers what the running Caddy takes, consulted per reconcile. It sets
// BaseConfig.GuardLog, and keeps the base's Refuse0RTT only while the running Caddy takes it. nil
// (the default) means the base as given, without the marker.
func (r *Reconciler) SetCaddyCaps(fn func() CaddyCaps) { r.caps = fn }

// SetWildcards registers the per-reconcile DNS-01 wildcard set (see wildcards).
func (r *Reconciler) SetWildcards(fn func() []WildcardCert) { r.wildcards = fn }

// SetWildcardReject registers the hook told about each wildcard Caddy refused (see onWildcardReject).
// The owner must stop offering it (SetWildcards), or every reconcile would try it again.
func (r *Reconciler) SetWildcardReject(fn func(w WildcardCert, err error)) {
	r.onWildcardReject = fn
}

// SetRefusalCleared registers fn, called each time a reconcile ends a refusal LoadRefused reported: a
// render was accepted, or the render is back to the config Caddy serves. fn runs after the reconcile lock
// is released, on the reconciling goroutine: it must return quickly and must not call back into the
// Reconciler synchronously. Set it before the edge starts.
func (r *Reconciler) SetRefusalCleared(fn func()) { r.onRefusalCleared = fn }

// SetCatchAllConsent registers the live operator-consent check for catch-all routes (see catchAllOK):
// a stored `*.apex` catch-all is dropped at the next reconcile if its namespace no longer consents.
func (r *Reconciler) SetCatchAllConsent(fn func(apex string) bool) { r.catchAllOK = fn }

// keepCatchAlls drops any stored catch-all route whose namespace has lost operator consent (or dns01),
// so a revoked catch-all stops serving at the next reconcile rather than lingering until a redeploy.
// A non-catch-all route is always kept. With no consent hook wired, every route is kept (no re-check).
func (r *Reconciler) keepCatchAlls(routes []Route) []Route {
	if r.catchAllOK == nil {
		return routes
	}
	kept := routes[:0]
	for _, rt := range routes {
		if rt.CatchAll {
			apex := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(rt.Hostname)), "*.")
			if !r.catchAllOK(apex) {
				continue // consent/dns01 revoked → drop; the names fall back to the default 404
			}
		}
		kept = append(kept, rt)
	}
	return kept
}

// SetBlocklist registers the block list to render on every reconcile (BaseConfig.Blocked). fn is
// called under the reconcile lock: it must be lock-free and quick (blocklist.Blocker.Snapshot), and
// the slice it returns is never modified.
func (r *Reconciler) SetBlocklist(fn func() []netip.Prefix) {
	r.hooksMu.Lock()
	r.blocklist = fn
	r.hooksMu.Unlock()
}

// SetBlockDrop registers fn, told about each block list entry the render leaves out (BlockAllowed's
// reason). An entry is reported once while it stays left out. fn runs after the reconcile lock is
// released and must not call back into the Reconciler synchronously.
func (r *Reconciler) SetBlockDrop(fn func(p netip.Prefix, why string)) {
	r.hooksMu.Lock()
	r.onBlockDrop = fn
	r.hooksMu.Unlock()
}

// SetAdminAllowlist replaces the dashboard route's allowlist (canonical prefixes, as
// config.AllowlistStrings gives them) from the next reconcile on: serve calls it on a reload, then
// reconciles. The list only becomes the Reconciler's own once Caddy has accepted a render with it. It
// is given up (the previous list stays in force) when Render refuses it — an entry that is no address,
// or one that admits every address — or when Caddy refuses it twice while accepting the same render
// with the previous list. The reconcile that gives it up still applies its routes with the previous
// list and returns an *AllowlistDroppedError; if that render isn't applied either (Caddy refuses it,
// or isn't reachable), it returns that error joined with the list's. The list stays pending for the
// next reconcile when the /load doesn't reach Caddy, when Caddy refuses the previous list's render
// too, or when the render fails for another reason. AdminAllowlistState tells the outcome. Safe to
// call from any goroutine.
func (r *Reconciler) SetAdminAllowlist(list []string) {
	cp := append([]string{}, list...)
	r.hooksMu.Lock()
	r.pendingAllow = &cp
	r.hooksMu.Unlock()
}

func (r *Reconciler) pendingAdminAllowlist() *[]string {
	r.hooksMu.RLock()
	defer r.hooksMu.RUnlock()
	return r.pendingAllow
}

// AdminAllowlistState returns a copy of the dashboard allowlist in force — the one the edge serves for
// the dashboard route, and feeds a restarted Caddy — and whether a list set by SetAdminAllowlist is
// still waiting for a reconcile to apply it. After SetAdminAllowlist(l) and a reconcile: inForce equal
// to l means applied (by that reconcile or a concurrent one); pending means not decided yet; neither
// means the list was given up. Safe to call from any goroutine; it waits for a running reconcile's
// commit, so it must not be called from a hook that runs under the reconcile lock.
func (r *Reconciler) AdminAllowlistState() (inForce []string, pending bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hooksMu.RLock()
	defer r.hooksMu.RUnlock()
	return append([]string{}, r.base.AdminAllowlist...), r.pendingAllow != nil
}

// settleAdminAllowlist ends the pending list pend a reconcile rendered: accepted makes it the
// Reconciler's list (changed reports whether it differs from the one before), otherwise it is given
// up. A list set meanwhile stays pending. Called under r.mu.
func (r *Reconciler) settleAdminAllowlist(pend *[]string, accepted bool, why error) (changed bool) {
	if pend == nil {
		return false
	}
	r.hooksMu.Lock()
	if r.pendingAllow == pend {
		r.pendingAllow = nil
	}
	r.hooksMu.Unlock()
	if accepted {
		if slices.Equal(r.base.AdminAllowlist, *pend) {
			return false
		}
		r.base.AdminAllowlist = *pend
		r.allowSeq++
		return true
	}
	if r.log != nil {
		r.log.Error("edge: the new ip_allowlist was refused; the dashboard route keeps the previous list", "err", why)
	}
	return false
}

// SetAdminAllowlistAccepted registers fn, called each time Caddy accepted a render that changed the
// dashboard allowlist (a list set by SetAdminAllowlist that differs from the one in force), with a
// copy of that list: serve re-renders the boot floor with it, so a relaunched Caddy starts on the
// list in force. fn runs on the reconciling goroutine after the reconcile lock is released, also
// when the list was applied by a later (periodic) reconcile than the one that followed the reload.
// Calls never overlap and never go backwards: when two changes are accepted close together, fn may
// be called once, with the newer list. A refused or still pending list is never reported. fn must
// not set a new list and reconcile synchronously.
func (r *Reconciler) SetAdminAllowlistAccepted(fn func(list []string)) {
	r.hooksMu.Lock()
	r.onAllowAccepted = fn
	r.hooksMu.Unlock()
}

// notifyAllowlistAccepted tells the hook the list in force, unless a concurrent reconcile's call
// already reported it. Called WITHOUT r.mu, by a reconcile that committed a changed list.
func (r *Reconciler) notifyAllowlistAccepted() {
	r.hooksMu.RLock()
	fn := r.onAllowAccepted
	r.hooksMu.RUnlock()
	if fn == nil {
		return
	}
	r.allowCbMu.Lock()
	defer r.allowCbMu.Unlock()
	r.mu.Lock()
	seq, list := r.allowSeq, append([]string{}, r.base.AdminAllowlist...)
	r.mu.Unlock()
	if seq == r.allowTold {
		return
	}
	r.allowTold = seq
	fn(list)
}

// allowVerdict is what loadPreviousAllowlist found out about a new list Caddy refused.
type allowVerdict int

const (
	allowUnknown  allowVerdict = iota // the previous list isn't accepted either: nothing was loaded
	allowAccepted                     // the refusal was transient: the render with the new list is loaded
	allowRefused                      // refused twice while the previous list loads: the previous list's render is loaded
	allowUnpinned                     // the previous list's render is loaded; the second try didn't reach Caddy
)

// loadPreviousAllowlist handles Caddy's rejection of full, a render carrying a new dashboard allowlist.
// The same render with the list in force is loaded: if Caddy refuses that too, the rejection isn't
// about the list (a restarted child's admin API answers 4xx while it settles) and nothing is concluded.
// If it loads, the new list's render is tried once more, so the list is blamed only when Caddy refuses
// it twice around a render it accepts. It returns the config now applied (with the wildcards Caddy
// refused in it) unless the verdict is allowUnknown; err is the second try's error for allowUnpinned.
// The second try is ONE /load, with the wildcards the previous list's render ended up with: the
// wildcard isolation (loadWithoutWildcards) runs at most once here, not again per list, since every
// /load closes the proxied WebSockets. Called under r.mu.
func (r *Reconciler) loadPreviousAllowlist(ctx context.Context, base BaseConfig, routes []Route, full []byte) (applied []byte, rejected []wildcardRejection, v allowVerdict, err error) {
	prev := base
	prev.AdminAllowlist = r.base.AdminAllowlist
	prevCfg, rerr := Render(prev, routes, r.certOnly())
	if rerr != nil {
		return nil, nil, allowUnknown, nil
	}
	pa, prej, kept, perr := r.loadIsolating(ctx, prev, routes, prevCfg)
	if perr != nil {
		return nil, nil, allowUnknown, nil
	}
	// kept is a subset of base.Wildcards in the same order: fewer means the isolation left some out.
	retry := full
	if len(kept) != len(base.Wildcards) {
		nb := base
		nb.Wildcards = kept
		if retry, rerr = Render(nb, routes, r.certOnly()); rerr != nil {
			return pa, prej, allowUnpinned, rerr
		}
	}
	ferr := r.admin.Load(ctx, retry)
	switch {
	case ferr == nil:
		return retry, prej, allowAccepted, nil
	case errors.As(ferr, new(*ConfigRejectedError)):
		return pa, prej, allowRefused, nil
	default:
		return pa, prej, allowUnpinned, ferr
	}
}

// loadIsolating loads cfg, the render of base and routes; a rejection goes through
// loadWithoutWildcards. It returns the config now applied, the wildcards Caddy refused and the ones
// the applied config carries, or the error to give up with. Called under r.mu.
func (r *Reconciler) loadIsolating(ctx context.Context, base BaseConfig, routes []Route, cfg []byte) ([]byte, []wildcardRejection, []WildcardCert, error) {
	err := r.admin.Load(ctx, cfg)
	if err == nil {
		return cfg, nil, base.Wildcards, nil
	}
	return r.loadWithoutWildcards(ctx, base, routes, cfg, err)
}

// renderBase returns the base config for this reconcile, applying the reactive access-log decision.
func (r *Reconciler) renderBase() BaseConfig {
	base := r.base
	if r.accessLog != nil {
		base.AccessLog = r.accessLog()
	}
	base.GuardLog = false
	if r.caps != nil {
		c := r.caps()
		base.GuardLog = c.Known && c.GuardLog
		if base.Refuse0RTT && !(c.Known && c.Refuse0RTT) {
			base.Refuse0RTT = false
			if !c.Known {
				// Intentional: no HTTP/3 until the version is read. Caddy applies allow_0rtt only when it
				// opens the QUIC listener (see BootFloor), so a listener opened now would keep 0-RTT on
				// for the life of the child even after the push that refuses it.
				base.NoHTTP3 = true
			}
		}
	}
	if r.wildcards != nil {
		base.Wildcards = r.wildcards()
	}
	r.hooksMu.RLock()
	bl, api := r.blocklist, r.apiDeployRanges
	r.hooksMu.RUnlock()
	if bl != nil {
		base.Blocked = bl()
	}
	if api != nil {
		base.APIDeployRanges = api()
	}
	return base
}

// newAPIDeployDrops returns the API deploy ranges base's render leaves out that the previous reconcile
// didn't (or left out for another reason), and remembers the current set. Called under r.mu.
func (r *Reconciler) newAPIDeployDrops(base BaseConfig) []blockDrop {
	_, dropped := filterAPIDeployRanges(base.APIDeployRanges)
	cur := make(map[netip.Prefix]string, len(dropped))
	var fresh []blockDrop
	for _, d := range dropped {
		if _, dup := cur[d.p]; dup {
			continue
		}
		cur[d.p] = d.why
		if why, ok := r.apiDropped[d.p]; !ok || why != d.why {
			fresh = append(fresh, d)
		}
	}
	r.apiDropped = cur
	return fresh
}

// logAPIDeployDrops logs each newly left-out API deploy range. Render can't log; the Reconciler tells
// once per range while it stays left out. Called without r.mu.
func (r *Reconciler) logAPIDeployDrops(drops []blockDrop) {
	if r.log == nil {
		return
	}
	for _, d := range drops {
		r.log.Warn("edge: an API deploy address range is left out of the edge", "prefix", d.p.String(), "why", d.why)
	}
}

// newBlockDrops returns the block list entries base's render leaves out that the previous reconcile
// didn't (or left out for another reason), and remembers the current set. Nothing is computed without
// a drop hook. Called under r.mu.
func (r *Reconciler) newBlockDrops(base BaseConfig) (func(netip.Prefix, string), []blockDrop) {
	r.hooksMu.RLock()
	fn := r.onBlockDrop
	r.hooksMu.RUnlock()
	if fn == nil {
		return nil, nil
	}
	_, dropped := filterBlocked(base)
	cur := make(map[netip.Prefix]string, len(dropped))
	var fresh []blockDrop
	for _, d := range dropped {
		cur[d.p] = d.why
		if why, ok := r.blockDropped[d.p]; !ok || why != d.why {
			fresh = append(fresh, d)
		}
	}
	r.blockDropped = cur
	return fn, fresh
}

func reportBlockDrops(fn func(netip.Prefix, string), drops []blockDrop) {
	for _, d := range drops {
		fn(d.p, d.why)
	}
}

// ReconcilePool satisfies scale.EdgeReconciler: after the auto-scaler changes a
// service's replica count, re-render the WHOLE edge config (which re-discovers every
// route's live pool) and apply it. The app/service/replicas args are advisory — the
// reconcile recomputes from live container discovery, so it always reflects truth.
func (r *Reconciler) ReconcilePool(ctx context.Context, app, service string, replicas int) error {
	return r.Reconcile(ctx)
}

func (r *Reconciler) certOnly() []CertHost {
	if r.certHosts == nil {
		return nil
	}
	return r.certHosts()
}

// Reconcile renders the current route set and applies it. On a render error
// (an unsafe route) it does NOT touch the live config. On an apply error the
// previous config keeps running (Caddy /load is transactional).
func (r *Reconciler) Reconcile(ctx context.Context) error {
	// Discover the running containers FIRST, OUTSIDE the lock: discovery does slow socket-proxy I/O
	// (one container list), and holding the reconcile mutex across it would block a concurrent
	// route-save for the whole call. The generation is taken before discovery starts, so a reconcile
	// whose discovery began later is recognisably newer.
	gen := r.gen.Add(1)
	poolFn, onStatus := r.hooks()
	var disc Discovery
	if poolFn != nil {
		if snapshot, err := r.store.List(); err == nil {
			disc = poolFn(ctx, snapshot, r.drainingSet())
		}
		// A route-list error leaves disc.OK false: handled exactly like discovery being unavailable.
	}

	// Serialize the render→Load→lastGood commit. Without this, two concurrent reconciles could have
	// their /load calls complete OUT OF ORDER, landing a stale config after a newer one. The route set is
	// re-read HERE so whichever reconcile commits reflects the current routes.
	r.mu.Lock()
	if gen < r.committedGen {
		// A reconcile whose discovery started after this one's has already committed: this discovery is
		// older than what the edge serves now, and applying it could only move the edge backwards.
		r.mu.Unlock()
		return nil
	}
	routes, err := r.store.List()
	if err != nil {
		r.mu.Unlock()
		return fmt.Errorf("edge: list routes: %w", err)
	}
	// Drop a stored catch-all whose namespace has lost consent/dns01 since it was applied, so a
	// revoked catch-all stops serving now rather than lingering until the app redeploys (fail-open).
	routes = r.keepCatchAlls(routes)
	now := r.clock()
	base := r.renderBase()
	certOnly := r.certOnly()
	// The hosts this render leaves out (Render applies the same rule): their routes are reported as
	// refused, never dialed.
	refused := RefusedHosts(base, routes, certOnly)
	lkg, status, changes := r.plan(routes, disc, poolFn != nil, now, refused)
	pendAllow := r.pendingAdminAllowlist()
	if pendAllow != nil {
		base.AdminAllowlist = *pendAllow
	}
	cfg, err := Render(base, routes, certOnly)
	// listErr is Render's refusal of the pending list, once the list is given up for it.
	var listErr error
	if err != nil && pendAllow != nil {
		// Give the new list up only when it is what fails the render: with another cause (an unsafe
		// route) it stays pending for the reconcile after that is fixed.
		prev := base
		prev.AdminAllowlist = r.base.AdminAllowlist
		if prevCfg, perr := Render(prev, routes, certOnly); perr == nil {
			// Intentional: the reconcile goes on with the previous list instead of returning here. It
			// may be a deploy's or the scaler's, carrying a route or pool change that must not wait for
			// the next reconcile because a reload's list was refused. The refused list is in no render
			// from here on.
			listErr = fmt.Errorf("edge: render: %w", err)
			r.settleAdminAllowlist(pendAllow, false, err)
			pendAllow = nil
			base, cfg, err = prev, prevCfg, nil
		}
	}
	dropFn, drops := r.newBlockDrops(base)
	apiDrops := r.newAPIDeployDrops(base)
	report := func() {
		reportBlockDrops(dropFn, drops)
		r.logAPIDeployDrops(apiDrops)
	}
	if err != nil {
		r.mu.Unlock()
		report()
		return fmt.Errorf("edge: render: %w", err) // unsafe route → never applied
	}
	// Idempotent: a render byte-identical to the last applied one (the common case for the periodic
	// refresh when nothing moved) skips the /load — Mooring is the sole source of Caddy's config.
	var rejected []wildcardRejection
	// allowErr is returned AFTER the commit: the new list's render failed, and the same render with the
	// previous list is what Caddy now serves.
	var allowErr error
	if listErr != nil {
		allowErr = &AllowlistDroppedError{Err: listErr}
	}
	if !bytes.Equal(cfg, r.lastGood) {
		applied, rej, _, lerr := r.loadIsolating(ctx, base, routes, cfg)
		if lerr != nil && pendAllow != nil && errors.As(lerr, new(*ConfigRejectedError)) {
			pa, prej, verdict, perr := r.loadPreviousAllowlist(ctx, base, routes, cfg)
			switch verdict {
			case allowAccepted:
				applied, rej, lerr = pa, prej, nil
			case allowRefused:
				// Intentional: a list Caddy refuses while it accepts the same render with the previous
				// list is given up, and this reconcile still returns Caddy's error although a render was
				// committed. Kept pending, it would fail every later reconcile and no route could
				// change. When the previous list is refused too (allowUnknown) the list stays pending.
				why := redactTokens(lerr, base.Wildcards)
				allowErr = &AllowlistDroppedError{Err: why}
				r.settleAdminAllowlist(pendAllow, false, why)
				pendAllow = nil
				applied, rej, lerr = pa, prej, nil
			case allowUnpinned:
				allowErr = &AllowlistPendingError{Err: redactTokens(perr, base.Wildcards)}
				pendAllow = nil // still pending: the next reconcile tries it again
				applied, rej, lerr = pa, prej, nil
			}
		}
		if lerr != nil {
			lerr = redactTokens(lerr, base.Wildcards)
			if errors.As(lerr, new(*ConfigRejectedError)) {
				r.refused, r.refusedCfg = lerr.Error(), cfg
			}
			r.mu.Unlock()
			report()
			if listErr != nil {
				// Nothing was applied: the load's own error, with the list's (it is given up either way).
				return errors.Join(lerr, listErr)
			}
			return lerr
		}
		rejected, cfg = rej, applied
		r.lastGood, r.applied = cfg, cfg
	}
	// Accepted now, or the same render as the config Caddy serves.
	allowChanged := r.settleAdminAllowlist(pendAllow, true, nil)
	refusalCleared := r.refused != ""
	r.refused, r.refusedCfg = "", nil
	r.committedGen = gen
	r.lkg, r.status = lkg, status
	r.refusedHosts = refusedList(routes, certOnly, refused)
	// The owner records each refusal before the lock is released, so a concurrent reconcile already
	// leaves the refused wildcard out instead of running the whole isolation again.
	for i := range rejected {
		rejected[i].err = redactTokens(rejected[i].err, base.Wildcards)
		if r.onWildcardReject != nil {
			r.onWildcardReject(rejected[i].w, rejected[i].err)
		}
	}
	r.mu.Unlock()
	report()
	if allowChanged {
		r.notifyAllowlistAccepted()
	}
	if refusalCleared && r.onRefusalCleared != nil {
		r.onRefusalCleared()
	}
	for _, rj := range rejected {
		if r.log != nil {
			r.log.Error("edge: Caddy rejected the DNS-01 wildcard config; serving every route without this wildcard",
				"wildcard", "*."+rj.w.Domain, "provider", rj.w.DNS01Provider, "err", rj.err)
		}
	}
	if onStatus != nil && len(changes) > 0 {
		onStatus(changes)
	}
	return allowErr
}

// wildcardRejection is one wildcard Caddy refused, with Caddy's error (not yet redacted).
type wildcardRejection struct {
	w   WildcardCert
	err error
}

// loadWithoutWildcards handles a rejected /load of full. A DNS-01 wildcard is the one part of the config
// whose validity depends on a provider module Mooring doesn't control (its field names, the token's
// format): if Caddy refuses a render that carries wildcards, the same render WITHOUT them is loaded so
// every route keeps working, instead of the edge being stuck on its previous (or empty boot) config.
// To tell a wildcard problem from a transient one (the admin API answering 4xx while a restarted child
// settles), the full render is tried once more after the bare one loads. If Caddy refuses it again, the
// wildcards are added back one at a time on top of the ones it accepted, so one namespace's bad config
// doesn't take another namespace's wildcard down with it; a wildcard is blamed only when Caddy refuses
// it twice. It returns the config now applied, the wildcards Caddy refused and the ones the applied
// config carries (kept), or the error to give up with. Called under r.mu.
func (r *Reconciler) loadWithoutWildcards(ctx context.Context, base BaseConfig, routes []Route, full []byte, loadErr error) (applied []byte, rejected []wildcardRejection, kept []WildcardCert, err error) {
	var rej *ConfigRejectedError
	if len(base.Wildcards) == 0 || !errors.As(loadErr, &rej) {
		return nil, nil, nil, loadErr
	}
	nb := base
	nb.Wildcards = nil
	bare, rerr := Render(nb, routes, r.certOnly())
	if rerr != nil {
		return nil, nil, nil, loadErr
	}
	if lerr := r.admin.Load(ctx, bare); lerr != nil {
		return nil, nil, nil, loadErr // not the wildcards' fault: the bare config doesn't load either
	}
	if lerr := r.admin.Load(ctx, full); lerr == nil {
		return full, nil, base.Wildcards, nil // the first rejection was transient
	} else if !errors.As(lerr, &rej) {
		// Can't pin it (the admin API went away mid-check). The bare config stays loaded and nothing is
		// reported; the next reconcile tries the full render again.
		return bare, nil, nil, nil
	}
	applied = bare
	var accepted []WildcardCert
	for _, w := range base.Wildcards {
		nb.Wildcards = append(append([]WildcardCert(nil), accepted...), w)
		cfg, rerr := Render(nb, routes, r.certOnly())
		if rerr != nil {
			rejected = append(rejected, wildcardRejection{w, rerr})
			continue
		}
		lerr := r.admin.Load(ctx, cfg)
		if errors.As(lerr, &rej) {
			lerr = r.admin.Load(ctx, cfg)
		}
		switch {
		case lerr == nil:
			accepted, applied = nb.Wildcards, cfg
		case errors.As(lerr, &rej):
			rejected = append(rejected, wildcardRejection{w, lerr})
		default:
			// The admin API went away mid-check: keep what is loaded and report only the wildcards already
			// pinned; the next reconcile tries the rest again.
			return applied, rejected, accepted, nil
		}
	}
	return applied, rejected, accepted, nil
}

// redactTokens removes every dns01 api_token of ws from a Caddy rejection's text. A provider module may
// echo the token in its error (caddy-dns/cloudflare prints one whose format it doesn't accept), and these
// errors reach the journal, deploy logs, the dashboard and alert channels. Other errors can't carry the
// rendered config and are returned unchanged.
func redactTokens(err error, ws []WildcardCert) error {
	var rej *ConfigRejectedError
	if err == nil || !errors.As(err, &rej) {
		return err
	}
	body := rej.Body
	for _, w := range ws {
		for _, form := range tokenForms(w.DNS01Token) {
			body = strings.ReplaceAll(body, form, "[redacted]")
		}
	}
	if body == rej.Body {
		return err
	}
	return &ConfigRejectedError{Status: rej.Status, Body: body}
}

// NewRedactWriter returns a writer that passes everything to w with each secret (in every tokenForms
// form) replaced by "[redacted]", then every webhook path rewritten as webhookpath.Redact has it
// (/webhook/… or /webhook/pr/…: see hookRewriter), so neither a dns01 token nor a webhook URL token
// Caddy logs reaches the journal. Output is held back until the end of a line, so a secret split across
// two writes is still caught; a line longer than 64 KiB is passed on at that point, where a secret the
// cut splits is missed but a webhook path is not (the path rewrite carries over to the next part). Flush
// writes out a final partial line. It wraps w also when no secret is given.
func NewRedactWriter(w io.Writer, secrets []string) io.Writer {
	return &redactWriter{w: w, forms: secretForms(secrets)}
}

// secretForms is every tokenForms form of each secret, longest first (so a form containing another is
// replaced whole).
func secretForms(secrets []string) []string {
	var forms []string
	for _, s := range secrets {
		forms = append(forms, tokenForms(s)...)
	}
	sort.Slice(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	return forms
}

// redactSecrets returns s with every form of each secret replaced by "[redacted]".
func redactSecrets(s string, secrets []string) string {
	for _, f := range secretForms(secrets) {
		s = strings.ReplaceAll(s, f, "[redacted]")
	}
	return s
}

type redactWriter struct {
	mu    sync.Mutex
	w     io.Writer
	forms []string
	buf   []byte
	hooks hookRewriter
}

const redactLineMax = 64 << 10

func (r *redactWriter) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, p...)
	cut := bytes.LastIndexByte(r.buf, '\n') + 1
	if cut == 0 {
		if len(r.buf) < redactLineMax {
			return len(p), nil // wait for the end of the line
		}
		cut = len(r.buf)
	}
	err := r.emit(r.buf[:cut], false)
	r.buf = append(r.buf[:0], r.buf[cut:]...)
	return len(p), err
}

// Flush writes out (redacted) whatever partial line is held back, and ends the webhook path rewrite there
// (the next write starts a new text).
func (r *redactWriter) Flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	err := r.emit(r.buf, true)
	r.buf = r.buf[:0]
	return err
}

// emit passes b on: the secrets replaced first, then the webhook paths rewritten. With end, b is the end of the
// text: a path the rewrite still holds back is decided and passed on.
// Intentional: secrets first. A secret holding something that reads as a webhook path would otherwise be cut by
// the path rewrite, and the part left would no longer be recognised as the secret.
func (r *redactWriter) emit(b []byte, end bool) error {
	s := string(b)
	for _, f := range r.forms {
		s = strings.ReplaceAll(s, f, "[redacted]")
	}
	out := r.hooks.rewrite(make([]byte, 0, len(s)+16), s)
	if end {
		out = r.hooks.end(out)
	}
	if len(out) == 0 {
		return nil
	}
	_, err := r.w.Write(out)
	return err
}

// hookSegMax is the longest path segment the webhook path rewrite holds back to decide on. It is longer than every
// segment webhookpath.Redact matches ("webhook" and "pr" in any letter case), so a longer segment is decided on its
// first hookSegMax bytes.
const hookSegMax = 16

type hookState uint8

const (
	hookText      hookState = iota // outside a path
	hookAuthority                  // a URL's host part, after "<scheme>://": its first "/" starts the URL's path
	hookLead                       // the "/" run a path starts with (held back as a count)
	hookFirst                      // the path's first segment (held back)
	hookGap                        // the "/" run after a first segment Redact recognised
	hookSecond                     // the segment after that gap (held back)
	hookDrop                       // the rest of a webhook path: dropped up to the byte that ends it
)

// hookRewriter rewrites the webhook paths in a text passed to it in parts, so a path cut by any part boundary is
// still found. A path starts at a "/" at the start of the text or after a byte that can't continue a path (any byte
// but an ASCII letter or digit, "-", ".", "_", "~", "%", "/" or a byte ≥ 0x80 — a JSON quote, a space, "=", "?",
// ":", "," …), and at the first "/" after a URL's "<scheme>://<host>"; it runs to the first byte that ends it (an
// ASCII control byte, space, DEL, `"`, "'", "\", "<", ">" or "`" — in a JSON string, its closing quote or an escape).
// When webhookpath.Redact recognises the path (up to "?" or "#"), the whole run — the rest of the path, the query and
// the fragment too — is replaced by Redact's result; any other byte is passed on as it is. So a request's "uri" in
// Caddy's error lines, a full URL in any key, a URL quoted inside a message and a path in plain text are all
// rewritten. Work is constant per byte and memory bounded: only a "/" count and two segments of at most hookSegMax
// bytes are held back.
// Intentional: a path is also found after "=", "?" or "," inside another URI (a webhook URL in a query string is
// rewritten too); with Redact's rule, a path elsewhere in a URI ("/hooks/webhook/x") is never one.
type hookRewriter struct {
	st      hookState
	inPath  bool // the last byte passed on can continue a path: a "/" after it starts none
	last    byte // the last byte passed on
	colon   bool // the path being decided started right after ":" (with two "/", a URL's host follows)
	slashes int  // the "/" run held back at the start of that path
	first   []byte
	second  []byte
}

// rewrite appends src to dst with its webhook paths rewritten. What it holds back to decide on goes out with a
// later part, or with end.
func (h *hookRewriter) rewrite(dst []byte, src string) []byte {
	for i := 0; i < len(src); {
		c := src[i]
		segEnd := c == '/' || c == '?' || c == '#' || hookEnds(c)
		switch h.st {
		case hookText, hookAuthority:
			if c == '/' && (h.st == hookAuthority || !h.inPath) {
				h.st, h.colon, h.slashes = hookLead, h.last == ':', 1
				h.first, h.second = h.first[:0], h.second[:0]
				i++
				continue
			}
			if h.st == hookAuthority && segEnd {
				h.st = hookText
			}
			dst = h.pass(dst, c)
			i++
		case hookLead:
			if c == '/' {
				h.slashes++
				i++
				continue
			}
			if segEnd {
				dst = h.notHook(dst) // only slashes: no segment to be "webhook"
				continue             // c again, outside the path
			}
			h.st = hookFirst
		case hookFirst:
			if !segEnd {
				if len(h.first) == hookSegMax {
					dst = h.notHook(dst)
					continue
				}
				h.first = append(h.first, c)
				i++
				continue
			}
			r, ok := webhookpath.Redact("/" + string(h.first))
			if !ok {
				dst = h.notHook(dst)
				continue
			}
			if c == '/' {
				h.st = hookGap
				i++
				continue
			}
			dst = append(dst, r...)
			h.st = hookDrop // c again: dropped, or the end of the path
		case hookGap:
			if c == '/' {
				i++
				continue
			}
			if segEnd {
				dst = h.decide(dst)
				continue
			}
			h.st = hookSecond
		case hookSecond:
			if segEnd || len(h.second) == hookSegMax {
				dst = h.decide(dst)
				continue
			}
			h.second = append(h.second, c)
			i++
		case hookDrop:
			if hookEnds(c) {
				h.st = hookText // c again: passed on
				continue
			}
			i++
		}
	}
	return dst
}

// end appends what rewrite holds back at the end of the text, decided as if the text ended the path, and starts
// over: the next part begins a new text.
func (h *hookRewriter) end(dst []byte) []byte {
	switch h.st {
	case hookLead, hookFirst:
		if r, ok := webhookpath.Redact("/" + string(h.first)); ok {
			dst = append(dst, r...)
		} else {
			dst = h.notHook(dst)
		}
	case hookGap, hookSecond:
		dst = h.decide(dst)
	}
	*h = hookRewriter{first: h.first[:0], second: h.second[:0]}
	return dst
}

// pass appends c, passed on as it is.
func (h *hookRewriter) pass(dst []byte, c byte) []byte {
	h.last, h.inPath = c, hookPathByte(c)
	return append(dst, c)
}

// notHook passes on the held-back start of a path that is no webhook path. After "<scheme>:" and exactly two "/",
// what follows is a URL's host, whose first "/" starts the URL's path.
func (h *hookRewriter) notHook(dst []byte) []byte {
	for n := h.slashes; n > 0; n-- {
		dst = h.pass(dst, '/')
	}
	for _, c := range h.first {
		dst = h.pass(dst, c)
	}
	h.st = hookText
	if h.colon && h.slashes == 2 {
		h.st = hookAuthority
	}
	return dst
}

// decide appends Redact's result for a webhook path from its two held-back segments; the rest of it is dropped.
func (h *hookRewriter) decide(dst []byte) []byte {
	r, _ := webhookpath.Redact("/" + string(h.first) + "/" + string(h.second))
	h.st = hookDrop
	return append(dst, r...)
}

// hookEnds reports whether c ends a path in a log line: an ASCII control byte, space or DEL, a quote, a backslash (a
// JSON escape), or a byte that brackets a URL in text.
func hookEnds(c byte) bool {
	return c <= ' ' || c == 0x7f || c == '"' || c == '\'' || c == '\\' || c == '<' || c == '>' || c == '`'
}

// hookPathByte reports whether c can continue a path, so that a "/" after it is inside one.
func hookPathByte(c byte) bool {
	return c >= 0x80 || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~' || c == '%' || c == '/'
}

// tokenForms is how a token can appear in Caddy's JSON error body: as is, JSON-escaped, and trimmed. A
// blank token has none (replacing whitespace would mangle every line).
func tokenForms(tok string) []string {
	if strings.TrimSpace(tok) == "" {
		return nil
	}
	var out []string
	add := func(s string) {
		if s == "" {
			return
		}
		for _, o := range out {
			if o == s {
				return
			}
		}
		out = append(out, s)
	}
	add(tok)
	if b, err := json.Marshal(tok); err == nil {
		add(strings.TrimSuffix(strings.TrimPrefix(string(b), `"`), `"`))
	}
	add(strings.TrimSpace(tok))
	// Longest first, so a form that contains another is replaced whole.
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// plan decides, for every enabled route, what the edge dials — setting routes[i].Pool or
// routes[i].Unroutable — and returns the next last-known-good pools, the route statuses, and the
// routes whose state changed. It never lets a route fall back to its service-name upstream. A route on
// a refused host (RefusedHosts: refused) is RouteRefused with the reason: it is not rendered, so it is
// neither dialed nor answered with a 503. Called under r.mu.
func (r *Reconciler) plan(routes []Route, disc Discovery, discovering bool, now time.Time, refused map[string]string) (map[string]lkgPool, map[string]RouteStatus, []StatusChange) {
	lkg := make(map[string]lkgPool, len(r.lkg))
	for k, v := range r.lkg {
		lkg[k] = v
	}
	status := make(map[string]RouteStatus, len(routes))
	live := map[string]bool{}
	var changes []StatusChange
	for i := range routes {
		rt := &routes[i]
		if !rt.Enabled {
			continue
		}
		st := RouteStatus{Hostname: rt.Hostname, PathPrefix: rt.PathPrefix, AppID: rt.AppID, Upstream: rt.Upstream}
		key := PoolKey(*rt)
		live[key] = true
		why, isRefused := refused[strings.ToLower(strings.TrimSpace(rt.Hostname))]
		svc := rt.AppID + "/" + upstreamService(rt.Upstream)
		pool := disc.Pools[key]
		prev, havePrev := lkg[key]
		fresh := havePrev && now.Sub(prev.confirmed) < lkgTTL
		switch {
		case isRefused:
			st.State, st.Reason = RouteRefused, why
		case len(rt.dials()) > 0:
			// The upstream is already an IP literal (tests, hand-seeded routes): nothing to discover.
			st.State, st.Dials = RouteRoutable, rt.dials()
		case !discovering:
			rt.Unroutable = true
			st.State, st.Reason = RouteUnroutable, "container discovery is not configured"
		case disc.OK && disc.Evaluated[key] && len(pool) > 0:
			rt.Pool = pool
			lkg[key] = lkgPool{dials: pool, confirmed: now}
			st.State, st.Dials = RouteRoutable, pool
		case disc.OK && disc.Evaluated[key]:
			delete(lkg, key)
			rt.Unroutable = true
			st.State, st.Reason = RouteUnroutable, "no running container for "+svc
		case disc.OK && fresh:
			// Saved after this pass's route snapshot, but an identical upstream was confirmed recently.
			rt.Pool = prev.dials
			st.State, st.Dials, st.Reason = RouteLastKnown, prev.dials, "awaiting the next discovery"
		case disc.OK:
			rt.Unroutable = true
			st.State, st.Reason = RoutePending, "awaiting the next discovery"
		case fresh:
			rt.Pool = prev.dials
			st.State, st.Dials = RouteLastKnown, prev.dials
			st.Reason = "container discovery unavailable; using the addresses confirmed at " + prev.confirmed.UTC().Format("15:04:05 UTC")
		default:
			rt.Unroutable = true
			st.State, st.Reason = RouteUnroutable, "container discovery unavailable"
		}
		k := routeKey(*rt)
		if old, ok := r.status[k]; ok && old.State == st.State {
			st.Since, st.Streak = old.Since, old.Streak+1
		} else {
			st.Since, st.Streak = now, 1
			changes = append(changes, StatusChange{Prev: old, Cur: st})
		}
		status[k] = st
	}
	for k := range lkg {
		if !live[k] {
			delete(lkg, k) // the route is gone
		}
	}
	return lkg, status, changes
}

// RevertToLastGood re-applies the last successfully-loaded config (SBD-8 recovery
// path; the typed base render is the floor when there is no last-good yet).
func (r *Reconciler) RevertToLastGood(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg := r.lastGood
	if cfg == nil {
		var err error
		if cfg, err = Render(r.renderBase(), nil, nil); err != nil {
			return err
		}
	}
	if err := r.admin.Load(ctx, cfg); err != nil {
		return err
	}
	r.applied = cfg
	return nil
}
