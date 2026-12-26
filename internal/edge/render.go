// Package edge owns the managed edge (plan §6): Mooring supervises a child Caddy
// and is the SINGLE SOURCE OF TRUTH for its config via the admin API. The config
// is NEVER stored as text — this package RENDERS the whole Caddy JSON document
// from typed structs (SBD-7), baking in the secure-by-default baseline (§6.1):
// admin on loopback/unix only, no admin vhost unless explicitly configured (and
// then IP-allowlist-first), ACME pinned to one CA for only the configured app
// hostnames, no wildcard/catch-all proxy, and NO upstream may target a
// control-plane port (struct-validated AND re-checked at render).
package edge

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// controlPorts are Mooring's own ports; an edge upstream may NEVER target them
// (SBD-4). The admin-vhost→:9000 route is injected by Mooring, not via this set.
var controlPorts = map[string]bool{"9000": true, "2019": true, "2375": true}

var (
	hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))+$`)
	upHostRe   = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	pathRe     = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$`)
)

// Route is one operator-desired edge vhost (Layer 1, from app_routes).
type Route struct {
	id             int64 // row id (RouteStore-managed)
	AppID          string
	Hostname       string
	Upstream       string   // host:port of the app endpoint (single-replica)
	Pool           []string // host:port of each live replica (M14 auto-scaling); overrides Upstream when set
	UpstreamScheme string   // http | https
	PathPrefix     string
	// PlainHTTP is the opt-out from the http:// → https:// redirect: true only when the app's
	// mooring.yaml says redirect_http: false on this route (app_routes.http_plain). The zero value
	// redirects, so a route stored before the redirect existed redirects too.
	PlainHTTP       bool
	HSTS            bool
	SecurityHeaders bool
	Enabled         bool
	CA              string // "" = default issuer (BaseConfig.ACMECA); else a BaseConfig.CAs name
	LB              string // replica selection: "" (= least_conn) | least_conn | round_robin | ip_hash | cookie
	// CatchAll marks a namespace catch-all route: its Hostname is a `*.<apex>` wildcard that matches
	// every single-label name under the namespace apex not claimed by a more specific route. It is
	// ordered AFTER every exact host (so exact routes win) and adds NO ACME subject — the namespace's
	// DNS-01 wildcard covers it. Persisted (app_routes.catch_all); requires dns01 + operator consent
	// on the namespace, enforced at deploy.
	CatchAll bool
	// GuardOff turns the path guard off for this route: true only when the app's mooring.yaml says
	// path_guard: false (app_routes.guard_off). The zero value guards, so a route stored before the
	// guard existed is guarded too.
	GuardOff bool
	// GuardAllow lists the paths the guard lets through on this route (mooring.yaml
	// path_guard_allow; app_routes.guard_allow): exact paths or "/prefix/*". Checked by
	// ValidateGuardAllow.
	GuardAllow []string
	// Unroutable, set by the Reconciler (never persisted), renders the route as a 503 instead of a
	// proxy: its (app, service) has no running container to dial. The host matcher, security headers
	// and ACME subject stay, so the certificate keeps renewing and the host answers 503, not 404.
	Unroutable bool
}

// CA is an additional ACME issuer (a private/internal CA) a subject can opt into by
// Name. Mapped from config.yaml edge.cas.
type CA struct {
	Name         string
	DirectoryURL string
	Email        string   // "" → falls back to BaseConfig.ACMEEmail
	TrustedRoots []string // PEM file paths Caddy trusts for the CA's own https ("" → system roots)
}

// BaseConfig is Layer 0 — the protected base, injected from typed config (never
// operator text).
type BaseConfig struct {
	AdminListen    string   // "unix//run/mooring/caddy-admin.sock" or "127.0.0.1:2019"
	ACMEEmail      string   // pinned ACME contact
	ACMECA         string   // pinned default issuer directory URL
	CAs            []CA     // extra named issuers (private CAs) a subject can opt into
	AdminHostname  string   // "" = NO admin vhost (reach the UI via SSH tunnel)
	AdminAllowlist []string // IP-allowlist CIDRs for the admin vhost (typed, mandatory if AdminHostname set; rendered masked, a bare address as /32 or /128)
	AdminUpstream  string   // the ONLY loopback upstream, identity-pinned (e.g. 127.0.0.1:9000)
	// Wildcards enable OPTIONAL *.<Domain> wildcard certs via ACME DNS-01 — one entry per
	// operator-declared subdomain namespace (the default base_domain and each edge.base_domains)
	// that sets dns01. Any default-CA subject at/under a wildcard's Domain is served by that
	// wildcard (dropped from per-name HTTP-01 issuance). Empty slice = all per-name HTTP-01.
	Wildcards []WildcardCert
	// AccessLog, when true, makes the edge emit a per-request JSON access log to STDOUT (captured
	// in-process by the supervisor for the latency aggregator) while keeping Caddy's own logs +
	// errors on STDERR (→ journald). Enabled only when a scaled service opts into an edge metric,
	// so most edges pay nothing for it.
	AccessLog bool
	// LBCookieSecret keys the cookie values of routes with lb: cookie (DeriveLBCookieSecret of the
	// master key; never from mooring.yaml). Secret: never log it. "" renders those routes as ip_hash.
	LBCookieSecret string
	// TrustedProxies is config.yaml edge.trusted_proxies: CIDRs, IP addresses and preset names
	// (TrustedProxyPreset). A request whose TCP peer is in one of them gets its client address from
	// ClientIPHeader ("" = DefaultClientIPHeader), which app routes pass on as X-Forwarded-For, and
	// the edge refuses QUIC 0-RTT. Empty = no peer is trusted and the document renders exactly as it
	// did before these fields existed. Never from mooring.yaml: trusting a proxy lets it choose the
	// client address every app sees.
	TrustedProxies []string
	ClientIPHeader string
	// NoHTTP3 renders the edge server with HTTP/1.1 and HTTP/2 only, so Caddy opens no QUIC
	// listener. Only BootFloor sets it.
	NoHTTP3 bool
	// Blocked is the block list (internal/blocklist Snapshot): a request whose client address is in
	// one of these ranges gets a 403 before any app route. Render re-checks every entry
	// (BlockAllowed) and leaves out one that fails, without failing the render. Empty = no deny
	// route. Never modified by Render.
	Blocked []netip.Prefix
	// Refuse0RTT refuses QUIC 0-RTT early data without trusted proxies too: in early data the client
	// address is not verified yet, and automatic blocks act on the addresses the edge logs. Needs
	// Caddy ≥ 2.11. Like the trusted proxies it is applied only when Caddy opens its QUIC listener
	// (BootFloor), so it must be set when the edge starts.
	Refuse0RTT bool
	// APIDeployRanges are the address ranges of active API tokens that may deploy (deploy:write
	// scope). A POST over HTTPS to /api/v1/apps/<slug>/deploy on AdminHostname from one of them (the
	// TCP peer, never a forwarded header) is proxied to AdminUpstream without AdminAllowlist; the
	// dashboard still checks the token. Empty = no such route. A /0 entry is left out.
	APIDeployRanges []netip.Prefix
	// GuardLog marks every path-guard answer in the access log with GuardLogField (log_append).
	// Set only when the running Caddy is at least GuardLogMinCaddy; BootFloor clears it.
	GuardLog bool
}

// RefusedHosts reports the hostnames Render leaves out entirely, with the reason in plain text for
// an operator: a route or cert-only host on the dashboard hostname ("is the dashboard hostname"),
// or one whose CA is not in base.CAs ("uses CA \"corp\", which is not in config.yaml edge.cas").
// Keys are lower-case hostnames. Render and the Reconciler use it; doctor uses it read-only.
//
// A host's CA is decided as Render issues it: by its first enabled route in the caller's order, else by
// its first cert-only entry. Disabled routes don't count. A catch-all is never refused for its CA: it is
// served by the namespace's DNS-01 wildcard, which no named CA issues.
func RefusedHosts(base BaseConfig, routes []Route, certOnly []CertHost) map[string]string {
	admin := strings.ToLower(strings.TrimSpace(base.AdminHostname))
	known := make(map[string]bool, len(base.CAs))
	for _, c := range base.CAs {
		known[c.Name] = true
	}
	out := map[string]string{}
	decided := map[string]bool{}
	decide := func(host, ca string) {
		h := strings.ToLower(strings.TrimSpace(host))
		if h == "" || decided[h] {
			return
		}
		decided[h] = true
		switch {
		case admin != "" && h == admin:
			out[h] = refusedDashboard
		case ca != "" && !known[ca]:
			out[h] = fmt.Sprintf(refusedCA, ca)
		}
	}
	for _, r := range routes {
		if !r.Enabled {
			continue
		}
		ca := r.CA
		if r.CatchAll {
			// Intentional: a catch-all's ca: is not used (Render issues *.apex through the namespace's
			// DNS-01 wildcard from the default CA), so a CA removed from edge.cas changes nothing it serves.
			ca = ""
		}
		decide(r.Hostname, ca)
	}
	for _, ch := range certOnly {
		decide(ch.Hostname, ch.CA)
	}
	return out
}

// The reasons RefusedHosts gives (refusedCA takes the CA name).
const (
	refusedDashboard = "is the dashboard hostname"
	refusedCA        = "uses CA %q, which is not in config.yaml edge.cas"
)

// defaultClientIPHeader is the client IP header when ClientIPHeader is empty and no listed preset
// names one (DefaultClientIPHeader).
const defaultClientIPHeader = "X-Forwarded-For"

// BootFloor returns the base the Caddy child boots on (Supervisor.InitialCfg). It leaves out what a
// Caddy binary may not support, so a missing DNS module or a Caddy too old for trusted proxies fails
// the first reconcile instead of the boot: the DNS-01 wildcards, the trusted-proxy fields and
// Refuse0RTT, and the block list (the floor has no app routes, so they would change nothing in it), and
// with it the API deploy ranges, and the path guard's access-log marker. The dot-segment block stays,
// unmarked: Render puts it in every document.
func BootFloor(base BaseConfig) BaseConfig {
	floor := base
	floor.Wildcards = nil
	if len(base.TrustedProxies) > 0 || base.Refuse0RTT {
		// Intentional: Caddy keeps one QUIC listener across /load and applies allow_0rtt only when
		// it opens it (Caddy 2.11.7 listeners.go ListenQUIC; reproduced: a reload to allow_0rtt
		// false still accepted 0-RTT). A floor that served HTTP/3 would keep 0-RTT on for the life
		// of the child, so it serves none and the first reconcile opens QUIC with 0-RTT refused.
		floor.NoHTTP3 = true
	}
	floor.TrustedProxies, floor.ClientIPHeader, floor.Refuse0RTT = nil, "", false
	floor.Blocked = nil
	// No API deploy route either: the floor has no block list, so a blocked address could reach the
	// dashboard's deploy endpoint through it, and the ranges follow the API tokens while the floor is
	// rendered once. A relaunched Caddy gets the route from the first reconcile, seconds later.
	floor.APIDeployRanges = nil
	// No access-log marker: a relaunched Caddy may be any version until serve has read it, and an older
	// one refuses a document with log_append as a whole.
	floor.GuardLog = false
	return floor
}

// clientIPHeaderRe is the accepted client-IP header name syntax: letters, digits and '-'.
var clientIPHeaderRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)

// nonClientIPHeaders are standard request headers that never carry a client address. Forwarded is
// one of them for Caddy, which reads bare addresses only and can't parse its for= syntax.
var nonClientIPHeaders = []string{"Host", "Forwarded", "Cookie", "Authorization", "Proxy-Authorization", "Connection", "Content-Length", "Transfer-Encoding", "Upgrade"}

// ValidateClientIPHeader reports whether h may name the header a trusted proxy's client address is
// read from (config.yaml edge.client_ip_header). The config layer keeps its own copy of this rule.
func ValidateClientIPHeader(h string) error {
	if !clientIPHeaderRe.MatchString(h) {
		return fmt.Errorf("client IP header %q is not a header name (letters, digits and '-', at most 64)", h)
	}
	for _, n := range nonClientIPHeaders {
		if strings.EqualFold(h, n) {
			return fmt.Errorf("client IP header %q does not carry a client address", h)
		}
	}
	return nil
}

// ParseTrustedProxy expands one edge.trusted_proxies entry — a CIDR, an IP address or a preset
// name — into canonical prefixes (masked; IPv4-mapped IPv6 reduced to IPv4, the form Caddy
// compares peers in). A prefix that contains every address of its family is refused: trusting it
// would let any client choose its own address. The config layer keeps its own copy of this rule.
func ParseTrustedProxy(entry string) ([]netip.Prefix, error) {
	e := strings.TrimSpace(entry)
	if e == "" {
		return nil, fmt.Errorf("trusted proxy entry is empty")
	}
	if preset, ok := trustedProxyPresets[e]; ok {
		out := make([]netip.Prefix, 0, len(preset.ranges))
		for _, r := range preset.ranges {
			p, err := parseTrustedPrefix(r)
			if err != nil {
				return nil, fmt.Errorf("preset %s: %w", e, err)
			}
			out = append(out, p)
		}
		return out, nil
	}
	p, err := parseTrustedPrefix(e)
	if err != nil {
		return nil, fmt.Errorf("%w (presets: %s)", err, strings.Join(TrustedProxyPresetNames(), ", "))
	}
	return []netip.Prefix{p}, nil
}

func parseTrustedPrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, aerr := netip.ParseAddr(s)
		if aerr != nil || a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("trusted proxy %q is not a CIDR, an IP address or a preset", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		bits := p.Bits() - 96
		if bits < 0 {
			return netip.Prefix{}, fmt.Errorf("trusted proxy %q is an invalid IPv4-mapped CIDR", s)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), bits)
	}
	p = p.Masked()
	if p.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("trusted proxy %q trusts every address", s)
	}
	return p, nil
}

// trustedProxyRanges expands BaseConfig.TrustedProxies into the canonical CIDR strings the edge
// server trusts, de-duplicated in first-seen order so an unchanged config renders byte-identically.
func trustedProxyRanges(entries []string) ([]string, error) {
	var out []string
	seen := map[netip.Prefix]bool{}
	for _, e := range entries {
		ps, err := ParseTrustedProxy(e)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			if !seen[p] {
				seen[p] = true
				out = append(out, p.String())
			}
		}
	}
	return out, nil
}

// lbCookieSecretLabel domain-separates the lb cookie key from every other use of the master key.
const lbCookieSecretLabel = "mooring edge lb cookie v1" // #nosec G101 -- a public HMAC label, not a credential: the secret is the master key

// DeriveLBCookieSecret derives BaseConfig.LBCookieSecret from Mooring's master encryption key:
// hex(HMAC-SHA256(key, "mooring edge lb cookie v1")). The result reveals nothing about the key, and
// is stable across restarts so sessions stay on their copy. An empty key derives "".
func DeriveLBCookieSecret(dataKey []byte) string {
	if len(dataKey) == 0 {
		// Intentional: HMAC under an empty key is a public constant, i.e. no secret at all; ""
		// makes Render fall back to ip_hash instead of signing cookies with it.
		return ""
	}
	m := hmac.New(sha256.New, dataKey)
	m.Write([]byte(lbCookieSecretLabel))
	return hex.EncodeToString(m.Sum(nil))
}

// lbCookieName is the cookie a route with lb: cookie uses: "mlb_" + 10 hex of
// sha256(hostname + NUL + prefix). Caddy sets it on path "/", so path routes sharing a hostname each
// need their own name; equivalent spellings ("" and "/", "/api" and "/api/", hostname case) match
// the same route at the edge and get the same name.
func lbCookieName(hostname, pathPrefix string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(hostname)) + "\x00" + strings.TrimRight(pathPrefix, "/")))
	return "mlb_" + hex.EncodeToString(sum[:])[:10]
}

// selectionPolicy maps a route's lb onto Caddy's selection policy ("" = least_conn).
func selectionPolicy(r Route, cookieSecret string) *caddySelectionPolicy {
	switch r.LB {
	case "round_robin", "ip_hash":
		return &caddySelectionPolicy{Policy: r.LB}
	case "cookie":
		if cookieSecret == "" {
			// Intentional: with no secret Caddy would sign with an empty HMAC key, and the cookie
			// would be an unkeyed hash of the copy's private address that a client can reverse by
			// trying the address space. ip_hash is sticky too and exposes nothing.
			return &caddySelectionPolicy{Policy: "ip_hash"}
		}
		return &caddySelectionPolicy{Policy: "cookie", Name: lbCookieName(r.Hostname, r.PathPrefix), Secret: cookieSecret}
	}
	return &caddySelectionPolicy{Policy: "least_conn"}
}

// WildcardCert is one *.<Domain> DNS-01 wildcard: a namespace apex + the DNS provider
// credentials that answer its ACME DNS-01 challenge. The provider module must be compiled into
// the caddy binary (Mooring installs it via `caddy add-package`).
type WildcardCert struct {
	Domain        string
	DNS01Provider string // caddy DNS module name
	DNS01Token    string // provider credential (secret)
}

// dials returns the addresses this route proxies to: the discovered container endpoints (Pool). The
// stored Upstream is a compose SERVICE-NAME selector ("web:3000") that the host process running Caddy
// cannot resolve — only Docker's per-network DNS can — so it is dialed ONLY when its host is already an
// IP literal. A route with no dial is rendered as a 503 (see unavailableHandler); the edge never asks
// the host resolver for a service name, which could fail (502) or answer with the wrong container.
func (r Route) dials() []string {
	if len(r.Pool) > 0 {
		return r.Pool
	}
	if host, _, err := net.SplitHostPort(r.Upstream); err == nil {
		if _, perr := netip.ParseAddr(host); perr == nil {
			return []string{r.Upstream}
		}
	}
	return nil
}

// upstreamServiceName is the host part of the service:port selector — the name an https upstream's
// certificate is verified against when the edge dials the container's IP.
func (r Route) upstreamServiceName() string {
	host, _, err := net.SplitHostPort(r.Upstream)
	if err != nil {
		return ""
	}
	if _, perr := netip.ParseAddr(host); perr == nil {
		return "" // already an IP: verify against the dial host as usual
	}
	return host
}

// unavailableHandler is the response for a route with no container to dial: a fixed 503 with
// Retry-After. The body is constant — it names no app, service or address.
func unavailableHandler() caddyHandler {
	return caddyHandler{
		Handler:    "static_response",
		StatusCode: 503,
		StaticHeaders: map[string][]string{
			"Content-Type":  {"text/plain; charset=utf-8"},
			"Cache-Control": {"no-store"},
			"Retry-After":   {"5"},
		},
		Body: "503 Service Unavailable\n",
	}
}

// blockedHandler is the response to a blocked client: a fixed 403 that names no rule, block or
// address, and that no cache keeps (a block ends).
func blockedHandler() caddyHandler {
	return caddyHandler{
		Handler:    "static_response",
		StatusCode: 403,
		StaticHeaders: map[string][]string{
			"Content-Type":  {"text/plain; charset=utf-8"},
			"Cache-Control": {"no-store"},
		},
		Body: "403 Forbidden\n",
	}
}

const (
	// maxBlocked bounds the deny route at the block list's caps (10 000 automatic + 1 000 manual):
	// Caddy compares a request with the ranges one by one.
	maxBlocked = 11000
	// The widest range the edge blocks: the block list's widest manual block.
	blockMinIPv4Bits = 24
	blockMinIPv6Bits = 48
)

// nonPublic4 are the IPv4 ranges the edge never blocks: this network, private (RFC 1918), shared
// (CGNAT), loopback, link-local, multicast and reserved. IPv6 is blockable only inside global
// unicast 2000::/3 (so never loopback, ULA, link-local, multicast or unspecified). The block list
// (internal/blocklist) refuses the same ranges. The documentation ranges stay blockable.
var (
	nonPublic4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	globalUnicast6 = netip.MustParsePrefix("2000::/3")
)

// blockGuard is what BlockAllowed checks an entry against, parsed once per render.
type blockGuard struct {
	allow, proxies, cdn []netip.Prefix
	err                 error // base can't be checked: every entry is left out
}

func newBlockGuard(base BaseConfig) blockGuard {
	g := blockGuard{cdn: CDNRanges()}
	for i, s := range base.AdminAllowlist {
		p, err := parseAllowEntry(s)
		if err != nil {
			g.err = fmt.Errorf("ip_allowlist[%d] can't be checked", i)
			return g
		}
		g.allow = append(g.allow, p)
	}
	for _, e := range base.TrustedProxies {
		ps, err := ParseTrustedProxy(e)
		if err != nil {
			g.err = fmt.Errorf("edge.trusted_proxies: %w", err)
			return g
		}
		g.proxies = append(g.proxies, ps...)
	}
	return g
}

// parseAllowEntry parses an ip_allowlist entry (a CIDR or an address) the way Caddy's remote_ip
// compares it: masked, IPv4-mapped as IPv4. Unlike a trusted proxy, 0.0.0.0/0 parses (it then protects
// every address from the block list); Render refuses it for the dashboard route.
func parseAllowEntry(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, aerr := netip.ParseAddr(s)
		if aerr != nil {
			return netip.Prefix{}, aerr
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("invalid IPv4-mapped CIDR")
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

func (g blockGuard) check(p netip.Prefix) error {
	if g.err != nil {
		return g.err
	}
	if !p.IsValid() {
		return errors.New("not an address range")
	}
	a := p.Addr()
	if a.Is4In6() || p != p.Masked() {
		return errors.New("not in canonical form")
	}
	if (a.Is4() && p.Bits() < blockMinIPv4Bits) || (a.Is6() && p.Bits() < blockMinIPv6Bits) {
		return fmt.Errorf("wider than /%d (IPv4) or /%d (IPv6)", blockMinIPv4Bits, blockMinIPv6Bits)
	}
	if (a.Is4() && overlapsAny(p, nonPublic4)) || (a.Is6() && !globalUnicast6.Contains(a)) {
		return errors.New("not a public address range")
	}
	switch {
	case overlapsAny(p, g.allow):
		return errors.New("overlaps ip_allowlist")
	case overlapsAny(p, g.proxies):
		return errors.New("overlaps edge.trusted_proxies")
	case overlapsAny(p, g.cdn):
		return errors.New("overlaps a CDN's published ranges")
	}
	return nil
}

func overlapsAny(p netip.Prefix, set []netip.Prefix) bool {
	for _, q := range set {
		if p.Overlaps(q) {
			return true
		}
	}
	return false
}

// BlockAllowed reports why the edge leaves p out of its deny route (nil: it renders it). p must be
// canonical (masked; IPv4, not IPv4-mapped), no wider than /24 (IPv4) or /48 (IPv6), and public (see
// nonPublic4), and overlap none of base.AdminAllowlist (ip_allowlist), base.TrustedProxies and
// CDNRanges.
func BlockAllowed(base BaseConfig, p netip.Prefix) error { return newBlockGuard(base).check(p) }

// blockDrop is a Blocked entry the render left out, and why.
type blockDrop struct {
	p   netip.Prefix
	why string
}

// filterBlocked returns base.Blocked as the deny route renders it: sorted, without duplicates, only
// entries BlockAllowed accepts, at most maxBlocked (the first in that order). The entries left out
// are returned with the reason. The same set renders the same ranges in any order.
func filterBlocked(base BaseConfig) ([]netip.Prefix, []blockDrop) {
	if len(base.Blocked) == 0 {
		return nil, nil
	}
	in := slices.Clone(base.Blocked)
	slices.SortFunc(in, comparePrefix)
	in = slices.Compact(in)
	g := newBlockGuard(base)
	var kept []netip.Prefix
	var dropped []blockDrop
	for _, p := range in {
		err := g.check(p)
		if err == nil && len(kept) >= maxBlocked {
			err = fmt.Errorf("over the edge's %d blocked ranges", maxBlocked)
		}
		if err != nil {
			dropped = append(dropped, blockDrop{p, err.Error()})
			continue
		}
		kept = append(kept, p)
	}
	return kept, dropped
}

// filterAPIDeployRanges returns BaseConfig.APIDeployRanges as the API deploy route renders them:
// canonical (masked; an IPv4-mapped range as IPv4, the form Caddy compares a peer in), sorted, once each.
// An invalid entry and one that admits every address of its family (0.0.0.0/0, ::/0, and
// ::ffff:0.0.0.0/96, which is all of IPv4) are left out and returned with the reason.
func filterAPIDeployRanges(in []netip.Prefix) ([]netip.Prefix, []blockDrop) {
	var kept []netip.Prefix
	var dropped []blockDrop
	for _, p := range in {
		c := p
		if !p.IsValid() {
			dropped = append(dropped, blockDrop{p, "not an address range"})
			continue
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				dropped = append(dropped, blockDrop{p, "not an address range (an IPv4-mapped range wider than /96)"})
				continue
			}
			c = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		c = c.Masked()
		if c.Bits() == 0 {
			dropped = append(dropped, blockDrop{p, "admits every address"})
			continue
		}
		kept = append(kept, c)
	}
	slices.SortFunc(kept, comparePrefix)
	return slices.Compact(kept), dropped
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return cmp.Compare(a.Bits(), b.Bits())
}

// ValidateRoute enforces every route-level safety rule (SBD-4). Returns the first
// violation. A wildcard hostname is rejected UNLESS the route is a namespace catch-all, whose
// hostname is exactly `*.<apex>` (one wildcard label over a valid FQDN apex); an upstream
// targeting a control-plane port or a loopback/link-local literal IP is rejected.
func ValidateRoute(r Route) error {
	h := strings.ToLower(strings.TrimSpace(r.Hostname))
	if r.CatchAll {
		// A catch-all is the ONLY wildcard hostname the edge renders. It must be `*.<apex>` with a
		// single leading wildcard label over an otherwise valid FQDN — never `*` alone, never a bare
		// apex, never a deeper `*.a.*`. The apex is Mooring-expanded (never raw operator route text).
		apex, ok := strings.CutPrefix(h, "*.")
		if !ok || len(h) > 253 || !hostnameRe.MatchString(apex) {
			return fmt.Errorf("catch-all hostname %q must be *.<apex> with a valid FQDN apex", r.Hostname)
		}
	} else if len(h) > 253 || !hostnameRe.MatchString(h) {
		return fmt.Errorf("hostname %q is invalid (must be a fully-qualified DNS name, no wildcards)", r.Hostname)
	}
	if r.UpstreamScheme != "http" && r.UpstreamScheme != "https" {
		return fmt.Errorf("upstream_scheme must be http or https")
	}
	// The stored upstream selector AND every address the route may dial are validated (SBD-4). The
	// selector is checked even though it is never dialed itself: it names the port every discovered
	// replica is dialed on, and an unsafe one (a control-plane port, a loopback name) is rejected
	// outright rather than being quietly rendered as a 503.
	if err := validateUpstream(r.Upstream); err != nil {
		return err
	}
	for _, d := range r.Pool {
		if err := validateUpstream(d); err != nil {
			return err
		}
		// A pool holds discovered container addresses only — never a name the edge would have to
		// resolve (the host resolver can't answer compose names, and could answer wrongly).
		if host, _, err := net.SplitHostPort(d); err != nil {
			return fmt.Errorf("pool member %q must be ip:port", d)
		} else if _, perr := netip.ParseAddr(host); perr != nil {
			return fmt.Errorf("pool member %q is not an IP address", d)
		}
	}
	if r.PathPrefix != "" && (!pathRe.MatchString(r.PathPrefix) || strings.Contains(r.PathPrefix, "..")) {
		return fmt.Errorf("path_prefix %q is invalid", r.PathPrefix)
	}
	if !ValidLB(r.LB) {
		return fmt.Errorf("lb %q is invalid (least_conn, round_robin, ip_hash or cookie)", r.LB)
	}
	if r.GuardOff && len(r.GuardAllow) > 0 {
		return fmt.Errorf("path_guard: false and path_guard_allow can't be used together (the allow list does nothing with the guard off)")
	}
	return ValidateGuardAllow(r.PathPrefix, r.GuardAllow)
}

// ValidLB reports whether lb is an accepted route replica-selection policy ("" = least_conn).
func ValidLB(lb string) bool {
	switch lb {
	case "", "least_conn", "round_robin", "ip_hash", "cookie":
		return true
	}
	return false
}

// validateUpstream rejects a control-plane port and any loopback/link-local
// literal-IP target (the admin upstream is injected separately, never here).
func validateUpstream(up string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(up))
	if err != nil {
		return fmt.Errorf("upstream %q must be host:port", up)
	}
	if controlPorts[port] {
		return fmt.Errorf("upstream %q targets a reserved control-plane port", up)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("upstream %q has an invalid port", up)
	}
	if host == "" || !upHostRe.MatchString(host) {
		return fmt.Errorf("upstream host %q is invalid", up)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("upstream %q targets a loopback/link-local address (control-plane reachable)", up)
		}
	} else if isLoopbackHostname(host) {
		// A literal-IP check alone misses host NAMES that resolve to loopback
		// (e.g. localhost) — reject the well-known ones. The DEFINITIVE backstop
		// for an arbitrary DNS name (or a rebind) that resolves to loopback at dial
		// time is the edge slice's egress firewall (plan §6, OS layer): 9000/2019/
		// 2375 + loopback are physically unreachable from the edge.
		return fmt.Errorf("upstream %q targets a loopback hostname", up)
	}
	return nil
}

// isLoopbackHostname reports whether a (non-literal-IP) host name is a well-known
// loopback alias.
func isLoopbackHostname(host string) bool {
	h := strings.ToLower(host)
	return h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		h == "ip6-localhost" || h == "ip6-loopback"
}

// Render builds the whole Caddy JSON document from the base + the enabled routes
// (Layer 0 protected base ⊕ Layer 1 per-app routes). The edge config is ALWAYS
// rendered from these typed structs — the operator never authors Caddy config
// (neither a file nor a portal field); everything originates from mooring.yaml /
// the typed route model. It re-validates every route (defense in depth) and FAILS
// if any is unsafe — a bad route can never become a partially-applied config. A host
// RefusedHosts names is left out instead (no route, no certificate), without an error.
// certOnly are hostnames Caddy must obtain+renew an ACME cert for WITHOUT a proxy
// route — a consumer app (e.g. an MQTT broker) terminates TLS itself using the synced
// cert (spec.cert_bindings). Caddy still answers the ACME challenge on :80/:443.
// CertHost is a cert-only ACME subject (a cert binding's hostname) + the named CA it
// should be issued from ("" = the default issuer).
type CertHost struct {
	Hostname string
	CA       string
	// AppID is the app whose cert binding it is, "" when the caller doesn't know. Only reported
	// (Reconciler.Refused); never rendered.
	AppID string
}

// bySpecificity orders routes so Caddy, which stops at the first matching terminal route,
// tries a hostname's longest path prefix first: /socket.io wins over / whatever order the
// routes were stored in. Hosts keep their first-appearance order (distinct hosts never
// overlap), and equal-length prefixes keep their relative order.
func bySpecificity(routes []Route) []Route {
	hostRank := map[string]int{}
	for _, r := range routes {
		h := strings.ToLower(strings.TrimSpace(r.Hostname))
		if _, ok := hostRank[h]; !ok {
			hostRank[h] = len(hostRank)
		}
	}
	out := append([]Route(nil), routes...)
	sort.SliceStable(out, func(i, j int) bool {
		// A catch-all (*.apex) must be tried AFTER every exact host, so an exact name always wins
		// over "everything else". This is a hard partition independent of first-appearance order.
		if out[i].CatchAll != out[j].CatchAll {
			return !out[i].CatchAll
		}
		hi := hostRank[strings.ToLower(strings.TrimSpace(out[i].Hostname))]
		hj := hostRank[strings.ToLower(strings.TrimSpace(out[j].Hostname))]
		if hi != hj {
			return hi < hj
		}
		return len(strings.TrimRight(out[i].PathPrefix, "/")) > len(strings.TrimRight(out[j].PathPrefix, "/"))
	})
	return out
}

func Render(base BaseConfig, routes []Route, certOnly []CertHost) ([]byte, error) {
	persistOff := false
	admin := &caddyAdmin{Listen: base.AdminListen, EnforceOrigin: true, Origins: []string{"127.0.0.1", "::1", "localhost"}, Config: &caddyAdminConfig{Persist: &persistOff}}

	trustedRanges, err := trustedProxyRanges(base.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("edge.trusted_proxies: %w", err)
	}
	clientIPHeader := base.ClientIPHeader
	if clientIPHeader != "" && len(trustedRanges) == 0 {
		return nil, fmt.Errorf("edge.client_ip_header requires edge.trusted_proxies")
	}
	if clientIPHeader == "" {
		clientIPHeader = DefaultClientIPHeader(base.TrustedProxies)
	}
	if err := ValidateClientIPHeader(clientIPHeader); err != nil {
		return nil, fmt.Errorf("edge.client_ip_header: %w", err)
	}
	trusted := len(trustedRanges) > 0
	// Hosts that are not served at all: a route or cert binding on the dashboard hostname, or one whose
	// CA is gone from edge.cas. They get no route and no certificate; the Reconciler reports them.
	refused := RefusedHosts(base, routes, certOnly)

	// The dot-segment block (traversalGuardRoute) first, in every document: one host-less route before
	// the dashboard's routes, the block route, the API deploy and webhook routes, every app route, its
	// redirect, a catch-all and Caddy's own http:// redirects (which Caddy puts after the last route with
	// a host matcher). It also answers for a path or host no route serves. Only the ACME flag route, which
	// answers nothing, goes before it.
	//
	// Intentional: no exemption and no condition (owner decision): an allowlisted dashboard peer, a
	// blocked address (its 404 comes before the block route's 403), path_guard: false and /.well-known/
	// included, and also the boot floor and an edge without app routes. A redirect copies the target into
	// its Location, so a target not in origin form turned into another host there (GET x:.evil.example/
	// → https://admin.example.com.evil.example/). path_guard: false turns off the file list; without this
	// a sibling route with the guard off (/static/..;/.env) would reach the guarded files of the route
	// next to it.
	httpRoutes := []caddyRoute{traversalGuardRoute(base.GuardLog)}
	var webhookRoutes []caddyRoute   // the dashboard hostname's /webhook/ routes, placed after the block route
	var apiDeployRoutes []caddyRoute // the dashboard hostname's API deploy route, placed before the webhook routes
	var subjects []string
	seen := map[string]bool{}
	subjectCA := map[string]string{} // hostname -> CA name ("" / absent = default issuer)

	// SBD-1: the admin vhost is rendered ONLY if explicitly configured, with the
	// IP allowlist as the FIRST matcher, upstream pinned to the loopback admin.
	if base.AdminHostname != "" {
		ah := strings.ToLower(strings.TrimSpace(base.AdminHostname))
		if !hostnameRe.MatchString(ah) {
			return nil, fmt.Errorf("admin.hostname %q is invalid", base.AdminHostname)
		}
		if len(base.AdminAllowlist) == 0 {
			return nil, fmt.Errorf("admin vhost requires a non-empty IP allowlist (SBD-1)")
		}
		if base.AdminUpstream == "" {
			return nil, fmt.Errorf("admin vhost requires the pinned admin upstream")
		}
		// Rendered in the form the dashboard compares (config.AllowlistStrings), so both gates admit
		// the same addresses; an entry Caddy couldn't parse fails here instead of at /load.
		adminRanges := make([]string, 0, len(base.AdminAllowlist))
		for i, s := range base.AdminAllowlist {
			p, err := parseAllowEntry(s)
			if err != nil {
				return nil, fmt.Errorf("ip_allowlist[%d] is not an IP address or a CIDR", i)
			}
			// Intentional: the same rule as config validation (a /0 entry with admin exposure), repeated
			// here because a reload can hand over a list validated for a file without the admin block
			// while this edge still serves the dashboard hostname it started with. Checked on the
			// canonical prefix, so ::ffff:0.0.0.0/96 (all of IPv4) is caught as 0.0.0.0/0.
			if p.Bits() == 0 {
				return nil, fmt.Errorf("ip_allowlist[%d] admits every address: refused while the edge serves the dashboard hostname %s (restrict ip_allowlist, or restart Mooring if the admin block was removed)", i, ah)
			}
			adminRanges = append(adminRanges, p.String())
		}
		// The dashboard is never served over plain HTTP: an allowlisted peer's http:// request is
		// redirected before the proxy route below. No X-Forwarded-Proto exemption here, with trusted
		// proxies or without: the dashboard's gate is the TCP peer and a proxied dashboard is not
		// supported. Any other peer falls through as before (the block route, a claimed-host 404,
		// Caddy's own redirect) and reaches no dashboard content either. The dot-segment block before
		// these routes answers its targets for the allowlisted peer too.
		httpRoutes = append(httpRoutes, httpsRedirectRoute(caddyMatch{Host: []string{ah}, RemoteIP: &caddyRemoteIP{Ranges: adminRanges}}, nil))
		httpRoutes = append(httpRoutes, caddyRoute{
			// Intentional: remote_ip and the remote.host X-Forwarded-For are the TCP peer even with
			// edge.trusted_proxies — never client_ip / {http.vars.client_ip}, which a trusted proxy
			// fills from a header the client can forge. The dashboard re-checks ip_allowlist against
			// this X-Forwarded-For, so both gates stay on the real connection.
			Match: []caddyMatch{{Host: []string{ah}, RemoteIP: &caddyRemoteIP{Ranges: adminRanges}}},
			Handle: []caddyHandler{{
				Handler:   "reverse_proxy",
				Upstreams: []caddyUpstream{{Dial: base.AdminUpstream}},
				Headers:   xffOverwrite(),
			}},
			Terminal: true,
		})
		// Webhooks: a POST for /webhook/<token> or /webhook/pr/<token> on the dashboard hostname
		// reaches the dashboard from ANY address (CI runners and GitHub have no fixed addresses to
		// allowlist). The dashboard exempts those two endpoints from ip_allowlist itself and checks
		// each call's signature; every other request on this hostname still needs the allowlisted
		// route above. Same pinned upstream and the same X-Forwarded-For (the TCP peer, overwritten)
		// as the allowlisted route: the dashboard's per-address limits and audit see the real peer.
		// No ranges here, so an ip_allowlist reload leaves these routes as they are. Over http:// the
		// call is redirected like the rest of the hostname. Emitted after the block route: a blocked
		// address gets its 403, not the webhook.
		hook := webhookTarget()
		hook.Host = []string{ah}
		post := hook
		post.Method = []string{"POST"}
		webhookRoutes = []caddyRoute{
			httpsRedirectRoute(hook, nil),
			{
				Match: []caddyMatch{post},
				Handle: []caddyHandler{{
					Handler:   "reverse_proxy",
					Upstreams: []caddyUpstream{{Dial: base.AdminUpstream}},
					Headers:   xffOverwrite(),
				}},
				Terminal: true,
			},
		}
		// API deploys: a POST over HTTPS for /api/v1/apps/<slug>/deploy, the target as sent (apiDeployURI),
		// from a TCP peer inside an active deploy token's address ranges reaches the dashboard without
		// ip_allowlist. The dashboard admits /api/v1 from the union of token ranges and checks the token
		// itself (its scope for the app, its own ranges). Same pinned upstream and X-Forwarded-For as the
		// routes above. Emitted after the block route, right before the webhook routes.
		//
		// Intentional: remote_ip, never client_ip, also with trusted proxies (see the dashboard route): a
		// trusted proxy fills client_ip from a header the client writes.
		//
		// Intentional: HTTPS only and no http:// redirect for this request. A bearer token sent over plain
		// HTTP has already crossed the network in clear; a redirect would have the client send it again
		// over HTTPS and succeed, and the leak would go unnoticed. Plain http gets the answer it got before
		// this route existed.
		if ranges, _ := filterAPIDeployRanges(base.APIDeployRanges); len(ranges) > 0 {
			rs := make([]string, len(ranges))
			for i, p := range ranges {
				rs[i] = p.String()
			}
			m := caddyMatch{
				Host:       []string{ah},
				RemoteIP:   &caddyRemoteIP{Ranges: rs},
				Method:     []string{"POST"},
				Protocol:   "https",
				Expression: uriMatches(apiDeployURI),
			}
			apiDeployRoutes = []caddyRoute{{
				Match: []caddyMatch{m},
				Handle: []caddyHandler{{
					Handler:   "reverse_proxy",
					Upstreams: []caddyUpstream{{Dial: base.AdminUpstream}},
					Headers:   xffOverwrite(),
				}},
				Terminal: true,
			}}
		}
		subjects = append(subjects, ah)
		seen[ah] = true
	}

	// The block list: one deny route right after the admin vhost, so a block never reaches the
	// dashboard (the allowlisted peer matches the admin routes first) and covers the dashboard's
	// API deploy and webhook routes, every app route, its http:// redirect, cert-only shadow and catch-all
	// after it. ACME HTTP-01 is answered before any route.
	if blocked, _ := filterBlocked(base); len(blocked) > 0 {
		ranges := make([]string, len(blocked))
		for i, p := range blocked {
			ranges[i] = p.String()
		}
		m := caddyMatch{RemoteIP: &caddyRemoteIP{Ranges: ranges}}
		if trusted {
			// Intentional: client_ip here, unlike the admin vhost's remote_ip. Behind a trusted proxy
			// the TCP peer is the proxy, never the client being blocked; client_ip is the address the
			// proxy reported (strict, right to left), and the TCP peer for an untrusted peer. A forged
			// header can only name an address the trusted proxy let through, and the admin vhost
			// above never consults it.
			m = caddyMatch{ClientIP: &caddyRemoteIP{Ranges: ranges}}
		}
		httpRoutes = append(httpRoutes, caddyRoute{Match: []caddyMatch{m}, Handle: []caddyHandler{blockedHandler()}, Terminal: true})
	}
	httpRoutes = append(httpRoutes, apiDeployRoutes...)
	httpRoutes = append(httpRoutes, webhookRoutes...)

	// A host's certificate issuer comes from its first enabled route in the caller's order,
	// independent of the specificity ordering below.
	hostCA := map[string]string{}
	for _, r := range routes {
		if h := strings.ToLower(strings.TrimSpace(r.Hostname)); r.Enabled {
			if _, ok := hostCA[h]; !ok {
				hostCA[h] = r.CA
			}
		}
	}
	// Catch-all (*.apex) routes are held back and appended AFTER every exact host + cert-only shadow
	// (bySpecificity already orders them last, but they must also follow the cert-only 404s emitted
	// below). They add no ACME subject — the namespace's DNS-01 wildcard covers them.
	var catchAllRoutes []caddyRoute
	var catchAllApexes []string
	for _, r := range bySpecificity(routes) {
		if !r.Enabled {
			continue
		}
		if err := ValidateRoute(r); err != nil {
			return nil, fmt.Errorf("route %s: %w", r.Hostname, err)
		}
		h := strings.ToLower(strings.TrimSpace(r.Hostname))
		if _, ok := refused[h]; ok {
			// Intentional: left out, not a render error. Ingest refuses a route on the dashboard hostname,
			// but one stored before that (or a dashboard hostname set later), or a CA removed from edge.cas
			// after a deploy, must not take every other app off the edge with it. Under a catch-all apex
			// the host still gets the claimed-host 404 below, so it never reaches the catch-all's app.
			continue
		}
		// The prefix itself (/api) and everything under it (/api/…), never a sibling (/apiv2).
		match := caddyMatch{Host: []string{h}, Path: routePathSet(r.PathPrefix)}
		var own []caddyRoute
		// The path guard first, before the redirect and the route: a guarded path gets the same 404
		// over http:// and https://, and never reaches the app. After the block route, so a blocked
		// address still gets its 403. path_guard: false leaves out this file list only; the
		// dot-segment block (traversalGuardRoute) covers every route.
		if !r.GuardOff {
			own = append(own, guardRoute(match, r.GuardAllow, base.GuardLog))
		}
		// The route's http:// → https:// redirect, tried before the route itself: same host and path
		// set, so a path this route does not serve keeps its own route's choice. Left out only when
		// mooring.yaml says redirect_http: false.
		if !r.PlainHTTP {
			own = append(own, httpsRedirectRoute(match, trustedRanges))
		}
		var handlers []caddyHandler
		if r.SecurityHeaders || r.HSTS {
			handlers = append(handlers, caddyHandler{Handler: "headers", Response: &caddyHeaderOps{Set: securityHeaderBundle()}})
		}
		if r.HSTS {
			handlers = append(handlers, hstsHandler(trustedRanges))
		}
		dials := r.dials()
		if r.Unroutable || len(dials) == 0 {
			// No container to dial: answer 503 for this host (and keep its certificate renewing).
			handlers = append(handlers, unavailableHandler())
			own = append(own, caddyRoute{Match: []caddyMatch{match}, Handle: handlers, Terminal: true})
			if r.CatchAll {
				catchAllRoutes = append(catchAllRoutes, own...)
				catchAllApexes = append(catchAllApexes, strings.TrimPrefix(h, "*."))
				continue
			}
			httpRoutes = append(httpRoutes, own...)
			if !seen[h] {
				subjects = append(subjects, h)
				seen[h] = true
				subjectCA[h] = hostCA[h]
			}
			continue
		}
		var ups []caddyUpstream
		for _, d := range dials {
			ups = append(ups, caddyUpstream{Dial: d})
		}
		rp := caddyHandler{
			Handler:   "reverse_proxy",
			Upstreams: ups,
			Headers:   appProxyHeaders(trusted),
		}
		// A replica pool (M14): the route's selection policy + passive health checks so a sick
		// replica is taken out until it recovers. A single upstream needs neither.
		if len(ups) > 1 {
			rp.LoadBalancing = &caddyLoadBalancing{SelectionPolicy: selectionPolicy(r, base.LBCookieSecret)}
			rp.HealthChecks = &caddyHealthChecks{Passive: &caddyPassiveHealth{FailDuration: "30s", MaxFails: 3}}
		}
		if r.UpstreamScheme == "https" {
			tls := map[string]any{}
			// The edge dials the container's IP; SNI and certificate verification still target the
			// service name, exactly as a name dial would.
			if name := r.upstreamServiceName(); name != "" {
				tls["server_name"] = name
			}
			rp.Transport = map[string]any{"protocol": "http", "tls": tls}
		}
		handlers = append(handlers, rp)
		own = append(own, caddyRoute{Match: []caddyMatch{match}, Handle: handlers, Terminal: true})
		if r.CatchAll {
			// No ACME subject: `*.apex` is served by the namespace's DNS-01 wildcard (base.Wildcards),
			// not a per-name cert. Held back so cert-only shadow 404s render before it.
			catchAllRoutes = append(catchAllRoutes, own...)
			catchAllApexes = append(catchAllApexes, strings.TrimPrefix(h, "*."))
			continue
		}
		httpRoutes = append(httpRoutes, own...)
		if !seen[h] {
			subjects = append(subjects, h)
			seen[h] = true
			subjectCA[h] = hostCA[h]
		}
	}

	// Cert-only subjects: issue+renew a cert (so a consumer app can serve TLS with
	// it) but add NO proxy route — validated FQDN, deduped, never the admin host. Each
	// carries its chosen CA (default issuer when empty).
	for _, ch := range certOnly {
		h := strings.ToLower(strings.TrimSpace(ch.Hostname))
		if len(h) > 253 || !hostnameRe.MatchString(h) {
			return nil, fmt.Errorf("cert-only hostname %q is invalid", h)
		}
		if _, ok := refused[h]; ok {
			continue
		}
		if !seen[h] {
			subjects = append(subjects, h)
			seen[h] = true
			subjectCA[h] = ch.CA
		}
	}

	// Claimed-host shadow: every host CLAIMED by anyone that sits one label under a catch-all apex gets
	// a host-level 404, placed after that host's own routes and before the catch-all. Without it, a
	// request to any path a claimed host does NOT itself serve would fall through to the catch-all
	// TENANT — a different app — exposing that host (and the cookies scoped to it) across tenants. A
	// claimed host is fully owned by its app; the catch-all serves ONLY names no one claims. Three
	// sources of "claimed": an exact route of ANY app (enabled or not, whatever its path prefix — a
	// host with only a /v1 route must not leak /other), a cert_binding host (the app terminates TLS
	// itself), and the admin vhost (whose route also requires the IP allowlist, so a denied-IP request
	// must 404, never reach a tenant — SBD-1). A refused host (RefusedHosts) is claimed too: its app's
	// name must not fall to another app. Only when a catch-all exists (byte-identical otherwise).
	if len(catchAllRoutes) > 0 {
		shadowed := map[string]bool{}
		addShadow := func(host string) {
			h := strings.ToLower(strings.TrimSpace(host))
			if h == "" || shadowed[h] {
				return
			}
			for _, apex := range catchAllApexes {
				if coveredByWildcard(h, apex) {
					httpRoutes = append(httpRoutes, caddyRoute{
						Match:    []caddyMatch{{Host: []string{h}}},
						Handle:   []caddyHandler{{Handler: "static_response", StatusCode: 404}},
						Terminal: true,
					})
					shadowed[h] = true
					return
				}
			}
		}
		for _, r := range routes {
			if !r.CatchAll { // a catch-all's own *.apex is not a claimed single-label host
				addShadow(r.Hostname)
			}
		}
		for _, ch := range certOnly {
			addShadow(ch.Hostname)
		}
		addShadow(base.AdminHostname)
		// Catch-all (*.apex) routes last — after every claimed-host shadow — so any more-specific match wins.
		httpRoutes = append(httpRoutes, catchAllRoutes...)
	}

	// A probe to a host no route serves (or the bare address) gets the default 404 below either way; with
	// the marker and the access log on, a host-less guard marks the guarded paths among them, so the
	// security log sees those probes too. Caddy puts its own http:// redirects for the served hosts
	// before this route (after the last route with a host matcher). The dot-segment block above has
	// already answered its own targets.
	if base.GuardLog && base.AccessLog {
		httpRoutes = append(httpRoutes, guardRoute(caddyMatch{}, nil, true))
	}
	// SBD-4: default unmatched Host → 404. A name under no namespace catch-all (or outside every
	// declared namespace) is never proxied — it falls through to this 404.
	httpRoutes = append(httpRoutes, caddyRoute{Handle: []caddyHandler{{Handler: "static_response", StatusCode: 404}}})

	// The ACME flag first, when a redirect reads it.
	if slices.ContainsFunc(httpRoutes, readsACMEVar) {
		httpRoutes = slices.Insert(httpRoutes, 0, acmeFlagRoute())
	}

	edgeServer := caddyServer{Listen: []string{":443", ":80"}, Routes: httpRoutes}
	if trusted {
		edgeServer.TrustedProxies = &caddyIPSource{Source: "static", Ranges: trustedRanges}
		edgeServer.ClientIPHeaders = []string{clientIPHeader}
		// Strict: the header is read right to left and the first address outside the trusted ranges
		// wins. Non-strict takes the left-most address, which a client writes itself when the proxy
		// appends to X-Forwarded-For.
		edgeServer.TrustedProxiesStrict = 1
	}
	if trusted || base.Refuse0RTT {
		// Intentional: refuse QUIC 0-RTT. In early data Caddy has not verified the source address,
		// yet still derives {http.vars.client_ip} from it (remote.host is empty there), so a
		// spoofed trusted source could hand an app any client address, and a spoofed source could
		// steer automatic blocks onto someone else's address. Requires Caddy ≥ 2.11.0.
		refuse0RTT := false
		edgeServer.Allow0RTT = &refuse0RTT
	}
	if base.NoHTTP3 {
		edgeServer.Protocols = []string{"h1", "h2"}
	}
	if skip := skippedHosts(base, refused); len(skip) > 0 {
		// Caddy's automatic HTTPS manages a certificate for every hostname in a host matcher, from its own
		// default (public) issuers when no policy names the host. A host whose CA is gone is in no route of
		// its own, but under a catch-all apex its claimed-host 404 names it; skip keeps Caddy from
		// requesting a certificate for it anywhere. The dashboard hostname is not skipped: it keeps its
		// certificate and its routes.
		edgeServer.AutomaticHTTPS = &caddyAutoHTTPS{Skip: skip}
	}
	cfg := caddyConfig{
		Admin: admin,
		Apps: caddyApps{
			HTTP: caddyHTTP{Servers: map[string]caddyServer{"edge": edgeServer}},
		},
	}
	// Opt-in per-request access log (for edge-measured autoscaling signals). Access → STDOUT (JSON,
	// captured in-process); the default logger keeps Caddy's own logs + errors on STDERR/journald
	// and EXCLUDES the access namespace so requests don't double-log to journald.
	if base.AccessLog {
		srv := cfg.Apps.HTTP.Servers["edge"]
		srv.Logs = &caddyServerLogs{DefaultLoggerName: accessLoggerName}
		cfg.Apps.HTTP.Servers["edge"] = srv
		accessNS := "http.log.access." + accessLoggerName
		cfg.Logging = &caddyLogging{Logs: map[string]caddyLog{
			"default":        {Writer: caddyLogWriter{Output: "stderr"}, Exclude: []string{accessNS}},
			accessLoggerName: {Writer: caddyLogWriter{Output: "stdout"}, Encoder: &caddyLogEncoder{Format: "json"}, Include: []string{accessNS}},
		}}
	}
	// SBD-3: ACME issuing ONLY for the configured subjects; on_demand omitted (off).
	// No subjects → no automation policy (base serves nothing — the safe recovery floor).
	// Subjects are grouped by their chosen CA: each named CA gets its own automation
	// policy (its issuer directory + optional trusted roots), and everything else uses
	// the default issuer. A host whose CA is not in base.CAs is never a subject
	// (RefusedHosts): it is never issued from another CA.
	// Optional *.<domain> wildcards via DNS-01, ONE per operator-declared namespace that set
	// dns01 (base.Wildcards). Any DEFAULT-CA subject at/under a namespace apex is served by that
	// namespace's wildcard, so drop it from per-name issuance (dodges HTTP-01 rate limits and
	// covers non-HTTP-reachable names). A named-CA subject, or a subject outside every wildcard
	// apex, keeps its own HTTP-01 cert. Each wildcard string is Mooring-generated (never operator
	// route input), so it never passes through the no-wildcard hostname check.
	if len(base.Wildcards) > 0 {
		kept := make([]string, 0, len(subjects))
		for _, h := range subjects {
			if subjectCA[h] == "" && coveredByAnyWildcard(h, base.Wildcards) {
				continue // covered by some namespace's wildcard
			}
			kept = append(kept, h)
		}
		subjects = kept
	}
	if len(subjects) > 0 || len(base.Wildcards) > 0 {
		caByName := map[string]CA{}
		for _, c := range base.CAs {
			caByName[c.Name] = c
		}
		groups := map[string][]string{} // CA name ("" = default) -> its subjects
		var order []string              // CA names in first-seen order
		for _, h := range subjects {
			name := subjectCA[h]
			if _, ok := caByName[name]; name != "" && !ok {
				// Unreachable (RefusedHosts left the host out above); kept so a change there fails the render
				// instead of issuing from the default CA or an issuer with no directory.
				return nil, fmt.Errorf("edge: %s uses CA %q, which is not in config.yaml edge.cas", h, name)
			}
			if _, ok := groups[name]; !ok {
				order = append(order, name)
			}
			groups[name] = append(groups[name], h)
		}
		policies := make([]caddyTLSPolicy, 0, len(order)+len(base.Wildcards))
		for _, name := range order {
			iss := caddyIssuer{Module: "acme", CA: base.ACMECA, Email: base.ACMEEmail}
			if name != "" {
				c := caByName[name]
				email := c.Email
				if email == "" {
					email = base.ACMEEmail
				}
				iss = caddyIssuer{Module: "acme", CA: c.DirectoryURL, Email: email, TrustedRoots: c.TrustedRoots}
			}
			policies = append(policies, caddyTLSPolicy{Subjects: groups[name], Issuers: []caddyIssuer{iss}})
		}
		automate := append([]string(nil), subjects...)
		for _, w := range base.Wildcards {
			if w.Domain == "" || w.DNS01Provider == "" {
				continue
			}
			wc := "*." + w.Domain
			// One DNS-01 policy per namespace wildcard (default ACME CA/email + that namespace's
			// DNS provider + token).
			dnsIss := caddyIssuer{
				Module: "acme", CA: base.ACMECA, Email: base.ACMEEmail,
				Challenges: &caddyChallenges{DNS: &caddyDNSChallenge{Provider: map[string]any{
					"name": w.DNS01Provider, "api_token": w.DNS01Token,
				}}},
			}
			policies = append(policies, caddyTLSPolicy{Subjects: []string{wc}, Issuers: []caddyIssuer{dnsIss}})
			automate = append(automate, wc)
		}
		cfg.Apps.TLS = &caddyTLS{
			// automate makes Caddy actually obtain a cert for every subject — including
			// cert-only ones (no proxy route references them, so auto-HTTPS wouldn't
			// pick them up).
			Certificates: &caddyCertificates{Automate: automate},
			Automation:   caddyAutomation{Policies: policies},
		}
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// skippedHosts is the edge server's automatic_https skip list: every refused host but the dashboard
// hostname, sorted (the same set renders the same document).
func skippedHosts(base BaseConfig, refused map[string]string) []string {
	admin := strings.ToLower(strings.TrimSpace(base.AdminHostname))
	var out []string
	for h := range refused {
		if h != admin {
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// coveredByAnyWildcard reports whether host is a single-label subdomain of ANY configured
// wildcard namespace apex (so it can be dropped from per-name issuance in favor of that
// wildcard). Namespace apexes are validated disjoint (no nesting) in config, so at most one
// wildcard can match.
func coveredByAnyWildcard(host string, wildcards []WildcardCert) bool {
	for _, w := range wildcards {
		if w.Domain != "" && w.DNS01Provider != "" && coveredByWildcard(host, w.Domain) {
			return true
		}
	}
	return false
}

// coveredByWildcard reports whether a *.base certificate covers host. A wildcard matches
// EXACTLY one label (RFC 6125): it covers foo.base but NOT the apex `base` nor a deeper name
// like a.b.base. So only a single-label subdomain may be dropped in favor of the wildcard;
// the apex and multi-label names must keep their own cert (else they'd get none).
func coveredByWildcard(host, base string) bool {
	suffix := "." + base
	if !strings.HasSuffix(host, suffix) {
		return false
	}
	label := host[:len(host)-len(suffix)]
	return label != "" && !strings.Contains(label, ".")
}

// xffOverwrite sets X-Forwarded-For to the real TCP peer (overwrite, not append),
// matching Mooring's own XFF invariant so an app behind the edge sees the true
// client and a forged upstream XFF can't slip through.
func xffOverwrite() *caddyProxyHeaders {
	return &caddyProxyHeaders{Request: &caddyHeaderOps{Set: map[string][]string{
		"X-Forwarded-For": {"{http.request.remote.host}"},
	}}}
}

// appProxyHeaders are the request headers an app route sets. Without trusted proxies that is
// xffOverwrite. With them, X-Forwarded-For is the client address Caddy derived: the TCP peer, or
// for a trusted peer the right-most untrusted address of the client IP header. Either way it is
// overwritten, never appended, so the app gets one address.
func appProxyHeaders(trusted bool) *caddyProxyHeaders {
	if !trusted {
		return xffOverwrite()
	}
	return &caddyProxyHeaders{Request: &caddyHeaderOps{Set: map[string][]string{
		"X-Forwarded-For": {"{http.vars.client_ip}"},
		// Intentional: with a trusted peer reverse_proxy would keep that peer's X-Forwarded-Proto
		// and X-Forwarded-Host, and a CDN passes client-supplied values through. Pin both to the
		// request the edge received (Caddy's own values for an untrusted peer), so trusting a proxy
		// changes only the client address an app sees.
		"X-Forwarded-Proto": {"{http.request.scheme}"},
		"X-Forwarded-Host":  {"{http.request.hostport}"},
	}}}
}

func securityHeaderBundle() map[string][]string {
	return map[string][]string{
		"X-Content-Type-Options": {"nosniff"},
		"Referrer-Policy":        {"no-referrer"},
	}
}

const (
	// webhookURI is the only request target on the dashboard hostname the edge passes on from an
	// address outside ip_allowlist: the dashboard's two signed webhook endpoints (POST
	// /webhook/{token} and POST /webhook/pr/{token}) and nothing after the token — no further
	// segment, trailing slash, query string, ";" or "%". A token is unpadded URL-safe base64
	// (gitstore: 32 random bytes, 43 characters). The length is a range around that, not the exact
	// figure, so a change of the generator's size within it needs no change here: 16 keeps short
	// guesses and words such as "pr" out, 128 bounds what is passed on.
	webhookURI = `^/webhook/(pr/)?[A-Za-z0-9_-]{16,128}$`
	// apiDeployURI is the only request target the API deploy route passes on (BaseConfig.APIDeployRanges):
	// the dashboard's POST /api/v1/apps/{project}/deploy for an app slug and nothing else — no query
	// string, no further segment, no escape. The slug part is the app slug rule (provision.Spec.Validate:
	// [a-z][a-z0-9-]{1,30}).
	apiDeployURI = `^/api/v1/apps/[a-z][a-z0-9-]{1,30}/deploy$`
	// requestURIPlaceholder is the request target as Caddy holds it: the path as the client sent it
	// (percent-encoding kept; a byte that may not stand unencoded in a path is shown encoded) and the
	// query string. Nothing is decoded or cleaned.
	requestURIPlaceholder = "{http.request.uri}"
	// acmeChallengeURI is the only request target an ACME CA fetches for an HTTP-01 challenge (RFC 8555
	// §8.3), always over plain HTTP: the challenge directory and one token. A token is base64url, so
	// no "/", ".", ";", "\", "%" and no query string.
	acmeChallengeURI = `^/\.well-known/acme-challenge/[A-Za-z0-9_-]+$`
	// httpsRedirectLocation is the only Location the edge redirects to: Caddy's own placeholders for
	// the request's host (without its port) and URI. The host is one the route's host matcher
	// accepted, so the redirect can't be pointed at a name the route does not serve.
	httpsRedirectLocation = "https://{http.request.host}{http.request.uri}"
	// forwardedProtoHeader is the header a CDN or proxy reports the visitor's scheme in.
	forwardedProtoHeader = "X-Forwarded-Proto"
)

// forwardedHTTPS matches a request a trusted proxy says the visitor made over HTTPS: the TCP peer
// (remote_ip, never client_ip) is in edge.trusted_proxies AND it sent X-Forwarded-Proto: https. From
// any other peer the header is client-written and matches nothing.
func forwardedHTTPS(trustedRanges []string) caddyMatch {
	return caddyMatch{
		RemoteIP: &caddyRemoteIP{Ranges: trustedRanges},
		Header:   map[string][]string{forwardedProtoHeader: {"https"}},
	}
}

// acmeChallenge matches a plain-HTTP request whose target is exactly
// /.well-known/acme-challenge/<token>: acmeFlagRoute marked it.
//
// Intentional: a regular expression on the request target as sent, not a path matcher on
// /.well-known/acme-challenge/*. Caddy's path matcher compares the decoded, cleaned path, so
// "..;/..;/admin", "..\..\admin" and "..%5c..%5cadmin" under the challenge directory matched it and
// reached the app over plain HTTP with the target as sent; an app that reads ";" or "\" as a path
// separator then served another path without TLS. Everything but a single token is redirected.
func acmeChallenge() caddyMatch {
	return caddyMatch{Vars: map[string][]string{acmeChallengeVar: {"1"}}}
}

// acmeChallengeVar is the request variable acmeFlagRoute sets.
const acmeChallengeVar = "mooring_acme_challenge"

// acmeFlagRoute is the edge server's first route: it sets acmeChallengeVar on a plain-HTTP request
// whose target as sent is exactly /.well-known/acme-challenge/<token> (acmeChallengeURI) and answers
// nothing, so every route after it runs as before.
//
// Intentional: one expression for the whole document, read through a variable by every redirect,
// instead of an expression in each redirect. Caddy builds a CEL environment for each expression
// matcher: about 130 KB and 0.3 ms per /load each on caddy 2.11.9, which with hundreds of routes
// added tens of MB to the edge.
func acmeFlagRoute() caddyRoute {
	return caddyRoute{
		Match:  []caddyMatch{{Protocol: "http", Expression: uriMatches(acmeChallengeURI)}},
		Handle: []caddyHandler{{Handler: "vars", Vars: map[string]string{acmeChallengeVar: "1"}}},
	}
}

// readsACMEVar reports whether r leaves out a request acmeFlagRoute marked.
func readsACMEVar(r caddyRoute) bool {
	for _, m := range r.Match {
		for _, n := range m.Not {
			if len(n.Vars[acmeChallengeVar]) > 0 {
				return true
			}
		}
	}
	return false
}

// uriMatches is an expression matcher (CEL) that is true when the request target as sent
// ({http.request.uri}) matches the RE2 pattern re: {http.request.uri}.matches("re"). Caddy turns the
// placeholder into a lookup of the request's value.
//
// Intentional: an expression, not vars_regexp. Caddy before 2.11 expands placeholders in the value a
// vars_regexp reads, so each "{http.request.uri}" a client wrote into its query became another copy
// of the whole target: one 72 KB request took caddy 2.7.6 past 300 MB. The expression matcher reads
// the value with the replacer's Get, which expands nothing (Caddy 2.6 to 2.11).
func uriMatches(re string) string {
	return requestURIPlaceholder + ".matches(" + celString(re) + ")"
}

// celString is s as a CEL string literal: every "\" and `"` escaped, nothing else. For the package's
// own patterns only, which are printable ASCII and hold no "{" followed by a letter (Caddy would read
// that as a placeholder anywhere in the expression).
func celString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// webhookTarget matches a request whose target is exactly /webhook/<token> or /webhook/pr/<token>.
//
// Intentional: a regular expression on the request target as sent, not a path matcher on
// /webhook/*. Caddy's path matcher compares the decoded, cleaned path, so
// /apps/..%2Fwebhook%2Fx/deploy and /webhook%2Fx matched it; the proxy then sent the target as it
// came, and the dashboard routes on the escaped path, where those are /apps/{id}/deploy and a
// one-segment path: ordinary dashboard routes, reached from an address outside ip_allowlist. With the
// target as sent there is one reading of it, and it is the one the dashboard routes.
func webhookTarget() caddyMatch {
	return caddyMatch{Expression: uriMatches(webhookURI)}
}

// httpsRedirectRoute answers a request that arrived without TLS and matches match with a permanent
// redirect to https:// on the same host and URI. Two kinds of request are left to the routes after
// it, exactly as if this route did not exist:
//   - an ACME HTTP-01 fetch (acmeChallenge), so certificate issuance over port 80 never depends on
//     it (Caddy answers a challenge it is solving before any route; another token goes on);
//   - with trusted proxies, a request forwardedHTTPS matches: the visitor is already on HTTPS and
//     the proxy connects to the edge over HTTP, so a redirect would loop.
func httpsRedirectRoute(match caddyMatch, trustedRanges []string) caddyRoute {
	m := match
	m.Protocol = "http"
	m.Not = []caddyMatch{acmeChallenge()}
	if len(trustedRanges) > 0 {
		m.Not = append(m.Not, forwardedHTTPS(trustedRanges))
	}
	return caddyRoute{
		Match: []caddyMatch{m},
		Handle: []caddyHandler{{
			Handler:       "static_response",
			StatusCode:    308,
			StaticHeaders: map[string][]string{"Location": {httpsRedirectLocation}},
		}},
		Terminal: true,
	}
}

// hstsHandler sets Strict-Transport-Security only on a response the visitor receives over HTTPS: the
// request arrived with TLS, or a trusted proxy forwarded it as HTTPS (forwardedHTTPS). A plain-HTTP
// response never carries it (browsers ignore it there).
func hstsHandler(trustedRanges []string) caddyHandler {
	when := []caddyMatch{{Protocol: "https"}}
	if len(trustedRanges) > 0 {
		when = append(when, forwardedHTTPS(trustedRanges))
	}
	return caddyHandler{Handler: "subroute", Routes: []caddyRoute{{
		Match: when,
		Handle: []caddyHandler{{Handler: "headers", Response: &caddyHeaderOps{Set: map[string][]string{
			"Strict-Transport-Security": {"max-age=31536000; includeSubDomains"},
		}}}},
	}}}
}
