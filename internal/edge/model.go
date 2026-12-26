package edge

import "encoding/json"

// The typed subset of the Caddy v2 admin-API config Mooring emits. The config is
// ALWAYS marshalled from these structs (never string concat / loose maps for the
// security-relevant parts) so what Caddy runs is exactly Mooring's typed render
// (SBD-7). Only the fields Mooring uses are modelled; everything else is omitted.

type caddyConfig struct {
	Admin   *caddyAdmin   `json:"admin"`
	Logging *caddyLogging `json:"logging,omitempty"`
	Apps    caddyApps     `json:"apps"`
}

// caddyLogging defines named log sinks. Mooring uses it (only when a service opts into an edge
// metric) to split the edge's output: the default logger keeps Caddy's own logs + errors on
// STDERR (→ journald), while a dedicated `mooring_access` logger writes the per-request access log
// as JSON to STDOUT, which the supervisor captures and feeds to the latency aggregator — so access
// logs never flood journald and are consumed in-process.
type caddyLogging struct {
	Logs map[string]caddyLog `json:"logs,omitempty"`
}

type caddyLog struct {
	Writer  caddyLogWriter   `json:"writer"`
	Encoder *caddyLogEncoder `json:"encoder,omitempty"`
	Include []string         `json:"include,omitempty"`
	Exclude []string         `json:"exclude,omitempty"`
}

type caddyLogWriter struct {
	Output string `json:"output"` // "stdout" | "stderr"
}

type caddyLogEncoder struct {
	Format string `json:"format"` // "json" | "console"
}

// caddyServerLogs enables a server's access logging and names the logger it flows to.
type caddyServerLogs struct {
	DefaultLoggerName string `json:"default_logger_name,omitempty"`
}

// accessLoggerName is the logger the edge server's access log flows to; the namespace Caddy uses
// is "http.log.access.<name>".
const accessLoggerName = "mooring_access"

type caddyAdmin struct {
	Listen        string            `json:"listen"`
	EnforceOrigin bool              `json:"enforce_origin"`
	Origins       []string          `json:"origins,omitempty"`
	Config        *caddyAdminConfig `json:"config,omitempty"`
}

// caddyAdminConfig disables Caddy's config autosave. Mooring re-feeds the whole document on
// every boot (Supervisor.InitialCfg) and re-renders it on every change, so autosave is never
// needed — and turning it off keeps a secret-bearing config (e.g. a DNS-01 api_token) from
// being written at rest to /var/lib/caddy/.../autosave.json beyond the 0600 root config.yaml.
type caddyAdminConfig struct {
	Persist *bool `json:"persist,omitempty"`
}

type caddyApps struct {
	HTTP caddyHTTP `json:"http"`
	TLS  *caddyTLS `json:"tls,omitempty"`
}

type caddyHTTP struct {
	Servers map[string]caddyServer `json:"servers"`
}

type caddyServer struct {
	Listen []string         `json:"listen"`
	Logs   *caddyServerLogs `json:"logs,omitempty"`
	Routes []caddyRoute     `json:"routes"`
	// Trusted upstream proxies (config.yaml edge.trusted_proxies), all omitted when none are set.
	// Requests from a trusted peer get their client address from ClientIPHeaders, parsed right to
	// left when TrustedProxiesStrict is 1 (Caddy ≥ 2.8; trusted_proxies ≥ 2.6.3, client_ip_headers
	// ≥ 2.7). The address Caddy derives is the {http.vars.client_ip} placeholder.
	TrustedProxies       *caddyIPSource `json:"trusted_proxies,omitempty"`
	ClientIPHeaders      []string       `json:"client_ip_headers,omitempty"`
	TrustedProxiesStrict int            `json:"trusted_proxies_strict,omitempty"`
	// Allow0RTT false refuses QUIC 0-RTT early data (Caddy ≥ 2.11.0; nil = Caddy's default, allowed).
	// Caddy applies it only when it opens the QUIC listener, which then survives /load (BootFloor).
	Allow0RTT *bool `json:"allow_0rtt,omitempty"`
	// Protocols limits the HTTP versions served (nil = Caddy's default h1, h2, h3).
	Protocols []string `json:"protocols,omitempty"`
	// AutomaticHTTPS adjusts Caddy's automatic HTTPS for this server (nil = Caddy's default).
	AutomaticHTTPS *caddyAutoHTTPS `json:"automatic_https,omitempty"`
}

// caddyAutoHTTPS is a server's automatic_https. Skip lists hostnames automatic HTTPS leaves alone even
// though a host matcher names them: no certificate is managed for them and no http→https redirect is
// added (Caddy ≥ 2.0).
type caddyAutoHTTPS struct {
	Skip []string `json:"skip,omitempty"`
}

// caddyIPSource is an http.ip_sources module, named by its inline key "source". Mooring only uses
// "static": a fixed list of CIDRs.
type caddyIPSource struct {
	Source string   `json:"source"`
	Ranges []string `json:"ranges"`
}

type caddyRoute struct {
	Match    []caddyMatch   `json:"match,omitempty"`
	Handle   []caddyHandler `json:"handle"`
	Terminal bool           `json:"terminal,omitempty"`
}

type caddyMatch struct {
	Host []string `json:"host,omitempty"`
	Path []string `json:"path,omitempty"`
	// PathRegexp matches the decoded, cleaned request path (not lower-cased) against a regular
	// expression (Caddy's path_regexp; its optional name is left out).
	PathRegexp *caddyRegexp   `json:"path_regexp,omitempty"`
	RemoteIP   *caddyRemoteIP `json:"remote_ip,omitempty"`
	// ClientIP matches the client address Caddy derived through the server's trusted proxies (Caddy
	// ≥ 2.7; the TCP peer when the peer isn't trusted). Same shape as remote_ip.
	ClientIP *caddyRemoteIP `json:"client_ip,omitempty"`
	// Method matches the request method (upper case, exact).
	Method []string `json:"method,omitempty"`
	// Protocol is "http" (the request arrived without TLS) or "https" (with TLS).
	Protocol string `json:"protocol,omitempty"`
	// Header matches request headers: field → accepted values (exact).
	Header map[string][]string `json:"header,omitempty"`
	// Expression is a CEL expression (Caddy's expression matcher); Mooring renders only uriMatches.
	Expression string `json:"expression,omitempty"`
	// Vars matches request variables a vars handler set: name → accepted values (exact). Mooring reads
	// only its own variables, never a placeholder.
	Vars map[string][]string `json:"vars,omitempty"`
	// Not negates: the request must match NONE of these matcher sets.
	Not []caddyMatch `json:"not,omitempty"`
}

// caddyRegexp is one regular expression (RE2) of a regexp matcher.
type caddyRegexp struct {
	Pattern string `json:"pattern"`
}

type caddyRemoteIP struct {
	Ranges []string `json:"ranges"`
}

type caddyHandler struct {
	Handler string `json:"handler"`
	// reverse_proxy
	Upstreams     []caddyUpstream     `json:"upstreams,omitempty"`
	Transport     map[string]any      `json:"transport,omitempty"`
	Headers       *caddyProxyHeaders  `json:"headers,omitempty"`
	LoadBalancing *caddyLoadBalancing `json:"load_balancing,omitempty"`
	HealthChecks  *caddyHealthChecks  `json:"health_checks,omitempty"`
	// headers handler
	Response *caddyHeaderOps `json:"response,omitempty"`
	// subroute: handlers that run only for the requests their own matchers accept
	Routes []caddyRoute `json:"routes,omitempty"`
	// static_response
	StatusCode int    `json:"status_code,omitempty"`
	Body       string `json:"body,omitempty"`
	// log_append: a top-level access-log field Key with the constant Value (Caddy ≥ 2.8.0), added
	// after the handlers that follow it have answered.
	Key   string `json:"key,omitempty"`
	Value string `json:"value,omitempty"`
	// StaticHeaders are static_response's response headers. Caddy spells them "headers" too, but as a
	// plain field→values map, not reverse_proxy's {request,response} ops — MarshalJSON emits them under
	// "headers" for a static_response handler only.
	StaticHeaders map[string][]string `json:"-"`
	// Vars are the variables a vars handler sets (name → value), which Caddy reads as the handler's own
	// top-level keys; MarshalJSON emits them so for a vars handler only.
	Vars map[string]string `json:"-"`
}

// MarshalJSON renders a static_response handler's StaticHeaders under Caddy's "headers" key (a
// different JSON shape from reverse_proxy's header ops, which share the key) and a vars handler as its
// variables. Every other handler marshals as the plain struct.
func (h caddyHandler) MarshalJSON() ([]byte, error) {
	if h.Handler == "vars" {
		m := map[string]string{}
		for k, v := range h.Vars {
			m[k] = v
		}
		m["handler"] = "vars" // last: a variable named "handler" can't replace the module name
		return json.Marshal(m)
	}
	type plain caddyHandler
	if h.Handler == "static_response" && len(h.StaticHeaders) > 0 {
		return json.Marshal(struct {
			plain
			Headers map[string][]string `json:"headers"`
		}{plain(h), h.StaticHeaders})
	}
	return json.Marshal(plain(h))
}

// caddyLoadBalancing selects across a replica pool (the route's lb; least_conn by default).
type caddyLoadBalancing struct {
	SelectionPolicy *caddySelectionPolicy `json:"selection_policy,omitempty"`
}

// caddySelectionPolicy is a reverse_proxy selection-policy module, named by its inline key
// "policy" (least_conn | round_robin | ip_hash | cookie). Name and Secret are the cookie policy's
// fields (Caddy ≥ 2.4); the others take none. Secret is key material: it lives only in the
// rendered document (autosave is off) and must never be logged.
type caddySelectionPolicy struct {
	Policy string `json:"policy"`
	Name   string `json:"name,omitempty"`
	Secret string `json:"secret,omitempty"`
}

// caddyHealthChecks holds the passive health policy applied to a pool — a replica
// that fails repeatedly is taken out until it recovers.
type caddyHealthChecks struct {
	Passive *caddyPassiveHealth `json:"passive,omitempty"`
}

type caddyPassiveHealth struct {
	FailDuration string `json:"fail_duration,omitempty"`
	MaxFails     int    `json:"max_fails,omitempty"`
}

type caddyUpstream struct {
	Dial string `json:"dial"`
}

type caddyProxyHeaders struct {
	Request  *caddyHeaderOps `json:"request,omitempty"`
	Response *caddyHeaderOps `json:"response,omitempty"`
}

type caddyHeaderOps struct {
	Set map[string][]string `json:"set,omitempty"`
}

type caddyTLS struct {
	// Certificates.automate is what makes Caddy PROACTIVELY obtain a cert for a name.
	// automation.policies only scopes the issuer; a cert-only subject (one no server
	// route references) is never obtained unless it's listed here (on-demand is off).
	Certificates *caddyCertificates `json:"certificates,omitempty"`
	Automation   caddyAutomation    `json:"automation"`
}

type caddyCertificates struct {
	Automate []string `json:"automate,omitempty"`
}

type caddyAutomation struct {
	Policies []caddyTLSPolicy `json:"policies,omitempty"`
}

type caddyTLSPolicy struct {
	Subjects []string      `json:"subjects,omitempty"`
	Issuers  []caddyIssuer `json:"issuers,omitempty"`
}

type caddyIssuer struct {
	Module       string           `json:"module"`
	CA           string           `json:"ca,omitempty"`
	Email        string           `json:"email,omitempty"`
	TrustedRoots []string         `json:"trusted_roots_pem_files,omitempty"` // for a private CA's own https
	Challenges   *caddyChallenges `json:"challenges,omitempty"`              // set → DNS-01 (for a wildcard subject)
}

// caddyChallenges scopes an ACME issuer to a specific challenge. Mooring only ever sets DNS
// (for the optional *.base_domain wildcard); leaving it nil keeps Caddy's default HTTP-01 +
// TLS-ALPN-01 on :80/:443 for every ordinary subject.
type caddyChallenges struct {
	DNS *caddyDNSChallenge `json:"dns,omitempty"`
}

// caddyDNSChallenge carries the DNS provider module + its (secret-bearing) config, e.g.
// {"provider":{"name":"cloudflare","api_token":"…"}}. The provider module must be COMPILED
// INTO the caddy binary (vanilla Caddy has none — build one with xcaddy).
type caddyDNSChallenge struct {
	Provider map[string]any `json:"provider,omitempty"`
}
