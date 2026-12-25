package edgemetrics

import (
	"strings"
	"sync"
)

// Route maps a matched edge vhost (host + optional path prefix) to the service that serves it, so an
// access-log line can be attributed to the right (App, Service) for the latency aggregator.
type Route struct {
	// Host is the route's hostname (as the client sends it in the Host header). A catch-all route's
	// is its `*.<apex>` name, which serves any one-label name under the apex that nothing claims.
	Host       string
	PathPrefix string // "" = the whole host; else the leading path this route serves
	Key        Key    // the service this route fronts
}

// HostIndex resolves an access-log (host, path) to a service Key. It is swapped WHOLESALE on route
// changes (Set) and looked up per request (Lookup) under an RWMutex, so per-request reads never
// block each other and a route reload is a single pointer swap. A host that isn't in the index
// (e.g. a 404 for an arbitrary attacker Host header) resolves to ok=false and is never recorded.
type HostIndex struct {
	mu      sync.RWMutex
	m       map[string][]hostRoute // lower-cased host -> its routes (longest path prefix wins)
	wild    map[string][]hostRoute // lower-cased apex -> its catch-all (*.apex) routes
	claimed map[string]bool        // hosts a catch-all never serves (see SetClaimed)
}

type hostRoute struct {
	prefix string
	key    Key
}

// NewHostIndex builds an empty index (Lookup returns ok=false for everything until Set is called).
func NewHostIndex() *HostIndex {
	return &HostIndex{m: map[string][]hostRoute{}, wild: map[string][]hostRoute{}, claimed: map[string]bool{}}
}

// Set replaces the whole routing table, with no claimed host besides the routes' own: SetClaimed(routes, nil).
func (h *HostIndex) Set(routes []Route) { h.SetClaimed(routes, nil) }

// SetClaimed replaces the whole routing table. Routes with an empty host or an incomplete Key are not
// attributed (they could never be), but their host is still claimed. A request is attributed to a
// catch-all (*.apex) route only for a host one label under the apex that is claimed by no one: no
// route here, and none of claimed — the edge's other claimed hosts (exact routes in any state,
// cert-binding hosts, the dashboard host). That is the edge's own rule: it answers a claimed host's
// unserved paths with a 404 and never passes them to the catch-all.
func (h *HostIndex) SetClaimed(routes []Route, claimed []string) {
	m := make(map[string][]hostRoute, len(routes))
	wild := map[string][]hostRoute{}
	claim := make(map[string]bool, len(routes)+len(claimed))
	for _, r := range routes {
		host := strings.ToLower(strings.TrimSpace(r.Host))
		if host == "" {
			continue
		}
		apex, isCatchAll := strings.CutPrefix(host, "*.")
		if !isCatchAll {
			claim[host] = true
		}
		if r.Key.App == "" || r.Key.Service == "" || apex == "" {
			continue
		}
		hr := hostRoute{prefix: strings.TrimRight(r.PathPrefix, "/"), key: r.Key}
		if isCatchAll {
			wild[apex] = append(wild[apex], hr)
		} else {
			m[host] = append(m[host], hr)
		}
	}
	for _, c := range claimed {
		// A catch-all's own *.apex name claims nothing (the edge doesn't shadow it either).
		if c = strings.ToLower(strings.TrimSpace(c)); c != "" && !strings.HasPrefix(c, "*.") {
			claim[c] = true
		}
	}
	h.mu.Lock()
	h.m, h.wild, h.claimed = m, wild, claim
	h.mu.Unlock()
}

// Lookup returns the service Key serving (host, path): among the routes for that host, the one whose
// path prefix is the LONGEST prefix of path (a "" prefix matches anything). ok=false when the host
// is unknown — so unmatched/hostile traffic (a request with a bogus Host header that fell through to
// Caddy's 404) is never attributed to any service.
func (h *HostIndex) Lookup(host, path string) (Key, bool) {
	key, _, _, ok := h.LookupRouteHost(host, path)
	return key, ok
}

// LookupRoute is Lookup but also returns the matched route's path prefix. "" prefix means the
// whole-host route.
func (h *HostIndex) LookupRoute(host, path string) (key Key, prefix string, ok bool) {
	key, _, prefix, ok = h.LookupRouteHost(host, path)
	return key, prefix, ok
}

// LookupRouteHost is LookupRoute but also returns the matched route's host — the route identity
// (host + prefix) the per-route error log groups by: the lower-cased host for an exact route, the
// route's `*.<apex>` name for a catch-all (so every tenant name is one route).
func (h *HostIndex) LookupRouteHost(host, path string) (key Key, routeHost, prefix string, ok bool) {
	host = strings.ToLower(host)
	routeHost = host
	h.mu.RLock()
	routes := h.m[host]
	if len(routes) == 0 && !h.claimed[host] {
		// Exactly one label under the apex: the label is everything before the first dot.
		if label, apex, found := strings.Cut(host, "."); found && label != "" {
			routes, routeHost = h.wild[apex], "*."+apex
		}
	}
	h.mu.RUnlock()
	var best hostRoute
	found := false
	for _, r := range routes {
		if pathUnderPrefix(path, r.prefix) && (!found || len(r.prefix) > len(best.prefix)) {
			best, found = r, true
		}
	}
	if !found {
		return Key{}, "", "", false
	}
	return best.key, routeHost, best.prefix, true
}

// pathUnderPrefix reports whether reqPath is served by a route mounted at prefix ("" = the whole
// host). It matches on path-SEGMENT boundaries, so /apiary is not considered under /api.
func pathUnderPrefix(reqPath, prefix string) bool {
	if prefix == "" {
		return true
	}
	return reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/")
}
