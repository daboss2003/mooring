package config

// CatchAllConsent reports whether a catch-all route on apex may be served. started is the config the
// service started with: the namespace serving apex, its dns01 block and its catch_all consent come from
// it (the edge sets up the namespace's wildcard certificate at start). live is the config in force now
// (dashboard settings and SIGHUP reloads since the start; nil = none): it can only take consent away.
//
// Intentional: live finds the namespace by NAME, not by apex. A pending change of the namespace's
// domain (edge.base_domain, or an entry's domain in edge.base_domains) applies at the next restart and
// keeps the route served until then; only catch_all turned off in live revokes it at once. A namespace
// removed in live keeps its consent until the restart too.
func CatchAllConsent(started, live *Config, apex string) bool {
	if started == nil {
		return false
	}
	bd, ok := started.BaseDomainByApex(apex)
	if !ok || bd.DNS01 == nil || !bd.CatchAll {
		return false
	}
	if live == nil {
		return true
	}
	lb, ok := live.BaseDomainByName(bd.Name)
	if !ok {
		return true
	}
	return lb.CatchAll
}
