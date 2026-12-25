package web

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// upstreamServiceName is the service half of a service:port upstream selector.
func upstreamServiceName(up string) string {
	if svc, _, ok := parseUpstream(up); ok {
		return svc
	}
	return up
}

// edgeUnroutableAlertAfter is how long a route must stay unroutable before it raises an alert, so a
// container being recreated (a moment with nothing to dial) doesn't page.
const edgeUnroutableAlertAfter = 60 * time.Second

// edgeNotServedKind is the critical alert for a route or cert binding the edge leaves out entirely
// (edge.RefusedHosts), one per hostname, raised at once.
const edgeNotServedKind = alert.AppKindEdgeRouteNotServed

// edgeServing is what the route alerts, the Edge page and the deploy verification read from the edge
// reconciler: how each route is served after the last committed reconcile, and the hostnames it left out.
type edgeServing interface {
	RouteStatuses() []edge.RouteStatus
	Refused() []edge.Refused
}

// edgeServingOf returns s's edge reconciler as an edgeServing, nil when the edge isn't Mooring's.
// Intentional: a package variable rather than a Server field like the other test seams, so tests can
// stand in the refusals the edge package decides (edge.RefusedHosts) without a Caddy to load them into.
var edgeServingOf = func(s *Server) edgeServing {
	if s.edgeRecon == nil {
		return nil // never a typed nil in the interface
	}
	return s.edgeRecon
}

// reconcileEdgeAfter re-applies the edge config right after containers were restarted or recreated
// outside a deploy (self-heal, lifecycle actions, cert renewal), so a new container address is dialed at
// once instead of at the next periodic refresh. Best-effort and bounded; never fails the action.
func (s *Server) reconcileEdgeAfter(ctx context.Context) {
	if s.edgeRecon == nil {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := s.edgeRecon.Reconcile(rctx); err != nil && s.log != nil {
		s.log.Debug("edge reconcile after a container action failed; the periodic refresh will retry", "err", err)
	}
}

// OnEdgeRouteStatus logs every change in how the edge serves a route (edge.Reconciler.SetStatusHook).
// Losing the route — unroutable, pending, or serving last-known addresses because discovery is down — is
// a Warn so it lands in the Activity tab; getting it back is Info.
func (s *Server) OnEdgeRouteStatus(changes []edge.StatusChange) {
	if s.log == nil {
		return
	}
	for _, c := range changes {
		cur := c.Cur
		host := cur.Hostname + cur.PathPrefix
		args := []any{"host", host, "app", cur.AppID, "upstream", cur.Upstream, "state", string(cur.State)}
		if c.Prev.State != "" {
			args = append(args, "was", string(c.Prev.State))
		}
		if cur.Reason != "" {
			args = append(args, "reason", cur.Reason)
		}
		if len(cur.Dials) > 0 {
			args = append(args, "dials", strings.Join(cur.Dials, ","))
		}
		switch cur.State {
		case edge.RouteRoutable:
			s.log.Info("edge: route is served", args...)
		default:
			s.log.Warn("edge: route is not being served normally", args...)
		}
	}
}

// openEdgeAlerts reads the alerts of kind still open in s's outbox (alertstore.Store.OpenInfraAlerts).
// Intentional: a package variable, like edgeServingOf, so tests can make the read fail while the store
// still takes new alerts.
var openEdgeAlerts = func(ctx context.Context, s *Server, kind string) (map[string]string, error) {
	return s.alertStore.OpenInfraAlerts(ctx, kind)
}

// edgeNotServedKeyPrefix starts the dedupe key of an edgeNotServedKind alert; the lower-case hostname
// follows. edgeAlerted holds these keys next to the "edge:" keys of the unroutable alerts.
const edgeNotServedKeyPrefix = "edge-refused:"

// CheckEdgeRouteAlerts raises an infra alert for each route that has been unroutable (answering 503)
// for longer than edgeUnroutableAlertAfter, and resolves it once the route is served again. Routes of
// an app whose deploy or lifecycle action is in progress are left alone: the deploy reports its own
// outcome. It also raises a critical edgeNotServedKind alert at once for each hostname the edge leaves
// out (checkEdgeNotServed). Called after every successful edge reconcile.
func (s *Server) CheckEdgeRouteAlerts(ctx context.Context) {
	es := edgeServingOf(s)
	if es == nil || s.alertStore == nil {
		return
	}
	now := time.Now()
	var leased map[string]bool
	var held map[selfheal.Key]bool
	if s.selfHeal != nil {
		leased, _ = s.selfHeal.ActiveExpectedDown(now.Unix())
		held, _ = s.selfHeal.ActiveHeld()
	}
	statuses := es.RouteStatuses()
	refused := map[string]edge.Refused{} // lower-case hostname → why the edge leaves it out
	for _, rf := range es.Refused() {
		host := strings.ToLower(strings.TrimSpace(rf.Hostname))
		// One alert per hostname: a route's entry wins over a cert binding's for the same name.
		if prev, dup := refused[host]; !dup || (prev.CertOnly && !rf.CertOnly) {
			refused[host] = rf
		}
	}
	s.edgeAlertMu.Lock()
	defer s.edgeAlertMu.Unlock()
	if s.edgeAlerted == nil {
		// First check since boot: re-adopt the alerts raised before a restart, so they still resolve.
		adopted, err := s.adoptEdgeAlerts(ctx)
		if err != nil {
			// Intentional: nothing of either kind fires or resolves until the re-adoption has read the outbox.
			// Firing before it duplicates an alert still open from before the restart, and one no longer due
			// would never resolve. Every check tries again until a read succeeds; after that, never again.
			if s.log != nil {
				s.log.Warn("edge alerts: the alerts open before the restart can't be read; no edge alert is raised or resolved until they can", "err", err)
			}
			return
		}
		s.edgeAlerted = adopted
	}
	live := map[string]bool{}
	for _, st := range statuses {
		key := "edge:" + st.Hostname + st.PathPrefix
		live[key] = true
		open := s.edgeAlerted[key]
		// A service the operator stopped answers 503 on purpose: no alert, and one raised before the
		// stop is resolved.
		stopped := held[selfheal.Key{App: st.AppID, Service: upstreamServiceName(st.Upstream)}]
		switch {
		case stopped && open:
			if err := s.alertStore.EnqueueInfra(ctx, alert.Outbox{
				Target: st.AppID, Kind: alert.AppKindEdgeUnroutable, Level: alert.LevelWarning, Transition: "resolved",
				Summary:   fmt.Sprintf("%s%s: its service was stopped by the operator", st.Hostname, st.PathPrefix),
				DedupeKey: key,
			}); err == nil {
				delete(s.edgeAlerted, key)
			}
		case st.State == edge.RouteUnroutable && !open && !stopped && !leased[st.AppID] && now.Sub(st.Since) >= edgeUnroutableAlertAfter:
			if err := s.alertStore.EnqueueInfra(ctx, alert.Outbox{
				Target: st.AppID, Kind: alert.AppKindEdgeUnroutable, Level: alert.LevelWarning, Transition: "firing",
				Summary:   fmt.Sprintf("%s%s answers 503: %s", st.Hostname, st.PathPrefix, st.Reason),
				DedupeKey: key,
			}); err == nil {
				s.edgeAlerted[key] = true
			}
		case st.State != edge.RouteUnroutable && open:
			summary := fmt.Sprintf("%s%s is served again", st.Hostname, st.PathPrefix)
			if why, out := leftOutReason(st.Hostname, st.State, st.Reason, refused); out {
				summary = fmt.Sprintf("%s%s no longer answers 503: the edge leaves it out (%s)", st.Hostname, st.PathPrefix, why)
			}
			if err := s.alertStore.EnqueueInfra(ctx, alert.Outbox{
				Target: st.AppID, Kind: alert.AppKindEdgeUnroutable, Level: alert.LevelWarning, Transition: "resolved",
				Summary:   summary,
				DedupeKey: key,
			}); err == nil {
				delete(s.edgeAlerted, key)
			}
		}
	}
	// A route that no longer exists (app deleted, route removed) resolves its alert too.
	for key := range s.edgeAlerted {
		if !strings.HasPrefix(key, "edge:") || live[key] {
			continue
		}
		route := strings.TrimPrefix(key, "edge:")
		summary := route + " was removed"
		host, _, _ := strings.Cut(route, "/") // a hostname has no "/"; the path prefix starts with one
		if why, out := leftOutReason(host, "", "", refused); out {
			summary = route + " no longer answers 503: the edge leaves it out (" + why + ")"
		}
		_ = s.alertStore.EnqueueInfra(ctx, alert.Outbox{Kind: alert.AppKindEdgeUnroutable, Level: alert.LevelWarning,
			Transition: "resolved", Summary: summary, DedupeKey: key})
		delete(s.edgeAlerted, key)
	}
	s.checkEdgeNotServed(ctx, statuses, refused)
}

// edgeAlertKinds are the alert kinds CheckEdgeRouteAlerts raises and re-adopts after a restart.
var edgeAlertKinds = []string{alert.AppKindEdgeUnroutable, edgeNotServedKind}

// adoptEdgeAlerts is the dedupe keys of the edgeAlertKinds alerts open in the outbox (raised before a
// restart and not resolved since), or the first error reading one kind: then none are adopted.
func (s *Server) adoptEdgeAlerts(ctx context.Context) (map[string]bool, error) {
	adopted := map[string]bool{}
	for _, kind := range edgeAlertKinds {
		open, err := openEdgeAlerts(ctx, s, kind)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", kind, err)
		}
		for key := range open {
			adopted[key] = true
		}
	}
	return adopted, nil
}

// leftOutReason reports whether the edge leaves host out entirely, and why: a route status in state
// edge.RouteRefused (with its reason), or host among the refusals.
func leftOutReason(host string, state edge.RouteState, reason string, refused map[string]edge.Refused) (string, bool) {
	rf, listed := refused[strings.ToLower(strings.TrimSpace(host))]
	switch {
	case state == edge.RouteRefused && reason != "":
		return reason, true
	case listed:
		return rf.Reason, true
	case state == edge.RouteRefused:
		return string(edge.RouteRefused), true
	}
	return "", false
}

// checkEdgeNotServed is CheckEdgeRouteAlerts's part for the hostnames the edge leaves out (refused, by
// lower-case hostname): a critical edgeNotServedKind alert fires at once for each, and resolves once the
// hostname is no longer refused. Called with edgeAlertMu held.
func (s *Server) checkEdgeNotServed(ctx context.Context, statuses []edge.RouteStatus, refused map[string]edge.Refused) {
	for _, host := range slices.Sorted(maps.Keys(refused)) {
		key := edgeNotServedKeyPrefix + host
		if s.edgeAlerted[key] {
			continue
		}
		rf := refused[host]
		target := rf.AppID
		if target == "" {
			target = host
		}
		if err := s.alertStore.EnqueueInfra(ctx, alert.Outbox{
			Target: target, Kind: edgeNotServedKind, Level: alert.LevelCritical, Transition: "firing",
			Summary: deployText(notServedSummary(host, rf), 1000), DedupeKey: key,
		}); err == nil {
			s.edgeAlerted[key] = true
		}
	}
	var gone []string
	for key := range s.edgeAlerted {
		if host, ok := strings.CutPrefix(key, edgeNotServedKeyPrefix); ok {
			if _, still := refused[host]; !still {
				gone = append(gone, key)
			}
		}
	}
	if len(gone) == 0 {
		return
	}
	// The alert's target (its app) is read back only when one resolves.
	targets, _ := openEdgeAlerts(ctx, s, edgeNotServedKind)
	served := map[string]bool{}
	for _, st := range statuses {
		if st.State != edge.RouteRefused {
			served[strings.ToLower(strings.TrimSpace(st.Hostname))] = true
		}
	}
	slices.Sort(gone)
	for _, key := range gone {
		host := strings.TrimPrefix(key, edgeNotServedKeyPrefix)
		summary := host + " is no longer left out of the edge (served again, or removed)"
		if served[host] {
			summary = host + " is served again"
		}
		if err := s.alertStore.EnqueueInfra(ctx, alert.Outbox{
			Target: targets[key], Kind: edgeNotServedKind, Level: alert.LevelCritical, Transition: "resolved",
			Summary: summary, DedupeKey: key,
		}); err == nil {
			delete(s.edgeAlerted, key)
		}
	}
}

// notServedSummary is the edgeNotServedKind alert text for host: what isn't served, why, and the fix.
func notServedSummary(host string, rf edge.Refused) string {
	reason := rf.Reason
	if reason == "" {
		reason = "is left out of the edge config"
	}
	what := "route"
	text := host + " is not served: it " + reason + "."
	if rf.CertOnly {
		what = "cert binding"
		text = "the cert binding for " + host + " gets no certificate: it " + reason + "."
	}
	switch notServedFix(rf.Reason) {
	case "ca":
		text += " Fix: add the CA back to config.yaml edge.cas and restart Mooring, or change the " + what + "'s `ca` and deploy."
	case "dashboard":
		text += " Fix: pick another hostname for the " + what + " and deploy, or move the dashboard hostname back."
	}
	return text
}

// notServedFix names the fix for a refusal reason (edge.RefusedHosts): "ca" for a CA that is not in
// edge.cas, "dashboard" for the dashboard hostname, "" for a reason it doesn't know.
func notServedFix(reason string) string {
	switch {
	case strings.HasPrefix(reason, "uses CA "):
		return "ca"
	case reason == "is the dashboard hostname":
		return "dashboard"
	}
	return ""
}
