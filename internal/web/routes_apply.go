package web

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/l4"
	"github.com/daboss2003/mooring/internal/ops"
	"github.com/daboss2003/mooring/internal/scale"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// handleDefinitionYAML serves the app's stored definition as mooring.yaml — what is
// currently deployed, including any dashboard-set operational pieces (config files,
// cert bindings, scaling, ops). Useful to export and commit into your repo; Mooring
// never pushes to the repo itself (git access is fetch-only).
func (s *Server) handleDefinitionYAML(w http.ResponseWriter, r *http.Request) {
	if s.defStore == nil {
		http.Error(w, "definition store unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	def, err := s.defStore.Current(project)
	if err != nil {
		http.Error(w, "could not load the definition", http.StatusInternalServerError)
		return
	}
	if def == nil {
		http.Error(w, "no canonical definition yet — deploy once to create it", http.StatusNotFound)
		return
	}
	canon, err := definition.Canonical(def)
	if err != nil {
		http.Error(w, "could not render the definition", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Content-Disposition", `attachment; filename="mooring.yaml"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(canon)
}

// applyDefinition persists the app's definition and reconciles every runtime projection
// from it. It is called by a deploy (the repo's mooring.yaml is the source for the app's
// shape — services, edge & L4 routes) AND by the dashboard editors for the OPERATIONAL
// pieces that stay editable (config files, cert bindings, scaling, ops). It re-validates
// the definition (the same gate a committed file gets), stores it as a new version, then
// applies the projections (edge/L4 routes, scaling, self-healing, ops). note records the
// writer (e.g. "git deploy: <sha>" / "dashboard: scaling api"); commit is the git sha this
// version was deployed from ("" for dashboard edits — those are not rollback targets).
func (s *Server) applyDefinition(ctx context.Context, project string, def *definition.Definition, note, commit string) error {
	if s.defStore != nil {
		canon, err := definition.Canonical(def)
		if err != nil {
			return fmt.Errorf("render canonical: %w", err)
		}
		if _, err := definition.ParseStored(canon); err != nil { // re-validate before it becomes the truth
			return fmt.Errorf("invalid definition: %w", err)
		}
		if _, err := s.defStore.SaveCanonical(ctx, def, note, commit); err != nil {
			return fmt.Errorf("save canonical: %w", err)
		}
		s.forgetSelfHealInfo(project) // e.g. a changed `replicas`: self-heal must not act on the old count
	}
	if err := s.applyRoutes(ctx, project, def); err != nil {
		return err
	}
	if err := s.applyScaling(ctx, project, def); err != nil {
		return err
	}
	if err := s.applySelfHealing(ctx, project, def); err != nil {
		return err
	}
	return s.applyOps(ctx, project, def)
}

// applyOps reconciles this app's mooring.yaml ops_interface into the ops config store
// (the prober reads it for RICH health). Gated + additive: it only runs when ops is
// owned and the def declares the block; an omitted block leaves any dashboard-set ops
// config untouched. The shared-secret VALUE never lives in the YAML — if the block
// names a `secret` reference, its value is resolved from the encrypted secret store at
// deploy; with no reference, ops.Set keeps the stored secret (NewSecret left nil), so
// a dashboard-managed secret survives a yaml deploy.
func (s *Server) applyOps(ctx context.Context, project string, def *definition.Definition) error {
	if s.opsStore == nil || def.Spec.OpsInterface == nil {
		return nil
	}
	oi := def.Spec.OpsInterface
	in := ops.SetInput{
		Enabled:      oi.Enabled,
		BaseURL:      oi.BaseURL,
		SecretHeader: oi.SecretHeader,
		OpsMode:      oi.Mode,
		BasePath:     oi.BasePath,
		Adapter:      oi.Adapter,
	}
	if oi.Secret != "" && s.envStore != nil {
		if v, ok, err := s.envStore.Reveal(project, oi.Secret); err == nil && ok {
			in.NewSecret = &v
		}
	}
	if err := s.opsStore.Set(project, in); err != nil {
		return fmt.Errorf("apply ops_interface: %w", err)
	}
	return nil
}

// applySelfHealing persists this app's mooring.yaml self-healing tunables into the
// supervisor's per-app policy store (the watcher reads it per tick, so a redeploy
// re-tunes without a restart). Gated + additive: it only runs when the supervisor is
// owned and the def declares the block; omitted fields keep the built-in default. An
// omitted block leaves any existing policy untouched (matching applyScaling), so a
// dashboard-managed default is never silently reset.
func (s *Server) applySelfHealing(ctx context.Context, project string, def *definition.Definition) error {
	if s.selfHeal == nil || def.Spec.SelfHealing == nil {
		return nil
	}
	if err := s.selfHeal.SavePolicy(ctx, project, selfHealPolicy(def.Spec.SelfHealing), time.Now().Unix()); err != nil {
		return fmt.Errorf("apply self_healing: %w", err)
	}
	return nil
}

// selfHealPolicy maps a definition self-healing block onto a controller policy: it
// starts from the conservative built-in default and overrides only the fields the
// YAML sets (0 = keep the default). redeploy_enabled is a bool, so it's always taken
// from the YAML (default off).
func selfHealPolicy(sh *definition.SelfHealing) selfheal.Policy {
	p := selfheal.DefaultPolicy()
	if sh.SustainTicks > 0 {
		p.SustainTicks = sh.SustainTicks
	}
	if sh.AttemptCap > 0 {
		p.AttemptCap = sh.AttemptCap
	}
	if sh.StabilizeTicks > 0 {
		p.StabilizeTicks = sh.StabilizeTicks
	}
	if sh.OOMStrikeCap > 0 {
		p.OOMStrikeCap = sh.OOMStrikeCap
	}
	if sh.WindowSeconds > 0 {
		p.WindowSeconds = int64(sh.WindowSeconds)
	}
	if sh.BackoffBaseSecs > 0 {
		p.BackoffBaseSecs = int64(sh.BackoffBaseSecs)
	}
	if sh.BackoffMaxSecs > 0 {
		p.BackoffMaxSecs = int64(sh.BackoffMaxSecs)
	}
	p.RedeployEnabled = sh.RedeployEnabled
	return p
}

// applyRoutes reconciles an app's edge (L7) + L4 routes FROM its deployed definition
// (the repo's mooring.yaml) — replace-by-project, so the file's set is exactly what's
// live. Routes are READ-ONLY in the dashboard; only a deploy changes them, so an empty
// set in the file correctly clears the app's routes.
//
// Persisting is fail-closed: a bad route or a cross-app listener/hostname collision
// returns an error and blocks (the stores are transactional, so nothing half-applies).
// A reconcile failure is best-effort/logged (matching cert_bindings): the routes are
// persisted and a later reconcile or edge restart picks them up, so a transient edge
// hiccup can't block an otherwise-good apply.
// expandSubdomains resolves every `subdomain:` shorthand on the definition's edge routes and
// cert_bindings into a full <subdomain>.<namespace apex> hostname IN PLACE, then clears the
// Subdomain (and per-item BaseDomain) field. This is the SINGLE expansion point: after it,
// every downstream consumer (compose bind mounts, cert issue/wait/sync, routes, collision
// checks, the re-validated canonical) reads the final FQDN from .Hostname and none has to know
// about subdomains or namespaces.
//
// The apex is chosen by namespace NAME with precedence: per-item base_domain > spec.edge.base_domain
// > "" (the default scalar edge.base_domain). The name resolves through cfg.BaseDomainByName, so
// named and default namespaces behave identically. A name the operator hasn't declared is a hard,
// fail-closed error (the operator whitelists namespaces in config.yaml — an app can never invent
// an apex). The schema already validated the label, the hostname/subdomain XOR, and the name token.
func (s *Server) expandSubdomains(def *definition.Definition) error {
	appDefault := strings.TrimSpace(def.Spec.Edge.BaseDomain)
	// A typo'd app-level namespace NAME fails the deploy loudly — but ONLY while the def still has
	// a subdomain that could consume it. An already-expanded canonical (literal hostnames, no
	// subdomains) keeps its Edge.BaseDomain as a record for preview pinning, so we must NOT re-fail
	// its redeploy/re-import if the operator later retired that namespace. ("" = default, checked
	// per item; a subdomain that actually resolves through an undeclared name still fails in
	// resolve() below regardless.)
	if appDefault != "" && defUsesSubdomain(def) && !s.cfg.HasBaseDomain(appDefault) {
		return fmt.Errorf("spec.edge.base_domain %q is not a namespace declared in edge.base_domains (config.yaml or the dashboard settings)", appDefault)
	}
	resolve := func(sub, itemBase string) (string, error) {
		name := strings.TrimSpace(itemBase)
		if name == "" {
			name = appDefault
		}
		bd, ok := s.cfg.BaseDomainByName(name)
		if !ok {
			if name == "" {
				return "", fmt.Errorf("subdomain %q needs edge.base_domain set in config.yaml or the dashboard settings (e.g. base_domain: mooring.example.com)", sub)
			}
			return "", fmt.Errorf("subdomain %q uses base_domain namespace %q, which is not declared in edge.base_domains (config.yaml or the dashboard settings)", sub, name)
		}
		if sub == "*" {
			// A namespace catch-all (schema allows "*" only on a route). It is served by the
			// namespace's DNS-01 wildcard certificate, so the namespace MUST have dns01; and it needs
			// OPERATOR CONSENT (catch_all, at start AND now: catchAllConsent) on top of this app's opt-in, so one app can't
			// claim "everything else" in a shared namespace without the root of trust agreeing.
			nsLabel := name
			if nsLabel == "" {
				nsLabel = "default (edge.base_domain " + bd.Domain + ")"
			}
			if bd.DNS01 == nil {
				return "", fmt.Errorf(`edge route subdomain "*" needs dns01 on namespace %s (one wildcard certificate): edge.base_domains (config.yaml or the dashboard settings)`, nsLabel)
			}
			if !s.catchAllConsent(bd.Domain) {
				return "", fmt.Errorf(`edge route subdomain "*" on namespace %s needs operator consent: set catch_all: true on that namespace in edge.base_domains (config.yaml or the dashboard settings)`, nsLabel)
			}
			return "*." + bd.Domain, nil
		}
		return sub + "." + bd.Domain, nil
	}
	for i := range def.Spec.Edge.Routes {
		if sub := def.Spec.Edge.Routes[i].Subdomain; sub != "" {
			host, err := resolve(sub, def.Spec.Edge.Routes[i].BaseDomain)
			if err != nil {
				return err
			}
			def.Spec.Edge.Routes[i].Hostname = host
			def.Spec.Edge.Routes[i].Subdomain = ""
			def.Spec.Edge.Routes[i].BaseDomain = ""
		}
	}
	// Services is a map of structs, but CertBindings is a slice whose backing array is shared
	// with the stored Service, so mutating its elements in place updates the definition.
	for name := range def.Spec.Compose.Services {
		cbs := def.Spec.Compose.Services[name].CertBindings
		for i := range cbs {
			if sub := cbs[i].Subdomain; sub != "" {
				host, err := resolve(sub, cbs[i].BaseDomain)
				if err != nil {
					return err
				}
				cbs[i].Hostname = host
				cbs[i].Subdomain = ""
				cbs[i].BaseDomain = ""
			}
		}
	}
	// NOTE: per-item BaseDomain is cleared above (re-validation rejects base_domain without a
	// subdomain), but the app-level Edge.BaseDomain is deliberately KEPT — it records which
	// namespace this app's subdomains resolved under, which preview environments read to pin a
	// PR preview to the BASE app's namespace (never the fork's). It's a valid name token, so the
	// re-validated canonical still passes.
	return nil
}

// defUsesSubdomain reports whether any edge route or cert_binding uses the subdomain
// shorthand (vs a literal hostname).
func defUsesSubdomain(def *definition.Definition) bool {
	for _, r := range def.Spec.Edge.Routes {
		if r.Subdomain != "" {
			return true
		}
	}
	for _, svc := range def.Spec.Compose.Services {
		for _, cb := range svc.CertBindings {
			if cb.Subdomain != "" {
				return true
			}
		}
	}
	return false
}

// adviseSubdomainDNS surfaces — once per deploy that uses the subdomain shorthand — the
// single wildcard DNS record the operator needs, plus a best-effort check that it already
// resolves. Purely advisory (never blocks): ACME issuance is the real gate, this just gives
// a clearer heads-up than a cert that silently fails to issue. The lookup is a plain DNS
// resolve of a fixed probe label (no attacker-controlled dial → no SSRF surface).
func (s *Server) adviseSubdomainDNS(ctx context.Context, def *definition.Definition, onLine func(string)) {
	if onLine == nil {
		return
	}
	// Collect the DISTINCT namespace apexes this deploy's subdomains resolve to (an app can span
	// more than one namespace via per-item base_domain). Runs BEFORE expandSubdomains, so the
	// Subdomain/BaseDomain fields are still set. An unresolvable name is skipped here — the deploy
	// fails with a clear error in expandSubdomains, so we don't double-report.
	appDefault := strings.TrimSpace(def.Spec.Edge.BaseDomain)
	apexes := map[string]bool{}
	consider := func(sub, itemBase string) {
		if sub == "" {
			return
		}
		name := strings.TrimSpace(itemBase)
		if name == "" {
			name = appDefault
		}
		if bd, ok := s.cfg.BaseDomainByName(name); ok {
			apexes[bd.Domain] = true
		}
	}
	for _, r := range def.Spec.Edge.Routes {
		consider(r.Subdomain, r.BaseDomain)
	}
	for _, svc := range def.Spec.Compose.Services {
		for _, cb := range svc.CertBindings {
			consider(cb.Subdomain, cb.BaseDomain)
		}
	}
	if len(apexes) == 0 {
		return
	}
	bases := make([]string, 0, len(apexes))
	for a := range apexes {
		bases = append(bases, a)
	}
	sort.Strings(bases)
	for _, base := range bases {
		onLine("subdomains resolve via one wildcard DNS record: *." + base + "  A/AAAA → this server's public IP")
		probe := "mooring-dns-check." + base
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := net.DefaultResolver.LookupHost(cctx, probe)
		cancel()
		if err != nil || len(addrs) == 0 {
			onLine("  ⚠ the wildcard record for *." + base + " isn't resolving yet (" + probe + " → no answer) — add it, or certs can't issue")
		} else {
			onLine("  ✓ wildcard *." + base + " resolves (" + strings.Join(addrs, ", ") + ")")
		}
	}
}

func (s *Server) applyRoutes(ctx context.Context, project string, def *definition.Definition) error {
	if s.edgeRoutes != nil {
		routes := make([]edge.Route, 0, len(def.Spec.Edge.Routes))
		var storedCatchAlls map[string]bool // this app's catch-alls as stored BEFORE ReplaceProject (read once, when needed)
		for _, r := range def.Spec.Edge.Routes {
			port := r.Port
			if port == 0 {
				port = 80
			}
			scheme := r.UpstreamScheme
			if scheme == "" {
				scheme = "http"
			}
			host := r.Hostname // subdomains were already expanded to a full FQDN upstream
			// A catch-all route was expanded to `*.<apex>` (expandSubdomains already enforced dns01 +
			// operator consent). Mark it so the store/renderer treat it as the namespace catch-all,
			// ordered after every exact host and issuing no per-name certificate.
			catchAll := strings.HasPrefix(host, "*.")
			// Reject a hostname already claimed by ANOTHER app with a clear message (the
			// UNIQUE(hostname, path_prefix) constraint is the race-safe backstop; this is
			// the friendly, specific error the operator sees — "pick a different one").
			if owner, taken, oerr := s.edgeRoutes.HostnameOwner(ctx, host, r.PathPrefix, project); oerr == nil && taken {
				return fmt.Errorf("hostname %q is already in use by app %q — pick a different one", host, owner)
			}
			// The AUTHORITATIVE catch-all gate. expandSubdomains checks the subdomain-shorthand path
			// early, but this runs on EVERY ingest path (git deploy, dashboard config/scaling/ops edits
			// that re-persist the stored canonical, rollback, preview) — all funnel through applyRoutes.
			// So a catch-all is re-gated on dns01 + operator consent here regardless of how the `*.apex`
			// hostname arrived, and a later edit after the operator revokes consent is refused.
			if catchAll {
				apex := strings.TrimPrefix(host, "*.")
				bd, ok := s.cfg.BaseDomainByApex(apex)
				switch {
				case !ok:
					return fmt.Errorf("catch-all route %q targets apex %q, which is not a declared namespace in edge.base_domains (config.yaml or the dashboard settings)", host, apex)
				case bd.DNS01 == nil:
					return fmt.Errorf("catch-all route %q needs dns01 on namespace %q (one wildcard certificate): edge.base_domains (config.yaml or the dashboard settings)", host, apex)
				case !s.catchAllConsent(apex):
					return fmt.Errorf("catch-all route %q needs operator consent: set catch_all: true on namespace %q in edge.base_domains (config.yaml or the dashboard settings)", host, apex)
				}
				// One catch-all per namespace, server-wide (any path): a second app claiming the
				// namespace's "everything else" is refused, naming both apps.
				if owner, taken, oerr := s.edgeRoutes.CatchAllOwner(ctx, apex, project); oerr == nil && taken {
					return fmt.Errorf("the catch-all for namespace %q is already owned by app %q — only one app per namespace may claim it", apex, owner)
				}
				// Its wildcard certificate needs the namespace's DNS plugin: a NEW catch-all is refused while
				// that plugin is known missing; one this app already has is kept (catchall_watch.go). Like the
				// gates above, this covers every ingest path.
				if s.edgeDNSPlugins != nil && !s.edgeDNSPlugins.Active(bd.DNS01.Provider, apex) {
					if storedCatchAlls == nil {
						storedCatchAlls = s.storedCatchAllHosts(project)
					}
					if _, err := s.catchAllPluginGate(apex, bd.DNS01.Provider, storedCatchAlls[strings.ToLower(strings.TrimSpace(host))]); err != nil {
						return err
					}
				}
			}
			// A route may opt into a private CA by name; it MUST be defined in the
			// root-of-trust config (an app repo can't introduce a trusted CA).
			if r.CA != "" && !s.cfg.HasEdgeCA(r.CA) {
				return fmt.Errorf("edge route %q references unknown CA %q — define it in config.yaml edge.cas", host, r.CA)
			}
			routes = append(routes, edge.Route{
				Hostname:        host,
				Upstream:        r.Service + ":" + strconv.Itoa(port), // selector, resolved at apply
				UpstreamScheme:  scheme,
				PathPrefix:      r.PathPrefix,
				HSTS:            r.HSTS,
				SecurityHeaders: r.SecurityHeaders,
				PlainHTTP:       !r.RedirectsHTTP(),
				Enabled:         true,
				CA:              r.CA,
				LB:              r.LB,
				CatchAll:        catchAll,
			})
		}
		if err := s.edgeRoutes.ReplaceProject(ctx, project, routes); err != nil {
			return fmt.Errorf("apply edge routes: %w", err)
		}
		if s.edgeRecon != nil {
			if err := s.edgeRecon.Reconcile(ctx); err != nil {
				s.log.Warn("edge not reconciled after route apply (will pick up later)", "project", project, "err", err)
			}
		}
	}

	if s.l4Routes != nil {
		if err := s.l4Routes.ReplaceProject(ctx, project, l4RoutesOf(def)); err != nil {
			return fmt.Errorf("apply l4 routes: %w", err)
		}
		if s.l4Reconcile != nil {
			if err := s.l4Reconcile(ctx); err != nil {
				s.log.Warn("L4 LB not reconciled after route apply (will pick up later)", "project", project, "err", err)
			}
		}
	}
	return nil
}

// l4RoutesOf converts a definition's l4_routes to the L4 store's routes (TLS is passthrough-only, so it
// changes nothing the LB renders).
func l4RoutesOf(def *definition.Definition) []l4.Route {
	routes := make([]l4.Route, 0, len(def.Spec.Edge.L4Routes))
	for _, r := range def.Spec.Edge.L4Routes {
		routes = append(routes, l4.Route{
			Listen:   r.Listen,
			Protocol: r.Protocol,
			Service:  r.Service,
			Port:     r.Port,
			LB:       r.LB,
			Forward:  r.Forward,
		})
	}
	return routes
}

// publishedHostPorts lists the host ports def's services publish through their own ports[] entries
// (protocol "" is tcp), in service-name order.
func publishedHostPorts(def *definition.Definition) []l4.HostPort {
	names := make([]string, 0, len(def.Spec.Compose.Services))
	for name := range def.Spec.Compose.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []l4.HostPort
	for _, name := range names {
		out = append(out, servicePublishedPorts(def.Spec.Compose.Services[name])...)
	}
	return out
}

// servicePublishedPorts lists the host ports one service publishes through its ports[] entries: host =
// published, else internal; protocol "" is tcp.
func servicePublishedPorts(svc definition.Service) []l4.HostPort {
	var out []l4.HostPort
	for _, p := range svc.Ports {
		if !p.Publish {
			continue
		}
		host := p.Internal
		if p.Published != 0 {
			host = p.Published
		}
		proto := p.Protocol
		if proto == "" {
			proto = "tcp"
		}
		out = append(out, l4.HostPort{Port: host, Protocol: proto})
	}
	return out
}

// checkL4Collisions refuses a deploy whose l4_routes, or whose own published host ports, take a
// listener another app's L4 route holds, and one whose l4_routes (kernel or proxy — neither Docker nor
// nginx can bind a held port) listen on a port another app's service publishes itself. It runs before
// anything is generated or started; with L4 off no route is stored or served, so there is nothing to check.
func (s *Server) checkL4Collisions(ctx context.Context, project string, def *definition.Definition) error {
	if s.l4Routes == nil {
		return nil
	}
	if err := s.l4Routes.CheckProject(ctx, project, l4RoutesOf(def), publishedHostPorts(def)); err != nil {
		return err
	}
	if s.defStore == nil || len(def.Spec.Edge.L4Routes) == 0 {
		return nil
	}
	defs, bad, err := s.defStore.CurrentEach(ctx)
	if err != nil {
		return fmt.Errorf("check l4_routes against other apps' published ports: %w", err)
	}
	for app, berr := range bad {
		if app == project {
			continue
		}
		// Intentional: one app's stored definition that fails its check (a key change, an edited row)
		// does not block every L4 deploy. Its published ports are unknown, so a clash with them shows
		// only when the listener is bound.
		s.log.Warn("l4 route check: an app's stored definition can't be read; its published ports are not checked", "app", app, "err", berr)
	}
	type publisher struct{ app, service string }
	published := map[string]publisher{} // "port/protocol" → the other app's service that publishes it
	apps := make([]string, 0, len(defs))
	for app := range defs {
		apps = append(apps, app)
	}
	sort.Strings(apps) // deterministic owner when two apps publish one port
	for _, app := range apps {
		if app == project {
			continue
		}
		svcs := make([]string, 0, len(defs[app].Spec.Compose.Services))
		for name := range defs[app].Spec.Compose.Services {
			svcs = append(svcs, name)
		}
		sort.Strings(svcs)
		for _, name := range svcs {
			for _, hp := range servicePublishedPorts(defs[app].Spec.Compose.Services[name]) {
				key := strconv.Itoa(hp.Port) + "/" + hp.Protocol
				if _, ok := published[key]; !ok {
					published[key] = publisher{app, name}
				}
			}
		}
	}
	for _, r := range def.Spec.Edge.L4Routes {
		if p, ok := published[strconv.Itoa(r.Listen)+"/"+r.Protocol]; ok {
			return fmt.Errorf("l4 route %d/%s is already in use by app %q, which publishes it on service %q — pick a different listen port", r.Listen, r.Protocol, p.app, p.service)
		}
	}
	return nil
}

// Test seams for moving a listener from the L4 LB to Docker (switchL4ToKernel).
var (
	l4PortFree   = probePortFree
	l4SwitchWait = 10 * time.Second
	l4SwitchPoll = 200 * time.Millisecond
)

// probePortFree reports whether 0.0.0.0:port can be bound for proto ("udp", else tcp) right now: it binds
// and closes at once. The service holds CAP_NET_BIND_SERVICE, so privileged ports probe too.
func probePortFree(port int, proto string) bool {
	addr := net.JoinHostPort("0.0.0.0", strconv.Itoa(port))
	if proto == "udp" {
		c, err := net.ListenPacket("udp4", addr)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}

// switchL4ToKernel prepares a deploy that turns this app's stored proxy routes into forward: kernel routes
// on the same listen/protocol: nginx still holds those ports, so Docker couldn't publish them. It stores
// def's L4 routes, reconciles the L4 LB so nginx lets go of the ports, and waits until each one binds. With
// no such route it does nothing (routes are stored after the rollout, as for every other deploy). On a
// failure the app's previous routes are put back, so the LB serves the running copy again.
func (s *Server) switchL4ToKernel(ctx context.Context, project string, def *definition.Definition, onLine func(string)) error {
	if s.l4Routes == nil {
		return nil
	}
	all, err := s.l4Routes.List()
	if err != nil {
		return fmt.Errorf("read the app's L4 routes: %w", err)
	}
	var prev []l4.Route
	proxied := map[string]bool{}
	for _, r := range all {
		if r.AppID == project {
			prev = append(prev, r)
			if !r.Kernel() {
				proxied[l4.PoolKey(r)] = true
			}
		}
	}
	next := l4RoutesOf(def)
	var moving []l4.Route
	var names []string
	for _, r := range next {
		if r.Kernel() && proxied[l4.PoolKey(r)] {
			moving = append(moving, r)
			names = append(names, l4.PoolKey(r))
		}
	}
	if len(moving) == 0 {
		return nil
	}
	onLine("L4: moving " + strings.Join(names, ", ") + " from the L4 load balancer to Docker (forward: kernel)")
	putBack := func() {
		if err := s.l4Routes.ReplaceProject(context.WithoutCancel(ctx), project, prev); err != nil {
			onLine("warning: could not put back the previous L4 routes: " + err.Error())
			return
		}
		if s.l4Reconcile != nil {
			if err := s.l4Reconcile(context.WithoutCancel(ctx)); err != nil {
				onLine("warning: the L4 load balancer was not reconciled with the previous routes: " + err.Error())
			}
		}
	}
	if err := s.l4Routes.ReplaceProject(ctx, project, next); err != nil {
		return fmt.Errorf("release the L4 listeners for forward: kernel: %w", err)
	}
	if s.l4Reconcile != nil {
		if err := s.l4Reconcile(ctx); err != nil {
			putBack()
			return fmt.Errorf("release the L4 listeners for forward: kernel: the L4 load balancer was not reconciled: %w", err)
		}
	}
	deadline := time.Now().Add(l4SwitchWait)
	for _, r := range moving {
		for !l4PortFree(r.Listen, r.Protocol) {
			if !time.Now().Before(deadline) {
				putBack()
				return fmt.Errorf("port %d/%s is still held after the L4 load balancer released it", r.Listen, r.Protocol)
			}
			select {
			case <-ctx.Done():
				putBack()
				return ctx.Err()
			case <-time.After(l4SwitchPoll):
			}
		}
	}
	return nil
}

// composeDef is the definition a compose is generated from. With L4 off (s.l4Routes nil) no l4_route is
// served, so a forward: kernel route must publish nothing either: it returns a copy without l4_routes
// (dropped reports that it had some). def itself is never changed.
func (s *Server) composeDef(def *definition.Definition) (_ *definition.Definition, dropped bool) {
	if s.l4Routes != nil || len(def.Spec.Edge.L4Routes) == 0 {
		return def, false
	}
	cp := *def // Spec and Edge are values: clearing the copy's slice leaves def's routes in place
	cp.Spec.Edge.L4Routes = nil
	return &cp, true
}

// applyScaling persists this app's mooring.yaml scaling policies (one per service)
// into the scale store, so a repo's yaml drives auto-scaling for SEVERAL services —
// e.g. an HTTP api and an L4 resolver in one app. Additive + gated: it only runs when
// the scaler is owned; SavePolicy validates each policy
// (and a bad one — e.g. too-small dead band — blocks the deploy, fail-closed). It does
// not touch services the def omits, so dashboard-managed policies are left alone — except
// that a service declaring a fixed `replicas` count has any enabled policy disabled (kept,
// not deleted): the autoscaler would otherwise fight compose's `scale:` for its copy count.
func (s *Server) applyScaling(ctx context.Context, project string, def *definition.Definition) error {
	if s.scaling == nil {
		return nil
	}
	if err := s.disableFixedScaling(ctx, project, def); err != nil {
		return err
	}
	for _, sc := range def.Spec.Scaling {
		if err := s.scaling.SavePolicy(ctx, scale.Key{App: project, Service: sc.Service}, scalingPolicyRow(sc)); err != nil {
			return fmt.Errorf("apply scaling for %q: %w", sc.Service, err)
		}
	}
	return nil
}

// disableFixedScaling disables the enabled scaling policy of every service of def that declares a fixed
// `replicas` count or is the target of a forward: kernel l4_route (validation keeps such a service out of
// an enabled spec.scaling entry, so a row left over from before is the only way one exists). The row keeps
// its thresholds; a row that no longer passes validation is replaced by a disabled default one.
func (s *Server) disableFixedScaling(ctx context.Context, project string, def *definition.Definition) error {
	// The target of a forward: kernel l4_route runs one copy too (a second would collide on the published
	// port); validation keeps it out of an enabled spec.scaling entry in the same way.
	kernel := map[string]bool{}
	for _, r := range def.Spec.Edge.L4Routes {
		if r.Kernel() {
			kernel[r.Service] = true
		}
	}
	var fixed []string
	for name, svc := range def.Spec.Compose.Services {
		if svc.Replicas > 0 || kernel[name] {
			fixed = append(fixed, name)
		}
	}
	sort.Strings(fixed)
	for _, name := range fixed {
		k := scale.Key{App: project, Service: name}
		pr, ok, err := s.scaling.PolicyFor(k)
		if err != nil {
			return fmt.Errorf("read scaling policy for %q: %w", name, err)
		}
		if !ok || !pr.Enabled {
			continue
		}
		pr.Enabled = false
		if err := s.scaling.SavePolicy(ctx, k, pr); err != nil {
			if err := s.scaling.SavePolicy(ctx, k, scalingPolicyRow(definition.Scaling{Service: name})); err != nil {
				return fmt.Errorf("disable autoscaling for %q (it runs a fixed number of copies): %w", name, err)
			}
		}
	}
	return nil
}

// scalingPolicyRow maps a definition scaling entry to a controller policy, filling
// the dashboard defaults for any field the YAML omits so the controller contract
// (≥20-pt dead band, positive breach window, down-lazy cooldowns) holds.
func scalingPolicyRow(sc definition.Scaling) scale.PolicyRow {
	upCPU, downCPU := sc.UpCPUPct, sc.DownCPUPct
	if upCPU == 0 {
		upCPU = 80
	}
	if downCPU == 0 {
		downCPU = 40
	}
	upMem, downMem := sc.UpMemPct, sc.DownMemPct
	if upMem == 0 {
		upMem = 80
	}
	if downMem == 0 {
		downMem = 40
	}
	min, max := sc.Min, sc.Max
	if min < 1 {
		min = 1
	}
	if max < min {
		max = min
	}
	breach := int64(sc.BreachForSecs)
	if breach <= 0 {
		breach = 60
	}
	cdUp := int64(sc.CooldownUpSecs)
	if cdUp <= 0 {
		cdUp = 60
	}
	cdDown := int64(sc.CooldownDownSecs)
	if cdDown < cdUp {
		cdDown = 300
		if cdDown < cdUp {
			cdDown = cdUp
		}
	}
	var metrics []scale.MetricSpec
	for _, mt := range sc.Metrics {
		metrics = append(metrics, scale.MetricSpec{Name: mt.Name, Source: mt.Source, Select: mt.Select, Up: mt.Up, Down: mt.Down})
	}
	return scale.PolicyRow{
		Policy: scale.Policy{
			Min: min, Max: max,
			UpCPUPct: upCPU, DownCPUPct: downCPU,
			UpMemPct: upMem, DownMemPct: downMem,
			BreachForSecs: breach, CooldownUpSecs: cdUp, CooldownDownSecs: cdDown,
			// scale_on_cpu_mem defaults ON (nil ⇒ CPU/mem triggers active); only an explicit false disables them.
			NoCPUMem: sc.ScaleOnCPUMem != nil && !*sc.ScaleOnCPUMem,
		},
		Enabled:       sc.Enabled,
		PerReplicaMem: perReplicaReservation(sc.PerReplicaMemMiB, 1<<20),
		PerReplicaCPU: perReplicaReservation(sc.PerReplicaCPUMilli, 1),
		Metrics:       metrics,
	}
}

// perReplicaReservation is a mooring.yaml per-replica reservation (MiB or milli-CPU) in the controller's
// unit (bytes or milli-CPU).
//
// Intentional: a negative value is 0, which SavePolicy refuses for an enabled policy, and a value too large
// for the unit is math.MaxUint64 (a reservation no host can fund). A plain conversion wrapped both into an
// ordinary-looking reservation: -4096 MiB into nearly 2^64 bytes, 1<<44 + 512 MiB into 512 MiB.
func perReplicaReservation(v int, unit uint64) uint64 {
	if v <= 0 {
		return 0
	}
	if uint64(v) > math.MaxUint64/unit {
		return math.MaxUint64
	}
	return uint64(v) * unit
}
