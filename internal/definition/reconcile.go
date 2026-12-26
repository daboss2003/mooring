package definition

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/builder"
	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/provision"
	"github.com/daboss2003/mooring/internal/scale"
)

// memSizeRe matches a compose/docker byte-size string (mem_limit / mem_reservation):
// a number with an optional unit — b, k/kb, m/mb, g/gb, t/tb (case-insensitive), e.g.
// "512m", "1g", "768mb", "1073741824". An empty value is allowed by callers (optional).
// Permissive enough to accept every form docker accepts (no false rejections); strict
// enough to reject obvious garbage early instead of failing at `docker compose up`.
var memSizeRe = regexp.MustCompile(`(?i)^\d+(b|kb?|mb?|gb?|tb?)?$`)

func validMemSize(field, v string) error {
	if v == "" || memSizeRe.MatchString(v) {
		return nil
	}
	return fmt.Errorf("%s %q is not a valid size (e.g. 512m, 1g)", field, v)
}

// validDuration checks a compose duration string (stop_grace_period): a Go-style
// duration that must be positive, e.g. "60s", "1m30s", "500ms". Empty is allowed
// (optional → docker default). Rejected early instead of failing at `docker compose up`.
func validDuration(field, v string) error {
	if v == "" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fmt.Errorf("%s %q is not a valid duration (e.g. 60s, 1m30s)", field, v)
	}
	return nil
}

// validDurationRange checks an optional duration bounded to [lo, hi]. Empty, malformed, and
// negative values get validDuration's verdict; an explicit zero ("0s") is judged by the bounds,
// so it passes only when lo is 0.
func validDurationRange(field, v string, lo, hi time.Duration) error {
	d, err := time.ParseDuration(v)
	if v == "" || err != nil || d < 0 {
		return validDuration(field, v)
	}
	if d < lo || d > hi {
		return fmt.Errorf("%s %q must be between %s and %s", field, v, boundString(lo), boundString(hi))
	}
	return nil
}

// boundString renders a bound for an error message ("10m", not time.Duration's "10m0s").
func boundString(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// reconcile.go is the shared validation core (plan §7.7): a definition is fanned out
// into the EXISTING typed sub-structs and run through the SAME chokepoints the
// dashboard uses — §5.6 (compose) and §6.2 (edge) — so the CLI/dashboard/repo are
// three front doors onto one trust path. Nothing here reaches `docker compose`
// unvalidated.

// toProvisionSpec maps a generated-compose definition onto the M8 typed app spec. A
// service publishes a host port only through its own ports[] entries and the
// forward: kernel l4_routes that target it.
func toProvisionSpec(d *Definition) provision.Spec {
	ps := provision.Spec{Slug: d.Metadata.Slug}
	scheduled := d.Spec.ScheduledServiceSet()
	kernel := map[string][]L4Route{} // service → its kernel routes, in definition order
	for _, r := range d.Spec.Edge.L4Routes {
		if r.Kernel() {
			kernel[r.Service] = append(kernel[r.Service], r)
		}
	}
	for _, name := range d.Spec.serviceNames() { // sorted → deterministic compose
		svc := d.Spec.Compose.Services[name]
		s := provision.Service{
			Name:    name,
			Command: svc.Command, Healthcheck: toProvisionHealthcheck(svc.Healthcheck), Restart: svc.Restart, DependsOn: svc.DependsOn,
			MemLimit: svc.MemLimit, MemReservation: svc.MemReservation, StopGracePeriod: svc.StopGracePeriod,
			Ulimits:  toProvisionUlimits(svc.Ulimits),
			Replicas: svc.Replicas, CPUs: svc.CPUs, ShmSize: svc.ShmSize,
			NetRaw:    svc.NetRaw,
			Scheduled: scheduled[name],
		}
		if svc.Build != nil {
			// Mooring generates the Dockerfile into the run dir at deploy; the compose
			// build context is the app's checkout (".").
			s.Build = &provision.Build{Context: ".", Dockerfile: builder.DockerfilePath(name)}
		} else {
			s.Image = svc.Image
		}
		for _, p := range svc.Ports {
			s.Ports = append(s.Ports, provision.Port{Internal: p.Internal, Publish: p.Publish, Public: p.Public, Protocol: p.Protocol, Published: p.Published})
		}
		for _, r := range kernel[name] {
			s.Ports = append(s.Ports, provision.Port{Internal: r.Port, Publish: true, Public: true, Protocol: r.Protocol, Published: r.Listen, IPv4Only: true})
		}
		for _, v := range svc.Volumes {
			s.Volumes = append(s.Volumes, provision.Volume{Name: v.Name, Source: v.Source, Target: v.Target, ReadOnly: v.ReadOnly})
		}
		// Managed config-file / secret-file mounts (Mooring renders the content into
		// the run dir at deploy; here we emit the read-only bind into the compose).
		for i, cf := range svc.ConfigFiles {
			s.Volumes = append(s.Volumes, provision.Volume{Source: ManagedConfigPath(name, i), Target: cf.Mount, ReadOnly: true})
		}
		for _, sec := range svc.SecretFiles {
			s.Volumes = append(s.Volumes, provision.Volume{Source: ManagedSecretPath(name, sec), Target: "/run/secrets/" + sec, ReadOnly: true})
		}
		for _, cb := range svc.CertBindings {
			s.Volumes = append(s.Volumes, provision.Volume{Source: ManagedCertDir(name, cb.Hostname), Target: cb.Mount, ReadOnly: true})
		}
		ekeys := make([]string, 0, len(svc.Env))
		for k := range svc.Env {
			ekeys = append(ekeys, k)
		}
		sort.Strings(ekeys)
		for _, k := range ekeys {
			ev := svc.Env[k]
			s.Env = append(s.Env, provision.EnvVar{Key: k, Value: ev.Value, Secret: ev.Secret, Optional: ev.Optional})
		}
		ps.Services = append(ps.Services, s)
	}
	return ps
}

// ComposeBytes returns the compose document this definition would deploy: ALWAYS
// generated from the typed services — Mooring owns the compose. There is no raw
// (repo_path/inline) source.
func ComposeBytes(d *Definition) ([]byte, error) { return ComposeBytesAt(d, "") }

// ComposeBytesAt is ComposeBytes for a deploy of commit: every build service gets MOORING_COMMIT=<commit> in its
// environment ("" = none, as for `mooring validate`).
func ComposeBytesAt(d *Definition, commit string) ([]byte, error) {
	if src := d.Spec.Compose.Source; src != "" && src != SourceGenerated {
		return nil, fmt.Errorf("compose.source %q is not supported — Mooring generates the compose", src)
	}
	ps := toProvisionSpec(d)
	ps.Commit = commit
	if err := ps.Validate(); err != nil { // field-level gate before generation
		return nil, err
	}
	return provision.Generate(ps)
}

// toProvisionUlimits maps a definition ulimits block to the provision spec (nil-safe).
func toProvisionUlimits(u *Ulimits) *provision.Ulimits {
	if u == nil || u.Nofile == nil {
		return nil
	}
	return &provision.Ulimits{Nofile: &provision.NofileLimit{Soft: u.Nofile.Soft, Hard: u.Nofile.Hard}}
}

// toProvisionHealthcheck maps a definition healthcheck to the provision spec (nil-safe; an
// empty healthcheck is none, as an empty exec array always was).
func toProvisionHealthcheck(h *Healthcheck) *provision.Healthcheck {
	if h == nil || h.IsZero() {
		return nil
	}
	return &provision.Healthcheck{Test: h.Test, Interval: h.Interval, Timeout: h.Timeout, Retries: h.Retries, StartPeriod: h.StartPeriod}
}

// ValidateForSubmit runs the checks that apply only when a NEW definition is accepted (a git
// deploy's mooring file, a dashboard edit, a preview, `mooring validate`), never when a stored
// canonical is re-read. Parse stays the gate on every read, so a rule added there would make an
// already-stored canonical that breaks it unreadable; a rule added here only stops new input.
// d must already have passed Parse.
func ValidateForSubmit(d *Definition) error {
	// ParseNamed has run these already for a file (with its line); here for every other new input.
	if err := d.Spec.validateNewInput(); err != nil {
		return err
	}
	if cycle := d.Spec.DependencyCycle(); cycle != nil {
		return fmt.Errorf("depends_on has a cycle: %s", strings.Join(cycle, " → "))
	}
	// The stateful image list grows between versions, so this check can't live in Parse.
	for _, name := range d.Spec.serviceNames() {
		if svc := d.Spec.Compose.Services[name]; svc.Replicas > 1 {
			if why := statefulConflict(svc); why != "" {
				return fmt.Errorf("service %q replicas %d: %s", name, svc.Replicas, why)
			}
		}
		// Here rather than in Parse: a release deployed before Mooring set the variable may still be regenerated.
		if _, ok := d.Spec.Compose.Services[name].Env[provision.CommitEnvKey]; ok {
			return fmt.Errorf("service %q env %s is set by Mooring (the deployed commit) — remove it", name, provision.CommitEnvKey)
		}
	}
	// Autoscaling that can run more than one copy: refused like replicas (the volume and port
	// checks ran in validateNewInput above; the stateful image list is checked here only).
	for _, sc := range d.Spec.Scaling {
		if key, n, ok := scalingCopies(sc); ok {
			if why := statefulConflict(d.Spec.Compose.Services[sc.Service]); why != "" {
				return fmt.Errorf("service %q scaling %s %d: %s", sc.Service, key, n, why)
			}
		}
	}
	return nil
}

// statefulConflict says why copies of svc's image can't run side by side: it is a stateful image.
// Checked at submit only (the list grows between versions).
func statefulConflict(svc Service) string {
	if svc.Image != "" && scale.StatefulImage(svc.Image) {
		return fmt.Sprintf("%q is a stateful image (database, broker or store) — run one copy", svc.Image)
	}
	return ""
}

// Validate runs the full reconcile validation: the submit-time checks, §5.6 over the
// generated compose, then §6.2 over the edge routes (upstreams are service selectors, never
// literal dial targets). Returns the first violation. env is for ${VAR} resolution; runDir is
// the app run dir bind mounts must stay under.
func Validate(d *Definition, runDir string, env compose.Env, protectedPaths []string) error {
	if err := ValidateForSubmit(d); err != nil {
		return err
	}
	raw, err := ComposeBytes(withPlaceholderCertHosts(d))
	if err != nil {
		return fmt.Errorf("compose: %w", err)
	}
	if res := compose.ValidateBytes(raw, env, runDir, compose.Options{ProtectedPaths: protectedPaths}); !res.OK() {
		return fmt.Errorf("compose validation failed: %s", res.Violations[0].String())
	}
	// §6.2 edge gate: each route's upstream is a selector (service:port) resolved
	// against THIS app's containers — validated like any Layer-1 route (no
	// control-plane port, no loopback, FQDN host).
	declared := map[string]bool{}
	for name, svc := range d.Spec.Compose.Services {
		declared[name] = true
		if err := validMemSize("service "+name+" mem_limit", svc.MemLimit); err != nil {
			return err
		}
		if err := validMemSize("service "+name+" mem_reservation", svc.MemReservation); err != nil {
			return err
		}
		if err := validDuration("service "+name+" stop_grace_period", svc.StopGracePeriod); err != nil {
			return err
		}
	}
	for _, r := range d.Spec.Edge.Routes {
		if !declared[r.Service] {
			return fmt.Errorf("edge route %q targets unknown service %q", r.Hostname, r.Service)
		}
		er := placeholderEdgeRoute(r)
		if err := edge.ValidateRoute(er); err != nil {
			return fmt.Errorf("edge route %q: %w", er.Hostname, err)
		}
	}
	return nil
}

// placeholderEdgeRoute is the edge route Validate checks for r, with a placeholder hostname for a
// subdomain shorthand.
func placeholderEdgeRoute(r Route) edge.Route {
	port := r.Port
	if port == 0 {
		port = 80
	}
	scheme := r.UpstreamScheme
	if scheme == "" {
		scheme = "http"
	}
	// A subdomain-only route has no literal hostname here (base_domain lives in the
	// operator's config, not this repo); its label was already validated by
	// validateEdge. Validate the route SHAPE with a syntactically-valid placeholder —
	// the real FQDN <subdomain>.<edge.base_domain> is formed and re-validated at deploy.
	host := r.Hostname
	// A catch-all (subdomain "*", or an already-expanded "*.apex" hostname) is validated with the
	// CatchAll flag set, so edge.ValidateRoute accepts the wildcard shape. The real dns01+consent
	// gate runs at deploy; this offline §6.2 gate checks SHAPE only (like the subdomain placeholder).
	catchAll := strings.HasPrefix(host, "*.")
	if host == "" && r.Subdomain != "" {
		if r.Subdomain == "*" {
			host, catchAll = "*"+placeholderApex, true
		} else {
			host = r.Subdomain + placeholderApex
		}
	}
	return edge.Route{
		Hostname:        host,
		Upstream:        r.Service + ":" + strconv.Itoa(port), // selector, resolved to the container at apply
		UpstreamScheme:  scheme,
		PathPrefix:      r.PathPrefix,
		HSTS:            r.HSTS,
		SecurityHeaders: r.SecurityHeaders,
		PlainHTTP:       !r.RedirectsHTTP(),
		GuardOff:        !r.GuardsPaths(),
		GuardAllow:      r.GuardAllowList(),
		LB:              r.LB,
		Enabled:         true,
		CatchAll:        catchAll,
	}
}

// placeholderApex stands in for the apex of the namespace a subdomain shorthand expands under: it
// lives in config.yaml, which Validate does not read. A deploy forms <subdomain>.<apex> instead.
const placeholderApex = ".subdomain.invalid"

// withPlaceholderCertHosts returns d with each subdomain cert binding given the hostname
// <subdomain>.subdomain.invalid, as a deploy expands it (with the real apex) before it generates the
// compose: the certificate directory Mooring mounts is named after that hostname. d is not changed.
func withPlaceholderCertHosts(d *Definition) *Definition {
	cp := *d
	cp.Spec.Compose.Services = make(map[string]Service, len(d.Spec.Compose.Services))
	for name, svc := range d.Spec.Compose.Services {
		cbs := make([]CertBinding, len(svc.CertBindings))
		copy(cbs, svc.CertBindings)
		for i := range cbs {
			if cbs[i].Hostname == "" && cbs[i].Subdomain != "" {
				cbs[i].Hostname = cbs[i].Subdomain + placeholderApex
				cbs[i].Subdomain, cbs[i].BaseDomain = "", ""
			}
		}
		if svc.CertBindings != nil {
			svc.CertBindings = cbs
		}
		cp.Spec.Compose.Services[name] = svc
	}
	return &cp
}

// Plan is the diff between the live canonical (current) and a desired definition.
type Plan struct {
	NewApp  bool
	Changes []string // changed field paths (the file is never secret-bearing, so nothing to mask)
}

// Empty reports whether applying the plan would be a no-op (idempotent apply).
func (p Plan) Empty() bool { return !p.NewApp && len(p.Changes) == 0 }

// DiffPlan computes the field-level changes from current to desired. current may be
// nil (a brand-new app).
func DiffPlan(current, desired *Definition) (Plan, error) {
	if current == nil {
		return Plan{NewApp: true}, nil
	}
	cm, err := flattenDef(current)
	if err != nil {
		return Plan{}, err
	}
	dm, err := flattenDef(desired)
	if err != nil {
		return Plan{}, err
	}
	seen := map[string]bool{}
	var changes []string
	for p, cv := range cm {
		if dm[p] != cv {
			changes = append(changes, p)
		}
		seen[p] = true
	}
	for p := range dm {
		if !seen[p] {
			changes = append(changes, p)
		}
	}
	sort.Strings(changes)
	return Plan{Changes: changes}, nil
}

// flattenDef marshals a definition to canonical JSON and flattens it to path→json-leaf
// (objects recurse; arrays/scalars are whole leaves). An empty/absent value has no
// entry. Used by DiffPlan to compute field-level changes between two definitions.
func flattenDef(d *Definition) (map[string]string, error) {
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	out := map[string]string{}
	flattenJSON("", v, out)
	return out, nil
}

func flattenJSON(prefix string, v any, out map[string]string) {
	if v == nil {
		return // a null (e.g. a nil pointer field) is ABSENT, not a leaf — so a nil
		// pointer and an unset object compare equal (no phantom path).
	}
	if m, ok := v.(map[string]any); ok && len(m) > 0 {
		for k, val := range m {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			flattenJSON(p, val, out)
		}
		return
	}
	// arrays, scalars, and empty objects are whole leaves.
	b, _ := json.Marshal(v)
	out[prefix] = string(b)
}
