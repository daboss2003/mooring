// Package definition is the mooring.yaml definition file (plan §7.7): the
// declarative source of truth for an app's Mooring-managed surface. It is a SECOND
// front-end onto the same reconciler/§5.6 validator the dashboard drives — a new
// front door, never a new trust path. Nothing in it reaches `docker compose`
// unvalidated.
//
// Mooring OWNS the runtime: the operator declares a multi-service STACK here and
// Mooring GENERATES the compose (and, for build services, the Dockerfile). There is
// no way to supply a raw compose/Dockerfile — `compose.source` is generated-only.
// `services` is a map keyed by name; per-service `env` is a map of literals/secret
// references (compose-familiar).
package definition

import (
	"fmt"
	"math"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/daboss2003/mooring/internal/builder"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/ops"
	"github.com/daboss2003/mooring/internal/opsclient"
	"github.com/daboss2003/mooring/internal/sandbox"
	"github.com/daboss2003/mooring/internal/secretgen"
	"gopkg.in/yaml.v3"
)

// APIVersion is the ONLY accepted envelope version — exact-match, fail-closed.
const APIVersion = "mooring/v1"

var (
	slugRe       = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)
	svcRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	taskNameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}$`)
	secretRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	envKeyRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	tokenKeyRe   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`) // {{hm.KEY}} binding key grammar
	hostnameRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))+$`)
	edgeCANameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`) // a named CA from config.yaml edge.cas
	// subdomainLabelRe is a single RFC1123 DNS label (1-63 chars, lowercase alnum + hyphen,
	// no leading/trailing hyphen). A route/cert_binding may give `subdomain: mqtt` instead
	// of a full hostname; Mooring expands it to <label>.<edge.base_domain> at deploy time.
	subdomainLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// validateHostOrSubdomain enforces that a route/cert_binding declares EXACTLY ONE of a full
// hostname (an FQDN, no wildcards) or a subdomain label (expanded to
// <subdomain>.<edge.base_domain> at deploy time, since base_domain lives in the operator's
// config.yaml, not the app repo). `what` tags the error. allowCatchAll permits the special
// subdomain "*" (a namespace catch-all, which expands to *.<apex> at deploy) — only edge ROUTES
// allow it; a cert_binding passes false (there is no "issue a cert for everything" binding).
func validateHostOrSubdomain(what, hostname, subdomain string, allowCatchAll bool) error {
	switch {
	case hostname == "" && subdomain == "":
		return fmt.Errorf("%s needs a hostname or a subdomain", what)
	case hostname != "" && subdomain != "":
		return fmt.Errorf("%s sets both hostname and subdomain — use exactly one", what)
	case subdomain == "*":
		if !allowCatchAll {
			return fmt.Errorf("%s subdomain %q (catch-all) is only valid on an edge route, not here", what, subdomain)
		}
		// Accept: expands to *.<apex> at deploy (needs dns01 + operator consent on the namespace).
	case subdomain != "":
		if !subdomainLabelRe.MatchString(subdomain) {
			return fmt.Errorf("%s subdomain %q must be a single DNS label [a-z0-9-] (it becomes <subdomain>.<edge.base_domain>)", what, subdomain)
		}
	case allowCatchAll && strings.HasPrefix(hostname, "*."):
		// The Mooring-expanded catch-all form: a `subdomain: "*"` route becomes hostname `*.<apex>`
		// before the canonical is re-validated, so re-validation must accept exactly that shape (one
		// leading wildcard label over a valid FQDN apex). Routes only — cert_bindings pass
		// allowCatchAll=false. The dns01 + operator-consent gate is enforced at apply, not here.
		apex := hostname[len("*."):]
		if len(hostname) > 253 || !hostnameRe.MatchString(apex) {
			return fmt.Errorf("%s catch-all hostname %q must be *.<apex> with a valid FQDN apex", what, hostname)
		}
	default: // hostname set
		if len(hostname) > 253 || !hostnameRe.MatchString(hostname) {
			return fmt.Errorf("%s hostname %q is invalid (FQDN, no wildcards)", what, hostname)
		}
	}
	return nil
}

// validateBaseDomainName checks a base_domain NAMESPACE NAME reference (an app-level default or
// a per-item override). It must be a name token — the actual namespace is declared in the
// operator's config.yaml edge.base_domains, so existence is deferred to deploy exactly like the
// subdomain→apex expansion (base_domain lives in operator config, not the app repo). The empty
// string is the default namespace and always valid.
func validateBaseDomainName(what, name string) error {
	if name != "" && !edgeCANameRe.MatchString(name) {
		return fmt.Errorf("%s base_domain %q must be a namespace NAME [a-z][a-z0-9-]{0,30} declared in config.yaml edge.base_domains, not an FQDN", what, name)
	}
	return nil
}

// buildLanguages are the recognized build languages. "auto" (the default) detects
// the stack from the repo; "generic" wraps the operator's own base + commands.
var buildLanguages = map[string]bool{
	"auto": true, "node": true, "python": true, "go": true,
	"ruby": true, "php": true, "static": true, "generic": true,
}

var validRestart = map[string]bool{
	"": true, "no": true, "always": true, "on-failure": true, "unless-stopped": true,
}

// Definition is the whole mooring.yaml document (kind: App).
type Definition struct {
	APIVersion string   `yaml:"apiVersion"`
	Kind       string   `yaml:"kind"`
	Metadata   Metadata `yaml:"metadata"`
	Spec       Spec     `yaml:"spec"`

	// BaseVersion is not part of the file: it is the id of the stored version Store.Current read this
	// definition from (0 for one parsed from a file or built in code). SaveCanonical stores a definition
	// with a BaseVersion only while that version is still the app's newest (ErrChanged).
	BaseVersion int64 `yaml:"-" json:"-"`
}

// Metadata carries the immutable app slug.
type Metadata struct {
	Slug string `yaml:"slug"`
}

// Spec is the managed surface. Each field projects onto an existing artifact.
type Spec struct {
	Compose      Compose       `yaml:"compose"`
	Secrets      []Secret      `yaml:"secrets,omitempty"`
	Edge         Edge          `yaml:"edge"`
	Scaling      []Scaling     `yaml:"scaling,omitempty"` // one policy per service (auto-scale several services in one app)
	SelfHealing  *SelfHealing  `yaml:"self_healing,omitempty"`
	OpsInterface *OpsInterface `yaml:"ops_interface,omitempty"`

	// ScheduledTasks run a declared service's command on an interval (cron jobs). The
	// referenced service becomes SCHEDULED-ONLY: it is generated into the compose but not
	// started by `up` (a profile) — Mooring runs it as a fresh one-shot `compose run --rm`
	// container on each tick. No exec into a running container; no shell.
	ScheduledTasks []ScheduledTask `yaml:"scheduled_tasks,omitempty"`
	Git            *Git            `yaml:"git,omitempty"`
	Setup          *Setup          `yaml:"setup,omitempty"`

	// Release is a one-off command (typically a database migration) run in a fresh container
	// of a service's newly built image after the build and before the deploy replaces any
	// service. A non-zero exit or a timeout aborts the deploy and the previous release keeps
	// running.
	Release *Release `yaml:"release,omitempty"`
}

// Release is spec.release.
type Release struct {
	Service string   `yaml:"service"`           // whose image, env, secrets, networks and limits the job uses
	Command []string `yaml:"command"`           // exec form, no shell
	Timeout string   `yaml:"timeout,omitempty"` // default 10m, 10s–1h
	// Previews runs the job on PR preview deploys too. Only the BASE app's deployed value
	// counts: a preview's own file is untrusted fork input.
	Previews bool `yaml:"previews,omitempty"`
}

// Release timeout bounds: the job holds the docker slot and the deploy gate for its whole run.
const (
	ReleaseTimeoutDefault = 10 * time.Minute
	ReleaseTimeoutMin     = 10 * time.Second
	ReleaseTimeoutMax     = time.Hour
)

// TimeoutD returns the job's run-time cap: the declared timeout, or the 10m default when unset.
func (r *Release) TimeoutD() time.Duration {
	if r == nil || r.Timeout == "" {
		return ReleaseTimeoutDefault
	}
	d, err := time.ParseDuration(r.Timeout)
	if err != nil || d < ReleaseTimeoutMin || d > ReleaseTimeoutMax {
		return ReleaseTimeoutDefault
	}
	return d
}

// Compose is GENERATED-ONLY: Mooring owns the compose. `source` defaults to and may
// only be "generated". The legacy `repo_path`/`inline` sources are rejected; Path and
// Inline are retained ONLY so a stale definition gets a clear, guiding rejection.
type Compose struct {
	Source   string             `yaml:"source,omitempty"`
	Services map[string]Service `yaml:"services,omitempty"`
	Path     string             `yaml:"path,omitempty"`
	Inline   string             `yaml:"inline,omitempty"`
}

// Service is one service in the generated stack (the map key is its name). A service
// is `image` (pull) XOR `build` (Mooring generates the Dockerfile).
type Service struct {
	Image        string              `yaml:"image,omitempty"` // image XOR build
	Build        *Build              `yaml:"build,omitempty"`
	Ports        []Port              `yaml:"ports,omitempty"`
	Volumes      []Volume            `yaml:"volumes,omitempty"`
	Env          map[string]EnvValue `yaml:"env,omitempty"` // KEY: literal | {secret: NAME}
	SecretFiles  []string            `yaml:"secret_files,omitempty"`
	ConfigFiles  []ConfigFile        `yaml:"config_files,omitempty"`
	CertBindings []CertBinding       `yaml:"cert_bindings,omitempty"`
	Command      []string            `yaml:"command,omitempty"`
	Healthcheck  *Healthcheck        `yaml:"healthcheck,omitempty"` // exec array, or a mapping with timing knobs
	// SelfHealing is this service's own self-healing setting (what a failing healthcheck
	// triggers); the app-level spec.self_healing tunes the remediation ladder itself.
	SelfHealing  *ServiceSelfHealing `yaml:"self_healing,omitempty"`
	Restart      string              `yaml:"restart,omitempty"`
	DependsOn    []string            `yaml:"depends_on,omitempty"`
	OpsInterface *OpsInterface       `yaml:"ops_interface,omitempty"` // per-service ops endpoint (§4); probed for RICH health/queues/metrics
	// MemLimit sets a cgroup memory cap per replica (e.g. "768m", "1g"). It also makes the
	// autoscaler's up_mem_pct/down_mem_pct per-service: docker reports it as the container's
	// mem limit, so the trigger measures RSS against THIS budget, not the host's total RAM.
	// MemReservation is the optional soft reservation. Both empty → unbounded (host RAM), as today.
	MemLimit       string `yaml:"mem_limit,omitempty"`
	MemReservation string `yaml:"mem_reservation,omitempty"`
	// StopGracePeriod widens the SIGTERM→SIGKILL window on stop (scale-down / redeploy)
	// from docker's 10s default, so the app can drain long in-flight requests, e.g. "60s",
	// "1m30s". Empty = docker default. Pairs with the app's graceful-shutdown hooks.
	StopGracePeriod string `yaml:"stop_grace_period,omitempty"`
	// Ulimits sets per-container resource limits (currently only `nofile`, the open
	// file-descriptor cap). Raise it for services that hold many concurrent sockets
	// beyond the docker daemon default of 1024 (e.g. an MQTT broker whose
	// max_connections is otherwise clamped to the fd limit). nil = daemon default.
	Ulimits *Ulimits `yaml:"ulimits,omitempty"`
	// Replicas runs a fixed number of copies. 0 = unset: one copy, or the autoscaler's count
	// for a service under spec.scaling (the two are mutually exclusive).
	Replicas int `yaml:"replicas,omitempty"`
	// CPUs caps the CPU each copy may use, in cores ("0.5", "1.5"). Empty = no cap.
	CPUs string `yaml:"cpus,omitempty"`
	// Logs widens this service's captured log history, clamped to the server's ceilings.
	Logs *ServiceLogs `yaml:"logs,omitempty"`
	// ShmSize sizes the container's /dev/shm ("256m", "1g"); empty = docker's 64m default.
	ShmSize string `yaml:"shm_size,omitempty"`
	// NetRaw keeps Docker's NET_RAW capability (raw sockets: tcpdump, arping, nmap). false (the
	// default) = the generated service drops it (cap_drop: [NET_RAW]). busybox ping (Alpine) still
	// works; ping in Debian/Ubuntu images does not start (its binary carries cap_net_raw).
	NetRaw bool `yaml:"net_raw,omitempty"`
}

// CheckScalingCopies refuses an enabled scaling entry that can run more than one copy
// (max(min, max) > 1) of a service the copies can't share: a stateful image, a writable volume
// or a port published on the host. The messages match the `replicas` refusals. Disabled entries
// and entries for services not in spec pass.
func CheckScalingCopies(spec *Spec, entry Scaling) error {
	if spec == nil {
		return nil
	}
	key, n, ok := scalingCopies(entry)
	if !ok {
		return nil
	}
	svc, declared := spec.Compose.Services[entry.Service]
	if !declared {
		return nil
	}
	if why := copiesConflict(svc); why != "" {
		return fmt.Errorf("service %q scaling %s %d: %s", entry.Service, key, n, why)
	}
	if why := statefulConflict(svc); why != "" {
		return fmt.Errorf("service %q scaling %s %d: %s", entry.Service, key, n, why)
	}
	return nil
}

// scalingCopies reports whether an entry can run more than one copy: enabled with max(min, max) > 1
// (the controller runs at least min). key/n name the field that allows it: max, or min when max is
// lower (unset).
func scalingCopies(sc Scaling) (key string, n int, ok bool) {
	key, n = "max", sc.Max
	if sc.Min > sc.Max {
		key, n = "min", sc.Min
	}
	return key, n, sc.Enabled && n > 1
}

// copiesConflict says why copies of svc can't share what it mounts or publishes: a writable volume,
// a port published on the host. "" = nothing. The words are shared by replicas and scaling.
func copiesConflict(svc Service) string {
	for _, v := range svc.Volumes {
		if !v.ReadOnly {
			return fmt.Sprintf("volume %q is writable — copies can't share it (mount it read_only or run one copy)", v.Target)
		}
	}
	for _, p := range svc.Ports {
		if p.Publish {
			return fmt.Sprintf("port %d is published on the host — copies would collide (route it through the edge or run one copy)", p.Internal)
		}
	}
	return ""
}

// ServiceLogs is a service's log-capture retention.
type ServiceLogs struct {
	Retain   string `yaml:"retain,omitempty"`    // how far back history is kept: "72h", "30d"; empty = server default
	MaxLines int    `yaml:"max_lines,omitempty"` // most recent lines kept for the service; 0 = server default
}

// MaxReplicas bounds a fixed replica count.
const MaxReplicas = 20

var cpusRe = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,2})?$`)

// Ulimits is the per-service ulimit block. Only `nofile` (max open file
// descriptors) is supported — the knob that gates concurrent connection count.
type Ulimits struct {
	Nofile *NofileLimit `yaml:"nofile,omitempty"`
}

// NofileLimit is a soft/hard open-file-descriptor limit (compose `ulimits.nofile`).
type NofileLimit struct {
	Soft int `yaml:"soft"`
	Hard int `yaml:"hard"`
}

// Healthcheck is a service's container healthcheck. Test is an exec argv, rendered as
// ["CMD", ...] (there is no shell form). It is written as that bare exec array, or as a
// mapping that adds Docker's timing knobs:
//
//	healthcheck: [wget, -qO-, http://localhost:3000/health]
//	healthcheck: { test: [wget, -qO-, http://localhost:3000/health], interval: 10s, retries: 3 }
//
// The canonical form is the bare array whenever only Test is set, so a definition stored
// before the mapping form existed re-marshals byte-identically. An unset timing field is left
// to Docker: the image's own HEALTHCHECK value if it declares one, else Docker's default (the
// accessors return the default). start_interval is deliberately absent: it needs Docker Engine
// API 1.44+ and older compose clients reject it.
type Healthcheck struct {
	Test        []string `yaml:"test"`
	Interval    string   `yaml:"interval,omitempty"`     // time between checks, 1s–10m
	Timeout     string   `yaml:"timeout,omitempty"`      // limit for one check, 1s–5m
	Retries     int      `yaml:"retries,omitempty"`      // consecutive failures before unhealthy, 1–20
	StartPeriod string   `yaml:"start_period,omitempty"` // start-up grace whose failures don't count, 0–30m
}

// Docker's healthcheck defaults for an unset timing field (start_period defaults to 0).
const (
	healthDefaultInterval = 30 * time.Second
	healthDefaultTimeout  = 30 * time.Second
	healthDefaultRetries  = 3
)

// healthcheckExample is the exec-array shape quoted in healthcheck decode errors.
const healthcheckExample = "[wget, -qO-, http://localhost:3000/health]"

// IsZero reports an empty healthcheck (e.g. `healthcheck: []`), which means no healthcheck —
// yaml omitempty drops it from the canonical, exactly as it dropped an empty exec array.
func (h Healthcheck) IsZero() bool {
	return len(h.Test) == 0 && h.Interval == "" && h.Timeout == "" && h.Retries == 0 && h.StartPeriod == ""
}

// MarshalYAML renders the bare exec array when only Test is set (the pre-mapping canonical
// form), else the mapping — so Canonical round-trips back through UnmarshalYAML.
func (h Healthcheck) MarshalYAML() (any, error) {
	if h.Interval == "" && h.Timeout == "" && h.Retries == 0 && h.StartPeriod == "" {
		return h.Test, nil
	}
	type plain Healthcheck // no methods: the encoder renders the tagged fields
	return plain(h), nil
}

// UnmarshalYAML accepts the bare exec array or a mapping of `test` plus the timing fields. A
// custom unmarshaler doesn't inherit the decoder's KnownFields, so unknown or repeated keys,
// wrongly-shaped values, and a missing or empty test are rejected here. Value bounds are
// checked by validateHealthcheck.
func (h *Healthcheck) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.SequenceNode:
		return n.Decode(&h.Test)
	case yaml.MappingNode:
	default:
		return fmt.Errorf("line %d: healthcheck must be an exec array like %s or a mapping with test (the shell string form is not supported)", n.Line, healthcheckExample)
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if seen[k.Value] {
			return fmt.Errorf("line %d: healthcheck key %q is repeated", k.Line, k.Value)
		}
		seen[k.Value] = true
		if k.Value != "test" && v.ShortTag() == "!!null" {
			continue // an explicit null leaves the field unset
		}
		switch k.Value {
		case "test":
			if v.Kind != yaml.SequenceNode {
				return fmt.Errorf("line %d: healthcheck.test must be an exec array like %s (the shell string form is not supported)", v.Line, healthcheckExample)
			}
			if err := v.Decode(&h.Test); err != nil {
				return err
			}
			// Compose's own `test:` starts with CMD / CMD-SHELL / NONE. Mooring prepends CMD
			// itself, so a copied compose test would run a binary named "CMD" and never pass.
			// (The bare-array form keeps its original rules: stored canonicals must re-parse.)
			if len(h.Test) > 0 && (h.Test[0] == "CMD" || h.Test[0] == "CMD-SHELL" || h.Test[0] == "NONE") {
				return fmt.Errorf("line %d: healthcheck.test is the command's argv: drop the leading %q (Mooring adds CMD; the shell form is not supported)", v.Line, h.Test[0])
			}
		case "interval", "timeout", "start_period":
			if v.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: healthcheck.%s must be a duration like 10s", v.Line, k.Value)
			}
			switch k.Value {
			case "interval":
				h.Interval = v.Value
			case "timeout":
				h.Timeout = v.Value
			default:
				h.StartPeriod = v.Value
			}
		case "retries":
			if v.ShortTag() != "!!int" {
				return fmt.Errorf("line %d: healthcheck.retries must be a whole number", v.Line)
			}
			if err := v.Decode(&h.Retries); err != nil {
				return err
			}
			if h.Retries == 0 { // 0 would read as unset; validateHealthcheck bounds the rest
				return fmt.Errorf("line %d: healthcheck.retries must be between 1 and 20 (omit it for Docker's default of 3)", v.Line)
			}
		default:
			return fmt.Errorf("line %d: unknown healthcheck key %q (allowed: test, interval, timeout, retries, start_period)", k.Line, k.Value)
		}
	}
	if len(h.Test) == 0 {
		return fmt.Errorf("line %d: healthcheck needs a non-empty test, e.g. test: %s", n.Line, healthcheckExample)
	}
	return nil
}

// IntervalD returns the time between checks: the declared interval, else Docker's 30s default.
// Nil-safe.
func (h *Healthcheck) IntervalD() time.Duration {
	if h == nil {
		return healthDefaultInterval
	}
	return durationOr(h.Interval, healthDefaultInterval)
}

// TimeoutD returns the limit for one check: the declared timeout, else Docker's 30s default.
// Nil-safe.
func (h *Healthcheck) TimeoutD() time.Duration {
	if h == nil {
		return healthDefaultTimeout
	}
	return durationOr(h.Timeout, healthDefaultTimeout)
}

// RetriesN returns the consecutive failures that mark the container unhealthy: the declared
// retries, else Docker's default of 3. Nil-safe.
func (h *Healthcheck) RetriesN() int {
	if h == nil || h.Retries < 1 {
		return healthDefaultRetries
	}
	return h.Retries
}

// StartPeriodD returns the start-up grace during which failed checks don't count: the
// declared start_period, else Docker's default of 0. Nil-safe.
func (h *Healthcheck) StartPeriodD() time.Duration {
	if h == nil {
		return 0
	}
	return durationOr(h.StartPeriod, 0)
}

// durationOr parses an optional positive duration, falling back to def when it is unset or
// unusable (validation has already rejected a bad value in a parsed definition).
func durationOr(v string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return d
	}
	return def
}

// On-unhealthy actions for services.<name>.self_healing.on_unhealthy.
const (
	OnUnhealthyRestart = "restart" // default: the self-healing supervisor remediates a failing healthcheck
	OnUnhealthyNotify  = "notify"  // alert only; a failing healthcheck never restarts the service
)

// ServiceSelfHealing is the per-service self-healing block (services.<name>.self_healing).
// OnUnhealthy chooses what a failing healthcheck triggers: "restart" (the default) or
// "notify" (an alert, and no restart for the failing healthcheck — a container that exits is
// still restarted). Read it through Service.OnUnhealthy, which fills the default.
type ServiceSelfHealing struct {
	OnUnhealthy string `yaml:"on_unhealthy,omitempty"`
}

// OnUnhealthy returns the service's on_unhealthy action: the declared value, else "restart".
func (s Service) OnUnhealthy() string {
	if s.SelfHealing == nil || s.SelfHealing.OnUnhealthy == "" {
		return OnUnhealthyRestart
	}
	return s.SelfHealing.OnUnhealthy
}

// EnvValue is a per-service env var: a literal value XOR a `{secret: NAME}` reference.
// A scalar is a literal; a mapping is `{ secret: NAME }` or `{ secret: NAME, optional: true }`.
// Optional lets a deploy go ahead when NAME has no stored value (the variable is then empty);
// without it a missing value fails the deploy.
type EnvValue struct {
	Value    string
	Secret   string
	Optional bool
}

// envSecretRef is the canonical mapping form of a secret reference. `optional` is omitted when
// false, so a plain reference renders `secret: NAME` exactly as before Optional existed.
type envSecretRef struct {
	Secret   string `yaml:"secret"`
	Optional bool   `yaml:"optional,omitempty"`
}

// MarshalYAML renders the canonical form: a `{secret: NAME}` mapping for a reference,
// else the scalar literal — so Canonical round-trips back through UnmarshalYAML.
func (e EnvValue) MarshalYAML() (any, error) {
	if e.Secret != "" {
		return envSecretRef{Secret: e.Secret, Optional: e.Optional}, nil
	}
	return e.Value, nil
}

// UnmarshalYAML accepts a scalar literal or a `{ secret: NAME[, optional: BOOL] }` mapping. A
// custom unmarshaler doesn't inherit the decoder's KnownFields, so unknown keys are rejected here.
func (e *EnvValue) UnmarshalYAML(n *yaml.Node) error {
	const shape = "{ secret: NAME } or { secret: NAME, optional: true }"
	switch n.Kind {
	case yaml.ScalarNode:
		e.Value = n.Value
		return nil
	case yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if seen[k.Value] {
				return fmt.Errorf("line %d: env value key %q is repeated", k.Line, k.Value)
			}
			seen[k.Value] = true
			switch k.Value {
			case "secret":
				if v.Kind != yaml.ScalarNode {
					return fmt.Errorf("line %d: env value { secret: } must be a secret name", v.Line)
				}
				e.Secret = v.Value
			case "optional":
				if v.Kind != yaml.ScalarNode || v.ShortTag() != "!!bool" {
					return fmt.Errorf("line %d: env value optional must be true or false", v.Line)
				}
				if err := v.Decode(&e.Optional); err != nil {
					return err
				}
			default:
				return fmt.Errorf("line %d: env value mapping must be %s (unknown key %q)", k.Line, shape, k.Value)
			}
		}
		if !seen["secret"] {
			if seen["optional"] {
				return fmt.Errorf("line %d: env value optional applies only to a secret reference: %s", n.Line, shape)
			}
			return fmt.Errorf("line %d: env value mapping must be %s", n.Line, shape)
		}
		if e.Secret == "" {
			return fmt.Errorf("env value { secret: } requires a name")
		}
		return nil
	default:
		return fmt.Errorf("env value must be a literal or %s", shape)
	}
}

// Port is one container port. Internal is the in-container port; Publish maps it to
// the host (loopback by default, all interfaces only when Public).
type Port struct {
	Internal  int    `yaml:"internal"`
	Publish   bool   `yaml:"publish"`
	Public    bool   `yaml:"public"`
	Protocol  string `yaml:"protocol,omitempty"`  // "" (=tcp) | "tcp" | "udp"
	Published int    `yaml:"published,omitempty"` // host port (default = internal); maps host→container so a non-root container can bind a privileged host port
}

// Build is the declarative build spec — Mooring GENERATES the Dockerfile from it.
type Build struct {
	Language string            `yaml:"language,omitempty"`
	Version  string            `yaml:"version,omitempty"`
	Dir      string            `yaml:"dir,omitempty"`  // repo-relative subdir to build from (default ".")
	Base     string            `yaml:"base,omitempty"` // generic only
	Install  string            `yaml:"install,omitempty"`
	BuildCmd string            `yaml:"build,omitempty"`
	Start    []string          `yaml:"start,omitempty"`
	Env      map[string]string `yaml:"env,omitempty"`
	Packages []string          `yaml:"packages,omitempty"`
	Output   string            `yaml:"output,omitempty"` // build output dir to ship (e.g. static: "dist")
	Nonroot  *bool             `yaml:"run_as_nonroot,omitempty"`
}

// Volume is a named volume XOR a run_dir-confined bind.
type Volume struct {
	Name     string `yaml:"name"`
	Source   string `yaml:"source"`
	Target   string `yaml:"target"`
	ReadOnly bool   `yaml:"read_only"`
}

// ConfigFile is an app config file Mooring renders + bind-mounts read-only into a
// service. Content is a repo path (git cat-file @ pinned commit) XOR inline template.
// Bindings is the explicit allowlist of {{hm.KEY}} tokens the file may resolve; the
// app's own ${…} survive byte-identical.
type ConfigFile struct {
	Repo     string             `yaml:"repo,omitempty"`
	Template string             `yaml:"template,omitempty"`
	Mount    string             `yaml:"mount"`
	Bindings map[string]Binding `yaml:"bindings,omitempty"`
}

// Binding resolves one {{hm.KEY}} token in a config-file template. Exactly one form:
// a scalar literal, or a single-key mapping selecting a source —
//   - { secret: NAME }        the encrypted secret value (marks the file secret-bearing)
//   - { env: NAME }           the SAME service's env value (literal or secret-backed)
//   - { app: FIELD }          a safe app field (currently only `slug`)
//   - { cert: HOSTNAME.field } a path to a SAME-service cert binding's tls.crt|key|ca
//
// This is the superset of the legacy dashboard binding sources, so the dashboard's
// config-file editor can express the full capability with nothing lost.
type Binding struct {
	Value  string
	Secret string
	Env    string
	App    string
	Cert   string
}

var validAppFields = map[string]bool{"slug": true}

// MarshalYAML renders the canonical form: the single source mapping for a reference,
// else the scalar literal — so Canonical round-trips back through UnmarshalYAML.
func (b Binding) MarshalYAML() (any, error) {
	switch {
	case b.Secret != "":
		return map[string]string{"secret": b.Secret}, nil
	case b.Env != "":
		return map[string]string{"env": b.Env}, nil
	case b.App != "":
		return map[string]string{"app": b.App}, nil
	case b.Cert != "":
		return map[string]string{"cert": b.Cert}, nil
	default:
		return b.Value, nil
	}
}

// UnmarshalYAML accepts a scalar literal or a single-key { SOURCE: ARG } mapping.
func (b *Binding) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		b.Value = n.Value
		return nil
	case yaml.MappingNode:
		if len(n.Content) != 2 {
			return fmt.Errorf("config-file binding mapping must be exactly one of { secret|env|app|cert: ARG }")
		}
		key, val := n.Content[0].Value, n.Content[1].Value
		if val == "" {
			return fmt.Errorf("config-file binding { %s: } requires an argument", key)
		}
		switch key {
		case "secret":
			b.Secret = val
		case "env":
			b.Env = val
		case "app":
			b.App = val
		case "cert":
			b.Cert = val
		default:
			return fmt.Errorf("config-file binding source %q must be one of secret, env, app, cert", key)
		}
		return nil
	default:
		return fmt.Errorf("config-file binding must be a literal or a { secret|env|app|cert: ARG } mapping")
	}
}

// CertBinding syncs a managed edge cert into a service. The edge issues AND renews the
// leaf; Mooring copies it into the service's mount and recreates the service at deploy
// AND autonomously on renewal (a background watcher re-syncs + recreates the affected
// service when the edge renews the leaf), so a renewed cert is picked up without a
// manual redeploy.
type CertBinding struct {
	Hostname   string `yaml:"hostname"`
	Subdomain  string `yaml:"subdomain,omitempty"`   // XOR hostname: expands to <subdomain>.<namespace apex>
	BaseDomain string `yaml:"base_domain,omitempty"` // per-item namespace NAME override (only with subdomain)
	Mount      string `yaml:"mount"`
	CA         string `yaml:"ca,omitempty"` // "" = default issuer; else a named CA from config.yaml edge.cas
}

// Secret declares a name (+ optional generate hint) — NEVER a value.
type Secret struct {
	Name     string `yaml:"name"`
	Generate string `yaml:"generate"`
}

// Edge is the Layer-1 route input (§6).
type Edge struct {
	// BaseDomain names which operator-declared namespace (config.yaml edge.base_domains[].name)
	// this app's `subdomain:` shorthands expand under. "" = the default (edge.base_domain). It
	// is a NAME referencing operator config, never an apex the app can invent — an undeclared
	// name fails the deploy (the name lives in config.yaml, not this repo). A route/cert_binding
	// may override it per-item.
	BaseDomain string    `yaml:"base_domain,omitempty"`
	Routes     []Route   `yaml:"routes,omitempty"`
	L4Routes   []L4Route `yaml:"l4_routes,omitempty"`
}

// L4Route is one managed Layer-4 (TCP/UDP) listener: a fixed public port the L4 load
// balancer owns, forwarded to a service's INTERNAL replica pool. Service/Port are
// selectors (never a literal dial target). Use it for non-HTTP stream services
// (DNS 53, DoT 853, MQTTS 8883). TLS is passthrough only for now (the app terminates
// with a cert_binding); `terminate` is reserved for a later phase.
//
// Forward "kernel" bypasses the LB: the generated compose publishes Listen on the
// service (0.0.0.0, IPv4 only) and Docker's DNAT forwards it, so the app sees the
// client's address. Such a service runs exactly one copy.
type L4Route struct {
	Listen   int    `yaml:"listen"`            // the host port the L4 LB binds
	Protocol string `yaml:"protocol"`          // tcp | udp
	Service  string `yaml:"service"`           // selector → the service whose replicas receive traffic
	Port     int    `yaml:"port"`              // the service's internal container port
	TLS      string `yaml:"tls,omitempty"`     // "" | passthrough (terminate not yet supported)
	LB       string `yaml:"lb,omitempty"`      // "" (round_robin) | least_conn | hash_client_ip
	Forward  string `yaml:"forward,omitempty"` // "" or "proxy" (nginx, the default) | "kernel" (Docker publishes the port; the app sees the client's IP)
}

// Kernel reports whether the route is forwarded by Docker's port publish instead of the L4 LB.
func (r L4Route) Kernel() bool { return r.Forward == "kernel" }

// Route is one managed edge vhost. Upstream is a SELECTOR — "service:port".
type Route struct {
	Hostname        string `yaml:"hostname"`
	Subdomain       string `yaml:"subdomain,omitempty"`   // XOR hostname: expands to <subdomain>.<namespace apex>
	BaseDomain      string `yaml:"base_domain,omitempty"` // per-item namespace NAME override (only with subdomain)
	Service         string `yaml:"service"`
	Port            int    `yaml:"port"`
	PathPrefix      string `yaml:"path_prefix"`
	HSTS            bool   `yaml:"hsts"`
	SecurityHeaders bool   `yaml:"security_headers"`
	// RedirectHTTP: absent (nil) or true = the edge redirects http:// requests for this route to
	// https://; false = it serves them over plain HTTP. A pointer because the default is true: only a
	// file that says redirect_http: false opts out. Read it through RedirectsHTTP.
	RedirectHTTP   *bool  `yaml:"redirect_http,omitempty"`
	UpstreamScheme string `yaml:"upstream_scheme,omitempty"` // "" (=http) | http | https — how the edge dials the upstream
	CA             string `yaml:"ca,omitempty"`              // "" = default issuer; else a named CA from config.yaml edge.cas
	LB             string `yaml:"lb,omitempty"`              // copy selection when scaled: "" (=least_conn) | least_conn | round_robin | ip_hash | cookie
	// PathGuard: absent (nil) or true = the edge answers 404 for guarded paths (hidden files, dumps,
	// backups, key names, definition files) on this route before the app sees them; false = no guard.
	// A pointer because the default is true. Read it through GuardsPaths.
	PathGuard *bool `yaml:"path_guard,omitempty"`
	// PathGuardAllow lists paths the guard lets through on this route: exact paths or "/prefix/*",
	// checked by edge.ValidateGuardAllow. An empty list is the same as none. Refused together with
	// path_guard: false.
	PathGuardAllow []string `yaml:"path_guard_allow,omitempty"`
}

// RedirectsHTTP reports whether the edge redirects this route's http:// requests to https://: true
// unless the file says redirect_http: false.
func (r Route) RedirectsHTTP() bool { return r.RedirectHTTP == nil || *r.RedirectHTTP }

// GuardsPaths reports whether the edge's path guard covers this route: true unless the file says
// path_guard: false.
func (r Route) GuardsPaths() bool { return r.PathGuard == nil || *r.PathGuard }

// GuardAllowList is a copy of the route's path_guard_allow entries, nil when there are none.
func (r Route) GuardAllowList() []string {
	if len(r.PathGuardAllow) == 0 {
		return nil
	}
	return slices.Clone(r.PathGuardAllow)
}

// validatePathGuard checks the route at entry: path_guard_allow is refused with path_guard: false,
// and its entries are checked by edge.ValidateGuardAllow against the route's path_prefix.
func validatePathGuard(entry string, r Route) error {
	if len(r.PathGuardAllow) == 0 {
		return nil
	}
	id := r.Hostname
	if id == "" {
		id = r.Subdomain
	}
	key := entry + ".path_guard_allow"
	if !r.GuardsPaths() {
		return atf(key, "edge route %q: path_guard_allow can't be used with path_guard: false — the guard is off for the whole route; remove one of them", id)
	}
	err := edge.ValidateGuardAllow(r.PathPrefix, r.PathGuardAllow)
	if err == nil {
		return nil
	}
	// Shown at the entry that is refused on its own with the same reason; a list refused only as a
	// whole (too many entries) is shown at the key.
	for j, a := range r.PathGuardAllow {
		if one := edge.ValidateGuardAllow(r.PathPrefix, []string{a}); one != nil && one.Error() == err.Error() {
			key = fmt.Sprintf("%s[%d]", key, j)
			break
		}
	}
	return atf(key, "edge route %q: %w", id, err)
}

// Scaling is the opt-in auto-scaling policy (§8A) for one service.
type Scaling struct {
	Service            string  `yaml:"service"`
	Enabled            bool    `yaml:"enabled"`
	Min                int     `yaml:"min"`
	Max                int     `yaml:"max"`
	UpCPUPct           float64 `yaml:"up_cpu_pct"`
	DownCPUPct         float64 `yaml:"down_cpu_pct"`
	UpMemPct           float64 `yaml:"up_mem_pct"`
	DownMemPct         float64 `yaml:"down_mem_pct"`
	PerReplicaMemMiB   int     `yaml:"per_replica_mem_mib"`
	PerReplicaCPUMilli int     `yaml:"per_replica_cpu_milli"`
	BreachForSecs      int     `yaml:"breach_for_secs,omitempty"`    // sustain window before acting (default 60)
	CooldownUpSecs     int     `yaml:"cooldown_up_secs,omitempty"`   // min seconds between scale-ups (default 60)
	CooldownDownSecs   int     `yaml:"cooldown_down_secs,omitempty"` // min seconds between scale-downs (default 300; >= up)
	// ScaleOnCPUMem toggles the built-in CPU/memory triggers. nil/absent or true = scale on CPU/mem as
	// usual. false = DON'T scale on CPU/memory — the service then scales only on custom `metrics` (if
	// any), or holds at a fixed count when there are none. Useful for a CPU-bound service whose own
	// start-up CPU would otherwise trigger more scale-ups. Min/max + capacity limits still apply.
	ScaleOnCPUMem *bool `yaml:"scale_on_cpu_mem,omitempty"`
	// Metrics are OPTIONAL custom scaling signals in ADDITION to CPU/mem. Each reads a per-service
	// number from a source and scales UP when the value is at/above `up`, permits DOWN below `down`
	// (up>down is the dead band). Two sources: "ops" (queue depth from the app's own ops interface)
	// and "edge" (latency / request-rate MEASURED by Mooring's edge — for an I/O-bound service whose
	// CPU/mem stay low under load). For a service-TOTAL like queue depth or req/s the value is divided
	// by the running replica count, so setting `up` to the desired per-replica target gives
	// target-tracking through the same engine.
	Metrics []ScalingMetric `yaml:"metrics,omitempty"`
}

// ScaleOnCPUMemEnabled reports whether the built-in CPU/memory triggers are on (the default when the
// field is unset). Used by the dashboard form to render the checkbox.
func (s Scaling) ScaleOnCPUMemEnabled() bool { return s.ScaleOnCPUMem == nil || *s.ScaleOnCPUMem }

// ScalingMetric is one custom autoscaling signal (see Scaling.Metrics).
type ScalingMetric struct {
	Name   string `yaml:"name"`   // signal name / display label (unique within the service)
	Source string `yaml:"source"` // "ops" (app's ops interface) | "edge" (Mooring-measured at the edge)
	// Select picks which value to read.
	//   source: ops  → "" = the BACKLOG (sum of pending counters across every queue, EXCLUDING
	//                  cumulative lifetime totals like completed/failed so a monotonic counter can't
	//                  cause a runaway). A name sums the counters of a queue OR counter called that.
	//   source: edge → "p95_latency_ms" (service p95 request latency; absolute) or "req_per_sec"
	//                  (request rate, tracked per replica). Measured by the edge — the app can't fake it.
	Select string  `yaml:"select,omitempty"`
	Up     float64 `yaml:"up"`   // scale up when the (per-replica, for totals) value is >= this
	Down   float64 `yaml:"down"` // permit scale-down when the value is < this
}

// ScheduledTask runs one declared service's command on a fixed interval. The service's
// `command:` IS the job; the service is generated into the compose but profiled so `up` never
// starts it — Mooring runs `docker compose run --rm --no-deps <service>` each tick (a fresh
// one-shot container that self-removes; never an exec into a running container).
type ScheduledTask struct {
	Name    string `yaml:"name"`
	Service string `yaml:"service"`
	Every   string `yaml:"every"`             // interval (e.g. "24h", "15m"); floored at 1m
	Timeout string `yaml:"timeout,omitempty"` // max run time (e.g. "1h"); default 30m, floored at 1m, capped at 24h
}

// validateScheduledTasks checks each task names a valid, declared service, has a unique name,
// a sane interval, and that a scheduled (one-shot) service is not ALSO an auto-scaling target
// (a profiled one-shot can't scale).
func (s *Spec) validateScheduledTasks() (err error) {
	entry := "" // the task being checked: an error without a path of its own is located there
	defer func() { err = at(entry, err) }()
	declared := map[string]bool{}
	for n := range s.Compose.Services {
		declared[n] = true
	}
	scaled := map[string]bool{}
	for _, sc := range s.Scaling {
		scaled[sc.Service] = true
	}
	// A scheduled service is profiled out of `up`, so it must not be anything the app relies
	// on being UP: an edge/L4 route target (the route would 502) or another service's
	// depends_on (the dependent's `up` would break). Collect those to reject.
	routed := map[string]bool{}
	for _, r := range s.Edge.Routes {
		routed[r.Service] = true
	}
	for _, r := range s.Edge.L4Routes {
		routed[r.Service] = true
	}
	dependedOn := map[string]bool{}
	for _, svc := range s.Compose.Services {
		for _, dep := range svc.DependsOn {
			dependedOn[dep] = true
		}
	}
	names := map[string]bool{}
	for i, t := range s.ScheduledTasks {
		entry = fmt.Sprintf("spec.scheduled_tasks[%d]", i)
		if !taskNameRe.MatchString(t.Name) {
			return atf(entry+".name", "scheduled_task name %q must match [a-z0-9][a-z0-9-]{0,38}", t.Name)
		}
		if names[t.Name] {
			return atf(entry+".name", "scheduled_task name %q declared twice", t.Name)
		}
		names[t.Name] = true
		if !svcRe.MatchString(t.Service) {
			return atf(entry+".service", "scheduled_task %q must name a valid service", t.Name)
		}
		if !declared[t.Service] {
			return atf(entry+".service", "scheduled_task %q targets unknown service %q", t.Name, t.Service)
		}
		if scaled[t.Service] {
			return atf(entry+".service", "scheduled_task %q: service %q is an auto-scaling target and cannot also be a scheduled one-shot", t.Name, t.Service)
		}
		// A scheduled service is profiled out of `up`, so it must not be a long-running SERVER:
		// a service that publishes a port would silently stop serving once scheduled. Reject it
		// (declare a separate one-shot service for the job).
		if svc, ok := s.Compose.Services[t.Service]; ok && len(svc.Ports) > 0 {
			return atf(entry+".service", "scheduled_task %q: service %q publishes ports (it's a server) — a scheduled one-shot can't serve; use a separate service for the job", t.Name, t.Service)
		}
		if routed[t.Service] {
			return atf(entry+".service", "scheduled_task %q: service %q is an edge/L4 route target (a server) — a scheduled one-shot can't serve; use a separate service for the job", t.Name, t.Service)
		}
		if dependedOn[t.Service] {
			return atf(entry+".service", "scheduled_task %q: service %q is a depends_on target — scheduling it would break the dependent service's startup; use a separate service for the job", t.Name, t.Service)
		}
		d, err := time.ParseDuration(t.Every)
		if err != nil || d <= 0 {
			return atf(entry+".every", "scheduled_task %q: every %q is not a valid positive duration (e.g. 24h, 15m)", t.Name, t.Every)
		}
		if t.Timeout != "" {
			to, terr := time.ParseDuration(t.Timeout)
			if terr != nil || to <= 0 {
				return atf(entry+".timeout", "scheduled_task %q: timeout %q is not a valid positive duration (e.g. 1h, 45m)", t.Name, t.Timeout)
			}
			if to > 24*time.Hour {
				return atf(entry+".timeout", "scheduled_task %q: timeout %q exceeds the 24h ceiling (a task holds the single docker slot for its whole run)", t.Name, t.Timeout)
			}
		}
	}
	return nil
}

// TimeoutD returns the task's run-time cap: its declared timeout (floored at 1m, capped at 24h) or
// the 30m default when unset/invalid. A task holds the single docker slot for its run, so the cap
// bounds how long it can block deploys/other tasks.
func (t ScheduledTask) TimeoutD() time.Duration {
	const def, floor, ceil = 30 * time.Minute, time.Minute, 24 * time.Hour
	if t.Timeout == "" {
		return def
	}
	d, err := time.ParseDuration(t.Timeout)
	if err != nil || d <= 0 {
		return def
	}
	if d < floor {
		return floor
	}
	if d > ceil {
		return ceil
	}
	return d
}

// ScheduledServiceSet returns the set of service names that are scheduled-only (referenced by
// a scheduled_task) — the generator profiles these so `up` never starts them.
func (s *Spec) ScheduledServiceSet() map[string]bool {
	out := map[string]bool{}
	for _, t := range s.ScheduledTasks {
		out[t.Service] = true
	}
	return out
}

// SelfHealing tunes this app's self-healing supervisor (§8.5). Mooring supervises
// every service with a conservative built-in default; this block overrides the ladder
// tunables for ONE app. Omitted fields keep the built-in default; an omitted block
// leaves the app on the default entirely. All durations are in seconds.
type SelfHealing struct {
	SustainTicks    int  `yaml:"sustain_ticks,omitempty"`     // failing ticks before the first remediation (anti-flap)
	AttemptCap      int  `yaml:"attempt_cap,omitempty"`       // remediations per window before the circuit opens
	StabilizeTicks  int  `yaml:"stabilize_ticks,omitempty"`   // healthy ticks required to declare RECOVERED
	OOMStrikeCap    int  `yaml:"oom_strike_cap,omitempty"`    // OOM-classified failures before short-circuiting the ladder
	WindowSeconds   int  `yaml:"window_seconds,omitempty"`    // attempt-window length; attempts reset after it elapses
	BackoffBaseSecs int  `yaml:"backoff_base_secs,omitempty"` // exponential backoff base between attempts
	BackoffMaxSecs  int  `yaml:"backoff_max_secs,omitempty"`  // backoff ceiling
	RedeployEnabled bool `yaml:"redeploy_enabled,omitempty"`  // rung-3 redeploy (≥1 GB host AND opt-in here)
}

// OpsInterface is the app's optional ops endpoint (§4): Mooring probes it for RICH
// health/queues. Everything here is operator config EXCEPT the shared-secret VALUE —
// that stays encrypted (set the value in the dashboard, or declare a secret and point
// `secret` at it; the value never lives in this file). base_url is the in-cluster
// endpoint (origin only, never loopback); base_path is the relative prefix.
type OpsInterface struct {
	Enabled      bool       `yaml:"enabled"`
	BaseURL      string     `yaml:"base_url,omitempty"`
	SecretHeader string     `yaml:"secret_header,omitempty"`
	Secret       string     `yaml:"secret,omitempty"` // reference to a declared secret NAME (value resolved at deploy); never the value
	Mode         string     `yaml:"mode,omitempty"`   // auto | rich | basic
	BasePath     string     `yaml:"base_path,omitempty"`
	Adapter      string     `yaml:"adapter,omitempty"`
	Alerts       []OpsAlert `yaml:"alerts,omitempty"` // conditions on the values this endpoint reports (internal/opsalert)
}

// OpsAlert is one alert on a value the app's own /ops interface reports (ops_interface.alerts).
type OpsAlert struct {
	Name     string       `yaml:"name"` // ^[a-z0-9][a-z0-9-]{0,47}$, unique within its ops_interface
	Metric   OpsMetricRef `yaml:"metric"`
	When     string       `yaml:"when"`               // increases | above | above_usual
	Value    float64      `yaml:"value,omitempty"`    // increases: by more than this (default 0); above: the limit (required)
	Factor   float64      `yaml:"factor,omitempty"`   // above_usual: times the usual level (default 5; 1.5–1000)
	Min      float64      `yaml:"min,omitempty"`      // above_usual: and at least this
	Window   string       `yaml:"window,omitempty"`   // increases: compared with this long ago (default 5m); above/above_usual: held this long (default 1m); 30s–24h
	Severity string       `yaml:"severity,omitempty"` // low | medium | high | critical (default high)
}

// OpsMetricRef names one value: a /metrics item (group title + item label) or a /queues count.
type OpsMetricRef struct {
	Group string `yaml:"group,omitempty"`
	Label string `yaml:"label,omitempty"`
	Queue string `yaml:"queue,omitempty"`
	Count string `yaml:"count,omitempty"`
}

// Ops alert limits (ops_interface.alerts).
const (
	MaxOpsAlerts = 16
	// MaxOpsAlertInterfaces is how many ops_interface blocks of one app (the app-level one and the
	// services' together) may declare alerts: each is probed in the background every 30 s.
	MaxOpsAlertInterfaces = 8
	OpsAlertWindowMin     = 30 * time.Second
	OpsAlertWindowMax     = 24 * time.Hour
	// OpsAlertUsualWindowMax leaves an hour of the 24 h history for an above_usual alert's usual level.
	OpsAlertUsualWindowMax         = 23 * time.Hour
	OpsAlertFactorMin      float64 = 1.5
	OpsAlertFactorMax      float64 = 1000
	opsAlertRefMax                 = 128 // bytes in a group, label, queue or count name
)

var opsAlertNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)

// Git is the repo-path / auto-pull config (§7.6). AutoDeploy defaults false.
type Git struct {
	Repo       string `yaml:"repo"`
	Ref        string `yaml:"ref"`
	AutoDeploy bool   `yaml:"auto_deploy"`
}

// Setup is the per-app setup script (Mode 3), declared here and synced into the setup
// store; the portal is a read-only view + the gated Run (no literal paste).
type Setup struct {
	Script   string   `yaml:"script"`
	Trigger  string   `yaml:"trigger"`
	Produces []string `yaml:"produces,omitempty"`
}

// SourceGenerated is the only accepted compose source.
const SourceGenerated = "generated"

// ManagedConfigPath / ManagedSecretPath are the run-dir-relative paths where Mooring
// materializes a service's config file / secret file (and the compose bind source).
// Kept here so reconcile (which emits the mount) and the deploy (which writes the
// content) always agree. The service name, secret name, and index are schema-validated,
// so the path is traversal-free.
func ManagedConfigPath(service string, i int) string {
	return fmt.Sprintf(".mooring/cfg/%s/%d", service, i)
}

func ManagedSecretPath(service, name string) string {
	return fmt.Sprintf(".mooring/secrets/%s/%s", service, name)
}

// ManagedCertDir is the run-dir-relative directory a cert binding is synced into
// (tls.crt + tls.key) and bind-mounted from. service + hostname are schema-validated.
func ManagedCertDir(service, hostname string) string {
	return fmt.Sprintf(".mooring/certs/%s/%s", service, hostname)
}

func (d *Definition) validateEnvelope() error {
	if d.APIVersion != APIVersion {
		return atf("apiVersion", "apiVersion must be exactly %q (got %q) — unknown versions are rejected", APIVersion, d.APIVersion)
	}
	if d.Kind != "App" {
		return atf("kind", "kind must be \"App\" (got %q)", d.Kind)
	}
	if !slugRe.MatchString(d.Metadata.Slug) {
		return atf("metadata.slug", "metadata.slug must match [a-z][a-z0-9-]{1,30} (got %q)", d.Metadata.Slug)
	}
	return d.Spec.validate()
}

func (s *Spec) validate() error {
	switch s.Compose.Source {
	case "", SourceGenerated:
		// ok — Mooring generates the compose.
	case "repo_path", "inline":
		return atf("spec.compose.source", "compose.source %q is no longer supported — Mooring generates the compose; "+
			"declare your services (with image: or build:) under compose.services (source: generated)", s.Compose.Source)
	default:
		return atf("spec.compose.source", "compose.source must be \"generated\" (got %q) — Mooring generates the compose", s.Compose.Source)
	}
	if s.Compose.Path != "" || s.Compose.Inline != "" {
		return atf("spec.compose", "compose.path/compose.inline are no longer supported — Mooring generates the compose from compose.services")
	}
	if len(s.Compose.Services) == 0 {
		return atf("spec.compose.services", "compose.services is required (Mooring generates the compose from your services)")
	}
	if err := s.validateServices(); err != nil {
		return err
	}
	if err := s.validateSecrets(); err != nil {
		return err
	}
	if err := s.validateEdge(); err != nil {
		return err
	}
	if err := s.validateScaling(); err != nil {
		return err
	}
	if err := s.validateScheduledTasks(); err != nil {
		return err
	}
	if err := s.validateSelfHealing(); err != nil {
		return err
	}
	if err := s.validateOpsInterface(); err != nil {
		return err
	}
	if err := s.validateRelease(); err != nil {
		return err
	}
	return s.validateSetup()
}

// validateRelease checks spec.release names a declared service and a well-formed command.
func (s *Spec) validateRelease() (err error) {
	defer func() { err = at("spec.release", err) }()
	r := s.Release
	if r == nil {
		return nil
	}
	if !svcRe.MatchString(r.Service) {
		return fmt.Errorf("release must name a valid service")
	}
	if _, ok := s.Compose.Services[r.Service]; !ok {
		return fmt.Errorf("release targets unknown service %q", r.Service)
	}
	if len(r.Command) == 0 {
		return fmt.Errorf("release needs a command (exec form, e.g. [node, dist/migrate.js])")
	}
	if err := validateExec("release command", r.Service, r.Command); err != nil {
		return err
	}
	if r.Timeout != "" {
		if err := validDurationRange("release timeout", r.Timeout, ReleaseTimeoutMin, ReleaseTimeoutMax); err != nil {
			return err
		}
	}
	return nil
}

// validateServiceSizing checks replicas, cpus and logs. More than one fixed copy is refused for
// anything two copies can't safely share: a writable volume, a published host port (a stateful
// image is refused at submit, see ValidateForSubmit). A fixed count can't be combined with
// autoscaling or a scheduled task.
func (s *Spec) validateServiceSizing(name string, svc Service) error {
	sp := servicePath(name)
	if svc.Replicas < 0 || svc.Replicas > MaxReplicas {
		return atf(sp+".replicas", "service %q replicas %d must be between 1 and %d", name, svc.Replicas, MaxReplicas)
	}
	if svc.Replicas > 0 {
		for _, sc := range s.Scaling {
			if sc.Service == name {
				return atf(sp+".replicas", "service %q sets replicas and is under spec.scaling — use one or the other", name)
			}
		}
		for _, t := range s.ScheduledTasks {
			if t.Service == name {
				return atf(sp+".replicas", "service %q sets replicas but runs only as scheduled_task %q", name, t.Name)
			}
		}
	}
	if svc.Replicas > 1 {
		if why := copiesConflict(svc); why != "" {
			return atf(sp+".replicas", "service %q replicas %d: %s", name, svc.Replicas, why)
		}
	}
	if svc.ShmSize != "" && !memSizeRe.MatchString(svc.ShmSize) {
		return atf(sp+".shm_size", "service %q shm_size %q is not a valid size (e.g. 256m, 1g)", name, svc.ShmSize)
	}
	if svc.CPUs != "" {
		if !cpusRe.MatchString(svc.CPUs) || strings.Trim(svc.CPUs, "0.") == "" {
			return atf(sp+".cpus", "service %q cpus %q must be a positive number of cores with at most two decimals (e.g. 0.5, 2)", name, svc.CPUs)
		}
	}
	if l := svc.Logs; l != nil {
		if l.Retain != "" {
			if d, err := config.ParseDuration(l.Retain); err != nil || d <= 0 {
				return atf(sp+".logs.retain", "service %q logs.retain %q is not a valid duration (e.g. 72h, 30d)", name, l.Retain)
			}
		}
		if l.MaxLines < 0 || l.MaxLines > 10_000_000 {
			return atf(sp+".logs.max_lines", "service %q logs.max_lines %d must be between 1 and 10000000", name, l.MaxLines)
		}
	}
	return nil
}

// validateSelfHealing checks the per-app self-healing tunables are structurally sane.
// Every field is optional (0 = "keep the built-in default"); the controller contract
// (e.g. backoff_max >= backoff_base) is re-applied with defaults filled when the
// policy is persisted at deploy.
func (s *Spec) validateSelfHealing() error {
	sh := s.SelfHealing
	if sh == nil {
		return nil
	}
	for _, f := range []struct {
		name string
		v    int
	}{
		{"sustain_ticks", sh.SustainTicks}, {"attempt_cap", sh.AttemptCap},
		{"stabilize_ticks", sh.StabilizeTicks}, {"oom_strike_cap", sh.OOMStrikeCap},
		{"window_seconds", sh.WindowSeconds}, {"backoff_base_secs", sh.BackoffBaseSecs},
		{"backoff_max_secs", sh.BackoffMaxSecs},
	} {
		if f.v < 0 {
			return atf("spec.self_healing."+f.name, "self_healing.%s must be >= 0", f.name)
		}
	}
	if sh.BackoffBaseSecs > 0 && sh.BackoffMaxSecs > 0 && sh.BackoffMaxSecs < sh.BackoffBaseSecs {
		return atf("spec.self_healing.backoff_max_secs", "self_healing.backoff_max_secs (%d) cannot be less than backoff_base_secs (%d)", sh.BackoffMaxSecs, sh.BackoffBaseSecs)
	}
	return nil
}

// validateOpsInterface checks the ops endpoint config: when enabled, base_url is a
// valid pinned origin (§4.1 — never loopback); mode is auto|rich|basic; base_path is
// relative; the secret header (if set) is a valid header name; and the `secret`
// reference (if set) names a DECLARED secret (the value is resolved at deploy — never
// stored here). The same predicates run again in ops.ConfigStore.Set at apply.
func (s *Spec) validateOpsInterface() error {
	// App-level (legacy) + each per-service ops_interface use identical predicates.
	if err := s.validateOIFields(s.OpsInterface, "ops_interface"); err != nil {
		return at("spec.ops_interface", err)
	}
	alerting := 0
	if s.OpsInterface != nil && len(s.OpsInterface.Alerts) > 0 {
		alerting++
	}
	for name, svc := range s.Compose.Services {
		if err := s.validateOIFields(svc.OpsInterface, "services."+name+".ops_interface"); err != nil {
			return at(servicePath(name)+".ops_interface", err)
		}
		if svc.OpsInterface != nil && len(svc.OpsInterface.Alerts) > 0 {
			alerting++
		}
	}
	if alerting > MaxOpsAlertInterfaces {
		return fmt.Errorf("ops_interface alerts are declared on %d ops_interface blocks (at most %d per app, the app-level ops_interface and the services' together)", alerting, MaxOpsAlertInterfaces)
	}
	return nil
}

func (s *Spec) validateOIFields(oi *OpsInterface, ctx string) error {
	if oi == nil {
		return nil
	}
	if oi.Mode != "" && oi.Mode != "auto" && oi.Mode != "rich" && oi.Mode != "basic" {
		return fmt.Errorf("%s.mode %q must be auto, rich, or basic", ctx, oi.Mode)
	}
	if oi.Enabled {
		if err := ops.ValidateBaseURL(oi.BaseURL); err != nil {
			return fmt.Errorf("%s.base_url: %w", ctx, err)
		}
	}
	if bp := strings.TrimRight(strings.TrimSpace(oi.BasePath), "/"); bp != "" && !opsclient.ValidateRelPath(bp) {
		return fmt.Errorf("%s.base_path %q must be a relative path like /ops", ctx, oi.BasePath)
	}
	if h := strings.TrimSpace(oi.SecretHeader); h != "" && !opsclient.ValidHeaderName(h) {
		return fmt.Errorf("%s.secret_header %q is invalid (e.g. X-Ops-Secret)", ctx, oi.SecretHeader)
	}
	if oi.Secret != "" {
		if !secretRe.MatchString(oi.Secret) {
			return fmt.Errorf("%s.secret references an invalid secret name %q", ctx, oi.Secret)
		}
		declared := false
		for _, sec := range s.Secrets {
			if sec.Name == oi.Secret {
				declared = true
				break
			}
		}
		if !declared {
			return fmt.Errorf("%s.secret references undeclared secret %q (add it under spec.secrets)", ctx, oi.Secret)
		}
	}
	return validateOpsAlerts(oi, ctx)
}

// validateOpsAlerts checks ops_interface.alerts: at most MaxOpsAlerts, on an enabled interface, each
// with a unique name, one metric reference, a known condition and only the keys that condition uses.
func validateOpsAlerts(oi *OpsInterface, ctx string) error {
	if len(oi.Alerts) == 0 {
		return nil
	}
	if !oi.Enabled {
		return fmt.Errorf("%s.alerts need %s.enabled: true", ctx, ctx)
	}
	if len(oi.Alerts) > MaxOpsAlerts {
		return fmt.Errorf("%s.alerts has %d entries (at most %d)", ctx, len(oi.Alerts), MaxOpsAlerts)
	}
	names := map[string]bool{}
	for i, a := range oi.Alerts {
		if !opsAlertNameRe.MatchString(a.Name) {
			return fmt.Errorf("%s.alerts[%d] name %q must match [a-z0-9][a-z0-9-]{0,47}", ctx, i, a.Name)
		}
		if names[a.Name] {
			return fmt.Errorf("%s.alerts name %q declared twice", ctx, a.Name)
		}
		names[a.Name] = true
		at := fmt.Sprintf("%s.alerts %q", ctx, a.Name)
		if err := validateOpsMetricRef(at, a.Metric); err != nil {
			return err
		}
		for _, f := range []struct {
			name string
			v    float64
		}{{"value", a.Value}, {"factor", a.Factor}, {"min", a.Min}} {
			if math.IsNaN(f.v) || math.IsInf(f.v, 0) {
				return fmt.Errorf("%s: %s must be a finite number", at, f.name)
			}
		}
		switch a.When {
		case "increases", "above":
			if a.Factor != 0 || a.Min != 0 {
				return fmt.Errorf("%s: factor and min apply only to when: above_usual", at)
			}
			if a.When == "increases" && a.Value < 0 {
				return fmt.Errorf("%s: value must be >= 0 (the rise that fires the alert)", at)
			}
			// Intentional: value is a plain float64 with omitempty, so 0 and "not set" are the same
			// thing; refusing 0 is the only way "above needs a limit" survives the canonical round-trip.
			if a.When == "above" && a.Value == 0 {
				return fmt.Errorf("%s: when: above needs value (the limit, not 0)", at)
			}
		case "above_usual":
			if a.Value != 0 {
				return fmt.Errorf("%s: value applies only to when: increases and above (use factor and min)", at)
			}
			if a.Factor != 0 && (a.Factor < OpsAlertFactorMin || a.Factor > OpsAlertFactorMax) {
				return fmt.Errorf("%s: factor %g must be between %g and %g", at, a.Factor, OpsAlertFactorMin, OpsAlertFactorMax)
			}
			if a.Min < 0 {
				return fmt.Errorf("%s: min must be >= 0", at)
			}
		default:
			return fmt.Errorf("%s: when %q must be increases, above or above_usual", at, a.When)
		}
		if a.Window != "" {
			if err := validDurationRange(at+" window", a.Window, OpsAlertWindowMin, OpsAlertWindowMax); err != nil {
				return err
			}
			if d, _ := time.ParseDuration(a.Window); a.When == "above_usual" && d > OpsAlertUsualWindowMax {
				return fmt.Errorf("%s window %q: an above_usual window is at most %s (the usual level needs an hour of the 24h history)", at, a.Window, boundString(OpsAlertUsualWindowMax))
			}
		}
		switch a.Severity {
		case "", "low", "medium", "high", "critical":
		default:
			return fmt.Errorf("%s: severity %q must be low, medium, high or critical", at, a.Severity)
		}
	}
	return nil
}

// validateOpsMetricRef checks an alert names exactly one value: group + label, or queue + count.
func validateOpsMetricRef(at string, m OpsMetricRef) error {
	item := m.Group != "" || m.Label != ""
	queue := m.Queue != "" || m.Count != ""
	switch {
	case item && queue:
		return fmt.Errorf("%s: metric names group + label or queue + count, not both", at)
	case item && (m.Group == "" || m.Label == ""):
		return fmt.Errorf("%s: metric needs both group and label (a /metrics item)", at)
	case queue && (m.Queue == "" || m.Count == ""):
		return fmt.Errorf("%s: metric needs both queue and count (a /queues count)", at)
	case !item && !queue:
		return fmt.Errorf("%s: metric needs group + label (a /metrics item) or queue + count (a /queues count)", at)
	}
	for _, f := range []struct{ name, v string }{{"group", m.Group}, {"label", m.Label}, {"queue", m.Queue}, {"count", m.Count}} {
		switch {
		case f.v == "":
		case len(f.v) > opsAlertRefMax:
			return fmt.Errorf("%s: metric %s is %d bytes (at most %d)", at, f.name, len(f.v), opsAlertRefMax)
		case strings.IndexFunc(f.v, unicode.IsControl) >= 0:
			return fmt.Errorf("%s: metric %s %q contains a control character", at, f.name, f.v)
		case strings.TrimSpace(f.v) != f.v:
			return fmt.Errorf("%s: metric %s %q must not start or end with a space", at, f.name, f.v)
		}
	}
	return nil
}

// validateScaling checks each per-service scaling policy: the service exists, no
// service appears twice, and the fields are structurally sane. The full controller
// contract (dead band, breach window, cooldowns) is applied + re-validated when the
// policy is persisted at deploy.
func (s *Spec) validateScaling() (err error) {
	entry := "" // the entry being checked: an error without a path of its own is located there
	defer func() { err = at(entry, err) }()
	declared := map[string]bool{}
	for n := range s.Compose.Services {
		declared[n] = true
	}
	seen := map[string]bool{}
	for i, sc := range s.Scaling {
		entry = fmt.Sprintf("spec.scaling[%d]", i)
		if !svcRe.MatchString(sc.Service) {
			return atf(entry+".service", "scaling entry must name a valid service")
		}
		if !declared[sc.Service] {
			return atf(entry+".service", "scaling targets unknown service %q", sc.Service)
		}
		if seen[sc.Service] {
			return atf(entry+".service", "scaling declared twice for service %q", sc.Service)
		}
		seen[sc.Service] = true
		if sc.Min < 0 || sc.Max < 0 {
			return fmt.Errorf("scaling %q: min/max must be >= 0", sc.Service)
		}
		if sc.Max > 0 && sc.Min > sc.Max {
			return atf(entry+".min", "scaling %q: min (%d) cannot exceed max (%d)", sc.Service, sc.Min, sc.Max)
		}
		for _, p := range []struct {
			name string
			v    float64
		}{{"up_cpu_pct", sc.UpCPUPct}, {"down_cpu_pct", sc.DownCPUPct}, {"up_mem_pct", sc.UpMemPct}, {"down_mem_pct", sc.DownMemPct}} {
			if p.v < 0 || p.v > 100 {
				return atf(entry+"."+p.name, "scaling %q: %s must be within 0–100", sc.Service, p.name)
			}
		}
		// Custom scaling signals (additive; CPU/mem above are unchanged).
		metricNames := map[string]bool{}
		scalingEntry := entry
		for j, mt := range sc.Metrics {
			entry = fmt.Sprintf("%s.metrics[%d]", scalingEntry, j)
			if !svcRe.MatchString(mt.Name) {
				return fmt.Errorf("scaling %q: a custom metric needs a name [a-z0-9_-]", sc.Service)
			}
			if metricNames[mt.Name] {
				return fmt.Errorf("scaling %q: duplicate custom metric %q", sc.Service, mt.Name)
			}
			metricNames[mt.Name] = true
			switch mt.Source {
			case "ops":
				// Select is free-form: "" = backlog, else a queue/counter name (validated at read time).
			case "edge":
				// Mooring-measured signals from the edge access log; the selector is a fixed enum.
				if mt.Select != "p95_latency_ms" && mt.Select != "req_per_sec" {
					return fmt.Errorf("scaling %q metric %q: source \"edge\" needs select: p95_latency_ms or req_per_sec", sc.Service, mt.Name)
				}
			default:
				return fmt.Errorf("scaling %q metric %q: source must be \"ops\" (app's ops interface) or \"edge\" (Mooring-measured latency/req-rate)", sc.Service, mt.Name)
			}
			if mt.Down < 0 || mt.Up <= mt.Down {
				return fmt.Errorf("scaling %q metric %q: up must be above down (dead band) and down must be >= 0", sc.Service, mt.Name)
			}
		}
	}
	return nil
}

// serviceNames returns the stack's service names, sorted (deterministic validation).
func (s *Spec) serviceNames() []string {
	names := make([]string, 0, len(s.Compose.Services))
	for n := range s.Compose.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func (s *Spec) validateServices() (err error) {
	entry := "" // the service being checked: an error without a path of its own is located there
	defer func() { err = at(entry, err) }()
	declaredSecrets := map[string]bool{}
	for _, sec := range s.Secrets {
		declaredSecrets[sec.Name] = true
		// A keypair generate also produces a derived public secret <NAME>_PUB,
		// so references to it (e.g. in secret_files) are legitimate.
		if secretgen.IsKeypair(sec.Generate) {
			declaredSecrets[sec.Name+secretgen.PubSuffix] = true
		}
	}
	names := map[string]bool{}
	for n := range s.Compose.Services {
		names[n] = true
	}
	for _, name := range s.serviceNames() {
		entry = servicePath(name)
		if !svcRe.MatchString(name) {
			return fmt.Errorf("service name %q is invalid", name)
		}
		svc := s.Compose.Services[name]

		hasImage := svc.Image != ""
		hasBuild := svc.Build != nil
		if hasImage == hasBuild {
			return fmt.Errorf("service %q must set exactly one of image or build", name)
		}
		if hasBuild {
			if err := validateBuild(name, svc.Build); err != nil {
				return at(entry+".build", err)
			}
		}
		for i, p := range svc.Ports {
			entry = fmt.Sprintf("%s.ports[%d]", servicePath(name), i)
			if p.Internal < 1 || p.Internal > 65535 {
				return fmt.Errorf("service %q port %d is out of range", name, p.Internal)
			}
			if controlPort(p.Internal) {
				return fmt.Errorf("service %q port %d is a reserved control-plane port", name, p.Internal)
			}
			if p.Public && !p.Publish {
				return fmt.Errorf("service %q port %d sets public without publish", name, p.Internal)
			}
			if p.Protocol != "" && p.Protocol != "tcp" && p.Protocol != "udp" {
				return fmt.Errorf("service %q port %d protocol %q must be tcp or udp", name, p.Internal, p.Protocol)
			}
			if p.Published != 0 {
				if !p.Publish {
					return fmt.Errorf("service %q port %d sets published without publish", name, p.Internal)
				}
				if p.Published < 1 || p.Published > 65535 {
					return fmt.Errorf("service %q published port %d is out of range", name, p.Published)
				}
				if controlPort(p.Published) {
					return fmt.Errorf("service %q published port %d is a reserved control-plane port", name, p.Published)
				}
				if p.Published == 80 || p.Published == 443 {
					return fmt.Errorf("service %q published port %d is reserved for the managed edge", name, p.Published)
				}
			}
		}
		entry = servicePath(name)
		if err := validateServiceEnv(name, svc.Env, declaredSecrets); err != nil {
			return at(entry+".env", err)
		}
		if err := validateUlimits(name, svc.Ulimits); err != nil {
			return at(entry+".ulimits", err)
		}
		for _, sf := range svc.SecretFiles {
			if !declaredSecrets[sf] {
				return atf(entry+".secret_files", "service %q secret_files references undeclared secret %q", name, sf)
			}
		}
		// Cert bindings first: a config-file `{ cert: HOSTNAME.field }` may only
		// reference a cert bound on the SAME service, so collect this service's cert
		// hostnames before validating its config files.
		certHosts := map[string]bool{}
		for i, cb := range svc.CertBindings {
			if err := validateCertBinding(name, cb); err != nil {
				return at(fmt.Sprintf("%s.cert_bindings[%d]", entry, i), err)
			}
			certHosts[cb.Hostname] = true
		}
		for i, cf := range svc.ConfigFiles {
			if err := validateConfigFile(name, cf, declaredSecrets, certHosts); err != nil {
				return at(fmt.Sprintf("%s.config_files[%d]", entry, i), err)
			}
		}
		for i, v := range svc.Volumes {
			if err := validateVolume(name, v); err != nil {
				return at(fmt.Sprintf("%s.volumes[%d]", entry, i), err)
			}
		}
		if !validRestart[svc.Restart] {
			return atf(entry+".restart", "service %q restart %q is not allowed", name, svc.Restart)
		}
		if err := validateExec("command", name, svc.Command); err != nil {
			return at(entry+".command", err)
		}
		if err := validateHealthcheck(name, svc.Healthcheck); err != nil {
			return at(entry+".healthcheck", err)
		}
		if err := s.validateServiceSizing(name, svc); err != nil {
			return err
		}
		if sh := svc.SelfHealing; sh != nil {
			switch sh.OnUnhealthy {
			case "", OnUnhealthyRestart, OnUnhealthyNotify:
			default:
				return atf(entry+".self_healing.on_unhealthy", "service %q self_healing.on_unhealthy %q must be restart or notify", name, sh.OnUnhealthy)
			}
		}
		for _, d := range svc.DependsOn {
			if d == name {
				return atf(entry+".depends_on", "service %q cannot depend on itself", name)
			}
			if !names[d] {
				return atf(entry+".depends_on", "service %q depends_on unknown service %q", name, d)
			}
		}
	}
	return nil
}

// validateHealthcheck checks a service healthcheck: the test follows the same exec rules as
// `command`, it is required once any timing field is set, and each timing field is within its
// bounds. Nil or empty (`healthcheck: []`) is no healthcheck.
func validateHealthcheck(svc string, h *Healthcheck) error {
	if h == nil || h.IsZero() {
		return nil
	}
	if len(h.Test) == 0 {
		return fmt.Errorf("service %q healthcheck needs a test command", svc)
	}
	if err := validateExec("healthcheck", svc, h.Test); err != nil {
		return err
	}
	for _, f := range []struct {
		key, v string
		lo, hi time.Duration
	}{
		{"interval", h.Interval, time.Second, 10 * time.Minute},
		{"timeout", h.Timeout, time.Second, 5 * time.Minute},
		{"start_period", h.StartPeriod, 0, 30 * time.Minute},
	} {
		if err := validDurationRange(fmt.Sprintf("service %q healthcheck.%s", svc, f.key), f.v, f.lo, f.hi); err != nil {
			return err
		}
	}
	if h.Retries < 0 || h.Retries > 20 { // 0 = unset (Docker's default)
		return fmt.Errorf("service %q healthcheck.retries %d must be between 1 and 20", svc, h.Retries)
	}
	return nil
}

// DependencyCycle returns one depends_on cycle as the service path that closes it (e.g.
// [api worker api]), or nil when there is none. It is a visited-set DFS over the services in
// sorted order, following each depends_on list in declared order, so the reported cycle is
// deterministic; a dependency on an undeclared service is skipped (validateServices rejects
// it). It is NOT part of Parse: a stored canonical is re-parsed on every read, so a new
// parse-time rule would make an existing cyclic canonical unreadable. ValidateForSubmit runs it
// when a new definition is accepted.
func (s *Spec) DependencyCycle() []string {
	const (
		unseen = iota
		visiting
		done
	)
	state := map[string]int{}
	pos := map[string]int{} // a visiting service's index in path
	var path, cycle []string
	var visit func(n string) bool
	visit = func(n string) bool {
		state[n] = visiting
		pos[n] = len(path)
		path = append(path, n)
		for _, dep := range s.Compose.Services[n].DependsOn {
			if _, ok := s.Compose.Services[dep]; !ok {
				continue
			}
			switch state[dep] {
			case visiting: // dep is on the current path: it closes a cycle
				cycle = append(append([]string{}, path[pos[dep]:]...), dep)
				return true
			case unseen:
				if visit(dep) {
					return true
				}
			}
		}
		path = path[:len(path)-1]
		state[n] = done
		return false
	}
	for _, name := range s.serviceNames() {
		if state[name] == unseen && visit(name) {
			return cycle
		}
	}
	return nil
}

// maxNofile caps a declared open-file limit at the usual kernel ceiling (fs.nr_open
// default, 2^30). Above this the HOST needs an fs.nr_open sysctl bump, which Mooring
// can't set (sysctls are forbidden in generated compose), so reject rather than
// silently generate a compose Docker won't honor.
const maxNofile = 1073741824 // 2^30

// validateUlimits checks a per-service ulimits block. Only `nofile` is supported,
// and it must be present with sane soft/hard values (1 ≤ soft ≤ hard ≤ maxNofile).
func validateUlimits(svc string, u *Ulimits) error {
	if u == nil {
		return nil
	}
	if u.Nofile == nil {
		return fmt.Errorf("service %q ulimits: only `nofile` is supported and must be set", svc)
	}
	n := u.Nofile
	if n.Soft < 1 || n.Hard < 1 {
		return fmt.Errorf("service %q ulimits.nofile: soft and hard must be >= 1", svc)
	}
	if n.Soft > n.Hard {
		return fmt.Errorf("service %q ulimits.nofile: soft (%d) must be <= hard (%d)", svc, n.Soft, n.Hard)
	}
	if n.Hard > maxNofile {
		return fmt.Errorf("service %q ulimits.nofile.hard (%d) exceeds max %d — raise host fs.nr_open first", svc, n.Hard, maxNofile)
	}
	return nil
}

// validateServiceEnv checks each per-service env entry: a valid KEY, a literal with no
// `${` interpolation sequence (so a literal can't smuggle a compose variable) / no
// control chars, or a `{secret: NAME}` ref to a DECLARED secret.
func validateServiceEnv(svc string, env map[string]EnvValue, declaredSecrets map[string]bool) error {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !envKeyRe.MatchString(k) {
			return fmt.Errorf("service %q env key %q is invalid", svc, k)
		}
		v := env[k]
		if v.Optional && v.Secret == "" {
			return fmt.Errorf("service %q env %q: optional applies only to a { secret: NAME } reference", svc, k)
		}
		if v.Secret != "" {
			if !secretRe.MatchString(v.Secret) {
				return fmt.Errorf("service %q env %q references an invalid secret name %q", svc, k, v.Secret)
			}
			if !declaredSecrets[v.Secret] {
				return fmt.Errorf("service %q env %q references undeclared secret %q", svc, k, v.Secret)
			}
			continue
		}
		if strings.ContainsAny(v.Value, "\x00\n\r") {
			return fmt.Errorf("service %q env %q value contains a control character", svc, k)
		}
		if strings.Contains(v.Value, "${") {
			return fmt.Errorf("service %q env %q literal must not contain ${...} (use a secret reference)", svc, k)
		}
	}
	return nil
}

func validateBuild(svc string, b *Build) error {
	lang := b.Language
	if lang == "" {
		lang = "auto"
	}
	if !buildLanguages[lang] {
		return fmt.Errorf("service %q build.language %q is not supported (auto|node|python|go|ruby|php|static|generic)", svc, b.Language)
	}
	if lang == "generic" && b.Base == "" {
		return fmt.Errorf("service %q build.language generic requires build.base (the base image)", svc)
	}
	if lang != "generic" && b.Base != "" {
		return fmt.Errorf("service %q build.base is only valid with language generic", svc)
	}
	if err := validateExec("build.start", svc, b.Start); err != nil {
		return err
	}
	for k := range b.Env {
		if !envKeyRe.MatchString(k) {
			return fmt.Errorf("service %q build.env key %q is invalid", svc, k)
		}
	}
	for _, p := range b.Packages {
		if p == "" || strings.ContainsAny(p, "\x00\n ") {
			return fmt.Errorf("service %q build.packages entry %q is invalid", svc, p)
		}
	}
	if b.Output != "" {
		if err := relConfined(b.Output); err != nil {
			return fmt.Errorf("service %q build.output %q: %w", svc, b.Output, err)
		}
	}
	if b.Dir != "" {
		if err := relConfined(b.Dir); err != nil {
			return fmt.Errorf("service %q build.dir %q: %w", svc, b.Dir, err)
		}
	}
	return nil
}

// certFields are the cert files a { cert: HOSTNAME.field } binding may reference.
var certFields = map[string]bool{"crt": true, "key": true, "ca": true}

func validateConfigFile(svc string, cf ConfigFile, declaredSecrets, certHosts map[string]bool) error {
	if err := mountPath(cf.Mount); err != nil {
		return fmt.Errorf("service %q config_files mount: %w", svc, err)
	}
	hasRepo := cf.Repo != ""
	hasTmpl := cf.Template != ""
	if hasRepo == hasTmpl {
		return fmt.Errorf("service %q config_files entry must set exactly one of repo or template", svc)
	}
	if hasRepo {
		if err := relConfined(cf.Repo); err != nil {
			return fmt.Errorf("service %q config_files repo %q: %w", svc, cf.Repo, err)
		}
	}
	for k, b := range cf.Bindings {
		if !tokenKeyRe.MatchString(k) {
			return fmt.Errorf("service %q config_files binding key %q is invalid", svc, k)
		}
		if err := validateBindingSource(svc, k, b, declaredSecrets, certHosts); err != nil {
			return err
		}
	}
	return nil
}

// validateBindingSource checks one config-file binding: at most one source is set
// (UnmarshalYAML already enforces single-key mappings; this guards programmatic
// construction), and the referenced secret/env/app/cert is valid. A cert source may
// only name a cert bound on the SAME service.
func validateBindingSource(svc, key string, b Binding, declaredSecrets, certHosts map[string]bool) error {
	set := 0
	for _, v := range []string{b.Secret, b.Env, b.App, b.Cert} {
		if v != "" {
			set++
		}
	}
	if set > 1 {
		return fmt.Errorf("service %q config_files binding %q must set exactly one source", svc, key)
	}
	switch {
	case b.Secret != "":
		if !secretRe.MatchString(b.Secret) {
			return fmt.Errorf("service %q config_files binding %q references an invalid secret name %q", svc, key, b.Secret)
		}
		if !declaredSecrets[b.Secret] {
			return fmt.Errorf("service %q config_files binding %q references undeclared secret %q", svc, key, b.Secret)
		}
	case b.Env != "":
		if !envKeyRe.MatchString(b.Env) {
			return fmt.Errorf("service %q config_files binding %q references an invalid env key %q", svc, key, b.Env)
		}
	case b.App != "":
		if !validAppFields[b.App] {
			return fmt.Errorf("service %q config_files binding %q references unknown app field %q (only: slug)", svc, key, b.App)
		}
	case b.Cert != "":
		// The field is the last dot-segment (crt|key|ca); the hostname (which itself
		// contains dots) is everything before it.
		i := strings.LastIndexByte(b.Cert, '.')
		if i <= 0 || i == len(b.Cert)-1 || !certFields[b.Cert[i+1:]] {
			return fmt.Errorf("service %q config_files binding %q cert source %q must be HOSTNAME.crt|key|ca", svc, key, b.Cert)
		}
		if host := b.Cert[:i]; !certHosts[host] {
			return fmt.Errorf("service %q config_files binding %q references cert for %q, which is not a cert_binding on this service", svc, key, host)
		}
	}
	return nil
}

func validateCertBinding(svc string, cb CertBinding) error {
	if err := validateHostOrSubdomain(fmt.Sprintf("service %q cert_bindings", svc), cb.Hostname, cb.Subdomain, false); err != nil {
		return err
	}
	if err := validateBaseDomainName(fmt.Sprintf("service %q cert_bindings", svc), cb.BaseDomain); err != nil {
		return err
	}
	if cb.BaseDomain != "" && cb.Subdomain == "" {
		return fmt.Errorf("service %q cert_bindings sets base_domain without a subdomain — base_domain only selects the namespace for the subdomain shorthand", svc)
	}
	if err := mountPath(cb.Mount); err != nil {
		return fmt.Errorf("service %q cert_bindings mount: %w", svc, err)
	}
	if cb.CA != "" && !edgeCANameRe.MatchString(cb.CA) {
		return fmt.Errorf("service %q cert_bindings ca %q must match [a-z][a-z0-9-]{0,30} (a CA defined in config.yaml edge.cas)", svc, cb.CA)
	}
	return nil
}

func validateVolume(svc string, v Volume) error {
	hasName := v.Name != ""
	hasBind := v.Source != ""
	if hasName == hasBind {
		return fmt.Errorf("service %q volume must set exactly one of name or source", svc)
	}
	if v.Target == "" || !strings.HasPrefix(v.Target, "/") || strings.ContainsAny(v.Target, "\x00\n:") {
		return fmt.Errorf("service %q volume target must be an absolute container path (no ':')", svc)
	}
	if hasName {
		if !svcRe.MatchString(v.Name) {
			return fmt.Errorf("service %q volume name %q is invalid", svc, v.Name)
		}
		return nil
	}
	if strings.Contains(v.Source, ":") {
		return fmt.Errorf("service %q bind source %q must not contain ':'", svc, v.Source)
	}
	if err := relConfined(v.Source); err != nil {
		return fmt.Errorf("service %q bind source %q: %w", svc, v.Source, err)
	}
	return nil
}

// Rules for NEW input only: ParseNamed (a mooring.yaml read from a repository, an upload or
// `mooring validate`) and ValidateForSubmit run them; ParseStored does not, so a canonical stored
// before a rule existed stays readable (one unreadable row would fail CurrentAll for every app).
// The compose validator refuses the same shapes at an existing app's next deploy, redeploy, scale
// or self-heal.

// maxMountPath / maxMountPart cap every path mooring.yaml puts in the compose file (Linux's PATH_MAX
// and NAME_MAX). The compose validator caps them again.
const (
	maxMountPath = 4096
	maxMountPart = 255
)

// mooringHostPorts are host ports no service may publish beyond those validateServices refuses as
// any port (2019, 2375, 9000): 80 and 443 when an internal port is published as itself, and 9001,
// the default port of the dashboard's edge listener (admin.edge_listen).
var mooringHostPorts = map[int]string{
	80:   "the managed edge owns it: remove publish and add an edge route",
	443:  "the managed edge owns it: remove publish and add an edge route",
	9001: "Mooring's dashboard listens on it for the edge (admin.edge_listen)",
}

// dollarInPath ends the refusal of a path with a `$`: the generator writes paths as they are, and
// docker compose reads `$x`, `${x}` and `$$` in them as variables or an escape (`data$x` mounts data).
const dollarInPath = "contains $, which docker compose reads as a variable: rename the path"

func mountPathTooLong(p string) bool {
	if len(p) > maxMountPath {
		return true
	}
	for _, part := range strings.Split(p, "/") {
		if len(part) > maxMountPart {
			return true
		}
	}
	return false
}

// mooringRunDirPath says why a bind source (cleaned, relative to the app's run dir) would cover a
// file Mooring writes there, or returns "": the run dir itself, .mooring and everything in it
// (generated Dockerfiles, rendered config, secret and certificate files, the digests), the
// generated docker-compose.yml and the .dockerignore Mooring writes. A container that can write to
// one could change what Mooring runs or mounts next, after it was checked.
func mooringRunDirPath(clean string) string {
	switch {
	case clean == ".":
		return "is the app directory itself: it holds the files Mooring writes for the app, and a container that can write there could change them; mount a subdirectory such as data"
	case clean == ".mooring" || strings.HasPrefix(clean, ".mooring/"):
		return "is inside .mooring, the folder where Mooring keeps this app's generated Dockerfiles, config, secret and certificate files; mount a different directory"
	case clean == "docker-compose.yml":
		return "is named docker-compose.yml, like the compose file Mooring generates; mount a different file"
	case clean == ".dockerignore":
		return "is the .dockerignore Mooring writes to keep .mooring out of builds; mount a different file"
	}
	return ""
}

// validateNewInput runs the rules for new input (see above). The first problem is returned, at the
// key it is about.
func (s *Spec) validateNewInput() error {
	type bindSource struct{ svc, src, clean, key string }
	var binds []bindSource
	tooLong := fmt.Sprintf("is too long (at most %d bytes, and %d per part between slashes)", maxMountPath, maxMountPart)
	for _, name := range s.serviceNames() {
		svc := s.Compose.Services[name]
		at := servicePath(name)
		// The builder refuses them too, for a definition stored before this rule (builder.Generate).
		if b := svc.Build; b != nil {
			for _, p := range [...][2]string{{"dir", b.Dir}, {"output", b.Output}} {
				if why := builder.BuildPathProblem("build."+p[0], p[1]); why != "" {
					return atf(at+".build."+p[0], "service %q %s", name, why)
				}
			}
		}
		for i, v := range svc.Volumes {
			key := fmt.Sprintf("%s.volumes[%d]", at, i)
			if mountPathTooLong(v.Target) {
				return atf(key+".target", "service %q volume target %s", name, tooLong)
			}
			if strings.Contains(v.Target, "$") {
				return atf(key+".target", "service %q volume target %q %s", name, v.Target, dollarInPath)
			}
			if v.Name != "" {
				if len(v.Name) < 2 {
					return atf(key+".name", "service %q volume name %q must be at least two characters: docker compose reads a one-letter name before ':' as a Windows drive letter", name, v.Name)
				}
				continue
			}
			if mountPathTooLong(v.Source) {
				return atf(key+".source", "service %q bind source %s", name, tooLong)
			}
			if strings.Contains(v.Source, "$") {
				return atf(key+".source", "service %q volume source %q %s", name, v.Source, dollarInPath)
			}
			clean := path.Clean(v.Source)
			if why := mooringRunDirPath(clean); why != "" {
				return atf(key+".source", "service %q bind source %q %s", name, v.Source, why)
			}
			binds = append(binds, bindSource{svc: name, src: v.Source, clean: clean, key: key + ".source"})
		}
		for i, cf := range svc.ConfigFiles {
			key := fmt.Sprintf("%s.config_files[%d].mount", at, i)
			if mountPathTooLong(cf.Mount) {
				return atf(key, "service %q config_files mount %s", name, tooLong)
			}
			if strings.Contains(cf.Mount, "$") {
				return atf(key, "service %q config_files mount %q %s", name, cf.Mount, dollarInPath)
			}
		}
		for i, cb := range svc.CertBindings {
			key := fmt.Sprintf("%s.cert_bindings[%d].mount", at, i)
			if mountPathTooLong(cb.Mount) {
				return atf(key, "service %q cert_bindings mount %s", name, tooLong)
			}
			if strings.Contains(cb.Mount, "$") {
				return atf(key, "service %q cert_bindings mount %q %s", name, cb.Mount, dollarInPath)
			}
		}
		for i, p := range svc.Ports {
			if !p.Publish {
				continue
			}
			host := p.Internal
			if p.Published != 0 {
				host = p.Published
			}
			if why, ok := mooringHostPorts[host]; ok {
				return atf(fmt.Sprintf("%s.ports[%d]", at, i), "service %q port %d would publish host port %d: %s", name, p.Internal, host, why)
			}
		}
	}
	for i, r := range s.Edge.L4Routes {
		if r.Listen == 9001 {
			return atf(fmt.Sprintf("spec.edge.l4_routes[%d].listen", i), "edge l4_route listen port 9001 is not allowed: %s", mooringHostPorts[9001])
		}
	}
	// Here, not in validateEdge: a definition stored with a route twice must stay readable; the dashboard
	// refuses it at its next deploy or edit (checkRoutes).
	if err := s.DuplicateRoute(); err != nil {
		return err
	}
	// Here, not in validateEdge: a stored definition must stay readable if what path_guard_allow
	// accepts ever narrows; the edge refuses such a route at its next deploy or edit (checkRoutes).
	for i, r := range s.Edge.Routes {
		if err := validatePathGuard(fmt.Sprintf("spec.edge.routes[%d]", i), r); err != nil {
			return err
		}
	}
	// A negative per-copy reservation would wrap around in the scaler's capacity math (which now saturates).
	for i, sc := range s.Scaling {
		for _, r := range []struct {
			name string
			v    int
		}{{"per_replica_mem_mib", sc.PerReplicaMemMiB}, {"per_replica_cpu_milli", sc.PerReplicaCPUMilli}} {
			if r.v < 0 {
				return atf(fmt.Sprintf("spec.scaling[%d].%s", i, r.name), "scaling %q: %s must be >= 0", sc.Service, r.name)
			}
		}
		// Here, not in Spec.validate (where replicas is checked): a stored definition that
		// autoscales such a service must stay readable; its next deploy is refused instead.
		if key, n, ok := scalingCopies(sc); ok {
			if why := copiesConflict(s.Compose.Services[sc.Service]); why != "" {
				return atf(fmt.Sprintf("spec.scaling[%d].%s", i, key), "service %q scaling %s %d: %s", sc.Service, key, n, why)
			}
		}
	}
	if err := s.validateGeneratedCounts(); err != nil {
		return err
	}
	if err := s.validateSecretNames(); err != nil {
		return err
	}
	// A setup capture written over a file Mooring keeps in the app directory.
	if s.Setup != nil {
		for i, p := range s.Setup.Produces {
			if err := sandbox.ValidateCaptureTarget(p); err != nil {
				return atf(fmt.Sprintf("spec.setup.produces[%d]", i), "spec.setup: %v", err)
			}
		}
	}
	// One bind source inside another (of any service): a container that can write to the outer
	// directory could swap part of the inner path for a symlink between Mooring's check and the
	// mount. Mooring's own mounts live under .mooring, which the rule above keeps every bind source
	// out of. Intentional: equal sources are allowed — two services sharing a directory is common,
	// and no container holds the parent of a directory another one mounts.
	order := make([]int, len(binds))
	for i := range order {
		order[i] = i
	}
	sortKey := func(i int) string { return strings.ReplaceAll(binds[i].clean, "/", "\x00") }
	sort.SliceStable(order, func(a, b int) bool { return sortKey(order[a]) < sortKey(order[b]) })
	var open []int // the ancestors of the current path among the sources, outermost first
	for _, i := range order {
		p := binds[i].clean
		for len(open) > 0 {
			top := binds[open[len(open)-1]].clean
			if p == top || strings.HasPrefix(p, top+"/") {
				break
			}
			open = open[:len(open)-1]
		}
		if len(open) > 0 {
			out := binds[open[len(open)-1]]
			if out.clean == p {
				continue
			}
			in := binds[i]
			return atf(in.key, "service %q bind source %q is inside bind source %q of service %q: a container that can write to the outer one could swap part of the inner path for a link before docker mounts it; use directories that are not inside each other", in.svc, in.src, out.src, out.svc)
		}
		open = append(open, i)
	}
	return nil
}

// MaxGeneratedSecrets and MaxGeneratedKeypairs bound the generate: secrets one definition may declare
// (keypairs are rsa: and ed25519, and count toward both). Each deploy mints the ones the app's store
// doesn't hold yet, while it holds the host-wide deploy gate: an rsa:4096 key takes about 0.6 s of CPU,
// and every minted value stays in the store (envstore.MaxBytes) until it is removed there.
const (
	MaxGeneratedSecrets  = 1024
	MaxGeneratedKeypairs = 64
)

// validateGeneratedCounts refuses a definition with more generate: secrets than MaxGeneratedSecrets, or
// more keypairs than MaxGeneratedKeypairs, at the first entry over the limit.
func (s *Spec) validateGeneratedCounts() error {
	total, keypairs := 0, 0
	for _, sec := range s.Secrets {
		if sec.Generate != "" {
			total++
			if secretgen.IsKeypair(sec.Generate) {
				keypairs++
			}
		}
	}
	if total <= MaxGeneratedSecrets && keypairs <= MaxGeneratedKeypairs {
		return nil
	}
	n, k := 0, 0
	for i, sec := range s.Secrets {
		if sec.Generate == "" {
			continue
		}
		n++
		if n > MaxGeneratedSecrets {
			return atf(fmt.Sprintf("spec.secrets[%d]", i), "secret %q: an app may have at most %d generate: secrets, and this file has %d; remove the ones the app does not use", sec.Name, MaxGeneratedSecrets, total)
		}
		if secretgen.IsKeypair(sec.Generate) {
			if k++; k > MaxGeneratedKeypairs {
				return atf(fmt.Sprintf("spec.secrets[%d]", i), "secret %q: an app may have at most %d generate: keypairs (rsa: or ed25519), and this file has %d; remove the ones the app does not use", sec.Name, MaxGeneratedKeypairs, keypairs)
			}
		}
	}
	return nil
}

// validateSecretNames refuses, at the first entry in the file, a secret declared twice, and a secret named
// <NAME>_PUB next to a keypair secret NAME (rsa: or ed25519), which makes that name itself (its public half).
// A deploy mints a keypair only while neither of its names has a value: one that minted <NAME>_PUB for the
// other entry would never mint NAME.
func (s *Spec) validateSecretNames() error {
	keypairs := map[string]bool{}
	for _, sec := range s.Secrets {
		if secretgen.IsKeypair(sec.Generate) {
			keypairs[sec.Name] = true
		}
	}
	seen := make(map[string]bool, len(s.Secrets))
	for i, sec := range s.Secrets {
		at := fmt.Sprintf("spec.secrets[%d]", i)
		if seen[sec.Name] {
			return atf(at, "secret %q is declared twice; remove one of them", sec.Name)
		}
		seen[sec.Name] = true
		if pair, ok := strings.CutSuffix(sec.Name, secretgen.PubSuffix); ok && keypairs[pair] {
			return atf(at, "secret %q: a keypair secret %q already makes %s (its public half); rename one of them", sec.Name, pair, sec.Name)
		}
	}
	return nil
}

func (s *Spec) validateSecrets() (err error) {
	entry := ""
	defer func() { err = at(entry, err) }()
	for i, sec := range s.Secrets {
		entry = fmt.Sprintf("spec.secrets[%d]", i)
		if !secretRe.MatchString(sec.Name) {
			return fmt.Errorf("secret name %q is invalid", sec.Name)
		}
		if sec.Generate != "" {
			if err := secretgen.Validate(sec.Generate); err != nil {
				return fmt.Errorf("secret %q: %w", sec.Name, err)
			}
			// A keypair also mints a derived public secret named <NAME>_PUB; make
			// sure that companion name is itself valid (length, grammar).
			if secretgen.IsKeypair(sec.Generate) {
				if pub := sec.Name + secretgen.PubSuffix; !secretRe.MatchString(pub) {
					return fmt.Errorf("secret %q: keypair public name %q is invalid (max 64 chars incl. %s)", sec.Name, pub, secretgen.PubSuffix)
				}
			}
		}
	}
	return nil
}

// DuplicateRoute refuses, at the first repeat, an edge route declared twice: the same hostname (any case,
// one trailing dot ignored) on the same path_prefix (trailing slashes ignored, as the edge store compares
// them, so "" and "/" are one path). The store holds one route per hostname and path. A route in the
// subdomain form is its subdomain in its namespace (its base_domain, else spec.edge.base_domain); once the
// dashboard has expanded the subdomains, every route is a full hostname and is compared as one.
func (s *Spec) DuplicateRoute() error {
	seen := make(map[string]bool, len(s.Edge.Routes))
	for i, r := range s.Edge.Routes {
		id := r.Hostname
		key := "host\x00" + strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Hostname), "."))
		if r.Hostname == "" {
			ns := strings.TrimSpace(r.BaseDomain)
			if ns == "" {
				ns = strings.TrimSpace(s.Edge.BaseDomain)
			}
			id = r.Subdomain
			key = "sub\x00" + r.Subdomain + "\x00" + ns
		}
		key += "\x00" + strings.TrimRight(r.PathPrefix, "/")
		if seen[key] {
			return atf(fmt.Sprintf("spec.edge.routes[%d]", i), "edge route %q is declared twice — keep one", id+r.PathPrefix)
		}
		seen[key] = true
	}
	return nil
}

func (s *Spec) validateEdge() (err error) {
	entry := "" // the route being checked: an error without a path of its own is located there
	defer func() { err = at(entry, err) }()
	declared := map[string]bool{}
	for n := range s.Compose.Services {
		declared[n] = true
	}
	if err := validateBaseDomainName("edge", s.Edge.BaseDomain); err != nil {
		return at("spec.edge.base_domain", err)
	}
	for i, r := range s.Edge.Routes {
		entry = fmt.Sprintf("spec.edge.routes[%d]", i)
		id := r.Hostname
		if id == "" {
			id = r.Subdomain
		}
		if err := validateHostOrSubdomain("edge route "+id, r.Hostname, r.Subdomain, true); err != nil {
			return err
		}
		if err := validateBaseDomainName("edge route "+id, r.BaseDomain); err != nil {
			return at(entry+".base_domain", err)
		}
		if r.BaseDomain != "" && r.Subdomain == "" {
			return atf(entry+".base_domain", "edge route %q sets base_domain without a subdomain — base_domain only selects the namespace for the subdomain shorthand", id)
		}
		if !svcRe.MatchString(r.Service) {
			return atf(entry+".service", "edge route %q must name a valid service (upstream is a selector, never a literal dial target)", id)
		}
		if !declared[r.Service] {
			return atf(entry+".service", "edge route %q targets unknown service %q", id, r.Service)
		}
		if r.Port != 0 && controlPort(r.Port) {
			return atf(entry+".port", "edge route %q port %d is a reserved control-plane port", id, r.Port)
		}
		if r.UpstreamScheme != "" && r.UpstreamScheme != "http" && r.UpstreamScheme != "https" {
			return atf(entry+".upstream_scheme", "edge route %q upstream_scheme %q must be http or https", id, r.UpstreamScheme)
		}
		if !edge.ValidLB(r.LB) {
			return atf(entry+".lb", "edge route %q lb %q must be least_conn, round_robin, ip_hash or cookie", id, r.LB)
		}
		if r.CA != "" && !edgeCANameRe.MatchString(r.CA) {
			return atf(entry+".ca", "edge route %q ca %q must match [a-z][a-z0-9-]{0,30} (a CA defined in config.yaml edge.cas)", id, r.CA)
		}
	}
	// L4 (TCP/UDP) routes: the LB owns each listen port, replicas stay internal.
	l4Listen := map[string]bool{} // "proto:port" dedupe
	listenPorts := map[int]bool{}
	for i, r := range s.Edge.L4Routes {
		entry = fmt.Sprintf("spec.edge.l4_routes[%d]", i)
		if r.Protocol != "tcp" && r.Protocol != "udp" {
			return atf(entry+".protocol", "edge l4_route protocol %q must be tcp or udp", r.Protocol)
		}
		if r.Listen < 1 || r.Listen > 65535 {
			return atf(entry+".listen", "edge l4_route listen port %d is out of range", r.Listen)
		}
		if r.Listen == 80 || r.Listen == 443 {
			return atf(entry+".listen", "edge l4_route listen port %d is reserved for the HTTP edge", r.Listen)
		}
		if controlPort(r.Listen) {
			return atf(entry+".listen", "edge l4_route listen port %d is a reserved control-plane port", r.Listen)
		}
		key := fmt.Sprintf("%s:%d", r.Protocol, r.Listen)
		if l4Listen[key] {
			return atf(entry+".listen", "edge l4_route listen %d/%s is declared twice", r.Listen, r.Protocol)
		}
		l4Listen[key] = true
		listenPorts[r.Listen] = true
		if !svcRe.MatchString(r.Service) {
			return atf(entry+".service", "edge l4_route on %d must name a valid service", r.Listen)
		}
		if !declared[r.Service] {
			return atf(entry+".service", "edge l4_route on %d targets unknown service %q", r.Listen, r.Service)
		}
		if r.Port < 1 || r.Port > 65535 || controlPort(r.Port) {
			return atf(entry+".port", "edge l4_route on %d has an invalid or reserved upstream port %d", r.Listen, r.Port)
		}
		switch r.TLS {
		case "", "passthrough":
		case "terminate":
			return atf(entry+".tls", "edge l4_route on %d: tls: terminate is not yet supported (use passthrough)", r.Listen)
		default:
			return atf(entry+".tls", "edge l4_route on %d: tls %q must be passthrough", r.Listen, r.TLS)
		}
		switch r.LB {
		case "", "round_robin", "least_conn", "hash_client_ip":
		default:
			return atf(entry+".lb", "edge l4_route on %d: lb %q must be round_robin, least_conn, or hash_client_ip", r.Listen, r.LB)
		}
		switch r.Forward {
		case "", "proxy", "kernel":
		default:
			return atf(entry+".forward", "edge l4_route on %d: forward %q must be proxy or kernel", r.Listen, r.Forward)
		}
		if r.Kernel() {
			if r.LB != "" {
				return atf(entry+".lb", "edge l4_route on %d: forward: kernel serves one copy — remove lb", r.Listen)
			}
			if n := s.Compose.Services[r.Service].Replicas; n > 1 {
				return atf(entry+".forward", "edge l4_route on %d: forward: kernel needs service %q to run one copy (it sets replicas %d)", r.Listen, r.Service, n)
			}
			for _, sc := range s.Scaling {
				if sc.Service == r.Service && sc.Enabled {
					return atf(entry+".forward", "edge l4_route on %d: forward: kernel needs service %q to run one copy (disable its spec.scaling entry)", r.Listen, r.Service)
				}
			}
		}
	}
	entry = ""
	// A service may not publish a host port the L4 LB already owns (collision): the
	// LB binds it and fans to internal replicas.
	for name, svc := range s.Compose.Services {
		for _, p := range svc.Ports {
			if !p.Publish {
				continue
			}
			host := p.Internal
			if p.Published != 0 {
				host = p.Published
			}
			if listenPorts[host] {
				return atf(servicePath(name)+".ports", "service %q publishes host port %d, which is owned by an edge l4_route", name, host)
			}
		}
	}
	return nil
}

func (s *Spec) validateSetup() error {
	if s.Setup == nil {
		return nil
	}
	autoDeploy := s.Git != nil && s.Git.AutoDeploy
	ss := sandbox.ScriptSet{Script: s.Setup.Script, Trigger: s.Setup.Trigger, Produces: s.Setup.Produces}
	// ValidateShape: the capture-target rule is a rule for new input (validateNewInput).
	if err := ss.ValidateShape(autoDeploy); err != nil {
		return at("spec.setup", fmt.Errorf("spec.setup: %w", err))
	}
	return nil
}

func mountPath(p string) error {
	if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\n") {
		return fmt.Errorf("must be an absolute container path")
	}
	return nil
}

func relConfined(p string) error {
	if p == "" || filepath.IsAbs(p) || p == ".." ||
		strings.HasPrefix(p, "../") || strings.Contains(p, "/../") || strings.HasSuffix(p, "/..") ||
		strings.ContainsAny(p, "\x00\n") {
		return fmt.Errorf("must be a repo-relative, traversal-free path")
	}
	return nil
}

func validateExec(field, svc string, argv []string) error {
	for _, a := range argv {
		if a == "" {
			return fmt.Errorf("service %q %s has an empty argument", svc, field)
		}
		if strings.ContainsAny(a, "\x00\n") {
			return fmt.Errorf("service %q %s argument contains a control character", svc, field)
		}
	}
	return nil
}

func controlPort(p int) bool { return p == 9000 || p == 2019 || p == 2375 }
