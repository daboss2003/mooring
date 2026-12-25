// Package config loads and validates /etc/mooring/config.yaml — the root of
// trust (plan §5.1). Everything here is fail-closed: any precondition violation
// returns an error and the binary refuses to boot. No web route ever reads or
// writes this file; it is edited only over SSH.
package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/yamldiag"
	"gopkg.in/yaml.v3"
)

// edgeCANameRe constrains a named edge CA so it's a safe, referenceable identifier.
var edgeCANameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

// sha256HexRe is a SHA-256 as sha256sum prints it (edge.caddy_sha256).
var sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// edgeHostnameRe validates a full DNS name (FQDN, ≥2 labels, no wildcards) — same grammar
// as the definition/edge layers use, so edge.base_domain is validated identically.
var edgeHostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))+$`)

// subdomainLabelRe is a single RFC1123 DNS label (same grammar as the definition layer),
// used to validate admin.subdomain.
var subdomainLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// DefaultPath is where the root-of-trust config lives in production.
const DefaultPath = "/etc/mooring/config.yaml"

// EdgeMode is the managed/external switch (plan §3.1). Default managed.
type EdgeMode string

const (
	EdgeManaged  EdgeMode = "managed"
	EdgeExternal EdgeMode = "external"
)

// EditorMode gates how far the Caddy editor / compose importer may soften lints.
type EditorMode string

const (
	EditorStrict EditorMode = "strict"
	EditorReview EditorMode = "review"
)

// Config is the typed root-of-trust document. Secret-bearing fields are kept as
// plain strings here (the file itself is 0600 root:root) but are never echoed:
// String() is overridden to redact them.
type Config struct {
	// LoadWarnings are problems in config.yaml that were corrected instead of refusing to boot; serve logs
	// them at startup. Never read from YAML.
	LoadWarnings []string `yaml:"-"`

	BindAddr string `yaml:"bind_addr"`

	EncryptionKey         string `yaml:"encryption_key"`
	EncryptionKeyPrevious string `yaml:"encryption_key_previous"`
	// EncryptionKeyPreviousLeaked declares encryption_key_previous leaked: a key change from it moves the
	// encrypted values but never signs again, or accepts, what was signed with it. No effect without
	// encryption_key_previous.
	EncryptionKeyPreviousLeaked bool `yaml:"encryption_key_previous_leaked"`

	IPAllowlist    []string `yaml:"ip_allowlist"`
	TrustProxy     bool     `yaml:"trust_proxy"`
	TrustedProxies []string `yaml:"trusted_proxies"`

	Auth       AuthConfig    `yaml:"auth"`
	ExtraUsers []UserConfig  `yaml:"users"` // additional operators beyond the auth owner (RBAC)
	Edge       EdgeConfig    `yaml:"edge"`
	Admin      AdminConfig   `yaml:"admin"`
	Session    SessionConfig `yaml:"session"`
	Cookie     CookieConfig  `yaml:"cookie"`
	Docker     DockerConfig  `yaml:"docker"`
	Monitor    MonitorConfig `yaml:"monitor"`
	Git        GitConfig     `yaml:"git"`
	GitHub     GitHubConfig  `yaml:"github"`

	CaddyEditor       EditorBlock        `yaml:"caddy_editor"`
	ComposeValidation EditorBlock        `yaml:"compose_validation"`
	Setup             SetupConfig        `yaml:"setup"`
	Retention         RetentionConfig    `yaml:"retention"`
	Alerting          AlertingConfig     `yaml:"alerting"`
	Server            ServerConfig       `yaml:"server"`
	Backups           BackupConfig       `yaml:"backups"`
	SecurityLogs      SecurityLogsConfig `yaml:"security_logs"`

	DataDir string `yaml:"data_dir"`

	// SettingsLock freezes dashboard edits of the settings (v0.37.0): none (default), security (the
	// security-tier keys) or all. Stored dashboard values still apply; the root CLI still writes.
	// File-only.
	SettingsLock SettingsLock `yaml:"settings_lock"`

	// ProtectedProjects are Compose projects Mooring must never start/stop/
	// redeploy (the socket-proxy, and later the edge) — plan §3 protected set.
	ProtectedProjects []string `yaml:"protected_projects"`

	// derived, not from YAML
	parsedAllowlist []netip.Prefix
	parsedProxies   []netip.Prefix
	// fileKept are the newRules paths whose config.yaml value breaks the rule and is used as it is
	// (a load warning says so); Problems doesn't refuse them.
	fileKept map[string]bool
}

// ServerConfig configures the read-only "Server" tab (host inspection + cleanup).
// Both knobs are OPT-IN and default to off/empty: with no file_roots the file
// view is disabled entirely (fail-closed), and with no deb_cache_dir the old-.deb
// cleanup is unavailable. The host monitor (CPU/memory/disk/processes) needs no
// config. Secret/state paths (the data dir, config, keys, DB) are ALWAYS denied to
// the file view regardless of what's listed here — see internal/web.
type ServerConfig struct {
	// FileRoots are directories the operator may browse READ-ONLY in the Server
	// tab (e.g. an app's log dir). Each needs a stable name (used in the URL).
	FileRoots []ServerFileRoot `yaml:"file_roots"`
	// DebCacheDir is the directory the operator downloads Mooring .deb packages
	// into; the Server tab can delete OLD ones there (never the running version),
	// behind password+TOTP re-auth. Must be absolute. It also must be within the
	// service's writable paths for the delete to succeed (see docs).
	DebCacheDir string `yaml:"deb_cache_dir"`

	// VersionCheckEnabled controls the periodic self-update check: Mooring asks the
	// GitHub API whether a newer release exists and whether the RUNNING version is
	// affected by a published security advisory (→ a persistent banner + a CRITICAL
	// alert). It is ON by default (a *bool so "unset" means on); set it to false to
	// disable — then Mooring never contacts GitHub. When on it contacts ONLY
	// api.github.com and sends no telemetry payload.
	VersionCheckEnabled *bool `yaml:"version_check_enabled"`
	// VersionCheckInterval is how often to poll (default 6h; clamped to a 1h floor).
	VersionCheckInterval Duration `yaml:"version_check_interval"`

	// ImageScanEnabled controls periodic vulnerability scanning of each deployed app's
	// images + dependencies with Trivy (High/Critical → an alert; results on the Server
	// tab). ON by default (set false to disable). It is HEAVY — Trivy downloads a
	// vulnerability database and scanning uses CPU/RAM — so a small box may want it off.
	// The scanner never gets the Docker socket: upstream images are scanned from the
	// registry, build checkouts as a filesystem.
	ImageScanEnabled *bool `yaml:"image_scan_enabled"`
	// ImageScanInterval is how often to re-scan (default 24h; clamped to a 1h floor).
	// Re-scanning unchanged images matters — new CVEs are disclosed daily.
	ImageScanInterval Duration `yaml:"image_scan_interval"`

	// HostScanEnabled controls periodic vulnerability scanning of the HOST itself with Trivy: every
	// installed OS package (the dpkg/rpm database) plus the Go binaries Mooring runs (caddy, docker,
	// dockerd, containerd, runc, docker-proxy, the compose and buildx plugins, mooring). A NEW fixable
	// High/Critical → an alert; results on the Server tab. ON by default (a *bool: unset = on; set false to disable). It runs on
	// the image_scan_interval schedule in the same runner (one Trivy at a time) and is HEAVY like the
	// image scan. The scanner never gets the Docker socket: only those files are bind-mounted,
	// read-only, and nothing on the host is changed.
	HostScanEnabled *bool `yaml:"host_scan_enabled"`

	// ImageUpdateCheckEnabled controls periodic image-update detection for PULL-IMAGE app services
	// (a service that runs `image: postgres:16` rather than a git build). Mooring compares the
	// locally-pulled digest with the registry's current digest for that tag and, when they differ,
	// surfaces "update available" on the Server tab (and alerts once). It is the image-side analog of
	// the git poller's "update available". ON by default (a *bool: unset = on); set false to disable.
	// The check runs on the write-plane `docker` CLI with metadata-only commands (no layer pull) and
	// uses the host's configured registry auth — it never touches the read-plane socket-proxy.
	ImageUpdateCheckEnabled *bool `yaml:"image_update_check_enabled"`
	// ImageUpdateInterval is how often to re-check (default 24h; clamped to a 1h floor). Registry tags
	// move slowly and Docker Hub rate-limits anonymous pulls, so keep this in hours.
	ImageUpdateInterval Duration `yaml:"image_update_interval"`

	// DiskGCEnabled controls disk-pressure auto-reclaim: when disk usage crosses
	// DiskGCThreshold, Mooring reclaims DANGLING docker images + build cache (the superseded
	// builds that pile up as apps redeploy) and alerts. ON by default; safe because it only
	// removes unreferenced garbage — never a tagged/in-use image, a rollback (which rebuilds),
	// or any app data volume. Set false to disable.
	DiskGCEnabled *bool `yaml:"disk_gc_enabled"`
	// DiskGCThreshold is the disk-usage percent that triggers auto-reclaim (default 75,
	// clamped to [50, 95]).
	DiskGCThreshold int `yaml:"disk_gc_threshold"`

	// RouteErrorLogEnabled controls the per-route edge error log (the Errors tab): when on, Mooring
	// keeps the managed edge's access log flowing in-process and records each 4xx/5xx response per
	// route (24h TTL), and alerts on a route with a sustained server-error rate. ON by default (a
	// *bool: unset = on). It costs one JSON parse per request; set it false on a very high-traffic
	// edge that doesn't want that, or if the edge isn't managed (then it does nothing anyway).
	RouteErrorLogEnabled *bool `yaml:"route_error_log_enabled"`

	// ServiceLogEnabled controls capturing + retaining each running service's own container output
	// (stdout/stderr) for the per-service log search. ON by default (a *bool: unset = on). Output is
	// kept in 0600 files under the data dir (48h / 2000 lines per service unless the service's
	// mooring.yaml `logs:` asks for more), readable only by an authenticated operator. It writes the
	// app's own output to disk, which may contain secrets the app prints; set false to disable, which
	// also removes the captured files on the next start.
	ServiceLogEnabled *bool `yaml:"service_log_enabled"`
	// ServiceLogMaxRetain caps any service's `logs.retain` (default 30d, 1h–365d).
	ServiceLogMaxRetain Duration `yaml:"service_log_max_retain"`
	// ServiceLogMaxLines caps any service's `logs.max_lines` (default 200000, 100–10000000).
	ServiceLogMaxLines int `yaml:"service_log_max_lines"`
	// ServiceLogMaxDiskMB is the on-disk budget for all captured service logs together; past it the
	// oldest files are removed first (default 2048, 64–102400).
	ServiceLogMaxDiskMB int `yaml:"service_log_max_disk_mb"`

	// BuildCacheKeepEnabled controls automatic reclamation of Docker/BuildKit build cache
	// after a build-deploy. Mooring's generated multi-stage Dockerfiles emit a unique,
	// single-use runtime layer per deploy (`COPY --chown=<uid> --from=build /app /app`),
	// so the cache grows without bound; Mooring runs `docker builder prune
	// --keep-storage` to cap it — evicting the least-recently-used (stale) entries while
	// keeping recent, reusable cache (e.g. the dependency-install layer) warm. ON by
	// default (a *bool: unset = on); set false to disable — then Mooring never prunes.
	BuildCacheKeepEnabled *bool `yaml:"build_cache_keep_enabled"`
	// BuildCacheKeep is how much of the most-recently-used build cache to KEEP when pruning
	// (default "5GB"). A size like "2GB"/"512MB". Smaller = less disk, colder rebuilds.
	BuildCacheKeep string `yaml:"build_cache_keep"`

	// BuildConcurrency controls how a deploy builds an app's build services: "auto" (default) builds
	// them one at a time on a host with 2 CPUs or fewer and together otherwise; "serial" always one at
	// a time; "parallel" always together. Building several images at once on a small box starves the
	// running apps of CPU.
	BuildConcurrency string `yaml:"build_concurrency"`

	// StartGate paces the container starts the scaler and self-heal make: one at a time, each waiting
	// until the previous start is healthy (or, without a healthcheck, past its start-up CPU burst) and
	// the host has CPU headroom.
	StartGate StartGateConfig `yaml:"start_gate"`
}

// StartGateConfig tunes the start gate (server.start_gate). Unset values take the defaults.
type StartGateConfig struct {
	Enabled      *bool    `yaml:"enabled"`        // default true
	CPUBusyPct   int      `yaml:"cpu_busy_pct"`   // host CPU % that defers starts; default 85
	SettleGrace  Duration `yaml:"settle_grace"`   // minimum start-up time without a healthcheck; default 30s
	CPUSettlePct int      `yaml:"cpu_settle_pct"` // % of one core below which it has settled; default 50
	MaxSettle    Duration `yaml:"max_settle"`     // longest one start holds others back; default 3m
	MaxWait      Duration `yaml:"max_wait"`       // longest one action waits for CPU; default 10m

	// Rollouts (deploys, rollbacks, app and service start/restart/redeploy, certificate renewals).
	DeployWait    *Duration `yaml:"deploy_wait"`    // total wait for CPU or other starts per rollout; default 2m; 0s = none
	ServiceSettle Duration  `yaml:"service_settle"` // longest wait for one service to become healthy; default 15m
	RolloutBudget Duration  `yaml:"rollout_budget"` // total pacing per rollout, then the rest start unpaced; default 45m
}

// StartGateSettings are the start gate's settings with defaults applied.
type StartGateSettings struct {
	Enabled                         bool
	CPUBusyPct, CPUSettlePct        float64
	SettleGrace, MaxSettle, MaxWait time.Duration

	DeployWait, ServiceSettle, RolloutBudget time.Duration
}

// StartGateSettings resolves server.start_gate.
func (s ServerConfig) StartGateSettings() StartGateSettings {
	g := s.StartGate
	out := StartGateSettings{
		Enabled: g.Enabled == nil || *g.Enabled, CPUBusyPct: 85, CPUSettlePct: 50,
		SettleGrace: 30 * time.Second, MaxSettle: 3 * time.Minute, MaxWait: 10 * time.Minute,
		DeployWait: 2 * time.Minute, ServiceSettle: 15 * time.Minute, RolloutBudget: 45 * time.Minute,
	}
	if g.CPUBusyPct > 0 {
		out.CPUBusyPct = float64(g.CPUBusyPct)
	}
	if g.CPUSettlePct > 0 {
		out.CPUSettlePct = float64(g.CPUSettlePct)
	}
	if g.SettleGrace > 0 {
		out.SettleGrace = g.SettleGrace.D()
	}
	if g.MaxSettle > 0 {
		out.MaxSettle = g.MaxSettle.D()
	}
	if g.MaxWait > 0 {
		out.MaxWait = g.MaxWait.D()
	}
	if g.DeployWait != nil {
		out.DeployWait = g.DeployWait.D()
	}
	if g.ServiceSettle > 0 {
		out.ServiceSettle = g.ServiceSettle.D()
	}
	if g.RolloutBudget > 0 {
		out.RolloutBudget = g.RolloutBudget.D()
	}
	return out
}

// validate reports out-of-range server.start_gate values (unset = default). pairDecided is false
// in the file phase while config.yaml leaves settle_grace or max_settle to the dashboard settings:
// the two are then compared in the effective config.
func (g StartGateConfig) validate(add addFn, pairDecided bool) {
	const at = "server.start_gate."
	if s := (ServerConfig{StartGate: g}).StartGateSettings(); s.SettleGrace > s.MaxSettle && pairDecided {
		add(at+"settle_grace", "server.start_gate.settle_grace: must not exceed max_settle")
	}
	if g.CPUBusyPct != 0 && (g.CPUBusyPct < 10 || g.CPUBusyPct > 100) {
		add(at+"cpu_busy_pct", "server.start_gate.cpu_busy_pct: must be between 10 and 100")
	}
	if g.CPUSettlePct != 0 && (g.CPUSettlePct < 1 || g.CPUSettlePct > 1000) {
		add(at+"cpu_settle_pct", "server.start_gate.cpu_settle_pct: must be between 1 and 1000")
	}
	if g.SettleGrace < 0 || g.SettleGrace.D() > 10*time.Minute {
		add(at+"settle_grace", "server.start_gate.settle_grace: must be between 0s and 10m")
	}
	if g.MaxSettle != 0 && (g.MaxSettle.D() < 10*time.Second || g.MaxSettle.D() > 30*time.Minute) {
		add(at+"max_settle", "server.start_gate.max_settle: must be between 10s and 30m")
	}
	if g.MaxWait != 0 && (g.MaxWait.D() < time.Minute || g.MaxWait.D() > 2*time.Hour) {
		add(at+"max_wait", "server.start_gate.max_wait: must be between 1m and 2h")
	}
	if g.DeployWait != nil && (*g.DeployWait < 0 || g.DeployWait.D() > 30*time.Minute) {
		add(at+"deploy_wait", "server.start_gate.deploy_wait: must be between 0s and 30m")
	}
	if g.ServiceSettle != 0 && (g.ServiceSettle.D() < 30*time.Second || g.ServiceSettle.D() > time.Hour) {
		add(at+"service_settle", "server.start_gate.service_settle: must be between 30s and 1h")
	}
	if g.RolloutBudget != 0 && (g.RolloutBudget.D() < time.Minute || g.RolloutBudget.D() > 3*time.Hour) {
		add(at+"rollout_budget", "server.start_gate.rollout_budget: must be between 1m and 3h")
	}
}

// BuildsOneAtATime reports whether a deploy should build its services one at a time on a host with
// ncpu CPUs (see BuildConcurrency).
func (s ServerConfig) BuildsOneAtATime(ncpu int) bool {
	switch strings.TrimSpace(s.BuildConcurrency) {
	case "serial":
		return true
	case "parallel":
		return false
	default: // "auto" or unset
		return ncpu <= 2
	}
}

// VersionCheckOn reports whether the self-update check is enabled (default on).
func (s ServerConfig) VersionCheckOn() bool {
	return s.VersionCheckEnabled == nil || *s.VersionCheckEnabled
}

// ImageScanOn reports whether app vulnerability scanning is enabled (default on).
func (s ServerConfig) ImageScanOn() bool {
	return s.ImageScanEnabled == nil || *s.ImageScanEnabled
}

// HostScanOn reports whether the host vulnerability scan is enabled (default on).
func (s ServerConfig) HostScanOn() bool {
	return s.HostScanEnabled == nil || *s.HostScanEnabled
}

// RouteErrorLogOn reports whether the per-route edge error log is enabled (default on).
func (s ServerConfig) RouteErrorLogOn() bool {
	return s.RouteErrorLogEnabled == nil || *s.RouteErrorLogEnabled
}

// ImageUpdateCheckOn reports whether image-update detection is enabled (default on).
func (s ServerConfig) ImageUpdateCheckOn() bool {
	return s.ImageUpdateCheckEnabled == nil || *s.ImageUpdateCheckEnabled
}

// ServiceLogOn reports whether per-service log capture/retention is enabled (default on).
func (s ServerConfig) ServiceLogOn() bool {
	return s.ServiceLogEnabled == nil || *s.ServiceLogEnabled
}

// Service log retention ceilings and their defaults/bounds (server.service_log_max_*).
const (
	DefaultServiceLogMaxRetain = 30 * 24 * time.Hour
	DefaultServiceLogMaxLines  = 200_000
	DefaultServiceLogMaxDiskMB = 2048

	serviceLogMaxRetainMin = time.Hour
	serviceLogMaxRetainMax = 365 * 24 * time.Hour
	serviceLogMaxLinesMin  = 100
	serviceLogMaxLinesMax  = 10_000_000
	serviceLogMaxDiskMBMin = 64
	serviceLogMaxDiskMBMax = 102_400
)

// ServiceLogLimits are the server-wide ceilings on captured service logs, defaults applied.
type ServiceLogLimits struct {
	MaxRetain    time.Duration // longest `logs.retain` any service gets
	MaxLines     int           // most `logs.max_lines` any service gets
	MaxDiskBytes int64         // total on-disk budget for every service's captured logs
}

// ServiceLogLimits resolves server.service_log_max_retain / _max_lines / _max_disk_mb.
func (s ServerConfig) ServiceLogLimits() ServiceLogLimits {
	out := ServiceLogLimits{
		MaxRetain:    DefaultServiceLogMaxRetain,
		MaxLines:     DefaultServiceLogMaxLines,
		MaxDiskBytes: int64(DefaultServiceLogMaxDiskMB) << 20,
	}
	if s.ServiceLogMaxRetain > 0 {
		out.MaxRetain = s.ServiceLogMaxRetain.D()
	}
	if s.ServiceLogMaxLines > 0 {
		out.MaxLines = s.ServiceLogMaxLines
	}
	if s.ServiceLogMaxDiskMB > 0 {
		out.MaxDiskBytes = int64(s.ServiceLogMaxDiskMB) << 20
	}
	return out
}

// validateServiceLogLimits reports out-of-range ceilings (0 / unset = default).
func (s ServerConfig) validateServiceLogLimits(add addFn) {
	if d := s.ServiceLogMaxRetain.D(); d != 0 && (d < serviceLogMaxRetainMin || d > serviceLogMaxRetainMax) {
		add("server.service_log_max_retain", "server.service_log_max_retain: must be between 1h and 365d")
	}
	if n := s.ServiceLogMaxLines; n != 0 && (n < serviceLogMaxLinesMin || n > serviceLogMaxLinesMax) {
		add("server.service_log_max_lines", "server.service_log_max_lines: must be between %d and %d", serviceLogMaxLinesMin, serviceLogMaxLinesMax)
	}
	if n := s.ServiceLogMaxDiskMB; n != 0 && (n < serviceLogMaxDiskMBMin || n > serviceLogMaxDiskMBMax) {
		add("server.service_log_max_disk_mb", "server.service_log_max_disk_mb: must be between %d and %d", serviceLogMaxDiskMBMin, serviceLogMaxDiskMBMax)
	}
}

// DiskGCOn reports whether disk-pressure auto-reclaim is enabled (default ON). When disk
// crosses the threshold Mooring reclaims DANGLING docker images + build cache (safe garbage —
// never a tagged/in-use image or any app data) and alerts. Set false to disable.
func (s ServerConfig) DiskGCOn() bool {
	return s.DiskGCEnabled == nil || *s.DiskGCEnabled
}

// DiskGCThresholdPct is the disk-usage percentage that triggers auto-reclaim (default 75,
// clamped to [50, 95] so it can neither thrash nor wait until the disk is already full).
func (s ServerConfig) DiskGCThresholdPct() int {
	t := s.DiskGCThreshold
	if t == 0 {
		t = 75
	}
	if t < 50 {
		t = 50
	}
	if t > 95 {
		t = 95
	}
	return t
}

// BackupConfig configures scheduled, encrypted app-data backups (OPT-IN, default off). When
// Enabled, the scheduler snapshots every app's data volumes on Schedule (encrypted with the
// master key), keeps Retention snapshots per target, and — if S3 is set — also uploads each
// snapshot off-box. Credentials live HERE (operator config, the root of trust), never in an
// app repo, so a repo can never name an exfil bucket or hold keys.
type BackupConfig struct {
	Enabled     bool      `yaml:"enabled"`
	Schedule    Duration  `yaml:"schedule"`     // default 24h; clamped to a 1h floor
	Retention   int       `yaml:"retention"`    // keep N most-recent per target; default 7
	HelperImage string    `yaml:"helper_image"` // image with `tar` for volume snapshots; default below
	S3          *BackupS3 `yaml:"s3,omitempty"` // optional off-box destination
}

// BackupS3 is the optional off-box object-store destination for backups (S3/MinIO/R2/B2).
type BackupS3 struct {
	Bucket          string `yaml:"bucket"`
	Endpoint        string `yaml:"endpoint"` // host[:port], e.g. s3.us-east-1.amazonaws.com
	Region          string `yaml:"region"`
	AccessKeyID     string `yaml:"access_key_id"`
	SecretAccessKey string `yaml:"secret_access_key"`
	Prefix          string `yaml:"prefix"`     // optional key prefix, e.g. "mooring/"
	PathStyle       *bool  `yaml:"path_style"` // default true (S3-compatible endpoints)
	Insecure        bool   `yaml:"insecure"`   // allow http:// (private MinIO); default https
}

// defaultBackupHelperImage is busybox 1.36 pinned by its multi-arch index digest (linux/amd64,
// linux/arm64/v8): the same image as dockerexec.ReconcileHelperImage.
const defaultBackupHelperImage = "busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"

// imageRefRe is an image reference: an optional registry host (with an optional port), lowercase path
// components, an optional tag and an optional sha256 digest. It can't start with '-'.
var imageRefRe = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*(?::[0-9]+)?/)?` +
	`[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*` +
	`(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[a-f0-9]{64})?$`)

// BackupsOn reports whether scheduled app-data backups are enabled (default off).
func (c *Config) BackupsOn() bool { return c.Backups.Enabled }

// BackupSchedule is the interval between backup runs (default 24h, 1h floor).
func (c *Config) BackupSchedule() time.Duration {
	d := time.Duration(c.Backups.Schedule)
	if d <= 0 {
		d = 24 * time.Hour
	}
	if d < time.Hour {
		d = time.Hour
	}
	return d
}

// BackupRetention is how many snapshots to keep per target (default 7, min 1).
func (c *Config) BackupRetention() int {
	if c.Backups.Retention <= 0 {
		return 7
	}
	return c.Backups.Retention
}

// BackupHelperImage is the image (with tar) used for volume snapshots/restores.
func (c *Config) BackupHelperImage() string {
	if strings.TrimSpace(c.Backups.HelperImage) != "" {
		return c.Backups.HelperImage
	}
	return defaultBackupHelperImage
}

// BuildCacheGCOn reports whether automatic build-cache reclamation is enabled (default on).
func (s ServerConfig) BuildCacheGCOn() bool {
	return s.BuildCacheKeepEnabled == nil || *s.BuildCacheKeepEnabled
}

// buildCacheKeepRe validates a `docker builder prune --keep-storage` size ("10GB",
// "512MB", or a raw byte count) — a defensive check so a typo can't break the prune.
// No interior whitespace: docker's size parser wants "5GB", not "5 GB", so a spaced
// value is rejected here and falls back to the default (a working prune) rather than
// reaching docker and erroring.
var buildCacheKeepRe = regexp.MustCompile(`(?i)^[0-9]+(\.[0-9]+)?(b|kb|mb|gb|tb|kib|mib|gib|tib)?$`)

// BuildCacheKeepSize returns the validated keep-storage size, defaulting to "5GB" when
// unset or malformed. It is passed as a discrete argv element (never a shell string).
func (s ServerConfig) BuildCacheKeepSize() string {
	v := strings.TrimSpace(s.BuildCacheKeep)
	if v == "" || !buildCacheKeepRe.MatchString(v) {
		return "5GB"
	}
	return v
}

// ServerFileRoot is one named, browsable directory.
type ServerFileRoot struct {
	Name string `yaml:"name"` // [a-z0-9][a-z0-9-]{0,30}; used in the URL/UI
	Path string `yaml:"path"` // absolute directory path
}

// serverRootNameRe constrains a file-root name to a safe slug (URL/UI key).
var serverRootNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

// validateServer reports problems in the Server-tab config shape. Existence/containment of the
// paths is enforced at use time in internal/web (fail-closed), so this only
// rejects obviously-malformed config: bad root names, duplicates, and
// non-absolute paths.
func (c *Config) validateServer(add addFn, decided func(path string) bool) {
	seen := map[string]bool{}
	for i, r := range c.Server.FileRoots {
		at := fmt.Sprintf("server.file_roots[%d]", i)
		if !serverRootNameRe.MatchString(r.Name) {
			add(at+".name", "%s.name: must match [a-z0-9][a-z0-9-]{0,30}", at)
		}
		if seen[r.Name] {
			add(at+".name", "%s.name: duplicate name", at)
		}
		seen[r.Name] = true
		if !filepath.IsAbs(r.Path) {
			add(at+".path", "%s.path: must be absolute", at)
		}
	}
	if c.Server.DebCacheDir != "" && !filepath.IsAbs(c.Server.DebCacheDir) {
		add("server.deb_cache_dir", "server.deb_cache_dir: must be absolute")
	}
	switch strings.TrimSpace(c.Server.BuildConcurrency) {
	case "", "auto", "serial", "parallel":
	default:
		add("server.build_concurrency", "server.build_concurrency: must be auto, serial or parallel")
	}
	c.Server.validateServiceLogLimits(add)
	c.Server.StartGate.validate(add, decided("server.start_gate.settle_grace") && decided("server.start_gate.max_settle"))
}

// IsProtectedProject reports whether a compose project is in the protected set.
func (c *Config) IsProtectedProject(project string) bool {
	for _, p := range c.ProtectedProjects {
		if p == project {
			return true
		}
	}
	return false
}

// AuthConfig holds the PRIMARY operator's credentials — always an owner. Additional operators
// go in the top-level `users:` list (see UserConfig). With no `users:`, Mooring is single-user
// exactly as before.
type AuthConfig struct {
	Username     string `yaml:"username"`
	PasswordHash string `yaml:"password_hash"`
	TOTPSecret   string `yaml:"totp_secret"`
}

// Role is an operator's authorization tier. owner does everything (deploy + all Tier-1:
// keys/reveal/setup/delete/tokens/trust); deployer can deploy, roll back, and edit an app's
// env/config/scaling; viewer is read-only.
type Role string

const (
	RoleOwner    Role = "owner"
	RoleDeployer Role = "deployer"
	RoleViewer   Role = "viewer"
)

func validRole(r Role) bool { return r == RoleOwner || r == RoleDeployer || r == RoleViewer }

// Can reports whether a role is permitted a capability tier: "view" (all roles), "deploy"
// (deployer + owner), or "admin" (owner only). Fail-closed on an unknown tier.
func (r Role) Can(perm string) bool {
	switch perm {
	case "view":
		return r == RoleViewer || r == RoleDeployer || r == RoleOwner
	case "deploy":
		return r == RoleDeployer || r == RoleOwner
	case "admin":
		return r == RoleOwner
	}
	return false
}

// UserConfig is one ADDITIONAL operator (beyond the `auth:` owner). Credentials are minted the
// same way (`mooring hash-password` / `mooring gen-totp`) and pasted under `users:`.
type UserConfig struct {
	Username     string `yaml:"username"`
	PasswordHash string `yaml:"password_hash"`
	TOTPSecret   string `yaml:"totp_secret"`
	Role         Role   `yaml:"role"`
}

// User is a resolved operator identity (the auth owner + each `users:` entry).
type User struct {
	Username     string
	PasswordHash string
	TOTPSecret   string
	Role         Role
}

// Users returns every operator: the `auth:` block as an OWNER first, then the `users:` entries.
func (c *Config) Users() []User {
	out := []User{{Username: c.Auth.Username, PasswordHash: c.Auth.PasswordHash, TOTPSecret: c.Auth.TOTPSecret, Role: RoleOwner}}
	for _, u := range c.ExtraUsers {
		out = append(out, User(u))
	}
	return out
}

// EdgeConfig configures the managed edge (plan §3.1, §6).
type EdgeConfig struct {
	Mode      EdgeMode `yaml:"mode"`
	ACMEEmail string   `yaml:"acme_email"`
	ACMECA    string   `yaml:"acme_ca"`
	CAs       []EdgeCA `yaml:"cas"` // extra named issuers (private CAs) routes/cert-bindings can opt into by name
	// BaseDomain is the namespace root for the subdomain shorthand: a route or cert_binding
	// that sets `subdomain: mqtt` (instead of a full hostname) is expanded to
	// mqtt.<base_domain> at deploy time. The operator points a SINGLE wildcard DNS record
	// (*.<base_domain> → this server) and every declared subdomain resolves. "" disables the
	// shorthand (full hostnames still work). Must be a FQDN, no wildcards.
	BaseDomain string `yaml:"base_domain"`
	// DNS01, when set, issues a single *.<base_domain> WILDCARD certificate via ACME DNS-01
	// (instead of a per-subdomain HTTP-01 cert each) — one cert for every subdomain, no
	// per-name rate limits, and it works for names that aren't HTTP-reachable. It REQUIRES a
	// caddy binary with your DNS provider's module compiled in (vanilla Caddy has none —
	// build one with xcaddy). Optional; leave unset to keep per-subdomain HTTP-01.
	DNS01 *EdgeDNS01 `yaml:"dns01,omitempty"`
	// DNS01Credentials are named DNS provider credentials (v0.37.0). A dns01 block refers to one by
	// name (`credential:`) instead of carrying provider + api_token itself; dashboard settings can
	// only refer by name. File-only: the tokens never leave config.yaml.
	DNS01Credentials []EdgeDNS01Credential `yaml:"dns01_credentials,omitempty"`
	// CatchAll is the OPERATOR CONSENT for a catch-all route on the DEFAULT namespace: an app may
	// declare `subdomain: "*"` on this base_domain only when this is true (and dns01 is set). Off by
	// default — one app claiming "everything else" in a shared namespace needs the root of trust to
	// agree, exactly like base_domains whitelists the apexes themselves. See EdgeBaseDomain.CatchAll.
	CatchAll bool `yaml:"catch_all,omitempty"`
	// BaseDomains are ADDITIONAL, named subdomain namespaces on top of the default base_domain
	// above. Colocated apps (e.g. prod + staging on one box) each opt into one BY NAME so both
	// can keep the `subdomain:` shorthand under their own apex without a route collision. The
	// scalar base_domain stays the DEFAULT (unnamed) namespace — this is purely additive, and
	// mirrors how the scalar acme_ca coexists with the named `cas` list. Declared ONLY here in
	// the root-of-trust config; an app references a name and can never introduce an apex.
	BaseDomains      []EdgeBaseDomain `yaml:"base_domains,omitempty"`
	ApplyProbeWindow Duration         `yaml:"apply_probe_window"`
	L4Enabled        bool             `yaml:"l4_enabled"`      // own a managed L4 (TCP/UDP) load balancer (nginx-stream)
	L4NginxDigest    string           `yaml:"l4_nginx_digest"` // pinned SHA-256 of the nginx binary (optional)
	// CaddySHA256 pins the Mooring-owned Caddy download (64 lower-case hex, sha256sum of the build):
	// setup, the plugin install at start and the build refresh refuse a download with another
	// SHA-256 before running it. Empty = no pin. File-only.
	CaddySHA256 string `yaml:"caddy_sha256,omitempty"`
	// TrustedProxies are the proxies in front of the managed edge (a CDN or load balancer): CIDRs,
	// IP addresses and preset names (cloudflare). A request whose TCP peer is in one of them gets
	// its client address from ClientIPHeader, and apps receive that address as X-Forwarded-For.
	// Empty = no proxy is trusted (X-Forwarded-For is the TCP peer). Managed mode only, and only
	// here: a trusted proxy chooses the client address every app on the server sees.
	TrustedProxies []string `yaml:"trusted_proxies"`
	// ClientIPHeader names the header a trusted proxy's client address is read from (parsed right to
	// left: the last address outside TrustedProxies). Only valid with TrustedProxies. Default when
	// TrustedProxies is set: CF-Connecting-IP if the cloudflare preset is listed, else
	// X-Forwarded-For (edgeDefaultClientIPHeader).
	ClientIPHeader string `yaml:"client_ip_header"`
}

// defaultApplyProbeWindow is edge.apply_probe_window when unset or 0s (defaultApplyProbeWindowText
// as a warning writes it).
const (
	defaultApplyProbeWindow     = 20 * time.Second
	defaultApplyProbeWindowText = "20s"
)

// edgeTrustedProxyPresets maps the preset names edge.trusted_proxies accepts to the client IP
// header each defaults to. The ranges live in internal/edge (cdnranges.go), which re-validates
// every entry at render; a config test checks both tables match.
var edgeTrustedProxyPresets = map[string]string{"cloudflare": "CF-Connecting-IP"}

// edgeDefaultClientIPHeader is edge.client_ip_header when unset: the header of the first listed
// preset, else X-Forwarded-For. Same rule as edge.DefaultClientIPHeader.
func edgeDefaultClientIPHeader(trustedProxies []string) string {
	for _, e := range trustedProxies {
		if h := edgeTrustedProxyPresets[strings.TrimSpace(e)]; h != "" {
			return h
		}
	}
	return "X-Forwarded-For"
}

// validateEdgeTrustedProxy accepts a CIDR, an IP address (no zone) or a preset name, and refuses a
// prefix that contains every address of its family. Same rule as edge.ParseTrustedProxy. Its error
// is a validation message: it says what is expected and never quotes the entry.
func validateEdgeTrustedProxy(s string) error {
	e := strings.TrimSpace(s)
	if e == "" {
		return errors.New("empty entry")
	}
	if _, ok := edgeTrustedProxyPresets[e]; ok {
		return nil
	}
	p, err := parsePrefix(e)
	if err != nil || strings.Contains(e, "%") {
		return errors.New("must be a CIDR, an IP address or a preset (cloudflare)")
	}
	if p.Bits() == 0 {
		return errors.New("trusts every address (any client could set its own address)")
	}
	return nil
}

// edgeClientIPHeaderRe is the accepted edge.client_ip_header syntax: letters, digits and '-'.
var edgeClientIPHeaderRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)

// edgeNonClientIPHeaders never carry a client address (Forwarded uses for= syntax, which Caddy
// doesn't parse). Same list as edge.ValidateClientIPHeader.
var edgeNonClientIPHeaders = []string{"Host", "Forwarded", "Cookie", "Authorization", "Proxy-Authorization", "Connection", "Content-Length", "Transfer-Encoding", "Upgrade"}

func validateEdgeClientIPHeader(h string) error {
	if !edgeClientIPHeaderRe.MatchString(h) {
		return errors.New("must be a header name (letters, digits and '-', at most 64)")
	}
	for _, n := range edgeNonClientIPHeaders {
		if strings.EqualFold(h, n) {
			return errors.New("must be a header that carries a client address (not " + strings.Join(edgeNonClientIPHeaders, ", ") + ")")
		}
	}
	return nil
}

// EdgeBaseDomain is a NAMED subdomain namespace — an additional apex the operator declares so
// colocated apps can each use the `subdomain:` shorthand under their own root. An app (or a
// single route/cert_binding) opts in by Name; unset = the default scalar edge.base_domain.
// Declared ONLY in the root-of-trust config (an app repo must never introduce an apex). Domain
// must be a bare FQDN (no wildcards). DNS01, when set, issues a *.<Domain> wildcard cert via
// ACME DNS-01 for THIS namespace (Phase 2 wires the issuance).
type EdgeBaseDomain struct {
	Name   string     `yaml:"name"`   // [a-z][a-z0-9-]{0,30}; referenced as `base_domain: <name>`
	Domain string     `yaml:"domain"` // the apex FQDN, e.g. staging.example.com
	DNS01  *EdgeDNS01 `yaml:"dns01,omitempty"`
	// CatchAll is the OPERATOR CONSENT for a catch-all route on this namespace: an app may declare
	// `subdomain: "*"` under this namespace only when this is true (and DNS01 is set). Off by default.
	CatchAll bool `yaml:"catch_all,omitempty"`
}

// EdgeCA is an additional ACME issuer — a private/internal CA (e.g. step-ca). A
// mooring.yaml edge route or cert binding opts into it by Name; everything else keeps
// using the default edge.acme_ca. Defined ONLY here in the root-of-trust config (an app
// repo must never be able to introduce a trusted CA).
type EdgeCA struct {
	Name         string `yaml:"name"`          // [a-z][a-z0-9-]{0,30}; referenced as `ca: <name>`
	DirectoryURL string `yaml:"directory_url"` // the ACME directory URL (https)
	Email        string `yaml:"email"`         // optional ACME contact; falls back to acme_email
	TrustedRoot  string `yaml:"trusted_root"`  // optional PEM file Caddy trusts for the CA's OWN https
}

// EdgeDNS01 configures the optional *.<base_domain> wildcard cert via ACME DNS-01. Provider
// is the Caddy DNS module name (e.g. "cloudflare", "digitalocean", "route53"); APIToken is
// the provider credential (secret-bearing — redacted, and never leaves this box except to the
// DNS provider via the caddy child). The module must be compiled into the caddy binary.
type EdgeDNS01 struct {
	Provider string `yaml:"provider"`
	APIToken string `yaml:"api_token"`
	// Credential names an edge.dns01_credentials entry (v0.37.0). Set either Credential or
	// Provider + APIToken. After a load, Provider and APIToken hold the named credential's values
	// (resolveDNS01Credentials), so readers of Provider/APIToken need no change.
	Credential string `yaml:"credential,omitempty"`

	fromCredential bool // Provider and APIToken were filled from Credential (not written inline)
}

// EdgeDNS01Credential is one named DNS provider credential (edge.dns01_credentials, v0.37.0).
type EdgeDNS01Credential struct {
	Name     string `yaml:"name"`
	Provider string `yaml:"provider"`
	APIToken string `yaml:"api_token"`
}

// dnsProviderRe constrains a Caddy DNS provider module name to a safe identifier.
var dnsProviderRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,40}$`)

// dnsCredentialNameRe is the name of an edge.dns01_credentials entry (the grammar of edge.cas names).
var dnsCredentialNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

// dns01CredentialByName returns the edge.dns01_credentials entry called name.
func (c *Config) dns01CredentialByName(name string) (EdgeDNS01Credential, bool) {
	for _, cr := range c.Edge.DNS01Credentials {
		if cr.Name == name {
			return cr, true
		}
	}
	return EdgeDNS01Credential{}, false
}

// dns01Blocks are the config's dns01 blocks with the key path each is written at.
func (c *Config) dns01Blocks() (blocks []*EdgeDNS01, at []string) {
	if c.Edge.DNS01 != nil {
		blocks, at = append(blocks, c.Edge.DNS01), append(at, "edge.dns01")
	}
	for i, b := range c.Edge.BaseDomains {
		if b.DNS01 != nil {
			blocks, at = append(blocks, b.DNS01), append(at, fmt.Sprintf("edge.base_domains[%d].dns01", i))
		}
	}
	return blocks, at
}

// resolveDNS01Credentials fills Provider and APIToken of every dns01 block that names a credential
// (and writes neither itself) from that edge.dns01_credentials entry. A block that also writes them,
// or names no entry, is left as it is: Problems refuses it.
func (c *Config) resolveDNS01Credentials() {
	blocks, _ := c.dns01Blocks()
	for _, d := range blocks {
		if d.Credential == "" || d.fromCredential || d.Provider != "" || d.APIToken != "" {
			continue
		}
		if cr, ok := c.dns01CredentialByName(d.Credential); ok {
			d.Provider, d.APIToken, d.fromCredential = cr.Provider, cr.APIToken, true
		}
	}
}

// dns01CredentialProblems checks edge.dns01_credentials and the dns01 blocks that name an entry. A
// block written inline (no credential) is checked where it is written.
func (c *Config) dns01CredentialProblems(add addFn) {
	seen := map[string]bool{}
	for i, cr := range c.Edge.DNS01Credentials {
		at := fmt.Sprintf("edge.dns01_credentials[%d]", i)
		if !dnsCredentialNameRe.MatchString(cr.Name) {
			add(at+".name", "%s.name: must match [a-z][a-z0-9-]{0,30}", at)
		} else if seen[cr.Name] {
			add(at+".name", "%s.name: duplicate name", at)
		}
		seen[cr.Name] = true
		if !dnsProviderRe.MatchString(strings.TrimSpace(cr.Provider)) {
			add(at+".provider", "%s.provider: must be a caddy DNS module name [a-z0-9._-] (e.g. cloudflare)", at)
		}
		if strings.TrimSpace(cr.APIToken) == "" {
			add(at+".api_token", "%s.api_token is required", at)
		}
	}
	blocks, at := c.dns01Blocks()
	for i, d := range blocks {
		switch {
		case d.Credential == "":
		case !d.fromCredential && (d.Provider != "" || d.APIToken != ""):
			add(at[i], "%s: set credential, or provider and api_token, not both", at[i])
		case !d.fromCredential:
			add(at[i]+".credential", "%s.credential: names no edge.dns01_credentials entry", at[i])
		}
	}
}

// dns01Inline reports whether d's provider and api_token are its own to check (not a credential's).
func dns01Inline(d *EdgeDNS01) bool { return d.Credential == "" }

// EdgeCAByName returns the configured CA with the given name.
func (c *Config) EdgeCAByName(name string) (EdgeCA, bool) {
	for _, ca := range c.Edge.CAs {
		if ca.Name == name {
			return ca, true
		}
	}
	return EdgeCA{}, false
}

// HasEdgeCA reports whether a named edge CA is configured.
func (c *Config) HasEdgeCA(name string) bool { _, ok := c.EdgeCAByName(name); return ok }

// BaseDomainByName resolves a subdomain-namespace reference to its apex + optional wildcard
// dns01. The empty name "" means the DEFAULT namespace — the scalar edge.base_domain (with the
// scalar edge.dns01). A non-empty name looks up edge.base_domains. This is the single resolver
// every subdomain-expansion site uses, so named and default namespaces behave identically.
// ok=false means the namespace isn't configured (unknown name, or "" with no base_domain set).
func (c *Config) BaseDomainByName(name string) (EdgeBaseDomain, bool) {
	// Always return a normalized (trimmed, lowercased) apex so every expansion site produces a
	// well-formed, case-consistent hostname regardless of how the operator typed the config.
	if name == "" {
		if bd := strings.ToLower(strings.TrimSpace(c.Edge.BaseDomain)); bd != "" {
			return EdgeBaseDomain{Name: "", Domain: bd, DNS01: c.Edge.DNS01, CatchAll: c.Edge.CatchAll}, true
		}
		return EdgeBaseDomain{}, false
	}
	for _, b := range c.Edge.BaseDomains {
		if b.Name == name {
			b.Domain = strings.ToLower(strings.TrimSpace(b.Domain))
			return b, true
		}
	}
	return EdgeBaseDomain{}, false
}

// HasBaseDomain reports whether a base_domain namespace exists (a named one, or the default
// when name is "").
func (c *Config) HasBaseDomain(name string) bool { _, ok := c.BaseDomainByName(name); return ok }

// BaseDomainByApex resolves a namespace by its APEX FQDN (not its name) — the inverse of the usual
// name lookup. A catch-all route is stored as a literal `*.<apex>` hostname with no namespace name,
// so the apply layer recovers the namespace (and its DNS01 + CatchAll consent) from the apex to gate
// the catch-all on EVERY ingest path, not just the subdomain-expansion one. Named namespaces are
// checked first, then the default scalar base_domain; apexes are validated disjoint, so at most one
// matches. The returned EdgeBaseDomain is normalized like BaseDomainByName.
func (c *Config) BaseDomainByApex(apex string) (EdgeBaseDomain, bool) {
	a := strings.ToLower(strings.TrimSpace(apex))
	if a == "" {
		return EdgeBaseDomain{}, false
	}
	for _, b := range c.Edge.BaseDomains {
		if strings.ToLower(strings.TrimSpace(b.Domain)) == a {
			b.Domain = a
			return b, true
		}
	}
	if bd := strings.ToLower(strings.TrimSpace(c.Edge.BaseDomain)); bd != "" && bd == a {
		return EdgeBaseDomain{Name: "", Domain: bd, DNS01: c.Edge.DNS01, CatchAll: c.Edge.CatchAll}, true
	}
	return EdgeBaseDomain{}, false
}

// NamespaceForHost returns the NAME of the declared namespace whose apex `host` is a single-label
// subdomain of ("" = the default base_domain), and ok=false if host is under no declared apex.
// Named namespaces are checked before the default; apexes are validated disjoint, so at most one
// matches. Used to recover which namespace an already-expanded (literal) hostname belongs to.
func (c *Config) NamespaceForHost(host string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(host))
	for _, b := range c.Edge.BaseDomains {
		if oneLabelUnder(h, strings.ToLower(strings.TrimSpace(b.Domain))) {
			return b.Name, true
		}
	}
	if bd := strings.ToLower(strings.TrimSpace(c.Edge.BaseDomain)); bd != "" && oneLabelUnder(h, bd) {
		return "", true
	}
	return "", false
}

// oneLabelUnder reports whether host is EXACTLY one DNS label below apex (foo.apex, not the apex
// itself nor a.b.apex) — the same coverage rule as a *.apex wildcard.
func oneLabelUnder(host, apex string) bool {
	if apex == "" {
		return false
	}
	suffix := "." + apex
	if !strings.HasSuffix(host, suffix) {
		return false
	}
	label := host[:len(host)-len(suffix)]
	return label != "" && !strings.Contains(label, ".")
}

// AdminConfig optionally fronts the admin UI through the edge and points at the
// Caddy admin endpoint (plan §6.1 SBD-1/SBD-2).
type AdminConfig struct {
	Hostname string `yaml:"hostname"`
	Listen   string `yaml:"listen"`
	// Subdomain is the shorthand for exposing the dashboard through the managed edge at
	// <subdomain>.<edge.base_domain> (e.g. admin → admin.mooring.example.com). Set EITHER
	// this (with edge.base_domain) or the full Hostname above. Empty = admin stays
	// loopback-only (the default; reach it over an SSH tunnel).
	Subdomain string `yaml:"subdomain"`
	// EdgeListen is a SECOND, dedicated loopback listener the managed edge proxies the
	// admin vhost to (default 127.0.0.1:9001). It is separate from bind_addr (the
	// SSH-tunnel listener) precisely so the two access paths carry different trust: the
	// edge listener REQUIRES an X-Forwarded-For from the edge and re-gates the REAL client
	// against ip_allowlist, while the tunnel keeps peer-allowlisting. Loopback-only.
	EdgeListen string `yaml:"edge_listen"`
}

// AdminHostnameResolved returns the public hostname the dashboard is exposed at through the
// managed edge, or "" when it stays loopback-only. An explicit admin.hostname wins; otherwise
// admin.subdomain is expanded against edge.base_domain.
func (c *Config) AdminHostnameResolved() string {
	if h := strings.TrimSpace(c.Admin.Hostname); h != "" {
		return h
	}
	if sub := strings.TrimSpace(c.Admin.Subdomain); sub != "" {
		if base := strings.TrimSpace(c.Edge.BaseDomain); base != "" {
			return sub + "." + base
		}
	}
	return ""
}

// AdminExposed reports whether the dashboard is fronted publicly by the managed edge.
func (c *Config) AdminExposed() bool { return c.AdminHostnameResolved() != "" }

// AdminEdgeListen is the second loopback listener the edge dials for the admin vhost.
func (c *Config) AdminEdgeListen() string {
	if l := strings.TrimSpace(c.Admin.EdgeListen); l != "" {
		return l
	}
	return "127.0.0.1:9001"
}

// DockerConfig points at the read-only docker-socket-proxy (plan §3). Mooring
// NEVER talks to the raw socket; ProxyAddr must be a loopback endpoint.
//
// By default Mooring MANAGES this proxy itself: at boot it brings up the embedded,
// Mooring-owned read-only proxy compose so the operator never runs a docker command
// (they only ever write mooring.yaml). Set external_proxy: true if you run your own
// proxy/endpoint at proxy_addr and want Mooring to leave it alone.
type DockerConfig struct {
	ProxyAddr     string `yaml:"proxy_addr"`
	ExternalProxy bool   `yaml:"external_proxy"`
	// WritePlaneMinMB overrides the §0 write-plane resource floor (checked against RAM + swap). 0 =
	// the built-in default (1000 MB). Lower it to run the write plane on a smaller box at your own
	// risk — on-box image builds still need real headroom, but pull-image deploys and lifecycle
	// actions are cheap. A negative/absurd value is ignored.
	WritePlaneMinMB int `yaml:"write_plane_min_mb"`
}

// WritePlaneFloorBytes returns the operator's write-plane floor override in bytes, or 0 to use the
// built-in default. A non-positive value means "unset".
func (d DockerConfig) WritePlaneFloorBytes() uint64 {
	if d.WritePlaneMinMB <= 0 {
		return 0
	}
	return uint64(d.WritePlaneMinMB) << 20
}

// MonitorConfig tunes the read-plane poller (plan §4 read plane).
type MonitorConfig struct {
	PollInterval     Duration `yaml:"poll_interval"`
	MetricsRetention Duration `yaml:"metrics_retention"`
}

// GitConfig tunes the connected-repo auto-fetch poller. So a repo connected in the
// dashboard "just works" with no webhook setup, Mooring fetches every connected repo
// on this cadence — READ-PLANE ONLY: the poller never deploys, it just surfaces an
// "update available" the operator then deploys with a click. (Push-to-deploy stays an
// explicit opt-in via the webhook + auto_deploy, never the background poller.)
//
// PollInterval is a pointer so an omitted key (nil → the 2 min default) is
// distinguishable from an explicit "poll_interval: 0" (disables polling). A negative
// value also disables.
type GitConfig struct {
	PollInterval *Duration `yaml:"poll_interval"`
}

// PollIntervalD returns the effective poll interval (0 when disabled / unset).
func (g GitConfig) PollIntervalD() time.Duration {
	if g.PollInterval == nil {
		return 0
	}
	return g.PollInterval.D()
}

// GitHubConfig holds the optional "Connect with GitHub" OAuth App credentials. The
// operator registers an OAuth App once in their GitHub settings and pastes the id +
// secret here (install-time, SSH — never a browser). When both are set, the dashboard
// offers one-click repo connect (pick a repo; Mooring installs a read-only deploy key
// for it — no key pasting). Empty = the feature is simply off.
type GitHubConfig struct {
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
}

// Enabled reports whether GitHub connect is configured.
func (g GitHubConfig) Enabled() bool { return g.ClientID != "" && g.ClientSecret != "" }

// SessionConfig holds idle/absolute timeouts (plan §5.3).
type SessionConfig struct {
	IdleTimeout     Duration `yaml:"idle_timeout"`
	AbsoluteTimeout Duration `yaml:"absolute_timeout"`
}

// CookieConfig selects the session cookie prefix model (plan §5.3). __Host-
// mandates Path=/ and no base path; __Secure- pairs with a base_path.
type CookieConfig struct {
	Prefix   string `yaml:"prefix"`    // "__Host-" (default) or "__Secure-"
	BasePath string `yaml:"base_path"` // required iff prefix is __Secure-
}

// EditorBlock is the strict|review knob shared by the Caddy editor and the
// compose importer.
type EditorBlock struct {
	Mode EditorMode `yaml:"mode"`
}

// SetupConfig gates the Mode-3 setup-script sandbox (plan §7/§9, OFF by default,
// hard-gated). When enabled, scripts run in a throwaway jail with the limits
// below; the binary refuses to boot if the host can't provide a working sandbox
// (plan §5.1), and a live self-test runs before EVERY execution.
type SetupConfig struct {
	Enabled bool `yaml:"enabled"`
	// Image is the digest-pinned jail base image (the throwaway container backend).
	Image string `yaml:"image"`
	// Resource limits — counted against the global one-docker-child semaphore.
	WallClock   Duration `yaml:"wall_clock"`    // hard wall-clock timeout
	CPUs        string   `yaml:"cpus"`          // docker --cpus value, e.g. "1.0"
	MemoryMB    int      `yaml:"memory_mb"`     // hard memory cap (MemorySwapMax=0)
	PidsLimit   int      `yaml:"pids_limit"`    // max processes
	ScratchMB   int      `yaml:"scratch_mb"`    // writable scratch quota
	OutputCapKB int      `yaml:"output_cap_kb"` // captured stdout/stderr cap
}

// AlertingConfig is the Tier-1 tuning for the read-and-notify alert engine (plan
// §8). Channels + rules are operator-managed in the DB; this only tunes the
// engine. Off by default (no engine goroutines run unless enabled).
type AlertingConfig struct {
	Enabled           bool     `yaml:"enabled"`
	EvalInterval      Duration `yaml:"eval_interval"`       // evaluator tick
	NotifyMinInterval Duration `yaml:"notify_min_interval"` // global rate limit between sends
	QuietStartHour    int      `yaml:"quiet_start_hour"`    // [0..23], -1 disables (holds WARNING until quiet hours end; CRITICAL always pages); other values turn quiet hours off (LoadWarnings)
	QuietEndHour      int      `yaml:"quiet_end_hour"`
	DeadMansURL       string   `yaml:"dead_mans_url"` // outbound heartbeat to an external cron-monitor
	DeadMansInterval  Duration `yaml:"dead_mans_interval"`
	// (The "open in dashboard" link in notifications is derived from admin.hostname —
	// no separate admin_url is needed.)
}

// RetentionConfig is the Tier-1 (SSH-only, SIGHUP-reloadable) audit-retention
// block (plan §16.1). It bounds the events/audit table so it can never become
// the disk-wedge that kills the write plane — while NEVER silently dropping a
// security row (those are archived to NDJSON first, fail-closed).
type RetentionConfig struct {
	Interval      Duration `yaml:"interval"`        // how often the retention pass runs
	EventsMaxAge  Duration `yaml:"events_max_age"`  // audit rows older than this are prunable
	EventsMaxRows int      `yaml:"events_max_rows"` // hard cap on audit rows (oldest trimmed)
	ArchiveMaxMB  int      `yaml:"archive_max_mb"`  // rotate the security-archive NDJSON past this
}

// String redacts the secret-bearing fields so a Config can never be logged in
// the clear (plan §5.5 / §15 lint).
func (c Config) String() string {
	return fmt.Sprintf("config.Config{BindAddr:%q, EncryptionKey:%s, Auth.Username:%q, Edge.Mode:%q}",
		c.BindAddr, redact(c.EncryptionKey), c.Auth.Username, c.Edge.Mode)
}

func redact(s string) string {
	if s == "" {
		return `""`
	}
	return `"••••"`
}

// Duration is a yaml-friendly time.Duration ("20s", "30m", "12h").
type Duration time.Duration

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	parsed, err := ParseDuration(s)
	if err != nil {
		// The position goes in the message ("line N, column M: …", the line as yaml.v3 writes its
		// own): this type decodes itself, so the diagnostics can place the error only from that, and
		// two durations on one line ("session: {idle_timeout: 10m, absolute_timeout: x}") need the
		// column to be told apart.
		// Intentional: the value is NOT in the message. This text is printed by the diagnostics and
		// reaches the journal, and a secret pasted under a duration key must not be (v0.34.0).
		return fmt.Errorf("line %d, column %d: %s", value.Line, value.Column, invalidDurationMsg)
	}
	*d = Duration(parsed)
	return nil
}

// invalidDurationMsg is what Duration.UnmarshalYAML says; diag.go puts the key's path in front of it.
const invalidDurationMsg = "not a valid duration: use a number and a unit like 30s, 5m, 12h or 30d"

// ParseDuration is time.ParseDuration plus a whole-day form, "30d", for retention-style
// windows. Days can't be mixed with other units ("1d12h" is rejected).
func ParseDuration(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok && n != "" && strings.Trim(n, "0123456789") == "" {
		days, err := strconv.Atoi(n)
		if err != nil || days > 36500 {
			return 0, fmt.Errorf("day count %q out of range", n)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// applyDefaults fills the defaults of a config read from config.yaml alone.
func applyDefaults(c *Config) { applyDefaultsFrom(c, nil) }

// applyDefaultsFrom fills the defaults; fromDoc reports the Movable paths whose value comes from the
// dashboard settings (nil: none). A config.yaml value that breaks a rule added in v0.37.0 is
// corrected or kept with a load warning (newRules); a value from the settings is left for Problems.
func applyDefaultsFrom(c *Config, fromDoc func(path string) bool) {
	if fromDoc == nil {
		fromDoc = func(string) bool { return false }
	}
	if c.BindAddr == "" {
		c.BindAddr = "127.0.0.1:9000"
	}
	if c.Edge.Mode == "" {
		c.Edge.Mode = EdgeManaged
	}
	if c.Edge.ApplyProbeWindow == 0 {
		c.Edge.ApplyProbeWindow = Duration(defaultApplyProbeWindow)
	}
	if len(c.Edge.TrustedProxies) > 0 && c.Edge.ClientIPHeader == "" {
		c.Edge.ClientIPHeader = edgeDefaultClientIPHeader(c.Edge.TrustedProxies)
	}
	if c.Session.IdleTimeout == 0 {
		// 10m: the dashboard only sends its keepalive (and live polls) WHILE focused, so a
		// focused operator never idles out, but a dashboard left unfocused/abandoned logs
		// out after 10m. Override via session.idle_timeout. The absolute cap below is the
		// hard ceiling regardless of activity.
		c.Session.IdleTimeout = Duration(10 * time.Minute)
	}
	if c.Session.AbsoluteTimeout == 0 {
		c.Session.AbsoluteTimeout = Duration(12 * time.Hour)
	}
	if c.Cookie.Prefix == "" {
		c.Cookie.Prefix = "__Host-"
	}
	if c.CaddyEditor.Mode == "" {
		c.CaddyEditor.Mode = EditorStrict
	}
	if c.ComposeValidation.Mode == "" {
		c.ComposeValidation.Mode = EditorStrict
	}
	if c.SettingsLock == SettingsLockNoneName {
		c.SettingsLock = SettingsLockNone
	}
	if c.DataDir == "" {
		c.DataDir = "/var/lib/mooring"
	} else if filepath.IsAbs(c.DataDir) {
		// Intentional: cleaned, not refused. The apps root is data_dir + "-apps" and the compose
		// validator's protected paths are derived from data_dir, so a trailing slash or a "./"
		// would put the apps root inside data_dir; the cleaned spelling means the same directory.
		c.DataDir = filepath.Clean(c.DataDir)
	}
	if c.Docker.ProxyAddr == "" {
		c.Docker.ProxyAddr = "127.0.0.1:2375"
	}
	if c.Monitor.PollInterval == 0 {
		c.Monitor.PollInterval = Duration(10 * time.Second)
	}
	if c.Monitor.MetricsRetention == 0 {
		c.Monitor.MetricsRetention = Duration(7 * 24 * time.Hour)
	}
	if c.Git.PollInterval == nil {
		// Turnkey default (key omitted): connected repos are auto-FETCHED every 2 min
		// so a repo connected in the dashboard "just works" with no webhook. An
		// explicit "poll_interval: 0" (or a negative value) disables polling.
		d := Duration(2 * time.Minute)
		c.Git.PollInterval = &d
	}
	if c.Retention.Interval == 0 {
		c.Retention.Interval = Duration(6 * time.Hour)
	}
	if c.Retention.EventsMaxAge == 0 {
		c.Retention.EventsMaxAge = Duration(365 * 24 * time.Hour)
	}
	if c.Retention.EventsMaxRows == 0 {
		c.Retention.EventsMaxRows = 200_000
	}
	if c.Retention.ArchiveMaxMB == 0 {
		c.Retention.ArchiveMaxMB = 64
	}
	// Alerting engine defaults (only meaningful when alerting.enabled).
	if c.Alerting.EvalInterval == 0 {
		c.Alerting.EvalInterval = Duration(30 * time.Second)
	}
	if c.Alerting.NotifyMinInterval == 0 {
		c.Alerting.NotifyMinInterval = Duration(5 * time.Second)
	}
	if c.Alerting.QuietStartHour == 0 && c.Alerting.QuietEndHour == 0 {
		c.Alerting.QuietStartHour, c.Alerting.QuietEndHour = -1, -1 // disabled
	}
	// Intentional: an out-of-range quiet hour (e.g. quiet_end_hour: 24) in config.yaml turns quiet
	// hours OFF with a warning instead of refusing to boot: older releases accepted such values, and
	// refusing would take the edge and every app down on upgrade. (Every hour quiet would hold warnings
	// forever.) One from the dashboard settings is left as it is: Problems refuses it.
	docHourBad := fromDoc("alerting.quiet_start_hour") && quietHourOutOfRange(c.Alerting.QuietStartHour) ||
		fromDoc("alerting.quiet_end_hour") && quietHourOutOfRange(c.Alerting.QuietEndHour)
	if !docHourBad && (quietHourOutOfRange(c.Alerting.QuietStartHour) || quietHourOutOfRange(c.Alerting.QuietEndHour)) {
		c.LoadWarnings = append(c.LoadWarnings, fmt.Sprintf(
			"alerting.quiet_start_hour / quiet_end_hour must be hours from 0 to 23 (0 is midnight), or -1 to disable; got %d and %d, so quiet hours are off",
			c.Alerting.QuietStartHour, c.Alerting.QuietEndHour))
		c.Alerting.QuietStartHour, c.Alerting.QuietEndHour = -1, -1
	}
	// A valid pair that still means "never quiet" — say so instead of leaving it silent. (-1 in either
	// one is the documented way to turn quiet hours off, so it isn't warned about.)
	if s, e := c.Alerting.QuietStartHour, c.Alerting.QuietEndHour; s >= 0 && s == e {
		c.LoadWarnings = append(c.LoadWarnings, fmt.Sprintf("alerting.quiet_start_hour and quiet_end_hour are both %d, so there are no quiet hours", s))
	}
	if c.Alerting.DeadMansInterval == 0 {
		c.Alerting.DeadMansInterval = Duration(5 * time.Minute)
	}

	// Setup-sandbox defaults (only meaningful when setup.enabled).
	if c.Setup.WallClock == 0 {
		c.Setup.WallClock = Duration(5 * time.Minute)
	}
	if c.Setup.CPUs == "" {
		c.Setup.CPUs = "1.0"
	}
	if c.Setup.MemoryMB == 0 {
		c.Setup.MemoryMB = 512
	}
	if c.Setup.PidsLimit == 0 {
		c.Setup.PidsLimit = 256
	}
	if c.Setup.ScratchMB == 0 {
		c.Setup.ScratchMB = 512
	}
	if c.Setup.OutputCapKB == 0 {
		c.Setup.OutputCapKB = 256
	}
	c.LoadWarnings = append(c.LoadWarnings, securityLogsWarnings(c.SecurityLogs)...)
	c.LoadWarnings = append(c.LoadWarnings, securityResponseWarnings(c)...)
	// Intentional: a warning, not a refusal. The flag is left behind once a change after a leak is done
	// and encryption_key_previous is removed; a leftover must never stop the service.
	if c.EncryptionKeyPreviousLeaked && c.EncryptionKeyPrevious == "" {
		c.LoadWarnings = append(c.LoadWarnings, LeakedWithoutPreviousWarning)
	}
	c.relaxNewRules(fromDoc)
}

// LeakedWithoutPreviousWarning is the load warning of encryption_key_previous_leaked set without
// encryption_key_previous.
const LeakedWithoutPreviousWarning = "encryption_key_previous_leaked is set without encryption_key_previous: it has no effect now, " +
	"but at the next change of encryption_key it declares that change's old key leaked. Remove it from config.yaml"

// quietHourOutOfRange reports an alerting.quiet_*_hour that is neither an hour (0..23) nor -1.
func quietHourOutOfRange(h int) bool { return h < -1 || h > 23 }

// Load reads, parses, and fully validates the config at path. It is the only
// entry point; a returned error means refuse-to-boot.
func Load(path string) (*Config, error) {
	if err := checkPerms(path); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- the host config path the operator ran mooring with; checkPerms just checked its owner and mode
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	return ParseNamed(raw, path)
}

// Parse decodes and validates config bytes (used by Load and by tests). Unknown
// keys are a hard error so a typo or smuggled key cannot slip through.
func Parse(raw []byte) (*Config, error) { return ParseNamed(raw, "config.yaml") }

// DevInsecurePermsEnv, when set to a truthy value, relaxes the config-file
// ownership/permission enforcement for LOCAL DEVELOPMENT only. It is read from
// the environment (never from the config file itself) so the file can never
// disable its own root-of-trust checks (review #6).
const DevInsecurePermsEnv = "MOORING_DEV_INSECURE_PERMS"

func devInsecurePerms() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(DevInsecurePermsEnv)))
	return v == "1" || v == "true" || v == "yes"
}

// checkPerms enforces the root-of-trust file invariants (plan §5.1; reviews
// #2/#8): no world access; no group write/exec; owned by root (uid 0); and if
// group-readable (the supported 0640 root:<service-group> deploy), the group
// must be the running process's own group. The ownership half is skipped only
// when the dev escape hatch env var is set.
func checkPerms(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("config: stat %s: %w", path, err)
	}
	perm := fi.Mode().Perm()
	if perm&0o007 != 0 {
		return fmt.Errorf("config: %s must not be world-accessible; got %#o", path, perm)
	}
	if perm&0o030 != 0 {
		return fmt.Errorf("config: %s must not be group-writable/executable (use 0600 or 0640); got %#o", path, perm)
	}
	if devInsecurePerms() {
		return nil
	}
	uid, gid, ok := fileOwner(fi)
	if !ok {
		// Non-unix or owner unknown: fail closed unless the dev hatch is set.
		return fmt.Errorf("config: cannot determine owner of %s (set %s=1 for local dev)", path, DevInsecurePermsEnv)
	}
	if uid != 0 {
		return fmt.Errorf("config: %s must be owned by root (uid 0); got uid %d (set %s=1 for local dev)", path, uid, DevInsecurePermsEnv)
	}
	// If the group can read (0640), the group must be the service's own group so
	// only the service account — not an arbitrary group — can read the master key.
	// Skip this when running as ROOT (euid 0): root reads regardless of group, and a
	// root tool (e.g. `sudo mooring doctor`) is not the service, so os.Getgid() is the
	// invoking shell's group, not the service's — comparing to it false-alarms. `serve`
	// runs non-root as the service, so it still enforces this (the real chokepoint).
	return checkGroup(path, perm, gid, os.Geteuid(), os.Getgid())
}

// checkGroup is checkPerms' group rule for a root-owned file: a group-readable file must belong to
// the caller's primary group, unless the group or the caller is root. The error wraps ErrOtherGroup
// (the file may be fine for the service; this caller cannot tell).
func checkGroup(path string, perm os.FileMode, fileGID uint32, euid, gid int) error {
	if perm&0o040 != 0 && fileGID != 0 && euid != 0 && fileGID != uint32(gid) { // #nosec G115 -- gid comes from os.Getgid(): a 32-bit gid_t on unix, never negative
		return &otherGroupError{msg: fmt.Sprintf("config: %s is group-readable by gid %d, not the service group %d", path, fileGID, gid)}
	}
	return nil
}

// otherGroupError keeps checkPerms' message of before and unwraps to ErrOtherGroup.
type otherGroupError struct{ msg string }

func (e *otherGroupError) Error() string { return e.msg }
func (e *otherGroupError) Unwrap() error { return ErrOtherGroup }

// addFn records one validation problem: the key path it is about ("users[1].role"; a cross-field
// check names its primary key) and its message.
//
// Intentional: a message is VALUE-FREE (owner decision 2026-11-25). It names the key (a list entry
// by its index, never by a name read from the file) and says what is expected; it never says what
// was found — no %q/%s/%v of a config value, no error text that quotes one, no number read from the
// file. These messages reach the journal and the terminal, and a secret typed under the wrong key,
// reached through a YAML alias or written as a block scalar would be printed with them. Limits and
// expectations (">= 1m", "at most 64 names") are fine. TestValidationNeverQuotesAValue and
// TestNoMutationShowsASecret hold this.
type addFn func(path, format string, a ...any)

// Validate runs every fail-closed boot check. All violations are collected so a
// misconfigured operator sees them at once; any violation refuses boot.
func (c *Config) Validate() error { return refusal(c.Problems()) }

// refusal is the error for a config with problems ps (nil for none).
func refusal(ps []yamldiag.Problem) error {
	if len(ps) == 0 {
		return nil
	}
	msgs := make([]string, len(ps))
	for i, p := range ps {
		msgs[i] = p.Msg
	}
	return fmt.Errorf("config: refusing to boot:\n  - %s", strings.Join(msgs, "\n  - "))
}

// Problems is what Validate refuses the config for, each with the key path it is about (none: the
// config is valid). Like Validate it fills the parsed allowlist and trusted proxies, and resolves
// the dns01 blocks that name a credential.
func (c *Config) Problems() []yamldiag.Problem { return c.problems(nil) }

// problems is Problems. With fileSets (the file phase: config.yaml alone, before the dashboard
// settings are merged in) a rule that needs a Movable key config.yaml doesn't set is left to the
// effective config, and so is a required Movable key config.yaml doesn't set; every other rule runs.
// nil fileSets runs every rule.
func (c *Config) problems(fileSets func(path string) bool) []yamldiag.Problem {
	var out []yamldiag.Problem
	add := func(path, format string, a ...any) {
		out = append(out, yamldiag.Problem{Kind: yamldiag.KindSemantic, Path: path, Msg: fmt.Sprintf(format, a...)})
	}
	// decided reports whether the value of a Movable key is final here: always in the effective
	// config; in the file phase only when config.yaml sets the key (else the dashboard may).
	decided := func(path string) bool { return fileSets == nil || fileSets(path) }
	c.parsedAllowlist, c.parsedProxies = nil, nil
	c.resolveDNS01Credentials()

	// --- encryption key ---
	if key, err := DecodeKey(c.EncryptionKey); err != nil {
		if strings.TrimSpace(c.EncryptionKey) == "" {
			add("encryption_key", "encryption_key: empty")
		} else {
			add("encryption_key", "encryption_key: not valid base64")
		}
	} else if len(key) != 32 {
		add("encryption_key", "encryption_key: must be 32 bytes (AES-256) after base64-decode")
	}
	if c.EncryptionKeyPrevious != "" {
		if key, err := DecodeKey(c.EncryptionKeyPrevious); err != nil {
			add("encryption_key_previous", "encryption_key_previous: not valid base64")
		} else if len(key) != 32 {
			add("encryption_key_previous", "encryption_key_previous: must be 32 bytes (AES-256) after base64-decode")
		}
	}

	// --- data_dir: where the apps, their compose files and the backups live ---
	switch {
	case !filepath.IsAbs(c.DataDir):
		add("data_dir", "data_dir: must be an absolute path")
	case filepath.Clean(c.DataDir) == "/":
		add("data_dir", "data_dir: must not be the root directory")
	}

	// --- IP allowlist: empty = deny-all, refused at boot (plan §5.1/§5.2) ---
	var allowAt []int // index in ip_allowlist of each parsedAllowlist entry
	if len(c.IPAllowlist) == 0 {
		add("ip_allowlist", "ip_allowlist: empty (this is deny-all and would lock you out); set at least one CIDR")
	} else {
		for i, s := range c.IPAllowlist {
			p, err := parsePrefix(s)
			if err != nil {
				add(fmt.Sprintf("ip_allowlist[%d]", i), "ip_allowlist[%d]: must be an IP address or a CIDR (203.0.113.7, 203.0.113.0/24)", i)
				continue
			}
			c.parsedAllowlist = append(c.parsedAllowlist, p)
			allowAt = append(allowAt, i)
		}
	}

	// --- trusted proxies: only validated/required when trust_proxy is on ---
	if c.TrustProxy {
		if len(c.TrustedProxies) == 0 {
			add("trust_proxy", "trust_proxy is on but trusted_proxies is empty (would trust a spoofed XFF from anyone)")
		}
		var proxyAt []int // index in trusted_proxies of each parsedProxies entry
		for i, s := range c.TrustedProxies {
			p, err := parsePrefix(s)
			if err != nil {
				add(fmt.Sprintf("trusted_proxies[%d]", i), "trusted_proxies[%d]: must be an IP address or a CIDR", i)
				continue
			}
			if tooBroad(p) {
				add(fmt.Sprintf("trusted_proxies[%d]", i), "trusted_proxies[%d]: too broad; must be a specific proxy IP (>= /24 for IPv4, never a bridge CIDR)", i)
				continue
			}
			c.parsedProxies = append(c.parsedProxies, p)
			proxyAt = append(proxyAt, i)
		}
		// The edge proxy must never also be in the allowlist (review #15): a
		// trusted-proxy peer with a missing/forged XFF falls back to being treated
		// as the peer, and the allowlist must then reject it. Overlap would admit
		// edge-sourced requests that present no valid client identity.
		for i, pp := range c.parsedProxies {
			for j, ap := range c.parsedAllowlist {
				if pp.Overlaps(ap) {
					add(fmt.Sprintf("trusted_proxies[%d]", proxyAt[i]), "trusted_proxies[%d] overlaps ip_allowlist[%d]; the edge proxy must never be in the allowlist", proxyAt[i], allowAt[j])
				}
			}
		}
	} else if len(c.TrustedProxies) > 0 {
		add("trusted_proxies", "trusted_proxies is set but trust_proxy is off (ambiguous; enable trust_proxy or remove the list)")
	}

	// --- auth ---
	if c.Auth.Username == "" {
		add("auth.username", "auth.username: required")
	}
	if c.Auth.PasswordHash == "" {
		add("auth.password_hash", "auth.password_hash: required (run `mooring hash-password`)")
	} else if _, _, _, err := crypto.ParseArgon2(c.Auth.PasswordHash); err != nil {
		add("auth.password_hash", "auth.password_hash: %s", argon2Problem(err))
	}
	if c.Auth.TOTPSecret != "" && !validBase32(c.Auth.TOTPSecret) {
		add("auth.totp_secret", "auth.totp_secret: not valid base32 (run `mooring gen-totp`)")
	}

	// --- additional users (RBAC) ---
	// Login timing-parity uses ONE dummy hash built from the owner's argon2 params, so a username
	// miss costs the same as the owner. If a real user were hashed at a DIFFERENT cost, its verify
	// latency would differ from the dummy and make that username enumerable — so require every
	// user's argon2 params (memory/time/parallelism) to match the owner's.
	ownerParams, _, _, ownerParamErr := crypto.ParseArgon2(c.Auth.PasswordHash)
	seenUser := map[string]bool{c.Auth.Username: true}
	for i, u := range c.ExtraUsers {
		at := fmt.Sprintf("users[%d]", i)
		if u.Username == "" {
			add(at+".username", "users[%d].username: required", i)
			continue
		}
		if seenUser[u.Username] {
			add(at+".username", "users[%d]: duplicate username (already the auth owner or another user)", i)
		}
		seenUser[u.Username] = true
		if u.PasswordHash == "" {
			add(at+".password_hash", "users[%d]: password_hash required (run `mooring hash-password`)", i)
		} else if p, _, _, err := crypto.ParseArgon2(u.PasswordHash); err != nil {
			add(at+".password_hash", "users[%d].password_hash: %s", i, argon2Problem(err))
		} else if ownerParamErr == nil && (p.Memory != ownerParams.Memory || p.Time != ownerParams.Time || p.Parallelism != ownerParams.Parallelism) {
			add(at+".password_hash", "%s", userCostProblem(i, ownerParams))
		}
		if u.TOTPSecret != "" && !validBase32(u.TOTPSecret) {
			add(at+".totp_secret", "users[%d].totp_secret: not valid base32", i)
		}
		if !validRole(u.Role) {
			add(at+".role", "users[%d].role: must be owner, deployer, or viewer", i)
		}
	}

	// --- bind address: admin UI binds loopback only (plan §3) ---
	if !isLoopbackBind(c.BindAddr) {
		add("bind_addr", "bind_addr: must bind loopback only (127.0.0.1 / [::1]); the edge fronts the public ports")
	}

	// --- edge mode ---
	switch c.Edge.Mode {
	case EdgeManaged:
		if strings.TrimSpace(c.Edge.ACMEEmail) == "" && decided("edge.acme_email") {
			add("edge.acme_email", "edge.acme_email: required in managed mode (ACME contact); fail-closed")
		}
		if strings.TrimSpace(c.Edge.ACMECA) == "" && decided("edge.acme_ca") {
			add("edge.acme_ca", "edge.acme_ca: required in managed mode (pin a single ACME issuer)")
		}
		if bd := strings.TrimSpace(c.Edge.BaseDomain); bd != "" && (len(bd) > 253 || !edgeHostnameRe.MatchString(bd)) {
			add("edge.base_domain", "edge.base_domain: must be a valid FQDN with no wildcards (e.g. mooring.example.com)")
		}
		if d := c.Edge.DNS01; d != nil {
			if strings.TrimSpace(c.Edge.BaseDomain) == "" && decided("edge.base_domain") {
				add("edge.dns01", "edge.dns01 (wildcard cert) requires edge.base_domain")
			}
			if dns01Inline(d) && !dnsProviderRe.MatchString(strings.TrimSpace(d.Provider)) {
				add("edge.dns01.provider", "edge.dns01.provider: must be a caddy DNS module name [a-z0-9._-] (e.g. cloudflare)")
			}
			if dns01Inline(d) && strings.TrimSpace(d.APIToken) == "" {
				add("edge.dns01.api_token", "edge.dns01.api_token is required for the DNS-01 wildcard cert")
			}
		}
		// A catch-all route (subdomain: "*") is served by the namespace's wildcard certificate, so
		// edge.catch_all is meaningless — and unsafe — without dns01 on the default namespace.
		if c.Edge.CatchAll && c.Edge.DNS01 == nil && decided("edge.dns01") {
			add("edge.catch_all", "edge.catch_all requires edge.dns01 (the catch-all is served by the namespace's wildcard certificate)")
		}
	case EdgeExternal:
		// Stronger fail-closed boot for external mode (plan §3.1): must have a
		// specific edge proxy in trusted_proxies. NOTE: the off-loopback :9000
		// reachability probe the plan also mandates for external mode is part of
		// the managed-edge milestone (M11) and is NOT yet implemented; the
		// loopback-only bind_addr check below is the in-scope guarantee today.
		if !c.TrustProxy || len(c.parsedProxies) == 0 {
			add("edge.mode", "edge.mode external requires trust_proxy + a specific trusted_proxies edge IP (<= /24)")
		}
	default:
		add("edge.mode", "edge.mode: must be %q or %q", EdgeManaged, EdgeExternal)
	}
	if c.Edge.CaddySHA256 != "" && !sha256HexRe.MatchString(c.Edge.CaddySHA256) {
		add("edge.caddy_sha256", "edge.caddy_sha256: must be the SHA-256 of a Caddy build: 64 lower-case hexadecimal characters (sha256sum <file>)")
	}

	// --- extra edge CAs (private issuers) ---
	seenCA := map[string]bool{}
	for i, ca := range c.Edge.CAs {
		at := fmt.Sprintf("edge.cas[%d]", i)
		if !edgeCANameRe.MatchString(ca.Name) {
			add(at+".name", "edge.cas[%d].name: must match [a-z][a-z0-9-]{0,30}", i)
		}
		if seenCA[ca.Name] {
			add(at+".name", "edge.cas[%d].name: duplicate CA name", i)
		}
		seenCA[ca.Name] = true
		if !strings.HasPrefix(strings.TrimSpace(ca.DirectoryURL), "https://") {
			add(at+".directory_url", "edge.cas[%d]: directory_url must be an https ACME directory URL", i)
		}
		if ca.TrustedRoot != "" {
			// The OS error quotes the path, so only its kind is said.
			if b, err := os.ReadFile(ca.TrustedRoot); errors.Is(err, fs.ErrNotExist) {
				add(at+".trusted_root", "edge.cas[%d]: trusted_root is not readable: the file does not exist", i)
			} else if errors.Is(err, fs.ErrPermission) {
				add(at+".trusted_root", "edge.cas[%d]: trusted_root is not readable: permission denied", i)
			} else if err != nil {
				add(at+".trusted_root", "edge.cas[%d]: trusted_root is not readable", i)
			} else if !bytes.Contains(b, []byte("BEGIN CERTIFICATE")) {
				add(at+".trusted_root", "edge.cas[%d]: trusted_root is not a PEM certificate", i)
			}
		}
	}

	// --- extra named base_domains (additional subdomain namespaces) ---
	// Names must be unique and grammatical; domains must be disjoint apexes (no exact dupes and
	// no nesting) — overlapping apexes would make wildcard coverage and subject grouping
	// ambiguous. The default scalar base_domain participates in the disjointness check so a
	// named namespace can't shadow it.
	seenBD := map[string]bool{}
	seenBDDomain := map[string]string{} // lowercased domain -> the key it is written under (for error text)
	if bd := strings.ToLower(strings.TrimSpace(c.Edge.BaseDomain)); bd != "" && decided("edge.base_domain") {
		seenBDDomain[bd] = "edge.base_domain"
	}
	for i, b := range c.Edge.BaseDomains {
		at := fmt.Sprintf("edge.base_domains[%d]", i)
		if !edgeCANameRe.MatchString(b.Name) {
			add(at+".name", "edge.base_domains[%d].name: must match [a-z][a-z0-9-]{0,30}", i)
		}
		if seenBD[b.Name] {
			add(at+".name", "edge.base_domains[%d].name: duplicate name", i)
		}
		seenBD[b.Name] = true
		// Validate the raw (trimmed, NOT lowercased) domain against the lowercase-only FQDN
		// grammar — same as the scalar base_domain above — so an uppercase apex is
		// rejected here rather than silently lowercased. The lowercased `dom` is used only for
		// the disjointness/overlap check below (and BaseDomainByName normalizes at use).
		rawDom := strings.TrimSpace(b.Domain)
		dom := strings.ToLower(rawDom)
		if rawDom == "" || len(rawDom) > 253 || !edgeHostnameRe.MatchString(rawDom) {
			add(at+".domain", "edge.base_domains[%d]: domain must be a valid lowercase FQDN with no wildcards (e.g. staging.example.com)", i)
		} else {
			for other, owner := range seenBDDomain {
				switch {
				case dom == other:
					add(at+".domain", "edge.base_domains[%d]: domain duplicates %s — namespaces must be distinct", i, owner)
				case strings.HasSuffix(dom, "."+other) || strings.HasSuffix(other, "."+dom):
					add(at+".domain", "edge.base_domains[%d]: domain nests with %s — namespaces must be disjoint apexes", i, owner)
				}
			}
			seenBDDomain[dom] = fmt.Sprintf("edge.base_domains[%d].domain", i)
		}
		if d := b.DNS01; d != nil && dns01Inline(d) {
			if !dnsProviderRe.MatchString(strings.TrimSpace(d.Provider)) {
				add(at+".dns01.provider", "edge.base_domains[%d]: dns01.provider must be a caddy DNS module name [a-z0-9._-] (e.g. cloudflare)", i)
			}
			if strings.TrimSpace(d.APIToken) == "" {
				add(at+".dns01.api_token", "edge.base_domains[%d]: dns01.api_token is required for the wildcard cert", i)
			}
		}
		if b.CatchAll && b.DNS01 == nil {
			add(at+".catch_all", "edge.base_domains[%d]: catch_all requires dns01 (the catch-all is served by the namespace's wildcard certificate)", i)
		}
	}

	// --- edge.trusted_proxies: proxies in front of the managed edge ---
	if len(c.Edge.TrustedProxies) > 0 && c.Edge.Mode != EdgeManaged {
		add("edge.trusted_proxies", "edge.trusted_proxies applies only to edge.mode: managed (Mooring renders no edge in any other mode)")
	}
	for i, s := range c.Edge.TrustedProxies {
		if err := validateEdgeTrustedProxy(s); err != nil {
			add(fmt.Sprintf("edge.trusted_proxies[%d]", i), "edge.trusted_proxies[%d]: %v", i, err)
		}
	}
	if h := c.Edge.ClientIPHeader; h != "" {
		if len(c.Edge.TrustedProxies) == 0 && decided("edge.trusted_proxies") {
			add("edge.client_ip_header", "edge.client_ip_header is set but edge.trusted_proxies is empty (the header is read only from a trusted proxy)")
		} else if err := validateEdgeClientIPHeader(h); err != nil {
			add("edge.client_ip_header", "edge.client_ip_header: %v", err)
		}
	}
	c.dns01CredentialProblems(add)

	// --- admin.listen, when set, must never be routable ---
	if c.Admin.Listen != "" && !adminListenSafe(c.Admin.Listen) {
		add("admin.listen", "admin.listen: must be a unix socket (unix//...) or 127.0.0.1:2019, never routable")
	}

	// --- exposing the admin dashboard through the managed edge (fail-closed) ---
	if c.Admin.Subdomain != "" && c.Admin.Hostname != "" {
		add("admin.subdomain", "admin: set admin.hostname OR admin.subdomain, not both")
	}
	if c.Admin.Subdomain != "" && !subdomainLabelRe.MatchString(c.Admin.Subdomain) {
		add("admin.subdomain", "admin.subdomain: must be a single DNS label [a-z0-9-] (it becomes <subdomain>.<edge.base_domain>)")
	}
	if c.Admin.Subdomain != "" && strings.TrimSpace(c.Edge.BaseDomain) == "" && decided("edge.base_domain") {
		add("admin.subdomain", "admin.subdomain needs edge.base_domain set")
	}
	exposed := c.AdminExposed()
	// In the file phase, admin.subdomain with a base_domain the dashboard settings may set is checked
	// for everything that doesn't need the dashboard's hostname itself.
	maybeExposed := !exposed && c.Admin.Subdomain != "" && strings.TrimSpace(c.Edge.BaseDomain) == "" && !decided("edge.base_domain")
	if exposed || maybeExposed {
		// The key the dashboard's hostname comes from (AdminHostnameResolved).
		hostKey := "admin.subdomain"
		if strings.TrimSpace(c.Admin.Hostname) != "" {
			hostKey = "admin.hostname"
		}
		if c.Edge.Mode != EdgeManaged {
			add(hostKey, "exposing the admin dashboard (admin.hostname/admin.subdomain) requires edge.mode: managed")
		}
		if h := c.AdminHostnameResolved(); exposed {
			if len(h) > 253 || !edgeHostnameRe.MatchString(h) {
				add(hostKey, "%s: the dashboard's hostname is not a valid FQDN", hostKey)
			}
			// Admin must never sit on a namespace APEX (the default base_domain OR any named
			// base_domains apex): the admin plane sends HSTS includeSubDomains, so an apex admin
			// would pin every app subdomain under that namespace, and the *.<apex> wildcard doesn't
			// even cover the apex (cert divergence). Case-insensitive.
			if h != "" && strings.EqualFold(h, strings.TrimSpace(c.Edge.BaseDomain)) {
				add(hostKey, "admin must be a subdomain (e.g. admin.<edge.base_domain>), not the base_domain apex — apex HSTS would pin every app subdomain")
			}
			for i, b := range c.Edge.BaseDomains {
				if h != "" && strings.EqualFold(h, strings.TrimSpace(b.Domain)) {
					add(hostKey, "admin must be a subdomain, not the apex of edge.base_domains[%d] — apex HSTS would pin every app subdomain under it", i)
				}
			}
		}
		if !isLoopbackBind(c.AdminEdgeListen()) {
			add("admin.edge_listen", "admin.edge_listen: must be loopback (127.0.0.1:PORT), never routable")
		}
		if c.AdminEdgeListen() == strings.TrimSpace(c.BindAddr) {
			add("admin.edge_listen", "admin.edge_listen must differ from bind_addr — they are two separate listeners")
		}
		// The IP allowlist becomes the edge's public gate for the admin vhost — a
		// catch-all would put the login on the open internet (behind password+TOTP only).
		for _, p := range c.parsedAllowlist {
			if p.Bits() == 0 {
				add("ip_allowlist", "admin exposure with a catch-all ip_allowlist (an entry ending in /0) puts the login on the open internet — restrict ip_allowlist to your networks")
				break
			}
		}
	}

	// --- cookie model coherence (plan §5.3) ---
	switch c.Cookie.Prefix {
	case "__Host-":
		if c.Cookie.BasePath != "" && c.Cookie.BasePath != "/" {
			add("cookie.base_path", "cookie.prefix __Host- forbids a base_path other than \"/\"")
		}
	case "__Secure-":
		if c.Cookie.BasePath == "" {
			add("cookie.prefix", "cookie.prefix __Secure- requires cookie.base_path")
		}
	default:
		add("cookie.prefix", "cookie.prefix: must be __Host- or __Secure-")
	}

	// --- docker proxy: must be a loopback endpoint (never the raw/remote socket) ---
	if !isLoopbackBind(c.Docker.ProxyAddr) {
		add("docker.proxy_addr", "docker.proxy_addr: must be a loopback host:port (the read-only socket-proxy)")
	}

	// --- editor modes ---
	if c.CaddyEditor.Mode != EditorStrict && c.CaddyEditor.Mode != EditorReview {
		add("caddy_editor.mode", "caddy_editor.mode: must be strict or review")
	}
	if c.ComposeValidation.Mode != EditorStrict && c.ComposeValidation.Mode != EditorReview {
		add("compose_validation.mode", "compose_validation.mode: must be strict or review")
	}

	// --- setup sandbox (Mode 3; plan §7/§9, hard-gated) ---
	if c.Setup.Enabled {
		// A digest-pinned jail image is mandatory (no mutable :tag for the thing
		// that runs hostile scripts).
		if !strings.Contains(c.Setup.Image, "@sha256:") {
			add("setup.image", "setup.image: must be digest-pinned (name@sha256:...) when setup.enabled")
		}
		if c.Setup.WallClock.D() < time.Second || c.Setup.WallClock.D() > time.Hour {
			add("setup.wall_clock", "setup.wall_clock: must be between 1s and 1h")
		}
		if c.Setup.MemoryMB < 16 || c.Setup.MemoryMB > 8192 {
			add("setup.memory_mb", "setup.memory_mb: must be between 16 and 8192")
		}
		if c.Setup.PidsLimit < 1 || c.Setup.PidsLimit > 4096 {
			add("setup.pids_limit", "setup.pids_limit: must be between 1 and 4096")
		}
		if c.Setup.ScratchMB < 1 {
			add("setup.scratch_mb", "setup.scratch_mb: must be >= 1")
		}
		if c.Setup.OutputCapKB < 1 {
			add("setup.output_cap_kb", "setup.output_cap_kb: must be >= 1")
		}
	}

	// --- retention (Tier-1; plan §16.1) ---
	if c.Retention.Interval.D() < time.Minute {
		add("retention.interval", "retention.interval: must be >= 1m")
	}
	if c.Retention.EventsMaxAge.D() < 24*time.Hour {
		add("retention.events_max_age", "retention.events_max_age: must be >= 24h so audit history is not lost")
	}
	if c.Retention.EventsMaxRows < 1000 {
		add("retention.events_max_rows", "retention.events_max_rows: must be >= 1000")
	}
	if c.Retention.ArchiveMaxMB < 1 {
		add("retention.archive_max_mb", "retention.archive_max_mb: must be >= 1")
	}

	// --- rules added with the dashboard settings (v0.37.0): a config.yaml value that breaks one was
	// corrected or kept with a load warning (fileKept), one from the dashboard settings is refused ---
	for _, r := range newRules {
		if r.broken(c) && !c.fileKept[r.path] {
			add(r.path, "%s", r.msg)
		}
	}
	for _, h := range []struct {
		key  string
		hour int
	}{{"alerting.quiet_start_hour", c.Alerting.QuietStartHour}, {"alerting.quiet_end_hour", c.Alerting.QuietEndHour}} {
		// Only a value from the dashboard settings is still out of range here (applyDefaultsFrom).
		if quietHourOutOfRange(h.hour) {
			add(h.key, "%s: must be an hour from 0 to 23 (0 is midnight), or -1 to turn quiet hours off", h.key)
		}
	}
	switch c.SettingsLock {
	case SettingsLockNone, SettingsLockNoneName, SettingsLockSecurity, SettingsLockAll:
	default:
		add("settings_lock", "settings_lock: must be none, security or all")
	}

	// --- Server tab (read-only host inspection + .deb cleanup) ---
	c.validateServer(add, decided)

	// --- Intervals: Go's tickers panic on a duration that isn't positive (0 takes the default above) ---
	for _, iv := range []struct {
		key string
		d   Duration
	}{
		{"monitor.poll_interval", c.Monitor.PollInterval},
		{"alerting.eval_interval", c.Alerting.EvalInterval},
		{"alerting.notify_min_interval", c.Alerting.NotifyMinInterval},
		{"alerting.dead_mans_interval", c.Alerting.DeadMansInterval},
	} {
		if iv.d < 0 {
			add(iv.key, "%s: must be a positive duration, such as 30s (leave it out for the default)", iv.key)
		}
	}

	// backups.helper_image is an argument of `docker run`: only an image reference, never a flag.
	if img := strings.TrimSpace(c.Backups.HelperImage); img != "" && !imageRefRe.MatchString(img) {
		add("backups.helper_image", "backups.helper_image: must be an image reference such as busybox:1.36 (a digest such as busybox@sha256:… pins it)")
	}

	// --- Scheduled app-data backups (opt-in) ---
	if c.Backups.Enabled {
		if len(c.EncryptionKey) == 0 {
			add("backups.enabled", "backups.enabled requires encryption_key (snapshots are AES-256 encrypted)")
		}
		if s := c.Backups.S3; s != nil {
			validateS3("backups.s3", s, add)
		}
	} else if s := c.Backups.S3; s != nil {
		// Intentional: with backups off, backups.s3 is used only by the daily Mooring-state backup. An
		// incomplete block turns that off with a warning instead of refusing boot: before the state
		// backup existed such a block was ignored, so an upgrade must not refuse to start on it.
		if p := s.Problems("backups.s3"); len(p) > 0 {
			w := "backups.s3: incomplete, so the daily Mooring-state backup to S3 is off: " + strings.Join(p, "; ")
			if !slices.Contains(c.LoadWarnings, w) { // Problems may run more than once on one Config
				c.LoadWarnings = append(c.LoadWarnings, w)
			}
		}
	}

	// --- Security logs (on by default) ---
	c.validateSecurityLogs(add)

	return out
}

// newRule is a rule added with the dashboard settings (v0.37.0) on a key older releases took any
// value of. Intentional: a config.yaml value that breaks one does not refuse the start (an upgrade
// must never stop the service): a range is corrected to its nearest bound, any other value is kept,
// each with a load warning. A value from the dashboard settings that breaks one is refused.
type newRule struct {
	path   string
	msg    string               // the refusal; value-free (see addFn)
	broken func(c *Config) bool // with the defaults applied
	// fix sets the nearest bound and returns it as msg writes it; nil: the value is kept as it is.
	fix func(c *Config) string
}

// keptNote ends the load warning of a config.yaml value newRules keeps as it is.
const keptNote = "; the value in config.yaml is used as it is"

// durationRule is a newRule for the duration at path (field: nil when unset): above hi, or below lo
// when loText is set (0 stays the default), is out of range.
func durationRule(path string, field func(c *Config) *Duration, lo, hi time.Duration, loText, hiText, note string) newRule {
	msg := path + ": must be at most " + hiText + note
	if loText != "" {
		msg = path + ": must be between " + loText + " and " + hiText + note
	}
	return newRule{path: path, msg: msg,
		broken: func(c *Config) bool {
			p := field(c)
			return p != nil && (p.D() > hi || loText != "" && *p != 0 && p.D() < lo)
		},
		fix: func(c *Config) string {
			if p := field(c); p.D() > hi {
				*p = Duration(hi)
				return hiText
			}
			*field(c) = Duration(lo)
			return loText
		},
	}
}

const oneDay = 24 * time.Hour

// newRules are checked by Problems; relaxNewRules applies them to config.yaml's values.
var newRules = []newRule{
	durationRule("session.idle_timeout", func(c *Config) *Duration { return &c.Session.IdleTimeout }, time.Minute, 7*oneDay, "1m", "7d", ""),
	durationRule("session.absolute_timeout", func(c *Config) *Duration { return &c.Session.AbsoluteTimeout }, time.Minute, 90*oneDay, "1m", "90d", ""),
	durationRule("monitor.poll_interval", func(c *Config) *Duration { return &c.Monitor.PollInterval }, 0, 10*time.Minute, "", "10m", ""),
	durationRule("monitor.metrics_retention", func(c *Config) *Duration { return &c.Monitor.MetricsRetention }, time.Hour, 365*oneDay, "1h", "365d", ""),
	durationRule("git.poll_interval", func(c *Config) *Duration { return c.Git.PollInterval }, 0, oneDay, "", "24h", " (0 turns polling off)"),
	probeWindowRule(),
	durationRule("alerting.eval_interval", func(c *Config) *Duration { return &c.Alerting.EvalInterval }, 0, time.Hour, "", "1h", ""),
	durationRule("alerting.notify_min_interval", func(c *Config) *Duration { return &c.Alerting.NotifyMinInterval }, 0, time.Hour, "", "1h", ""),
	durationRule("alerting.dead_mans_interval", func(c *Config) *Duration { return &c.Alerting.DeadMansInterval }, 0, oneDay, "", "24h", ""),
	durationRule("server.version_check_interval", func(c *Config) *Duration { return &c.Server.VersionCheckInterval }, 0, 7*oneDay, "", "7d", ""),
	durationRule("server.image_scan_interval", func(c *Config) *Duration { return &c.Server.ImageScanInterval }, 0, 30*oneDay, "", "30d", ""),
	durationRule("server.image_update_interval", func(c *Config) *Duration { return &c.Server.ImageUpdateInterval }, 0, 30*oneDay, "", "30d", ""),
	durationRule("backups.schedule", func(c *Config) *Duration { return &c.Backups.Schedule }, 0, 31*oneDay, "", "31d", ""),
	durationRule("retention.interval", func(c *Config) *Duration { return &c.Retention.Interval }, 0, 7*oneDay, "", "7d", ""),
	{path: "edge.acme_email",
		msg: "edge.acme_email: must be an email address such as ops@example.com, with no spaces, at most 254 characters",
		broken: func(c *Config) bool {
			return strings.TrimSpace(c.Edge.ACMEEmail) != "" && !acmeEmailOK(c.Edge.ACMEEmail)
		}},
	{path: "edge.acme_ca",
		msg:    "edge.acme_ca: must be an https:// URL (the ACME directory) of printable ASCII characters (an international domain name in its xn-- form), with no spaces, user name or password in it, and a port from 1 to 65535 if it has one",
		broken: func(c *Config) bool { return strings.TrimSpace(c.Edge.ACMECA) != "" && !acmeCAOK(c.Edge.ACMECA) }},
	{path: "alerting.dead_mans_url",
		msg: "alerting.dead_mans_url: must be an http:// or https:// URL of printable ASCII characters (an international domain name in its xn-- form), with no spaces, user name or password in it",
		broken: func(c *Config) bool {
			u := c.Alerting.DeadMansURL
			return u != "" && !absoluteURL(u, "http", "https")
		}},
}

// probeWindowRule is edge.apply_probe_window's durationRule. 0s there means the default, so a
// negative config.yaml value is corrected to the default, not to the bound 0 (which would run one
// check with no wait).
func probeWindowRule() newRule {
	field := func(c *Config) *Duration { return &c.Edge.ApplyProbeWindow }
	r := durationRule("edge.apply_probe_window", field, 0, 30*time.Minute, "0s", "30m", "")
	toBound := r.fix
	r.fix = func(c *Config) string {
		if field(c).D() < 0 {
			*field(c) = Duration(defaultApplyProbeWindow)
			return defaultApplyProbeWindowText
		}
		return toBound(c)
	}
	return r
}

// relaxNewRules corrects (or keeps, in fileKept) every config.yaml value that breaks a newRule, with a
// load warning; values at the paths fromDoc reports come from the dashboard settings and are left
// for Problems.
func (c *Config) relaxNewRules(fromDoc func(path string) bool) {
	for _, r := range newRules {
		if fromDoc(r.path) || !r.broken(c) {
			continue
		}
		if r.fix != nil {
			c.LoadWarnings = append(c.LoadWarnings, r.msg+"; using "+r.fix(c))
			continue
		}
		if c.fileKept == nil {
			c.fileKept = map[string]bool{}
		}
		c.fileKept[r.path] = true
		c.LoadWarnings = append(c.LoadWarnings, r.msg+keptNote)
	}
}

// hiddenRune reports a character that doesn't show or moves the text around it: a control or
// format character (zero-width space, a direction override).
func hiddenRune(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }

// acmeEmailOK reports whether s has the shape of an email address: one '@' between a local part and
// a domain with a dot inside it, no spaces or hidden characters, at most 254 bytes.
func acmeEmailOK(s string) bool {
	if len(s) > 254 || strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || hiddenRune(r) }) >= 0 {
		return false
	}
	local, domain, _ := strings.Cut(s, "@")
	dot := strings.LastIndexByte(domain, '.')
	return local != "" && strings.Count(s, "@") == 1 && dot > 0 && dot < len(domain)-1
}

// acmeCAOK reports whether s is an https URL for edge.acme_ca: absoluteURL, and a port from 1 to
// 65535 when a ':' follows the host.
func acmeCAOK(s string) bool {
	if !absoluteURL(s, "https") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		return err == nil && n >= 1 && n <= 65535
	}
	return true
}

// absoluteURL reports whether s is an absolute URL with one of schemes and a host, written in
// printable ASCII (an international domain name in its xn-- form) and without a user name or
// password (the URL is shown and logged). url.Parse decodes %XX in the host, so the host is checked
// again once decoded: a percent-escaped host outside ASCII is refused like the raw one.
func absoluteURL(s string, schemes ...string) bool {
	if !printableASCII(s) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && slices.Contains(schemes, u.Scheme) && u.Opaque == "" && u.User == nil && u.Hostname() != "" && printableASCII(u.Host)
}

// printableASCII reports whether every byte of s is a printable ASCII character other than the
// space (0x21 to 0x7E).
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// userCostProblem is the refusal of users[i]'s hash made at another argon2 cost than the owner's. It
// names the hash-password flag that makes a matching hash when the owner's cost is one hash-password
// can make (a whole number of MiB with its time and parallelism, which are crypto.DefaultArgon2Params');
// otherwise every account has to be hashed again. The cost is not a secret: it is the hash's
// parameters, which say nothing about the password.
func userCostProblem(i int, owner crypto.Argon2Params) string {
	const prefix = "users[%d].password_hash: argon2 cost must match the auth owner's"
	if owner.Memory%1024 != 0 || owner.Time != crypto.DefaultArgon2Params.Time || owner.Parallelism != crypto.DefaultArgon2Params.Parallelism {
		return fmt.Sprintf(prefix+": hash every account again with the same settings", i)
	}
	mib := owner.Memory / 1024
	return fmt.Sprintf(prefix+" (m=%d MiB): hash it with `sudo mooring hash-password --memory-mib %d`, or hash every account again with the same settings", i, mib, mib)
}

// argon2Problem is why a password hash is refused, without the hash: crypto's two fixed sentences,
// and a fixed one for any other error.
func argon2Problem(err error) string {
	if errors.Is(err, crypto.ErrIncompatibleVersion) {
		return crypto.ErrIncompatibleVersion.Error()
	}
	return crypto.ErrInvalidHash.Error()
}

// Problems lists what an S3 destination block named key is missing (none when it is complete).
func (s *BackupS3) Problems(key string) []string {
	var out []string
	validateS3(key, s, func(_, format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) })
	return out
}

// validateS3 checks an S3 destination block named key (backups.s3, security_logs.archive.s3).
func validateS3(key string, s *BackupS3, add addFn) {
	if strings.TrimSpace(s.Bucket) == "" {
		add(key+".bucket", "%s.bucket is required when %s is set", key, key)
	}
	if strings.TrimSpace(s.Region) == "" {
		add(key+".region", "%s.region is required when %s is set", key, key)
	}
	if strings.TrimSpace(s.Endpoint) == "" {
		add(key+".endpoint", "%s.endpoint is required when %s is set (e.g. s3.us-east-1.amazonaws.com)", key, key)
	}
	if strings.TrimSpace(s.AccessKeyID) == "" || strings.TrimSpace(s.SecretAccessKey) == "" {
		add(key, "%s requires access_key_id and secret_access_key", key)
	}
}

// Allowlist returns the parsed allowlist prefixes (valid after Validate).
func (c *Config) Allowlist() []netip.Prefix { return c.parsedAllowlist }

// TrustedProxyPrefixes returns the parsed trusted-proxy prefixes.
func (c *Config) TrustedProxyPrefixes() []netip.Prefix { return c.parsedProxies }

// DecodeKey decodes a base64 (std or raw) master key.
func DecodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty")
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("not valid base64: %w", err)
	}
	return b, nil
}

// parsePrefix parses a CIDR or bare IP, canonicalizing IPv4-mapped-IPv6 forms
// (e.g. ::ffff:203.0.113.7) to plain IPv4 so stored prefixes live in the same
// family the runtime reduces peers to (review #3/#13). Without this, a 4in6 entry
// silently matches nothing and the /24 width guard misreads 128-bit widths.
func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		a := p.Addr()
		if a.Is4In6() {
			// A 4in6 prefix is measured over 128 bits; the v4-relative width is
			// bits-96 (a 4in6 /128 host is a v4 /32).
			bits := p.Bits() - 96
			if bits < 0 {
				return netip.Prefix{}, fmt.Errorf("invalid IPv4-mapped CIDR %q", s)
			}
			return netip.PrefixFrom(a.Unmap(), bits).Masked(), nil
		}
		return p.Masked(), nil
	}
	// bare IP → /32 or /128
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR/IP %q", s)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// tooBroad rejects trusted-proxy prefixes wider than /24 (IPv4) or /120 (IPv6).
// Prefixes are already canonicalized to plain v4 by parsePrefix, so the Is4 path
// sees correct 32-bit-relative widths.
func tooBroad(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < 24
	}
	return p.Bits() < 120
}

func isLoopbackBind(bind string) bool {
	host := bind
	if i := strings.LastIndex(bind, ":"); i >= 0 {
		host = bind[:i]
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

func adminListenSafe(s string) bool {
	if strings.HasPrefix(s, "unix/") {
		return true
	}
	return s == "127.0.0.1:2019" || s == "[::1]:2019"
}

func validBase32(s string) bool {
	_, err := decodeBase32(s)
	return err == nil
}
