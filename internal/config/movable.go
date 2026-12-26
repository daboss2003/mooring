package config

// Dashboard settings (v0.37.0): which config.yaml keys the dashboard (and `mooring settings`) may set.
//
// CONTRACT (frozen by the main thread; agents implement against it, never change it): Movable is the
// complete list of keys a settings document may hold. A key is either in Movable or in FileOnly,
// never both and never neither (a reflection test walks every yaml path of Config). A Movable path
// names one value: a scalar leaf, a whole list (edge.base_domains, edge.trusted_proxies, the
// security_logs lists) or a whole object (edge.dns01). A document holds a path whole or not at all.
//
// config.yaml wins: a path present in the file (FileSets: yamldiag.Index.Has, except
// security_logs.response.mode written empty, which the file leaves unset) is taken from the file and the
// document's value for it is ignored (shown as "overridden"); a path absent from the file is taken
// from the document when the document has it, else from the defaults.

// SettingsLock is settings_lock: what the dashboard may still edit.
type SettingsLock string

const (
	SettingsLockNone     SettingsLock = ""         // default: everything movable is editable
	SettingsLockSecurity SettingsLock = "security" // security-tier keys are read-only in the dashboard
	SettingsLockAll      SettingsLock = "all"      // nothing is editable in the dashboard
)

// SettingsLockNoneName is the spelled-out form of SettingsLockNone that config.yaml also accepts.
const SettingsLockNoneName = "none"

// Tier is who may change a key from the dashboard and what a save asks for.
type Tier int

const (
	// TierOwner: owner role; the save is audited.
	TierOwner Tier = iota
	// TierSecurity: owner role, password and 2FA code on every save (refused while the owner has no
	// 2FA), audited at security level, and a settings_changed alert.
	TierSecurity
)

// SettingApply is when a changed dashboard setting takes effect in the running service. (ApplyMode /
// ApplyReload / SettingRestart in diag.go are config.yaml's reload-or-restart split.)
type SettingApply int

const (
	// SettingRestart: at the next start of the service (the dashboard shows the restart banner).
	SettingRestart SettingApply = iota
	// SettingLive: at once after a save, and on SIGHUP.
	SettingLive
	// SettingRevokeLive: turning it off applies at once (a revoked catch-all consent drops at the next
	// reconcile); turning it on applies at the next start.
	SettingRevokeLive
)

// Section is the settings page section a key is shown in.
type Section string

const (
	SectionGeneral      Section = "general"
	SectionEdge         Section = "edge"
	SectionAlerts       Section = "alerts"
	SectionUpkeep       Section = "upkeep"
	SectionStartGate    Section = "start_gate"
	SectionBackups      Section = "backups"
	SectionAuditRetain  Section = "audit_retention"
	SectionSecurityLogs Section = "security_logs"
)

// Sections is the page order.
var Sections = []Section{SectionGeneral, SectionEdge, SectionAlerts, SectionUpkeep, SectionStartGate, SectionBackups, SectionAuditRetain, SectionSecurityLogs}

// MovableKey is one key the dashboard may set.
type MovableKey struct {
	Path    string // yaml path, dot-separated, as yamldiag.Index.Has takes it
	Section Section
	Tier    Tier
	Apply   SettingApply
}

// Movable is every key a settings document may hold, in page order within each section.
var Movable = []MovableKey{
	// General
	{"session.idle_timeout", SectionGeneral, TierSecurity, SettingLive},
	{"session.absolute_timeout", SectionGeneral, TierSecurity, SettingRestart},
	{"monitor.poll_interval", SectionGeneral, TierOwner, SettingRestart},
	{"monitor.metrics_retention", SectionGeneral, TierOwner, SettingRestart},
	{"git.poll_interval", SectionGeneral, TierOwner, SettingRestart},

	// Edge & TLS
	{"edge.acme_email", SectionEdge, TierSecurity, SettingRestart},
	{"edge.acme_ca", SectionEdge, TierSecurity, SettingRestart},
	{"edge.base_domain", SectionEdge, TierSecurity, SettingRestart},
	{"edge.dns01", SectionEdge, TierSecurity, SettingRestart},           // in a document: {credential: NAME} only
	{"edge.catch_all", SectionEdge, TierSecurity, SettingRevokeLive},    // turned off: the catch-all route drops at the next reconcile
	{"edge.base_domains", SectionEdge, TierSecurity, SettingRevokeLive}, // whole list; an entry's dns01 is {credential: NAME} only; a catch_all turned off applies live
	{"edge.l4_enabled", SectionEdge, TierSecurity, SettingRestart},
	{"edge.trusted_proxies", SectionEdge, TierSecurity, SettingRestart}, // in a document: [] or [cloudflare] only (the "Behind Cloudflare" switch)
	{"edge.apply_probe_window", SectionEdge, TierOwner, SettingLive},

	// Alerts
	{"alerting.enabled", SectionAlerts, TierSecurity, SettingRestart},
	{"alerting.eval_interval", SectionAlerts, TierSecurity, SettingRestart},
	{"alerting.notify_min_interval", SectionAlerts, TierSecurity, SettingRestart},
	{"alerting.quiet_start_hour", SectionAlerts, TierSecurity, SettingRestart},
	{"alerting.quiet_end_hour", SectionAlerts, TierSecurity, SettingRestart},
	{"alerting.dead_mans_url", SectionAlerts, TierSecurity, SettingRestart},
	{"alerting.dead_mans_interval", SectionAlerts, TierOwner, SettingRestart},

	// Server upkeep
	{"server.version_check_enabled", SectionUpkeep, TierSecurity, SettingRestart},
	{"server.version_check_interval", SectionUpkeep, TierOwner, SettingRestart},
	{"server.image_scan_enabled", SectionUpkeep, TierSecurity, SettingRestart},
	{"server.image_scan_interval", SectionUpkeep, TierSecurity, SettingRestart},
	{"server.host_scan_enabled", SectionUpkeep, TierSecurity, SettingRestart},
	{"server.image_update_check_enabled", SectionUpkeep, TierOwner, SettingRestart},
	{"server.image_update_interval", SectionUpkeep, TierOwner, SettingRestart},
	{"server.disk_gc_enabled", SectionUpkeep, TierOwner, SettingRestart},
	{"server.disk_gc_threshold", SectionUpkeep, TierOwner, SettingRestart},
	{"server.route_error_log_enabled", SectionUpkeep, TierOwner, SettingRestart},
	{"server.service_log_enabled", SectionUpkeep, TierSecurity, SettingRestart},
	{"server.service_log_max_retain", SectionUpkeep, TierOwner, SettingRestart},
	{"server.service_log_max_lines", SectionUpkeep, TierOwner, SettingRestart},
	{"server.service_log_max_disk_mb", SectionUpkeep, TierOwner, SettingRestart},
	{"server.build_cache_keep_enabled", SectionUpkeep, TierOwner, SettingLive},
	{"server.build_cache_keep", SectionUpkeep, TierOwner, SettingLive},
	{"server.build_concurrency", SectionUpkeep, TierOwner, SettingLive},
	{"docker.write_plane_min_mb", SectionUpkeep, TierOwner, SettingRestart},

	// Start gate
	{"server.start_gate.enabled", SectionStartGate, TierOwner, SettingLive},
	{"server.start_gate.deploy_wait", SectionStartGate, TierOwner, SettingLive},
	{"server.start_gate.service_settle", SectionStartGate, TierOwner, SettingLive},
	{"server.start_gate.rollout_budget", SectionStartGate, TierOwner, SettingLive},
	{"server.start_gate.max_settle", SectionStartGate, TierOwner, SettingLive},
	{"server.start_gate.cpu_busy_pct", SectionStartGate, TierOwner, SettingRestart},
	{"server.start_gate.settle_grace", SectionStartGate, TierOwner, SettingRestart},
	{"server.start_gate.cpu_settle_pct", SectionStartGate, TierOwner, SettingRestart},
	{"server.start_gate.max_wait", SectionStartGate, TierOwner, SettingRestart},

	// Backups
	{"backups.enabled", SectionBackups, TierSecurity, SettingRestart},
	{"backups.schedule", SectionBackups, TierOwner, SettingRestart},
	{"backups.retention", SectionBackups, TierSecurity, SettingRestart},
	{"backups.helper_image", SectionBackups, TierSecurity, SettingRestart},

	// Audit retention
	{"retention.interval", SectionAuditRetain, TierSecurity, SettingLive},
	{"retention.events_max_age", SectionAuditRetain, TierSecurity, SettingLive},
	{"retention.events_max_rows", SectionAuditRetain, TierSecurity, SettingLive},
	{"retention.archive_max_mb", SectionAuditRetain, TierSecurity, SettingLive},

	// Security logs
	{"security_logs.enabled", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.hot_retention", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.hot_max_disk_mb", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.archive.retention", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.pii.hash_fields", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.pii.drop_fields", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.pii.keep_fields", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.host_logs.enabled", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.host_logs.journal", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.feeds.geoip", SectionSecurityLogs, TierOwner, SettingRestart},
	{"security_logs.feeds.spamhaus", SectionSecurityLogs, TierOwner, SettingRestart},
	{"security_logs.feeds.tor", SectionSecurityLogs, TierOwner, SettingRestart},
	{"security_logs.feeds.dshield_contact", SectionSecurityLogs, TierOwner, SettingRestart},
	{"security_logs.detection.enabled", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.detection.patterns.enabled", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.detection.patterns.max_cpu_percent", SectionSecurityLogs, TierOwner, SettingRestart},
	{"security_logs.detection.patterns.exclude_apps", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.response.mode", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.response.max_blocks_per_hour", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.response.max_revokes_per_hour", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.response.max_block_duration", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.blocking.max_entries", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.blocking.manual_max_duration", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.blocking.l4", SectionSecurityLogs, TierSecurity, SettingRestart},
	{"security_logs.blocking.never_block", SectionSecurityLogs, TierSecurity, SettingRestart},
}

// FileOnly is every config.yaml key that only config.yaml can set: credentials, host paths, the root
// of trust, and what a stolen dashboard session must never change. An entry covers the key itself
// and everything under it (a list's entries and an object's keys).
var FileOnly = []string{
	"bind_addr", "encryption_key", "encryption_key_previous", "encryption_key_previous_leaked", "ip_allowlist", "trust_proxy", "trusted_proxies",
	"auth", "users", "admin", "cookie", "github", "setup",
	"edge.mode", "edge.cas", "edge.l4_nginx_digest", "edge.caddy_sha256", "edge.client_ip_header", "edge.dns01_credentials",
	"docker.proxy_addr", "docker.external_proxy",
	"caddy_editor", "compose_validation", "protected_projects",
	"server.file_roots", "server.deb_cache_dir",
	"backups.s3", "security_logs.archive.s3",
	"security_logs.host_logs.auth_log", "security_logs.host_logs.fail2ban_log",
	"data_dir", "settings_lock",
}

// MovableByPath returns the Movable entry for path.
func MovableByPath(path string) (MovableKey, bool) {
	for _, k := range Movable {
		if k.Path == path {
			return k, true
		}
	}
	return MovableKey{}, false
}
