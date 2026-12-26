package web

import (
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/daboss2003/mooring/internal/config"
)

// The value of a config.Movable key in a *config.Config, for the Settings page: found by its yaml
// path, written the way config.yaml writes it.

var (
	settingsDurationType = reflect.TypeOf(config.Duration(0))
	settingsStringsType  = reflect.TypeOf([]string(nil))
	settingsDomainsType  = reflect.TypeOf([]config.EdgeBaseDomain(nil))
	settingsDNS01Type    = reflect.TypeOf(config.EdgeDNS01{})
)

// settingsKind is how the Settings page edits a key.
type settingsKind string

const (
	settingsKindBool     settingsKind = "bool"     // a select: default, on, off
	settingsKindInt      settingsKind = "int"      // a whole number
	settingsKindDuration settingsKind = "duration" // 30s, 5m, 12h, 30d
	settingsKindText     settingsKind = "text"
	settingsKindList     settingsKind = "list"    // text values, one per line
	settingsKindDomains  settingsKind = "domains" // edge.base_domains, as YAML
	settingsKindDNS01    settingsKind = "dns01"   // a credential name from edge.dns01_credentials
	settingsKindProxies  settingsKind = "proxies" // edge.trusted_proxies: the Behind Cloudflare switch
)

// settingsTypeOf is the Go type of the field at a yaml path of config.Config.
func settingsTypeOf(path string) (reflect.Type, bool) {
	t := reflect.TypeOf(config.Config{})
	for _, seg := range strings.Split(path, ".") {
		for t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct {
			return nil, false
		}
		f, ok := settingsFieldByKey(t, seg)
		if !ok {
			return nil, false
		}
		t = f.Type
	}
	return t, true
}

func settingsFieldByKey(t reflect.Type, key string) (reflect.StructField, bool) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if f.IsExported() && name != "" && name != "-" && name == key {
			return f, true
		}
	}
	return reflect.StructField{}, false
}

// settingsKindOf is how the page edits path ("" for a type it doesn't know: the row is read-only).
func settingsKindOf(path string) settingsKind {
	switch path {
	case "edge.trusted_proxies":
		return settingsKindProxies
	case "edge.dns01":
		return settingsKindDNS01
	}
	t, ok := settingsTypeOf(path)
	if !ok {
		return ""
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == settingsDurationType:
		return settingsKindDuration
	case t == settingsStringsType:
		return settingsKindList
	case t == settingsDomainsType:
		return settingsKindDomains
	case t.Kind() == reflect.Bool:
		return settingsKindBool
	case t.Kind() == reflect.Int || t.Kind() == reflect.Int64:
		return settingsKindInt
	case t.Kind() == reflect.String:
		return settingsKindText
	}
	return ""
}

// settingsField is the value at a yaml path of cfg. ok is false when the path is unknown or runs
// through a nil pointer (the key is unset).
func settingsField(cfg *config.Config, path string) (reflect.Value, bool) {
	if cfg == nil {
		return reflect.Value{}, false
	}
	v := reflect.ValueOf(cfg).Elem()
	for _, seg := range strings.Split(path, ".") {
		for v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return reflect.Value{}, false
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return reflect.Value{}, false
		}
		f, ok := settingsFieldByKey(v.Type(), seg)
		if !ok {
			return reflect.Value{}, false
		}
		v = v.FieldByIndex(f.Index)
	}
	return v, true
}

// settingsDisplay writes the value at path in cfg for the page: "" when it is unset (the caller
// then shows the default). Never a credential: a dns01 shows the credential's name only.
func settingsDisplay(cfg *config.Config, path string) string {
	v, ok := settingsField(cfg, path)
	if !ok {
		return ""
	}
	return settingsFormat(v)
}

func settingsFormat(v reflect.Value) string {
	for v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return ""
		}
		v = v.Elem()
	}
	switch {
	case v.Type() == settingsDurationType:
		d := time.Duration(v.Int())
		if d == 0 {
			return ""
		}
		return settingsFormatDuration(d)
	case v.Type() == settingsDNS01Type:
		return settingsDNS01Label(v.Interface().(config.EdgeDNS01))
	case v.Type() == settingsDomainsType:
		domains := v.Interface().([]config.EdgeBaseDomain)
		parts := make([]string, 0, len(domains))
		for _, d := range domains {
			p := d.Name + ": " + d.Domain
			if d.DNS01 != nil {
				p += ", dns01 " + settingsDNS01Label(*d.DNS01)
			}
			if d.CatchAll {
				p += ", catch-all"
			}
			parts = append(parts, p)
		}
		return strings.Join(parts, "; ")
	case v.Kind() == reflect.Bool:
		if v.Bool() {
			return "on"
		}
		return "off"
	case v.Kind() == reflect.Int || v.Kind() == reflect.Int64:
		return strconv.FormatInt(v.Int(), 10)
	case v.Kind() == reflect.String:
		return v.String()
	case v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.String:
		if v.Len() == 0 {
			return ""
		}
		parts := make([]string, v.Len())
		for i := range parts {
			parts[i] = v.Index(i).String()
		}
		return strings.Join(parts, ", ")
	}
	return ""
}

// settingsDNS01Label names a dns01 setting without its token: the credential it uses, else the
// provider (a dns01 written in full in config.yaml).
func settingsDNS01Label(d config.EdgeDNS01) string {
	switch {
	case d.Credential != "":
		return "credential " + d.Credential
	case d.Provider != "":
		return d.Provider + " (token in config.yaml)"
	}
	return ""
}

// settingsFormatDuration writes d as config.yaml does: whole days as "30d", else the largest whole
// unit ("12h", "90m", "45s", "250ms").
func settingsFormatDuration(d time.Duration) string {
	const day = 24 * time.Hour
	for _, u := range []struct {
		unit time.Duration
		name string
	}{{day, "d"}, {time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}, {time.Millisecond, "ms"}} {
		if d%u.unit == 0 {
			return strconv.FormatInt(int64(d/u.unit), 10) + u.name
		}
	}
	return d.String()
}

// settingsSectionTitles are the page's section headings.
var settingsSectionTitles = map[config.Section]string{
	config.SectionGeneral:      "General",
	config.SectionEdge:         "Edge & TLS",
	config.SectionAlerts:       "Alerts",
	config.SectionUpkeep:       "Server upkeep",
	config.SectionStartGate:    "Start gate",
	config.SectionBackups:      "Backups",
	config.SectionAuditRetain:  "Audit retention",
	config.SectionSecurityLogs: "Security logs",
}

// settingsLabels name every config.Movable key on the page.
var settingsLabels = map[string]string{
	"session.idle_timeout":                             "Sign out after inactivity",
	"session.absolute_timeout":                         "Longest session",
	"monitor.poll_interval":                            "Container check interval",
	"monitor.metrics_retention":                        "Keep metrics for",
	"git.poll_interval":                                "Repository check interval",
	"edge.acme_email":                                  "ACME account email",
	"edge.acme_ca":                                     "ACME directory URL",
	"edge.base_domain":                                 "Base domain",
	"edge.dns01":                                       "DNS-01 credential for the base domain",
	"edge.catch_all":                                   "Allow a catch-all route on the base domain",
	"edge.base_domains":                                "Named base domains",
	"edge.l4_enabled":                                  "TCP and UDP load balancer",
	"edge.trusted_proxies":                             "Behind Cloudflare",
	"edge.apply_probe_window":                          "Route check after a change",
	"alerting.enabled":                                 "Alerts",
	"alerting.eval_interval":                           "Rule check interval",
	"alerting.notify_min_interval":                     "Least time between notifications",
	"alerting.quiet_start_hour":                        "Quiet hours start (hour, -1 for none)",
	"alerting.quiet_end_hour":                          "Quiet hours end (hour, -1 for none)",
	"alerting.dead_mans_url":                           "Heartbeat URL",
	"alerting.dead_mans_interval":                      "Heartbeat interval",
	"server.version_check_enabled":                     "Check for Mooring updates",
	"server.version_check_interval":                    "Update check interval",
	"server.image_scan_enabled":                        "Scan app images for vulnerabilities",
	"server.image_scan_interval":                       "Image scan interval",
	"server.host_scan_enabled":                         "Scan the server for vulnerabilities",
	"server.image_update_check_enabled":                "Check for newer app images",
	"server.image_update_interval":                     "Image update check interval",
	"server.disk_gc_enabled":                           "Free disk space when the disk fills up",
	"server.disk_gc_threshold":                         "Disk use that starts a cleanup (%)",
	"server.route_error_log_enabled":                   "Keep the per-route error log",
	"server.service_log_enabled":                       "Keep app logs",
	"server.service_log_max_retain":                    "Keep app logs for at most",
	"server.service_log_max_lines":                     "Most app log lines per service",
	"server.service_log_max_disk_mb":                   "Disk for app logs (MB)",
	"server.build_cache_keep_enabled":                  "Trim the build cache after a deploy",
	"server.build_cache_keep":                          "Build cache to keep",
	"server.build_concurrency":                         "Build services (auto, serial or parallel)",
	"docker.write_plane_min_mb":                        "Least free memory for deploys (MB)",
	"server.start_gate.enabled":                        "Start gate",
	"server.start_gate.deploy_wait":                    "Deploy waits at most",
	"server.start_gate.service_settle":                 "Wait for one service to settle at most",
	"server.start_gate.rollout_budget":                 "Whole rollout at most",
	"server.start_gate.max_settle":                     "Settle after a start at most",
	"server.start_gate.cpu_busy_pct":                   "CPU busy above (%)",
	"server.start_gate.settle_grace":                   "Settle grace",
	"server.start_gate.cpu_settle_pct":                 "CPU settled below (%)",
	"server.start_gate.max_wait":                       "Start waits at most",
	"backups.enabled":                                  "Scheduled volume backups",
	"backups.schedule":                                 "Backup interval",
	"backups.retention":                                "Backups kept per volume",
	"backups.helper_image":                             "Backup helper image",
	"retention.interval":                               "Audit cleanup interval",
	"retention.events_max_age":                         "Keep audit events for",
	"retention.events_max_rows":                        "Most audit events kept",
	"retention.archive_max_mb":                         "Audit archive size (MB)",
	"security_logs.enabled":                            "Security logs",
	"security_logs.hot_retention":                      "Keep searchable logs for",
	"security_logs.hot_max_disk_mb":                    "Disk for searchable logs (MB)",
	"security_logs.archive.retention":                  "Keep archived logs for",
	"security_logs.pii.hash_fields":                    "Extra fields stored as a hash",
	"security_logs.pii.drop_fields":                    "Extra fields removed",
	"security_logs.pii.keep_fields":                    "Fields kept as they are",
	"security_logs.host_logs.enabled":                  "Read the server's own logs",
	"security_logs.host_logs.journal":                  "Read the systemd journal",
	"security_logs.feeds.geoip":                        "IP location data",
	"security_logs.feeds.spamhaus":                     "Spamhaus DROP list",
	"security_logs.feeds.tor":                          "Tor exit list",
	"security_logs.feeds.dshield_contact":              "DShield contact email",
	"security_logs.detection.enabled":                  "Detection rules",
	"security_logs.detection.patterns.enabled":         "Log pattern learning",
	"security_logs.detection.patterns.max_cpu_percent": "Pattern learning CPU (% of one core)",
	"security_logs.detection.patterns.exclude_apps":    "Apps left out of pattern learning",
	"security_logs.response.mode":                      "Automated responses (off, recommend, block or enforce)",
	"security_logs.response.max_blocks_per_hour":       "Most automatic blocks per hour",
	"security_logs.response.max_revokes_per_hour":      "Most automatic sign-outs per hour",
	"security_logs.response.max_block_duration":        "Longest automatic block",
	"security_logs.blocking.max_entries":               "Most blocked addresses",
	"security_logs.blocking.manual_max_duration":       "Longest manual block",
	"security_logs.blocking.l4":                        "Block on TCP and UDP listeners too",
	"security_logs.blocking.never_block":               "Never block these addresses",
}

// settingsMaskedPaths are the keys the dashboard never shows in full (owner decision, v0.37.0): a
// heartbeat URL often carries its token. The page and the export show scheme and host only; the root
// CLI (sudo mooring settings get) shows the value.
var settingsMaskedPaths = []string{"alerting.dead_mans_url"}

func settingsIsMasked(path string) bool { return slices.Contains(settingsMaskedPaths, path) }

// settingsMaskURL shows a URL as scheme://host/… ("" and "not set" as they are; anything else
// that isn't an absolute URL as "set (hidden)").
func settingsMaskURL(v string) string {
	if v == "" || v == "not set" {
		return v
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "set (hidden)"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// settingsDefaults give the value in force of the keys that have an accessor (a default for an unset
// field, bounds applied): the accessors the service itself uses.
var settingsDefaults = map[string]func(c *config.Config) string{
	"server.version_check_enabled":      func(c *config.Config) string { return onOff(c.Server.VersionCheckOn()) },
	"server.image_scan_enabled":         func(c *config.Config) string { return onOff(c.Server.ImageScanOn()) },
	"server.host_scan_enabled":          func(c *config.Config) string { return onOff(c.Server.HostScanOn()) },
	"server.image_update_check_enabled": func(c *config.Config) string { return onOff(c.Server.ImageUpdateCheckOn()) },
	"server.disk_gc_enabled":            func(c *config.Config) string { return onOff(c.Server.DiskGCOn()) },
	"server.disk_gc_threshold":          func(c *config.Config) string { return strconv.Itoa(c.Server.DiskGCThresholdPct()) },
	"server.route_error_log_enabled":    func(c *config.Config) string { return onOff(c.Server.RouteErrorLogOn()) },
	"server.service_log_enabled":        func(c *config.Config) string { return onOff(c.Server.ServiceLogOn()) },
	"server.service_log_max_retain": func(c *config.Config) string {
		return settingsFormatDuration(c.Server.ServiceLogLimits().MaxRetain)
	},
	"server.service_log_max_lines": func(c *config.Config) string { return strconv.Itoa(c.Server.ServiceLogLimits().MaxLines) },
	"server.service_log_max_disk_mb": func(c *config.Config) string {
		return strconv.FormatInt(c.Server.ServiceLogLimits().MaxDiskBytes>>20, 10)
	},
	"server.build_cache_keep_enabled": func(c *config.Config) string { return onOff(c.Server.BuildCacheGCOn()) },
	"server.build_cache_keep":         func(c *config.Config) string { return c.Server.BuildCacheKeepSize() },
	"server.build_concurrency": func(c *config.Config) string {
		if v := strings.TrimSpace(c.Server.BuildConcurrency); v != "" {
			return v
		}
		return "auto"
	},
	"edge.trusted_proxies": func(c *config.Config) string {
		if len(c.Edge.TrustedProxies) == 0 {
			return "off"
		}
		return "on (" + strings.Join(c.Edge.TrustedProxies, ", ") + ")"
	},
	"server.start_gate.enabled": func(c *config.Config) string { return onOff(c.Server.StartGateSettings().Enabled) },
	"server.start_gate.deploy_wait": func(c *config.Config) string {
		return settingsFormatDuration(c.Server.StartGateSettings().DeployWait)
	},
	"server.start_gate.service_settle": func(c *config.Config) string {
		return settingsFormatDuration(c.Server.StartGateSettings().ServiceSettle)
	},
	"server.start_gate.rollout_budget": func(c *config.Config) string {
		return settingsFormatDuration(c.Server.StartGateSettings().RolloutBudget)
	},
	"server.start_gate.max_settle": func(c *config.Config) string {
		return settingsFormatDuration(c.Server.StartGateSettings().MaxSettle)
	},
	"server.start_gate.cpu_busy_pct": func(c *config.Config) string {
		return strconv.Itoa(int(c.Server.StartGateSettings().CPUBusyPct))
	},
	"server.start_gate.settle_grace": func(c *config.Config) string {
		return settingsFormatDuration(c.Server.StartGateSettings().SettleGrace)
	},
	"server.start_gate.cpu_settle_pct": func(c *config.Config) string {
		return strconv.Itoa(int(c.Server.StartGateSettings().CPUSettlePct))
	},
	"server.start_gate.max_wait": func(c *config.Config) string {
		return settingsFormatDuration(c.Server.StartGateSettings().MaxWait)
	},
	"backups.schedule":      func(c *config.Config) string { return settingsFormatDuration(c.BackupSchedule()) },
	"backups.retention":     func(c *config.Config) string { return strconv.Itoa(c.BackupRetention()) },
	"backups.helper_image":  func(c *config.Config) string { return c.BackupHelperImage() },
	"security_logs.enabled": func(c *config.Config) string { return onOff(c.SecurityLogs.On()) },
	"security_logs.hot_retention": func(c *config.Config) string {
		return settingsFormatDuration(c.SecurityLogs.HotRetentionOrDefault())
	},
	"security_logs.hot_max_disk_mb": func(c *config.Config) string {
		return strconv.FormatInt(c.SecurityLogs.HotMaxDiskBytes()>>20, 10)
	},
	"security_logs.archive.retention": func(c *config.Config) string {
		return settingsFormatDuration(c.SecurityLogs.Archive.RetentionOrDefault())
	},
	"security_logs.host_logs.enabled":          func(c *config.Config) string { return onOff(c.SecurityLogs.HostLogs.On()) },
	"security_logs.feeds.geoip":                func(c *config.Config) string { return onOff(c.SecurityFeedGeoIP()) },
	"security_logs.feeds.spamhaus":             func(c *config.Config) string { return onOff(c.SecurityFeedSpamhaus()) },
	"security_logs.feeds.tor":                  func(c *config.Config) string { return onOff(c.SecurityFeedTor()) },
	"security_logs.detection.enabled":          func(c *config.Config) string { return onOff(c.SecurityDetectionOn()) },
	"security_logs.detection.patterns.enabled": func(c *config.Config) string { return onOff(c.SecurityPatternsOn()) },
	"security_logs.detection.patterns.max_cpu_percent": func(c *config.Config) string {
		return strconv.Itoa(c.SecurityLogs.Detection.Patterns.MaxCPUPercentOrDefault())
	},
	"security_logs.response.mode": func(c *config.Config) string { return c.SecurityResponseMode() },
	"security_logs.response.max_blocks_per_hour": func(c *config.Config) string {
		return strconv.Itoa(c.SecurityLogs.Response.MaxBlocksPerHourOrDefault())
	},
	"security_logs.response.max_revokes_per_hour": func(c *config.Config) string {
		return strconv.Itoa(c.SecurityLogs.Response.MaxRevokesPerHourOrDefault())
	},
	"security_logs.response.max_block_duration": func(c *config.Config) string {
		return settingsFormatDuration(c.SecurityLogs.Response.MaxBlockDurationOrDefault())
	},
	"security_logs.blocking.max_entries": func(c *config.Config) string {
		return strconv.Itoa(c.SecurityLogs.Blocking.MaxEntriesOrDefault())
	},
	"security_logs.blocking.manual_max_duration": func(c *config.Config) string {
		return settingsFormatDuration(c.SecurityLogs.Blocking.ManualMaxDurationOrDefault())
	},
}

// settingsShown is the value of path in force in cfg as the page shows it: through the accessor the
// service itself uses when there is one (defaults and bounds applied), "not set" when it has none.
func settingsShown(cfg *config.Config, path string) string {
	if cfg == nil {
		return ""
	}
	if f, ok := settingsDefaults[path]; ok {
		return f(cfg)
	}
	v, ok := settingsField(cfg, path)
	switch {
	case ok && v.Kind() == reflect.Bool:
		return onOff(v.Bool())
	case path == "alerting.quiet_start_hour" || path == "alerting.quiet_end_hour":
		if ok && v.Int() >= 0 {
			return strconv.FormatInt(v.Int(), 10)
		}
		return "none"
	case ok && !v.IsZero():
		if s := settingsDisplay(cfg, path); s != "" {
			return s
		}
	}
	return "not set"
}

// settingsInputValue is the settings document's value of path as the form field shows it ("" when
// doc doesn't set it).
func settingsInputValue(doc []byte, path string, kind settingsKind) string {
	text, ok, err := config.DocumentGet(doc, path)
	if err != nil || !ok {
		return ""
	}
	switch kind {
	case settingsKindDomains:
		return text
	case settingsKindList, settingsKindProxies:
		var l []string
		if yaml.Unmarshal([]byte(text), &l) != nil {
			return ""
		}
		if kind == settingsKindProxies {
			if len(l) > 0 {
				return "on"
			}
			return ""
		}
		return strings.Join(l, "\n")
	case settingsKindDNS01:
		var d struct {
			Credential string `yaml:"credential"`
		}
		if yaml.Unmarshal([]byte(text), &d) != nil {
			return ""
		}
		return d.Credential
	}
	var str string
	if yaml.Unmarshal([]byte(text), &str) != nil {
		return text
	}
	return str
}

// settingsMaxField is the longest value one field may hold (edge.base_domains has its own bound:
// the document's).
const settingsMaxField = 4096

// settingsFormYAML turns a submitted field into the YAML text config.DocumentSet takes. unset: the
// field is empty, so the key goes back to config.yaml or its default. msg is a problem that never
// quotes the value.
func settingsFormYAML(kind settingsKind, raw string, credentials []string) (valueYAML string, unset bool, msg string) {
	v := strings.TrimSpace(raw)
	if v == "" || (kind == settingsKindProxies && v != "on") {
		return "", true, ""
	}
	if kind != settingsKindDomains && kind != settingsKindList && len(v) > settingsMaxField {
		return "", false, "is too long"
	}
	marshal := func(x any) (string, bool, string) {
		b, err := yaml.Marshal(x)
		if err != nil {
			return "", false, "could not be read"
		}
		return strings.TrimSuffix(string(b), "\n"), false, ""
	}
	switch kind {
	case settingsKindBool:
		if v != "true" && v != "false" {
			return "", false, "must be on, off or the default"
		}
		return v, false, ""
	case settingsKindInt:
		n, err := strconv.Atoi(v)
		if err != nil {
			return "", false, "must be a whole number"
		}
		return strconv.Itoa(n), false, ""
	case settingsKindDuration, settingsKindText:
		return marshal(v)
	case settingsKindList:
		var l []string
		for _, line := range strings.Split(v, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				if len(line) > settingsMaxField {
					return "", false, "has an entry that is too long"
				}
				l = append(l, line)
			}
		}
		return marshal(l)
	case settingsKindDomains:
		return v, false, ""
	case settingsKindDNS01:
		if !slices.Contains(credentials, v) {
			return "", false, "is not a credential named in edge.dns01_credentials in config.yaml"
		}
		return marshal(map[string]string{"credential": v})
	case settingsKindProxies:
		return "[cloudflare]", false, ""
	}
	return "", false, "can't be changed from the dashboard"
}
