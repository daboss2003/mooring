package config

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/yamldiag"
)

// cfgPlace writes key: value at a dotted path in config.yaml's shape ("monitor.poll_interval"), as
// an override for validYAML (an edge key goes into its edge block).
func cfgPlace(path, value string) string {
	segs := strings.Split(path, ".")
	if segs[0] == "edge" {
		return "  " + segs[1] + ": " + value + "\n"
	}
	var b strings.Builder
	for i, s := range segs {
		b.WriteString(strings.Repeat("  ", i) + s + ":")
		if i == len(segs)-1 {
			b.WriteString(" " + value)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// cfgDoc is the settings document setting path to value.
func cfgDoc(path, value string) string {
	segs := strings.Split(path, ".")
	var b strings.Builder
	for i, s := range segs {
		b.WriteString(strings.Repeat("  ", i) + s + ":")
		if i == len(segs)-1 {
			b.WriteString(" " + value)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// config.yaml wins however a key is written: through an alias key (*k :), a !!binary key, another
// tag, a merge (<<) or the explicit-key form, the decoder sets the field, so the dashboard's value is
// overridden.
func TestCfgFileWinsHoweverTheKeyIsWritten(t *testing.T) {
	for _, tc := range []struct {
		name, file, doc, path string
		want                  func(c *Config) bool
	}{
		{"alias key", validYAML(t, "monitor:\n  &k poll_interval: 30s\ngit:\n  *k : 1m\n"), "git:\n  poll_interval: 5m\n", "git.poll_interval",
			func(c *Config) bool { return c.Git.PollIntervalD() == time.Minute }},
		{"binary key", strings.Replace(validYAML(t, ""), "  acme_email: \"ops@example.com\"\n", "  !!binary YWNtZV9lbWFpbA==: \"file@example.com\"\n", 1),
			"edge:\n  acme_email: dash@example.com\n", "edge.acme_email", func(c *Config) bool { return c.Edge.ACMEEmail == "file@example.com" }},
		{"str tag", validYAML(t, "session:\n  !!str idle_timeout: 20m\n"), "session:\n  idle_timeout: 2h\n", "session.idle_timeout",
			func(c *Config) bool { return c.Session.IdleTimeout.D() == 20*time.Minute }},
		{"local tag", validYAML(t, "session:\n  !mine absolute_timeout: 6h\n"), "session:\n  absolute_timeout: 2h\n", "session.absolute_timeout",
			func(c *Config) bool { return c.Session.AbsoluteTimeout.D() == 6*time.Hour }},
		{"merge", validYAML(t, "monitor: &m\n  poll_interval: 30s\ngit:\n  <<: *m\n"), "git:\n  poll_interval: 5m\n", "git.poll_interval",
			func(c *Config) bool { return c.Git.PollIntervalD() == 30*time.Second }},
		{"explicit key", validYAML(t, "server:\n  ? version_check_interval\n  : 2h\n"), "server:\n  version_check_interval: 3h\n", "server.version_check_interval",
			func(c *Config) bool { return c.Server.VersionCheckInterval.D() == 2*time.Hour }},
	} {
		if _, err := Parse([]byte(tc.file)); err != nil {
			t.Fatalf("%s: config.yaml refused: %v", tc.name, refusalText(err))
		}
		cfg, src := mustEffective(t, tc.file, tc.doc)
		if !tc.want(cfg) {
			t.Errorf("%s: the dashboard's value of %s won over config.yaml's", tc.name, tc.path)
		}
		if s := src[tc.path]; s.Kind != SourceFile || !s.Overridden || s.Line == 0 {
			t.Errorf("%s: source of %s = %+v", tc.name, tc.path, s)
		}
	}
	// A null key is no key: the decoder skips it, so it sets nothing.
	cfg, src := mustEffective(t, validYAML(t, "session:\n  ~: 20m\n"), "session:\n  idle_timeout: 2h\n")
	if cfg.Session.IdleTimeout.D() != 2*time.Hour || src["session.idle_timeout"].Kind != SourceDashboard {
		t.Errorf("a null key counted as session.idle_timeout: %v %+v", cfg.Session.IdleTimeout.D(), src["session.idle_timeout"])
	}
}

// The intervals got upper limits in v0.37.0, and monitor.metrics_retention a range. Like every rule
// new in v0.37.0, a value in config.yaml that breaks one is corrected to the nearest bound with a
// load warning (older releases took it, and an upgrade must not stop the service); the same value
// from the dashboard settings is refused, naming the key.
func TestCfgNewRangesWarnInFileRefuseInDocument(t *testing.T) {
	d := func(c *Config, path string) time.Duration {
		v, ok := fieldByPath(reflect.ValueOf(c), path)
		if !ok {
			t.Fatalf("no field %s", path)
		}
		if v.Kind() == reflect.Pointer {
			v = v.Elem()
		}
		return time.Duration(v.Int())
	}
	for _, tc := range []struct {
		path, value, refusal string
		used                 time.Duration
		usedText             string
	}{
		{"monitor.poll_interval", "11m", "monitor.poll_interval: must be at most 10m", 10 * time.Minute, "10m"},
		{"monitor.metrics_retention", "400d", "monitor.metrics_retention: must be between 1h and 365d", 365 * 24 * time.Hour, "365d"},
		{"monitor.metrics_retention", "30m", "monitor.metrics_retention: must be between 1h and 365d", time.Hour, "1h"},
		{"monitor.metrics_retention", "-1h", "monitor.metrics_retention: must be between 1h and 365d", time.Hour, "1h"},
		{"git.poll_interval", "25h", "git.poll_interval: must be at most 24h (0 turns polling off)", 24 * time.Hour, "24h"},
		{"alerting.eval_interval", "61m", "alerting.eval_interval: must be at most 1h", time.Hour, "1h"},
		{"alerting.notify_min_interval", "2h", "alerting.notify_min_interval: must be at most 1h", time.Hour, "1h"},
		{"alerting.dead_mans_interval", "25h", "alerting.dead_mans_interval: must be at most 24h", 24 * time.Hour, "24h"},
		{"server.version_check_interval", "8d", "server.version_check_interval: must be at most 7d", 7 * 24 * time.Hour, "7d"},
		{"server.image_scan_interval", "31d", "server.image_scan_interval: must be at most 30d", 30 * 24 * time.Hour, "30d"},
		{"server.image_update_interval", "31d", "server.image_update_interval: must be at most 30d", 30 * 24 * time.Hour, "30d"},
		{"backups.schedule", "32d", "backups.schedule: must be at most 31d", 31 * 24 * time.Hour, "31d"},
		{"retention.interval", "8d", "retention.interval: must be at most 7d", 7 * 24 * time.Hour, "7d"},
		{"session.idle_timeout", "30s", "session.idle_timeout: must be between 1m and 7d", time.Minute, "1m"},
		{"session.idle_timeout", "-5m", "session.idle_timeout: must be between 1m and 7d", time.Minute, "1m"},
		{"session.idle_timeout", "8d", "session.idle_timeout: must be between 1m and 7d", 7 * 24 * time.Hour, "7d"},
		{"session.absolute_timeout", "59s", "session.absolute_timeout: must be between 1m and 90d", time.Minute, "1m"},
		{"session.absolute_timeout", "91d", "session.absolute_timeout: must be between 1m and 90d", 90 * 24 * time.Hour, "90d"},
		{"edge.apply_probe_window", "-1s", "edge.apply_probe_window: must be between 0s and 30m", 20 * time.Second, "20s"}, // 0s means the default
		{"edge.apply_probe_window", "31m", "edge.apply_probe_window: must be between 0s and 30m", 30 * time.Minute, "30m"},
	} {
		name := tc.path + " " + tc.value
		cfg, err := Parse([]byte(validYAML(t, cfgPlace(tc.path, tc.value))))
		if err != nil {
			t.Errorf("%s in config.yaml refused: %v", name, refusalText(err))
			continue
		}
		if got := d(cfg, tc.path); got != tc.used {
			t.Errorf("%s in config.yaml: %v in force, want %v", name, got, tc.used)
		}
		if want := tc.refusal + "; using " + tc.usedText; !slices.Contains(cfg.LoadWarnings, want) {
			t.Errorf("%s in config.yaml: no warning %q in %q", name, want, cfg.LoadWarnings)
		}
		if ps := cfg.Problems(); len(ps) > 0 {
			t.Errorf("%s: the corrected config has problems: %v", name, ps)
		}
		mustRefuseEffective(t, validYAML(t, ""), cfgDoc(tc.path, tc.value), tc.refusal+" ("+tc.path+" is set in the dashboard settings)")
	}
	// The bounds themselves, the old floors and "0 turns polling off" still pass; a negative interval
	// is refused in both places as before.
	for _, ok := range []string{
		cfgPlace("monitor.poll_interval", "10m"), cfgPlace("monitor.metrics_retention", "1h"), cfgPlace("monitor.metrics_retention", "365d"),
		cfgPlace("git.poll_interval", "24h"), cfgPlace("git.poll_interval", "0s"), cfgPlace("git.poll_interval", "-1s"),
		cfgPlace("alerting.eval_interval", "1h"), cfgPlace("alerting.notify_min_interval", "1h"), cfgPlace("alerting.dead_mans_interval", "24h"),
		cfgPlace("server.version_check_interval", "7d"), cfgPlace("server.version_check_interval", "1m"), cfgPlace("server.image_scan_interval", "30d"),
		cfgPlace("server.image_update_interval", "30d"), cfgPlace("backups.schedule", "31d"), cfgPlace("backups.schedule", "1m"), cfgPlace("retention.interval", "7d"),
	} {
		cfg, err := Parse([]byte(validYAML(t, ok)))
		if err != nil {
			t.Errorf("%q refused: %v", ok, refusalText(err))
			continue
		}
		for _, w := range cfg.LoadWarnings {
			if strings.Contains(w, "must be") {
				t.Errorf("%q: warning %q", ok, w)
			}
		}
		mustEffective(t, validYAML(t, ""), ok) // each is also a settings document
	}
	mustReject(t, validYAML(t, cfgPlace("alerting.eval_interval", "-1s")), "alerting.eval_interval: must be a positive duration")
	mustRefuseEffective(t, validYAML(t, ""), cfgDoc("alerting.eval_interval", "-1s"), "alerting.eval_interval: must be a positive duration")
	mustReject(t, validYAML(t, cfgPlace("retention.interval", "30s")), "retention.interval: must be >= 1m")
}

// The address and URL rules new in v0.37.0: a config.yaml value that breaks one is kept, with a load
// warning; the same value from the dashboard settings is refused. No message shows the value.
func TestCfgNewFormsWarnInFileRefuseInDocument(t *testing.T) {
	const caMsg = "edge.acme_ca: must be an https:// URL (the ACME directory) of printable ASCII characters (an international domain name in its xn-- form), with no spaces, user name or password in it, and a port from 1 to 65535 if it has one"
	const emailMsg = "edge.acme_email: must be an email address such as ops@example.com, with no spaces, at most 254 characters"
	const hookMsg = "alerting.dead_mans_url: must be an http:// or https:// URL of printable ASCII characters (an international domain name in its xn-- form), with no spaces, user name or password in it"
	long := strings.Repeat("a", 64) + "@" + strings.Repeat("b", 186) + ".com" // 255 bytes
	for _, tc := range []struct {
		path, value, msg string
	}{
		{"edge.acme_ca", "\"http://zqx.example/d\"", caMsg},
		{"edge.acme_ca", "\"https://zqx:pw@acme.example/d\"", caMsg},
		{"edge.acme_ca", "\"https://acme.example:99999/d\"", caMsg},
		{"edge.acme_ca", "\"https://acme.example:0/d\"", caMsg},
		{"edge.acme_ca", "\"https://acme.example:/d\"", caMsg},
		{"edge.acme_ca", "\"https://acme.exa\\u200bmple/d\"", caMsg},
		{"edge.acme_ca", "\"https://acme.example/d\\u202e\"", caMsg},
		{"edge.acme_email", "zqx-no-at", emailMsg},
		{"edge.acme_email", "\"zqx@\"", emailMsg},
		{"edge.acme_email", "\"@zqx.example\"", emailMsg},
		{"edge.acme_email", "zqx@localhost", emailMsg},
		{"edge.acme_email", "\"zqx@a@b.example\"", emailMsg},
		{"edge.acme_email", "\"zqx x@a.example\"", emailMsg},
		{"edge.acme_email", "\"zqx@a.example\\u0007\"", emailMsg},
		{"edge.acme_email", "\"zqx@a.exa\\u200dmple\"", emailMsg},
		{"edge.acme_email", long, emailMsg},
		{"alerting.dead_mans_url", "\"ftp://zqx.example/x\"", hookMsg},
		{"alerting.dead_mans_url", "\"https://zqx:pw@hc.example/x\"", hookMsg},
	} {
		name := tc.path + " " + tc.value
		// file has the value in config.yaml; base has config.yaml without the key, for the document.
		var file, base string
		switch tc.path {
		case "edge.acme_ca":
			file = strings.Replace(validYAML(t, ""), `"https://acme.example/directory"`, tc.value, 1)
			base = noACME(t, "  acme_email: ops@example.com\n")
		case "edge.acme_email":
			file = strings.Replace(validYAML(t, ""), `"ops@example.com"`, tc.value, 1)
			base = noACME(t, "  acme_ca: https://acme.example/d\n")
		default:
			file = validYAML(t, cfgPlace(tc.path, tc.value))
			base = validYAML(t, "")
		}
		cfg, err := Parse([]byte(file))
		if err != nil {
			t.Errorf("%s in config.yaml refused: %v\n%s", name, refusalText(err), file)
			continue
		}
		want := tc.msg + "; the value in config.yaml is used as it is"
		if !slices.Contains(cfg.LoadWarnings, want) {
			t.Errorf("%s in config.yaml: no warning %q in %q", name, want, cfg.LoadWarnings)
		}
		for _, w := range cfg.LoadWarnings {
			if strings.Contains(strings.ToLower(w), "zqx") {
				t.Errorf("%s: a warning shows the value: %q", name, w)
			}
		}
		if ps := cfg.Problems(); len(ps) > 0 {
			t.Errorf("%s: the loaded config has problems: %v", name, ps)
		}
		eff, _ := mustEffective(t, file, "")
		if !reflect.DeepEqual(eff, cfg) {
			t.Errorf("%s: Effective with no settings differs from Parse", name)
		}
		_, err = mustRefuseEffective(t, base, cfgDoc(tc.path, tc.value), tc.msg+" ("+tc.path+" is set in the dashboard settings)")
		if err != nil && strings.Contains(strings.ToLower(refusalText(err)), "zqx") {
			t.Errorf("%s: the refusal shows the value", name)
		}
	}
	for _, ok := range []string{"ops@example.com", "a.b+c@mail.example.co.uk", strings.Repeat("a", 64) + "@" + strings.Repeat("b", 185) + ".com"} {
		if _, err := Parse([]byte(strings.Replace(validYAML(t, ""), `"ops@example.com"`, `"`+ok+`"`, 1))); err != nil {
			t.Errorf("acme_email %q refused: %v", ok, refusalText(err))
		}
	}
	for _, ok := range []string{"https://acme.example:443/d", "https://acme.example:65535/d", "https://[2001:db8::1]:8443/d", "https://acme-v02.api.letsencrypt.org/directory"} {
		cfg, err := Parse([]byte(strings.Replace(validYAML(t, ""), `"https://acme.example/directory"`, `"`+ok+`"`, 1)))
		if err != nil || slices.ContainsFunc(cfg.LoadWarnings, func(w string) bool { return strings.HasPrefix(w, "edge.acme_ca") }) {
			t.Errorf("acme_ca %q: %v %v", ok, err, cfg)
		}
	}
}

// Quiet hours from the dashboard settings are refused when out of range; config.yaml keeps the
// warning that turns quiet hours off.
func TestCfgQuietHoursFromTheDocumentAreRefused(t *testing.T) {
	mustRefuseEffective(t, validYAML(t, ""), "alerting:\n  quiet_start_hour: 22\n  quiet_end_hour: 99\n",
		"alerting.quiet_end_hour: must be an hour from 0 to 23 (0 is midnight), or -1 to turn quiet hours off (alerting.quiet_end_hour is set in the dashboard settings)")
	mustRefuseEffective(t, validYAML(t, "alerting:\n  quiet_end_hour: 7\n"), "alerting:\n  quiet_start_hour: -2\n", "alerting.quiet_start_hour: must be an hour from 0 to 23")
	cfg, err := Parse([]byte(validYAML(t, "alerting:\n  quiet_start_hour: 22\n  quiet_end_hour: 99\n")))
	if err != nil || cfg.Alerting.QuietStartHour != -1 || !slices.ContainsFunc(cfg.LoadWarnings, func(w string) bool { return strings.Contains(w, "so quiet hours are off") }) {
		t.Errorf("quiet hours out of range in config.yaml: %v %+v %q", err, cfg.Alerting, cfg.LoadWarnings)
	}
	cfg, _ = mustEffective(t, validYAML(t, "alerting:\n  quiet_end_hour: 99\n"), "alerting:\n  quiet_start_hour: 22\n")
	if cfg.Alerting.QuietStartHour != -1 || cfg.Alerting.QuietEndHour != -1 {
		t.Errorf("an out-of-range hour in config.yaml with one from the document: %+v", cfg.Alerting)
	}
}

// A document value for a key config.yaml overrides is still checked against that key's own rules,
// so removing the config.yaml line later can't leave a value that stops the service. Rules that
// pair it with another key the dashboard settings may set are not applied to it.
func TestCfgOverriddenDocumentValuesAreChecked(t *testing.T) {
	file := validYAML(t, "session:\n  idle_timeout: 20m\nalerting:\n  quiet_start_hour: 22\n  quiet_end_hour: 6\n")
	for _, tc := range []struct{ doc, msg string }{
		{"session:\n  idle_timeout: 1s\n", "session.idle_timeout: must be between 1m and 7d (session.idle_timeout is set in the dashboard settings; config.yaml overrides it)"},
		{"edge:\n  acme_email: \"\"\n", "edge.acme_email: required in managed mode (ACME contact); fail-closed (edge.acme_email is set in the dashboard settings; config.yaml overrides it)"},
		{"edge:\n  acme_ca: http://acme.example/d\n", "edge.acme_ca: must be an https:// URL"},
		{"alerting:\n  quiet_start_hour: 99\n", "alerting.quiet_start_hour: must be an hour from 0 to 23"},
		{"edge:\n  base_domains:\n    - name: A\n      domain: a.example.com\n", "edge.base_domains[0].name: must match"},
		{"edge:\n  base_domains:\n    - name: a\n      domain: a.example.com\n      catch_all: true\n", "edge.base_domains[0]: catch_all requires dns01"},
		{"edge:\n  base_domain: \"-x\"\n", "edge.base_domain: must be a valid FQDN"},
		{"retention:\n  events_max_rows: 5\n", "retention.events_max_rows: must be >= 1000"},
	} {
		f := file
		switch {
		case strings.Contains(tc.doc, "base_domains"):
			f = validYAML(t, "  base_domains: []\n")
		case strings.Contains(tc.doc, "base_domain:"):
			f = validYAML(t, "  base_domain: apps.example.com\n")
		case strings.Contains(tc.doc, "retention"):
			f = validYAML(t, "retention:\n  events_max_rows: 5000\n")
		}
		src, err := mustRefuseEffective(t, f, tc.doc, tc.msg, "config.yaml overrides it")
		var d *yamldiag.Diagnostics
		if errors.As(err, &d) {
			for _, p := range d.Problems {
				if strings.Contains(p.Msg, "overrides it") && p.Line != 0 {
					t.Errorf("%q: the problem is placed in config.yaml: %+v", tc.doc, p)
				}
			}
		}
		if paths, _ := ParseDocument([]byte(tc.doc)); len(paths) == 1 && !src[paths[0]].Overridden {
			t.Errorf("%q: not overridden: %+v", tc.doc, src[paths[0]])
		}
	}
	// Valid overridden values, and rules that pair two dashboard keys, don't refuse.
	for _, tc := range []struct{ file, doc string }{
		{file, "session:\n  idle_timeout: 2h\n"},
		{validYAML(t, "server:\n  start_gate:\n    settle_grace: 1m\n    max_settle: 5m\n"), "server:\n  start_gate:\n    max_settle: 30s\n"},
		{validYAML(t, "  catch_all: false\n"), "edge:\n  catch_all: true\n"},
		{validYAML(t, "  base_domain: apps.example.com\n  base_domains: []\n"), "edge:\n  base_domains:\n    - name: a\n      domain: apps.example.com\n"},
		{validYAML(t, "  base_domain: apps.example.com\n  dns01:\n    provider: cloudflare\n    api_token: tok\n"), "edge:\n  base_domain: \"\"\n"},
	} {
		mustEffective(t, tc.file, tc.doc)
	}
	// A check against a key only config.yaml sets still applies: the credential must exist.
	creds := "  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: tok\n"
	mustRefuseEffective(t, validYAML(t, creds+"  base_domain: apps.example.com\n  dns01:\n    credential: cf\n"), "edge:\n  dns01:\n    credential: other\n",
		"edge.dns01.credential: names no edge.dns01_credentials entry (edge.dns01 is set in the dashboard settings; config.yaml overrides it)")
}

// A refusal caused by a dashboard value names it, also when config.yaml alone has the same problem
// under the effective config's rules (a rule the file phase leaves to the dashboard settings).
func TestCfgRefusalNamesTheDashboardPartner(t *testing.T) {
	mustRefuseEffective(t, validYAML(t, "  client_ip_header: CF-Connecting-IP\n"), "edge:\n  trusted_proxies: []\n",
		"edge.client_ip_header is set but edge.trusted_proxies is empty (the header is read only from a trusted proxy) (edge.trusted_proxies is set in the dashboard settings)")
	// settle_grace 5m is over the default max_settle (3m) too; the dashboard's 4m is named.
	mustRefuseEffective(t, validYAML(t, "server:\n  start_gate:\n    settle_grace: 5m\n"), "server:\n  start_gate:\n    max_settle: 4m\n",
		"server.start_gate.settle_grace: must not exceed max_settle (server.start_gate.max_settle is set in the dashboard settings)")
	mustRefuseEffective(t, validYAML(t, "admin:\n  subdomain: admin\n"), "edge:\n  base_domain: \"\"\n",
		"admin.subdomain needs edge.base_domain set (edge.base_domain is set in the dashboard settings)")
	// Set in neither place: both are named as before.
	mustRefuseEffective(t, noACME(t, ""), "edge:\n  acme_email: a@example.com\n", "edge.acme_ca: required in managed mode (pin a single ACME issuer) (set it in config.yaml or in the dashboard settings)")
	_, err := mustRefuseEffective(t, validYAML(t, "  client_ip_header: CF-Connecting-IP\n"), "", "edge.client_ip_header is set but edge.trusted_proxies is empty")
	if strings.Contains(refusalText(err), "dashboard") {
		t.Errorf("no dashboard value, but the refusal names one: %s", refusalText(err))
	}
}

// A change config.yaml makes to a key the service applies live (SettingLive) is applied by a reload.
func TestCfgApplyModeLiveKeys(t *testing.T) {
	for path, want := range map[string]string{
		"session.idle_timeout": ApplyReload, "edge.apply_probe_window": ApplyReload, "server.build_concurrency": ApplyReload,
		"server.build_cache_keep": ApplyReload, "server.start_gate.max_settle": ApplyReload, "server.start_gate.deploy_wait": ApplyReload,
		"retention.interval":       ApplyReload,
		"session.absolute_timeout": ApplyRestart, "server.start_gate.settle_grace": ApplyRestart, "server.start_gate": ApplyRestart,
		"edge.catch_all": ApplyRestart, "edge.base_domains": ApplyRestart, "edge.base_domains[0].catch_all": ApplyRestart,
		"session": ApplyRestart, "server": ApplyRestart, "monitor.poll_interval": ApplyRestart,
	} {
		if got := ApplyMode(path); got != want {
			t.Errorf("ApplyMode(%q) = %q, want %q", path, got, want)
		}
	}
	for _, k := range Movable {
		want := ApplyRestart
		if k.Apply == SettingLive {
			want = ApplyReload
		}
		if got := ApplyMode(k.Path); got != want {
			t.Errorf("ApplyMode(%q) = %q, want %q (Apply %d)", k.Path, got, want, k.Apply)
		}
	}
	old, err := Parse([]byte(validYAML(t, "")))
	if err != nil {
		t.Fatal(err)
	}
	updated, err := Parse([]byte(validYAML(t, "session:\n  idle_timeout: 30m\n  absolute_timeout: 6h\nserver:\n  start_gate:\n    max_settle: 5m\n    cpu_busy_pct: 90\n")))
	if err != nil {
		t.Fatal(err)
	}
	reload, restart := DiffApply(old, updated)
	if want := []string{"server.start_gate.max_settle", "session.idle_timeout"}; !slices.Equal(reload, want) {
		t.Errorf("reload = %v, want %v", reload, want)
	}
	if want := []string{"server.start_gate.cpu_busy_pct", "session.absolute_timeout"}; !slices.Equal(restart, want) {
		t.Errorf("restart = %v, want %v", restart, want)
	}
}

// `settings adopt` never takes a value that the dashboard settings would refuse: config.yaml keeps
// it (with its load warning), and the adopted document is accepted.
func TestCfgAdoptSkipsValuesTheDocumentRefuses(t *testing.T) {
	file := strings.Replace(validYAML(t, "session:\n  idle_timeout: 30s\n  absolute_timeout: 6h\nmonitor:\n  poll_interval: 11m\n"),
		`"https://acme.example/directory"`, `"http://acme.example/d"`, 1)
	doc, paths, skipped, err := DocumentFromFile([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"session.absolute_timeout", "edge.acme_email"}; !slices.Equal(paths, want) {
		t.Errorf("paths = %v, want %v", paths, want)
	}
	if want := []string{"session.idle_timeout", "monitor.poll_interval", "edge.acme_ca"}; !slices.Equal(skipped, want) {
		t.Errorf("skipped = %v, want %v", skipped, want)
	}
	before, err := Parse([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	after, _ := mustEffective(t, file, string(doc))
	if !reflect.DeepEqual(before, after) {
		t.Errorf("adopting changed the effective config")
	}
}
