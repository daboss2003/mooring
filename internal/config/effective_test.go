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

// noACME is validYAML without edge.acme_email and edge.acme_ca.
func noACME(t *testing.T, overrides string) string {
	t.Helper()
	y := strings.Replace(validYAML(t, overrides), "  acme_email: \"ops@example.com\"\n", "", 1)
	return strings.Replace(y, "  acme_ca: \"https://acme.example/directory\"\n", "", 1)
}

func mustEffective(t *testing.T, file, doc string) (*Config, Sources) {
	t.Helper()
	cfg, src, err := Effective([]byte(file), []byte(doc), "config.yaml")
	if err != nil {
		t.Fatalf("Effective refused: %v\n%s", refusalText(err), doc)
	}
	if cfg == nil || src == nil {
		t.Fatal("Effective accepted with a nil config or nil sources")
	}
	return cfg, src
}

func mustRefuseEffective(t *testing.T, file, doc string, want ...string) (Sources, error) {
	t.Helper()
	cfg, src, err := Effective([]byte(file), []byte(doc), "config.yaml")
	if err == nil {
		t.Fatalf("Effective accepted, want a refusal mentioning %q\ndoc:\n%s", want, doc)
	}
	if cfg != nil {
		t.Error("refused, but a config was returned")
	}
	text := refusalText(err)
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("refusal does not mention %q:\n%s", w, text)
		}
	}
	return src, err
}

// config.yaml wins: a key the file sets is taken from it and the document's value is ignored
// (reported as overridden); a key only the document sets is taken from the document; a key neither
// sets has its default.
func TestEffectiveFileWins(t *testing.T) {
	file := validYAML(t, "  base_domain: file.example.com\nsession:\n  idle_timeout: 20m\n")
	doc := "session:\n  idle_timeout: 30m\n  absolute_timeout: 24h\nmonitor:\n  poll_interval: 30s\n" +
		"edge:\n  acme_email: dash@example.com\n  base_domain: dash.example.com\n"
	cfg, src := mustEffective(t, file, doc)
	if cfg.Edge.BaseDomain != "file.example.com" || cfg.Session.IdleTimeout.D() != 20*time.Minute || cfg.Edge.ACMEEmail != "ops@example.com" {
		t.Errorf("a key config.yaml sets came from the document: base %q idle %v acme %q", cfg.Edge.BaseDomain, cfg.Session.IdleTimeout.D(), cfg.Edge.ACMEEmail)
	}
	if cfg.Session.AbsoluteTimeout.D() != 24*time.Hour || cfg.Monitor.PollInterval.D() != 30*time.Second {
		t.Errorf("a key only the document sets was not taken: absolute %v poll %v", cfg.Session.AbsoluteTimeout.D(), cfg.Monitor.PollInterval.D())
	}
	if cfg.Retention.Interval.D() != 6*time.Hour || cfg.Git.PollIntervalD() != 2*time.Minute {
		t.Errorf("defaults: retention.interval %v git.poll_interval %v", cfg.Retention.Interval.D(), cfg.Git.PollIntervalD())
	}
	// validYAML: line 9 is "edge:", 11 acme_email; the overrides start at line 13.
	for path, want := range map[string]Source{
		"edge.acme_email":          {Kind: SourceFile, Line: 11, Overridden: true},
		"edge.acme_ca":             {Kind: SourceFile, Line: 12},
		"edge.base_domain":         {Kind: SourceFile, Line: 13, Overridden: true},
		"session.idle_timeout":     {Kind: SourceFile, Line: 15, Overridden: true},
		"session.absolute_timeout": {Kind: SourceDashboard},
		"monitor.poll_interval":    {Kind: SourceDashboard},
		"retention.interval":       {Kind: SourceDefault},
		"edge.base_domains":        {Kind: SourceDefault},
	} {
		if got := src[path]; got != want {
			t.Errorf("Sources[%s] = %+v, want %+v", path, got, want)
		}
	}
	if len(src) != len(Movable) {
		t.Errorf("Sources has %d paths, Movable %d", len(src), len(Movable))
	}
	for _, k := range Movable {
		if _, ok := src[k.Path]; !ok {
			t.Errorf("Sources has no %s", k.Path)
		}
	}
	// A key written with an empty value is still set by the file.
	empty := strings.Replace(validYAML(t, ""), `acme_email: "ops@example.com"`, "acme_email:", 1)
	mustRefuseEffective(t, empty, "edge:\n  acme_email: dash@example.com\n", "edge.acme_email: required")
	if _, err := Parse([]byte(empty)); err == nil {
		t.Error("the file phase accepted acme_email written empty: the file sets it, so it is not a missing key")
	}
}

// A whole list or object is taken from one place: the file's base_domains list wins whole.
func TestEffectiveWholeValues(t *testing.T) {
	file := validYAML(t, "  base_domains:\n    - name: a\n      domain: a.example.com\n")
	doc := "edge:\n  base_domains:\n    - name: b\n      domain: b.example.com\n    - name: c\n      domain: c.example.com\n"
	cfg, src := mustEffective(t, file, doc)
	if len(cfg.Edge.BaseDomains) != 1 || cfg.Edge.BaseDomains[0].Name != "a" || !src["edge.base_domains"].Overridden {
		t.Errorf("base_domains = %+v, source %+v", cfg.Edge.BaseDomains, src["edge.base_domains"])
	}
	cfg, src = mustEffective(t, validYAML(t, ""), doc)
	if len(cfg.Edge.BaseDomains) != 2 || src["edge.base_domains"].Kind != SourceDashboard {
		t.Errorf("base_domains from the document = %+v, source %+v", cfg.Edge.BaseDomains, src["edge.base_domains"])
	}
}

// Defaults derived from other keys are worked out after the merge.
func TestEffectiveDerivedDefaults(t *testing.T) {
	cfg, _ := mustEffective(t, validYAML(t, ""), "edge:\n  trusted_proxies: [cloudflare]\n")
	if cfg.Edge.ClientIPHeader != "CF-Connecting-IP" || len(cfg.Edge.TrustedProxies) != 1 {
		t.Errorf("trusted_proxies from the document: header %q proxies %v", cfg.Edge.ClientIPHeader, cfg.Edge.TrustedProxies)
	}
	cfg, _ = mustEffective(t, validYAML(t, "  client_ip_header: X-Forwarded-For\n"), "edge:\n  trusted_proxies: [cloudflare]\n")
	if cfg.Edge.ClientIPHeader != "X-Forwarded-For" {
		t.Errorf("the file's client_ip_header lost: %q", cfg.Edge.ClientIPHeader)
	}
	cfg, _ = mustEffective(t, validYAML(t, ""), "edge:\n  trusted_proxies: []\n")
	if cfg.Edge.ClientIPHeader != "" || len(cfg.Edge.TrustedProxies) != 0 {
		t.Errorf("trusted_proxies [] from the document: header %q proxies %v", cfg.Edge.ClientIPHeader, cfg.Edge.TrustedProxies)
	}
	// Quiet hours: the pair is completed after the merge, so a document hour counts.
	cfg, _ = mustEffective(t, validYAML(t, "alerting:\n  quiet_start_hour: 22\n"), "alerting:\n  quiet_end_hour: 7\n")
	if cfg.Alerting.QuietStartHour != 22 || cfg.Alerting.QuietEndHour != 7 {
		t.Errorf("quiet hours %d→%d", cfg.Alerting.QuietStartHour, cfg.Alerting.QuietEndHour)
	}
}

// The ACME keys are required in the effective config: config.yaml may leave them to the dashboard,
// and with neither the refusal names both places.
func TestEffectiveACMERequired(t *testing.T) {
	file := noACME(t, "")
	if _, err := Parse([]byte(file)); err != nil {
		t.Fatalf("the file phase refused a file that leaves the ACME keys to the dashboard: %v", refusalText(err))
	}
	cfg, src := mustEffective(t, file, "edge:\n  acme_email: dash@example.com\n  acme_ca: \"https://acme.example/dir\"\n")
	if cfg.Edge.ACMEEmail != "dash@example.com" || cfg.Edge.ACMECA != "https://acme.example/dir" || src["edge.acme_ca"].Kind != SourceDashboard {
		t.Errorf("ACME from the document: %q %q %+v", cfg.Edge.ACMEEmail, cfg.Edge.ACMECA, src["edge.acme_ca"])
	}
	src, err := mustRefuseEffective(t, file, "", "edge.acme_email: required", "edge.acme_ca: required", "config.yaml or in the dashboard settings")
	if src == nil || src["edge.acme_email"].Kind != SourceDefault {
		t.Errorf("a refusal returns the sources too: %+v", src)
	}
	var d *yamldiag.Diagnostics
	if !errors.As(err, &d) || len(d.Problems) != 2 {
		t.Fatalf("refusal is not a Diagnostics with two problems: %T %v", err, err)
	}
	mustRefuseEffective(t, file, "edge:\n  acme_email: dash@example.com\n", "edge.acme_ca: required")
	// External mode needs neither.
	ext := "trust_proxy: true\ntrusted_proxies: [\"10.9.9.9/32\"]\n" + strings.Replace(file, `mode: "managed"`, `mode: "external"`, 1)
	mustEffective(t, ext, "")
}

// A problem caused by a document value names the key, says it is set in the dashboard settings, and
// is not placed on a line of config.yaml.
func TestEffectiveDocumentProblemsNamed(t *testing.T) {
	src, err := mustRefuseEffective(t, validYAML(t, ""), "session:\n  idle_timeout: 1s\nretention:\n  events_max_rows: 5\n",
		"session.idle_timeout: must be between 1m and 7d (session.idle_timeout is set in the dashboard settings)",
		"retention.events_max_rows: must be >= 1000 (retention.events_max_rows is set in the dashboard settings)")
	if src["session.idle_timeout"].Kind != SourceDashboard {
		t.Errorf("source %+v", src["session.idle_timeout"])
	}
	var d *yamldiag.Diagnostics
	if !errors.As(err, &d) {
		t.Fatalf("%T", err)
	}
	for _, p := range d.Problems {
		if strings.Contains(p.Msg, "dashboard settings") && (p.Line != 0 || p.Excerpt != "") {
			t.Errorf("a document problem is placed in config.yaml: %+v", p)
		}
	}
	// A problem reported at a config.yaml key that a document value caused names that value's key.
	_, _ = mustRefuseEffective(t, validYAML(t, "  base_domains:\n    - name: a\n      domain: apps.example.com\n"), "edge:\n  base_domain: apps.example.com\n",
		"edge.base_domains[0]: domain duplicates edge.base_domain", "edge.base_domain is set in the dashboard settings")
	// A file problem is still placed in the file and says nothing about the dashboard.
	_, err = mustRefuseEffective(t, validYAML(t, "retention:\n  interval: 10s\n"), "monitor:\n  poll_interval: 30s\n", "retention.interval: must be >= 1m")
	if !errors.As(err, &d) || len(d.Problems) != 1 || d.Problems[0].Line != 14 || strings.Contains(d.Problems[0].Msg, "dashboard") {
		t.Errorf("file problem: %+v", d.Problems)
	}
}

// Rules the file phase leaves to the effective config: each is skipped only while config.yaml
// doesn't set the key it needs, and the effective config enforces it.
func TestFilePhaseRelaxations(t *testing.T) {
	cred := "  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: tok\n"
	for _, tc := range []struct {
		name, file, fixDoc, refusal string
		strictFile                  string // the same rule with the needed key in the file: still refused by Parse
	}{
		{"admin.subdomain needs edge.base_domain", validYAML(t, "admin:\n  subdomain: admin\n"), "edge:\n  base_domain: apps.example.com\n",
			"admin.subdomain needs edge.base_domain", validYAML(t, "  base_domain: \"\"\nadmin:\n  subdomain: admin\n")},
		{"edge.catch_all needs edge.dns01", validYAML(t, cred+"  base_domain: apps.example.com\n  catch_all: true\n"), "edge:\n  dns01:\n    credential: cf\n",
			"edge.catch_all requires edge.dns01", validYAML(t, cred+"  base_domain: apps.example.com\n  catch_all: true\n  dns01:\n")},
		{"edge.dns01 needs edge.base_domain", validYAML(t, cred+"  dns01:\n    credential: cf\n"), "edge:\n  base_domain: apps.example.com\n",
			"edge.dns01 (wildcard cert) requires edge.base_domain", validYAML(t, cred+"  dns01:\n    credential: cf\n  base_domain: \"\"\n")},
		{"edge.client_ip_header needs edge.trusted_proxies", validYAML(t, "  client_ip_header: CF-Connecting-IP\n"), "edge:\n  trusted_proxies: [cloudflare]\n",
			"edge.client_ip_header is set but edge.trusted_proxies is empty", validYAML(t, "  client_ip_header: CF-Connecting-IP\n  trusted_proxies: []\n")},
		{"settle_grace needs max_settle", validYAML(t, "server:\n  start_gate:\n    settle_grace: 5m\n"), "server:\n  start_gate:\n    max_settle: 10m\n",
			"settle_grace: must not exceed max_settle", validYAML(t, "server:\n  start_gate:\n    settle_grace: 5m\n    max_settle: 3m\n")},
		{"max_settle needs settle_grace", validYAML(t, "server:\n  start_gate:\n    max_settle: 10s\n"), "server:\n  start_gate:\n    settle_grace: 5s\n",
			"settle_grace: must not exceed max_settle", validYAML(t, "server:\n  start_gate:\n    max_settle: 10s\n    settle_grace: 30s\n")},
		{"acme_email and acme_ca", noACME(t, ""), "edge:\n  acme_email: a@example.com\n  acme_ca: \"https://acme.example/d\"\n",
			"edge.acme_email: required", strings.Replace(validYAML(t, ""), `"ops@example.com"`, `""`, 1)},
	} {
		if _, err := Parse([]byte(tc.file)); err != nil {
			t.Errorf("%s: the file phase refused: %v", tc.name, refusalText(err))
		}
		mustRefuseEffective(t, tc.file, "", tc.refusal)
		mustEffective(t, tc.file, tc.fixDoc)
		mustReject(t, tc.strictFile, tc.refusal)
	}
	// The exposure checks that don't need the dashboard's hostname still run in the file phase.
	mustReject(t, validYAML(t, "admin:\n  subdomain: admin\n  edge_listen: \"127.0.0.1:9000\"\n"), "admin.edge_listen must differ from bind_addr")
	mustReject(t, validYAML(t, "admin:\n  subdomain: admin\n  edge_listen: \"0.0.0.0:9001\"\n"), "admin.edge_listen: must be loopback")
	mustReject(t, strings.Replace(validYAML(t, "admin:\n  subdomain: admin\n"), `"203.0.113.10/32"`, `"0.0.0.0/0"`, 1), "catch-all ip_allowlist")
	ext := "trust_proxy: true\ntrusted_proxies: [\"10.9.9.9/32\"]\n" + strings.Replace(validYAML(t, "admin:\n  subdomain: admin\n"), `mode: "managed"`, `mode: "external"`, 1)
	mustReject(t, ext, "requires edge.mode: managed")
	// The client IP header's own syntax is still checked without edge.trusted_proxies.
	mustReject(t, validYAML(t, "  client_ip_header: Host\n"), "edge.client_ip_header")
	// The dashboard's address is built from the merged base_domain.
	cfg, _ := mustEffective(t, validYAML(t, "admin:\n  subdomain: admin\n"), "edge:\n  base_domain: apps.example.com\n")
	if got := cfg.AdminHostnameResolved(); got != "admin.apps.example.com" {
		t.Errorf("dashboard address %q", got)
	}
}

// The new bounds (v0.37.0), value-free: refused in the document; in config.yaml a load warning (the
// range corrected to its nearest bound, a URL kept), so an upgrade never stops the service.
func TestNewBounds(t *testing.T) {
	fileWarns := func(t *testing.T, y, msg string) {
		t.Helper()
		cfg, err := Parse([]byte(y))
		if err != nil {
			t.Fatalf("config.yaml refused, want a load warning %q: %v", msg, refusalText(err))
		}
		if !slices.ContainsFunc(cfg.LoadWarnings, func(w string) bool { return strings.HasPrefix(w, msg) }) {
			t.Errorf("no load warning %q in %q", msg, cfg.LoadWarnings)
		}
	}
	for _, tc := range []struct {
		key, section, value string
		ok                  bool
		msg                 string
	}{
		{"idle_timeout", "session", "30s", false, "session.idle_timeout: must be between 1m and 7d"},
		{"idle_timeout", "session", "8d", false, "session.idle_timeout: must be between 1m and 7d"},
		{"idle_timeout", "session", "-5m", false, "session.idle_timeout: must be between 1m and 7d"},
		{"idle_timeout", "session", "1m", true, ""},
		{"idle_timeout", "session", "7d", true, ""},
		{"absolute_timeout", "session", "59s", false, "session.absolute_timeout: must be between 1m and 90d"},
		{"absolute_timeout", "session", "91d", false, "session.absolute_timeout: must be between 1m and 90d"},
		{"absolute_timeout", "session", "90d", true, ""},
		{"apply_probe_window", "edge", "-1s", false, "edge.apply_probe_window: must be between 0s and 30m"},
		{"apply_probe_window", "edge", "31m", false, "edge.apply_probe_window: must be between 0s and 30m"},
		{"apply_probe_window", "edge", "30m", true, ""},
		{"apply_probe_window", "edge", "0s", true, ""},
		{"dead_mans_url", "alerting", "ftp://hc.example/x", false, "alerting.dead_mans_url: must be an http:// or https:// URL"},
		{"dead_mans_url", "alerting", "\"https://user:pw@hc.example/x\"", false, "alerting.dead_mans_url: must be an http:// or https:// URL"},
		{"dead_mans_url", "alerting", "/relative", false, "alerting.dead_mans_url: must be an http:// or https:// URL"},
		{"dead_mans_url", "alerting", "\"https:///nohost\"", false, "alerting.dead_mans_url: must be an http:// or https:// URL"},
		{"dead_mans_url", "alerting", "\"http://hc.example/ping x\"", false, "alerting.dead_mans_url: must be an http:// or https:// URL"},
		{"dead_mans_url", "alerting", "\"http://hc.example/ping\"", true, ""},
		{"dead_mans_url", "alerting", "\"https://hc.example/ping/abc-123?x=1\"", true, ""},
	} {
		y := validYAML(t, tc.section+":\n  "+tc.key+": "+tc.value+"\n")
		if tc.section == "edge" {
			y = validYAML(t, "  "+tc.key+": "+tc.value+"\n")
		}
		doc := tc.section + ":\n  " + tc.key + ": " + tc.value + "\n"
		if tc.ok {
			if _, err := Parse([]byte(y)); err != nil {
				t.Errorf("%s.%s %s refused: %v", tc.section, tc.key, tc.value, refusalText(err))
			}
			mustEffective(t, validYAML(t, ""), doc)
			continue
		}
		fileWarns(t, y, tc.msg)
		mustRefuseEffective(t, validYAML(t, ""), doc, tc.msg, "is set in the dashboard settings")
	}
	for _, ca := range []string{"http://acme.example/d", "\"https://u:p@acme.example/d\"", "\"https://\"", "acme.example/d", "\" https://acme.example/d\"", "\"https://acme.example/d e\""} {
		fileWarns(t, strings.Replace(validYAML(t, ""), `"https://acme.example/directory"`, ca, 1), "edge.acme_ca: must be an https:// URL")
		mustRefuseEffective(t, noACME(t, "  acme_email: a@example.com\n"), "edge:\n  acme_ca: "+ca+"\n", "edge.acme_ca: must be an https:// URL", "is set in the dashboard settings")
	}
	if _, err := Parse([]byte(strings.Replace(validYAML(t, ""), `"https://acme.example/directory"`, `"https://acme-v02.api.letsencrypt.org/directory"`, 1))); err != nil {
		t.Errorf("Let's Encrypt's directory refused: %v", err)
	}
	// The defaults are inside the bounds.
	cfg, err := Parse([]byte(validYAML(t, "")))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Edge.ApplyProbeWindow.D() != 20*time.Second || cfg.Session.IdleTimeout.D() != 10*time.Minute || cfg.Session.AbsoluteTimeout.D() != 12*time.Hour {
		t.Errorf("defaults moved: %v %v %v", cfg.Edge.ApplyProbeWindow.D(), cfg.Session.IdleTimeout.D(), cfg.Session.AbsoluteTimeout.D())
	}
}

// edge.dns01_credentials and dns01 blocks that name one: resolved in the file phase and in the
// effective config, so readers of Provider/APIToken see the credential's values.
func TestDNS01Credentials(t *testing.T) {
	creds := "  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: tok-cf\n    - name: r53\n      provider: route53\n      api_token: tok-r53\n"
	file := validYAML(t, creds+"  base_domain: apps.example.com\n  dns01:\n    credential: cf\n"+
		"  base_domains:\n    - name: stg\n      domain: stg.example.net\n      dns01:\n        credential: r53\n      catch_all: true\n")
	cfg, err := Parse([]byte(file))
	if err != nil {
		t.Fatalf("refused: %v", refusalText(err))
	}
	if d := cfg.Edge.DNS01; d == nil || d.Provider != "cloudflare" || d.APIToken != "tok-cf" || d.Credential != "cf" {
		t.Errorf("edge.dns01 = %+v", d)
	}
	if bd, ok := cfg.BaseDomainByName("stg"); !ok || bd.DNS01.Provider != "route53" || bd.DNS01.APIToken != "tok-r53" {
		t.Errorf("stg dns01 = %+v", bd.DNS01)
	}
	if ps := cfg.Problems(); len(ps) != 0 {
		t.Errorf("Problems on the loaded config (credentials resolved twice?): %+v", ps)
	}
	if err := cfg.Validate(); err != nil {
		t.Error(err)
	}
	// Inline provider + api_token keeps working.
	if _, err := Parse([]byte(validYAML(t, "  base_domain: apps.example.com\n  dns01:\n    provider: cloudflare\n    api_token: tok\n"))); err != nil {
		t.Errorf("inline dns01 refused: %v", err)
	}
	for _, tc := range []struct{ ov, path, msg string }{
		{creds + "  base_domain: apps.example.com\n  dns01:\n    credential: nope\n", "edge.dns01.credential", "names no edge.dns01_credentials entry"},
		{creds + "  base_domain: apps.example.com\n  dns01:\n    credential: cf\n    api_token: tok\n", "edge.dns01", "set credential, or provider and api_token, not both"},
		{creds + "  base_domain: apps.example.com\n  dns01:\n    credential: cf\n    provider: cloudflare\n", "edge.dns01", "not both"},
		{creds + "  base_domains:\n    - name: a\n      domain: a.example.com\n      dns01:\n        credential: x\n", "edge.base_domains[0].dns01.credential", "names no edge.dns01_credentials entry"},
		{creds + "  base_domains:\n    - name: a\n      domain: a.example.com\n      dns01:\n        credential: cf\n        api_token: t\n", "edge.base_domains[0].dns01", "not both"},
		{"  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: a\n    - name: cf\n      provider: cloudflare\n      api_token: b\n", "edge.dns01_credentials[1].name", "duplicate name"},
		{"  dns01_credentials:\n    - name: \"Bad Name\"\n      provider: cloudflare\n      api_token: a\n", "edge.dns01_credentials[0].name", "must match"},
		{"  dns01_credentials:\n    - provider: cloudflare\n      api_token: a\n", "edge.dns01_credentials[0].name", "must match"},
		{"  dns01_credentials:\n    - name: cf\n      provider: \"Cloud Flare\"\n      api_token: a\n", "edge.dns01_credentials[0].provider", "caddy DNS module name"},
		{"  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: \" \"\n", "edge.dns01_credentials[0].api_token", "api_token is required"},
	} {
		y := validYAML(t, tc.ov)
		mustReject(t, y, tc.msg)
		ps := problemsOf(t, tc.ov)
		found := false
		for _, p := range ps {
			found = found || (p.Path == tc.path && strings.Contains(p.Msg, tc.msg))
		}
		if !found {
			t.Errorf("%q: no problem at %s saying %q: %+v", tc.ov, tc.path, tc.msg, ps)
		}
	}
	// A document refers to a credential by name; Effective resolves it against config.yaml.
	cfg, _ = mustEffective(t, validYAML(t, creds), "edge:\n  base_domain: apps.example.com\n  dns01:\n    credential: r53\n")
	if d := cfg.Edge.DNS01; d == nil || d.Provider != "route53" || d.APIToken != "tok-r53" {
		t.Errorf("document dns01 = %+v", d)
	}
	mustRefuseEffective(t, validYAML(t, creds), "edge:\n  base_domain: apps.example.com\n  dns01:\n    credential: other\n",
		"edge.dns01.credential: names no edge.dns01_credentials entry", "edge.dns01 is set in the dashboard settings")
	// The tokens never reach String().
	if s := cfg.String(); strings.Contains(s, "tok-") {
		t.Errorf("String() shows a token: %s", s)
	}
}

func TestSettingsLock(t *testing.T) {
	for v, want := range map[string]SettingsLock{"": SettingsLockNone, "none": SettingsLockNone, "security": SettingsLockSecurity, "all": SettingsLockAll} {
		ov := ""
		if v != "" {
			ov = "settings_lock: " + v + "\n"
		}
		cfg, err := Parse([]byte(validYAML(t, ov)))
		if err != nil {
			t.Errorf("settings_lock %q refused: %v", v, err)
			continue
		}
		if cfg.SettingsLock != want {
			t.Errorf("settings_lock %q = %q, want %q", v, cfg.SettingsLock, want)
		}
	}
	mustReject(t, validYAML(t, "settings_lock: partial\n"), "settings_lock: must be none, security or all")
	mustReject(t, validYAML(t, "settings_lock: Security\n"), "settings_lock")
}

// A file the strict decode refuses is refused by Effective like ParseNamed refuses it; a document
// that isn't one is refused with ErrDocument.
func TestEffectiveRefusalForms(t *testing.T) {
	_, src, err := Effective([]byte(validYAML(t, "edgee: {}\n")), nil, "/etc/mooring/config.yaml")
	var d *yamldiag.Diagnostics
	if err == nil || src != nil || !errors.As(err, &d) || !strings.HasPrefix(err.Error(), "/etc/mooring/config.yaml:") {
		t.Errorf("undecodable file: %v (sources %v)", err, src)
	}
	_, src, err = Effective([]byte(validYAML(t, "")), []byte("encryption_key: x\n"), "config.yaml")
	if !errors.Is(err, ErrDocument) || src != nil {
		t.Errorf("a document with a file-only key: %v", err)
	}
	if _, _, err := Effective([]byte(validYAML(t, "")), nil, "config.yaml"); err != nil {
		t.Errorf("no document: %v", err)
	}
}

// Effective with no document is the file phase plus the rules it leaves out.
func TestEffectiveWithoutDocumentMatchesParse(t *testing.T) {
	for _, ov := range []string{"", "  base_domain: apps.example.com\nadmin:\n  subdomain: admin\n", "  trusted_proxies: [cloudflare]\n", "server:\n  start_gate:\n    settle_grace: 1m\n"} {
		y := validYAML(t, ov)
		want, err := Parse([]byte(y))
		if err != nil {
			t.Fatal(err)
		}
		got, _ := mustEffective(t, y, "")
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q: Effective with no document differs from Parse:\n%+v\n%+v", ov, got, want)
		}
	}
}
