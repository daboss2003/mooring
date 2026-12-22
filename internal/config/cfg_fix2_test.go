package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// A dashboard value config.yaml overrides is also checked against the keys only config.yaml can set:
// a problem it would cause there, once the config.yaml line that overrides it is removed, refuses it
// now, naming the dashboard key. Otherwise removing that line would stop the service (exit 78).
func TestCfgOverriddenValueBreaksAFileOnlyKey(t *testing.T) {
	for _, tc := range []struct {
		name, file, withoutLine, doc, msg string
	}{
		{"client_ip_header needs trusted_proxies",
			validYAML(t, "  trusted_proxies: [\"10.0.0.0/8\"]\n  client_ip_header: X-Real-IP\n"),
			validYAML(t, "  client_ip_header: X-Real-IP\n"),
			"edge:\n  trusted_proxies: []\n",
			"edge.client_ip_header is set but edge.trusted_proxies is empty (the header is read only from a trusted proxy) (edge.trusted_proxies is set in the dashboard settings; config.yaml overrides it)"},
		{"admin.subdomain needs base_domain",
			validYAML(t, "  base_domain: apps.example.com\nadmin:\n  subdomain: admin\n"),
			validYAML(t, "admin:\n  subdomain: admin\n"),
			"edge:\n  base_domain: \"\"\n",
			"admin.subdomain needs edge.base_domain set (edge.base_domain is set in the dashboard settings; config.yaml overrides it)"},
		{"admin on a namespace apex",
			validYAML(t, "  base_domains: []\nadmin:\n  hostname: dash.example.org\n"),
			validYAML(t, "admin:\n  hostname: dash.example.org\n"),
			"edge:\n  base_domains:\n    - name: a\n      domain: dash.example.org\n",
			"admin must be a subdomain, not the apex of edge.base_domains[0] — apex HSTS would pin every app subdomain under it (edge.base_domains is set in the dashboard settings; config.yaml overrides it)"},
		{"backups on with an incomplete backups.s3",
			validYAML(t, "backups:\n  enabled: false\n  s3:\n    bucket: b\n"),
			validYAML(t, "backups:\n  s3:\n    bucket: b\n"),
			"backups:\n  enabled: true\n",
			"backups.s3.region is required when backups.s3 is set (backups.enabled is set in the dashboard settings; config.yaml overrides it)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.file)); err != nil {
				t.Fatalf("config.yaml refused: %v", refusalText(err))
			}
			if _, err := Parse([]byte(tc.withoutLine)); err != nil {
				t.Fatalf("config.yaml without the line refused: %v", refusalText(err))
			}
			// The state the overridden value leads to once the line is gone is refused...
			mustRefuseEffective(t, tc.withoutLine, tc.doc, strings.SplitN(tc.msg, " (", 2)[0])
			// ...so it is refused while the line is still there.
			src, _ := mustRefuseEffective(t, tc.file, tc.doc, tc.msg)
			if paths, _ := ParseDocument([]byte(tc.doc)); len(paths) != 1 || !src[paths[0]].Overridden {
				t.Errorf("not overridden: %+v", src)
			}
			mustEffective(t, tc.file, "")
		})
	}
}

// The check above counts only what the overridden value adds: a value that breaks nothing, a key
// that has nothing to do with it, and a problem config.yaml has with its own value are not refused or
// put on the dashboard settings.
func TestCfgOverriddenValueKeepsUnrelatedKeys(t *testing.T) {
	both := validYAML(t, "  trusted_proxies: [\"10.0.0.0/8\"]\n  client_ip_header: X-Real-IP\nsession:\n  idle_timeout: 20m\n")
	// config.yaml sets trusted_proxies only: its client_ip_header is the default, which an empty list
	// takes away with it.
	mustEffective(t, validYAML(t, "  trusted_proxies: [\"10.0.0.0/8\"]\n"), "edge:\n  trusted_proxies: []\n")
	for _, doc := range []string{
		"",
		"edge:\n  trusted_proxies: [cloudflare]\n",                    // overridden, not empty
		"session:\n  idle_timeout: 2h\n",                              // overridden, unrelated
		"session:\n  absolute_timeout: 6h\n",                          // applied, unrelated
		"monitor:\n  poll_interval: 30s\nbackups:\n  enabled: true\n", // applied, unrelated
	} {
		mustEffective(t, both, doc)
	}
	// The dashboard / CLI set path: one key set on an empty document, then another.
	doc, err := DocumentSet(nil, "session.absolute_timeout", "6h")
	if err != nil {
		t.Fatal(err)
	}
	mustEffective(t, both, string(doc))
	if doc, err = DocumentSet(doc, "edge.trusted_proxies", "[cloudflare]"); err != nil {
		t.Fatal(err)
	}
	mustEffective(t, both, string(doc))

	// `settings adopt` takes config.yaml's own values, which add nothing.
	file := validYAML(t, "  trusted_proxies: [cloudflare]\n  client_ip_header: CF-Connecting-IP\n  base_domain: apps.example.com\nadmin:\n  subdomain: admin\nsession:\n  idle_timeout: 20m\n")
	adopted, paths, _, err := DocumentFromFile([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"edge.trusted_proxies", "edge.base_domain", "session.idle_timeout"} {
		if !slices.Contains(paths, want) {
			t.Errorf("adopt skipped %s: %v", want, paths)
		}
	}
	mustEffective(t, file, string(adopted))

	// A problem config.yaml has with its own value at a file-only key is not the dashboard's.
	_, err = mustRefuseEffective(t, validYAML(t, "  base_domain: apps.example.com\nadmin:\n  subdomain: admin\n  edge_listen: 0.0.0.0:9001\n"),
		"edge:\n  base_domain: other.example.com\n", "admin.edge_listen: must be loopback")
	if strings.Contains(refusalText(err), "overrides it") {
		t.Errorf("config.yaml's own problem is put on the dashboard settings:\n%s", refusalText(err))
	}
}

// alerting.dead_mans_url with a character that doesn't show or turns the text around (zero-width
// space, direction override) is refused from the dashboard settings like edge.acme_ca; config.yaml's
// value is kept with a load warning. Neither message shows the value.
func TestCfgDeadMansURLRefusesHiddenCharacters(t *testing.T) {
	const msg = "alerting.dead_mans_url: must be an http:// or https:// URL of printable ASCII characters (an international domain name in its xn-- form), with no spaces, user name or password in it"
	for _, v := range []string{`"https://hc.exa\u200bmple/zqx"`, `"https://hc.example\u202e/zqx"`, `"https://hc.example/zqx\u2066"`, `"https://hc.example/zqx\ufeff"`} {
		_, err := mustRefuseEffective(t, validYAML(t, ""), cfgDoc("alerting.dead_mans_url", v), msg+" (alerting.dead_mans_url is set in the dashboard settings)")
		if strings.Contains(strings.ToLower(refusalText(err)), "zqx") {
			t.Errorf("%s: the refusal shows the value", v)
		}
		cfg, err := Parse([]byte(validYAML(t, cfgPlace("alerting.dead_mans_url", v))))
		if err != nil {
			t.Errorf("%s in config.yaml refused: %v", v, refusalText(err))
			continue
		}
		if want := msg + keptNote; !slices.Contains(cfg.LoadWarnings, want) {
			t.Errorf("%s in config.yaml: no warning %q in %q", v, want, cfg.LoadWarnings)
		}
		if cfg.Alerting.DeadMansURL == "" {
			t.Errorf("%s in config.yaml: the value is not kept", v)
		}
	}
	for _, ok := range []string{"https://hc-ping.com/abc-123", "http://hc.example:8080/ping?x=1"} {
		cfg, _ := mustEffective(t, validYAML(t, ""), cfgDoc("alerting.dead_mans_url", ok))
		if cfg.Alerting.DeadMansURL != ok {
			t.Errorf("%s: %q in force", ok, cfg.Alerting.DeadMansURL)
		}
	}
}

// edge.apply_probe_window 0s means the default (20s). A negative value in config.yaml is used as the
// default with a load warning that says so, not as 0 (which would be one check with no wait); the
// dashboard settings refuse it.
func TestCfgNegativeProbeWindowUsesTheDefault(t *testing.T) {
	const rule = "edge.apply_probe_window: must be between 0s and 30m"
	for _, v := range []string{"-5s", "-1ns", "-48h"} {
		cfg, err := Parse([]byte(validYAML(t, cfgPlace("edge.apply_probe_window", v))))
		if err != nil {
			t.Fatalf("%s in config.yaml refused: %v", v, refusalText(err))
		}
		if got := cfg.Edge.ApplyProbeWindow.D(); got != 20*time.Second {
			t.Errorf("%s in config.yaml: %v in force, want the default 20s", v, got)
		}
		if want := rule + "; using 20s"; !slices.Contains(cfg.LoadWarnings, want) {
			t.Errorf("%s in config.yaml: no warning %q in %q", v, want, cfg.LoadWarnings)
		}
		if ps := cfg.Problems(); len(ps) > 0 {
			t.Errorf("%s: the corrected config has problems: %v", v, ps)
		}
		mustRefuseEffective(t, validYAML(t, ""), cfgDoc("edge.apply_probe_window", v), rule+" (edge.apply_probe_window is set in the dashboard settings)")
	}
	for v, want := range map[string]time.Duration{"0s": 20 * time.Second, "1s": time.Second, "30m": 30 * time.Minute} {
		cfg, err := Parse([]byte(validYAML(t, cfgPlace("edge.apply_probe_window", v))))
		if err != nil || cfg.Edge.ApplyProbeWindow.D() != want || slices.ContainsFunc(cfg.LoadWarnings, func(w string) bool { return strings.HasPrefix(w, "edge.apply_probe_window") }) {
			t.Errorf("%s in config.yaml: %v %v %q", v, err, cfg.Edge.ApplyProbeWindow.D(), cfg.LoadWarnings)
		}
		eff, _ := mustEffective(t, validYAML(t, ""), cfgDoc("edge.apply_probe_window", v))
		if eff.Edge.ApplyProbeWindow.D() != want {
			t.Errorf("%s from the document: %v in force, want %v", v, eff.Edge.ApplyProbeWindow.D(), want)
		}
	}
	// Above the limit it is still the bound.
	cfg, err := Parse([]byte(validYAML(t, cfgPlace("edge.apply_probe_window", "31m"))))
	if err != nil || cfg.Edge.ApplyProbeWindow.D() != 30*time.Minute || !slices.Contains(cfg.LoadWarnings, rule+"; using 30m") {
		t.Errorf("31m in config.yaml: %v %v %q", err, cfg.Edge.ApplyProbeWindow.D(), cfg.LoadWarnings)
	}
}
