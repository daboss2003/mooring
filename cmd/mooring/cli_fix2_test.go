package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// cliFix2Note is the line a restore or reset prints after it replaced a newest version that failed
// its check (frozen text).
const cliFix2Note = "The newest stored settings verify again. A running Mooring applies them at a reload (sudo systemctl reload mooring: the keys a reload applies) or a restart (sudo systemctl restart mooring: all of them); the settings_tampered alert closes then."

const cliFix2ProxiesGuard = "config.yaml sets edge.client_ip_header, so Behind Cloudflare can't be changed here"

// cliFix2Header makes cliHost's config.yaml set edge.client_ip_header (and edge.trusted_proxies too
// when proxies).
func cliFix2Header(proxies bool) func(string) string {
	add := "  client_ip_header: CF-Connecting-IP\n"
	if proxies {
		add = "  trusted_proxies: [cloudflare]\n" + add
	}
	return func(s string) string {
		return strings.Replace(s, "  mode: \"managed\"\n", "  mode: \"managed\"\n"+add, 1)
	}
}

// cliFix2HasLine reports whether out has line as one whole line.
func cliFix2HasLine(out, line string) bool {
	for _, l := range strings.Split(out, "\n") {
		if l == line {
			return true
		}
	}
	return false
}

// While the newest version fails its check, a restore is compared with the newest version that
// verifies: restoring it changes no key, so the Behind Cloudflare check (config.yaml sets
// edge.client_ip_header only) has nothing to refuse, and the audit row and the report say nothing
// changed against it.
func TestCliFix2TamperedRestoreComparesWithTheNewestValidVersion(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	cliEditConfig(t, cfgPath, cliFix2Header(false))
	cliSettingsAppend(t, dataDir, effTestKey(t), "edge:\n  trusted_proxies: [cloudflare]\n")
	v := cliSettingsAppend(t, dataDir, effTestKey(t), "edge:\n  trusted_proxies: [cloudflare]\nmonitor:\n  poll_interval: 50s\n")
	cliSettingsTamper(t, dataDir, v.ID)

	out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("restore 1: exit %d\n%s%s", code, out, errOut)
	}
	if !cliFix2HasLine(out, cliFix2Note) || !strings.Contains(out, "no setting changed against version 1, the newest version that verifies\n") {
		t.Errorf("restore 1:\n%s", out)
	}
	if rows := cliRows(t, dataDir, settingsstore.AuditRestore); len(rows) != 1 || rows[0].Detail != "version 3 (restored from version 1): none" {
		t.Errorf("audit: %+v", rows)
	}
	if a := cliSettingsAlerts(t, dataDir); len(a) != 0 {
		t.Errorf("nothing changed against the version that verifies, yet a settings_changed alert: %v", a)
	}
	vs := cliSettingsVersions(t, dataDir, effTestKey(t))
	if len(vs) != 3 || !vs[0].Valid || string(vs[0].Doc) != string(vs[2].Doc) {
		t.Errorf("versions: %+v", vs)
	}
}

// The check still refuses a restore that changes the trusted_proxies in force, while the newest
// version fails its check, when config.yaml sets edge.client_ip_header only: the version that
// verifies has [cloudflare], the restored one doesn't.
func TestCliFix2TamperedRestoreStillRefusesAProxiesChange(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	cliEditConfig(t, cfgPath, cliFix2Header(false))
	cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 45s\n")
	cliSettingsAppend(t, dataDir, effTestKey(t), "edge:\n  trusted_proxies: [cloudflare]\n")
	v := cliSettingsAppend(t, dataDir, effTestKey(t), "edge:\n  trusted_proxies: [cloudflare]\nmonitor:\n  poll_interval: 50s\n")
	cliSettingsTamper(t, dataDir, v.ID)

	out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath)
	if code != 1 || !strings.Contains(errOut, cliFix2ProxiesGuard) {
		t.Errorf("restore 1: exit %d\n%s%s", code, out, errOut)
	}
	if n := len(cliSettingsVersions(t, dataDir, effTestKey(t))); n != 3 {
		t.Errorf("a refused restore stored a version: %d", n)
	}
}

// When config.yaml sets edge.trusted_proxies too, the document's value is overridden and changes
// nothing: the check doesn't refuse, whether the newest version verifies or not.
func TestCliFix2GuardSkipsAProxiesValueConfigYAMLOverrides(t *testing.T) {
	t.Run("newest verifies", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		cliEditConfig(t, cfgPath, cliFix2Header(true))
		cliSettingsAppend(t, dataDir, effTestKey(t), "edge:\n  trusted_proxies: [cloudflare]\n")
		cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 50s\n")
		out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath)
		if code != 0 {
			t.Errorf("restore 1: exit %d\n%s%s", code, out, errOut)
		}
		if strings.Contains(out, "verify again") {
			t.Errorf("the newest version verified, yet the note:\n%s", out)
		}
	})
	t.Run("newest fails its check", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		cliEditConfig(t, cfgPath, cliFix2Header(true))
		cliSettingsAppend(t, dataDir, effTestKey(t), "edge:\n  trusted_proxies: [cloudflare]\n")
		cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 50s\n")
		v := cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 55s\n")
		cliSettingsTamper(t, dataDir, v.ID)
		// against version 2, the newest that verifies, the restore changes edge.trusted_proxies
		out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath)
		if code != 0 || !cliFix2HasLine(out, cliFix2Note) || !strings.Contains(out, "changed against version 2, the newest version that verifies: monitor.poll_interval, edge.trusted_proxies\n") {
			t.Errorf("restore 1: exit %d\n%s%s", code, out, errOut)
		}
	})
}

// The warnings a tampered restore reports are the ones it brings against the newest version that
// verifies, as what changed is: that version's own are not news.
func TestCliFix2TamperedRestoreWarningsAgainstTheValidVersion(t *testing.T) {
	const quiet = "alerting:\n  quiet_start_hour: 5\n  quiet_end_hour: 5\n"
	cfgPath, dataDir := cliSettingsHost(t)
	cliSettingsAppend(t, dataDir, effTestKey(t), quiet)
	v := cliSettingsAppend(t, dataDir, effTestKey(t), quiet+"monitor:\n  poll_interval: 50s\n")
	cliSettingsTamper(t, dataDir, v.ID)
	out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath)
	if code != 0 || strings.Contains(out, "warning:") {
		t.Errorf("restore 1: exit %d\n%s%s", code, out, errOut)
	}
	// against a version without them, they are news
	cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 50s\n")
	if out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath); code != 0 || !strings.Contains(out, "warning: alerting.quiet_start_hour and quiet_end_hour are both 5") {
		t.Errorf("restore 1 again: exit %d\n%s%s", code, out, errOut)
	}
}

// No version verifies: a reset is compared with an empty document.
func TestCliFix2TamperedResetWithNoValidVersion(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	v := cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 45s\n")
	cliSettingsTamper(t, dataDir, v.ID)
	out, errOut, code := cliSettingsRun(t, "reset", "--config", cfgPath)
	if code != 0 || !cliFix2HasLine(out, cliFix2Note) || !strings.Contains(out, "no setting changed\n") {
		t.Errorf("reset: exit %d\n%s%s", code, out, errOut)
	}
	if rows := cliRows(t, dataDir, settingsstore.AuditReset); len(rows) != 1 || rows[0].Detail != "version 2 (reset): none" {
		t.Errorf("audit: %+v", rows)
	}
}

// Before the first start (no database), a config.yaml refused alone through a rule that pairs two
// keys has no missing key to name: every piece of advice says config.yaml alone is refused and is
// fixed there, never the dashboard settings or a start (which would be refused too).
func TestCliFix2NoDBPairRuleAdvice(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		edit func(string) string
	}{
		{"catch_all needs dns01", func(s string) string {
			return strings.Replace(s, "  mode: \"managed\"\n", "  mode: \"managed\"\n  catch_all: true\n", 1)
		}},
		{"admin.subdomain needs base_domain", func(s string) string { return s + "admin:\n  subdomain: dash\n" }},
		{"client_ip_header needs trusted_proxies", cliFix2Header(false)},
		{"settle_grace over max_settle", func(s string) string { return s + "server:\n  start_gate:\n    settle_grace: 5m\n" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := docHost(t, tc.edit)
			if _, err := config.Load(cfgPath); err != nil {
				t.Fatalf("fixture: the file phase refused it: %v", err)
			}
			raw := mustReadFile(t, cfgPath)
			if _, src, err := config.Effective([]byte(raw), nil, cfgPath); err == nil || len(settingsMissingKeys(err, src)) != 0 {
				t.Fatalf("fixture: want a refusal of config.yaml alone with no missing key, got %v", err)
			}
			wrong := func(s string) bool {
				return strings.Contains(s, "dashboard settings") || strings.Contains(s, "settings set") || strings.Contains(s, "start the service")
			}
			right := func(s string) bool {
				return strings.Contains(s, "config.yaml alone is refused") && strings.Contains(s, "sudo mooring config edit")
			}

			_, _, lines := doctorLoad(ctx, cfgPath)
			if c := docMustLine(t, lines, "config"); c.state != "fail" || !right(c.fix) || wrong(c.fix) {
				t.Errorf("doctor config line %+v", c)
			}
			code, out, errOut := docCheck(t, "--config", cfgPath)
			if code != config.ExitInvalid || !strings.Contains(errOut, "To fix it: config.yaml alone is refused") || !right(errOut) || wrong(errOut) {
				t.Errorf("config check: exit %d\n%s%s", code, out, errOut)
			}
			out, errOut, code = cliSettingsRun(t, "set", "monitor.poll_interval", "45s", "--config", cfgPath)
			if code != 1 || !right(errOut) || strings.Contains(errOut, "start the service") {
				t.Errorf("settings set: exit %d\n%s%s", code, out, errOut)
			}
			if _, err := os.Stat(filepath.Join(dataDir, "mooring.db")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a database was created: %v", err)
			}
		})
	}
	t.Run("config.yaml passes alone", func(t *testing.T) {
		cfgPath, _ := cliHost(t)
		if _, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "45s", "--config", cfgPath); code != 1 || !strings.Contains(errOut, "start the service once") {
			t.Errorf("settings set: exit %d\n%s", code, errOut)
		}
	})
}

// The quiet-hours warning's bad hour is always config.yaml's (a dashboard hour out of range is
// refused): its fix names config.yaml, also when the other hour comes from the dashboard settings.
func TestCliFix2QuietHoursWarningNamesConfigYAML(t *testing.T) {
	const warn = "alerting.quiet_start_hour / quiet_end_hour must be hours from 0 to 23"
	fixOf := func(t *testing.T, cfg *config.Config, src config.Sources) string {
		t.Helper()
		for _, r := range configWarnings(cfg, src) {
			if strings.HasPrefix(r.detail, warn) {
				return r.fix
			}
		}
		t.Fatalf("no quiet-hours warning in %v", cfg.LoadWarnings)
		return ""
	}
	want := "fix it in " + config.DefaultPath + ", then " + restartCommand
	for _, tc := range []struct{ name, file, doc string }{
		{"start from the dashboard, end from config.yaml", "alerting:\n  quiet_end_hour: 24\n", "alerting:\n  quiet_start_hour: 22\n"},
		{"end from the dashboard, start from config.yaml", "alerting:\n  quiet_start_hour: 25\n", "alerting:\n  quiet_end_hour: 5\n"},
		{"both from config.yaml", "alerting:\n  quiet_start_hour: 22\n  quiet_end_hour: 24\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliSettingsHost(t)
			cliEditConfig(t, cfgPath, func(s string) string { return s + tc.file })
			if tc.doc != "" {
				docAppend(t, dataDir, tc.doc)
			}
			cfg, src, _ := doctorLoad(context.Background(), cfgPath)
			if got := fixOf(t, cfg, src); got != want {
				t.Errorf("fix %q, want %q", got, want)
			}
		})
	}
	t.Run("sources not known", func(t *testing.T) {
		cfgPath, _ := cliHost(t)
		cliEditConfig(t, cfgPath, func(s string) string { return s + "alerting:\n  quiet_end_hour: 24\n" })
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := fixOf(t, cfg, nil); got != want {
			t.Errorf("fix %q, want %q", got, want)
		}
	})
}
