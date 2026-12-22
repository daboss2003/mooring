package main

import (
	"strconv"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// cliFix4Idle is the two-key fixture of TestCliFix3OverriddenOnlyAdvice: config.yaml sets
// edge.trusted_proxies, edge.client_ip_header and session.idle_timeout; the stored [] and 10s are
// values it overrides that break a rule.
func cliFix4Idle(t *testing.T) (cfgPath, dataDir string) {
	return cliFix3Overridden(t, "edge:\n  trusted_proxies: []\nmonitor:\n  poll_interval: 45s\nsession:\n  idle_timeout: 10s\n", true)
}

// cliFix4Backups: two values config.yaml overrides that break different rules (an empty
// trusted_proxies with a client IP header; backups on with an incomplete backups.s3).
func cliFix4Backups(t *testing.T) (cfgPath, dataDir string) {
	cfgPath, dataDir = cliSettingsHost(t)
	cliSettingsAppend(t, dataDir, effTestKey(t), "edge:\n  trusted_proxies: []\nbackups:\n  enabled: true\n")
	cliEditConfig(t, cfgPath, func(s string) string {
		return cliFix2Header(true)(s) + "backups:\n  enabled: false\n  s3:\n    bucket: b\n"
	})
	return cfgPath, dataDir
}

// Removals are always allowed (owner decision): with two stored values config.yaml overrides that
// each break a rule, `settings unset` of either one is stored (the other one's problem was already
// there), in either order, and then the service config passes the full check. Any other save stays
// refused while such a value is stored.
func TestCliFix4RemovalsAlwaysAllowed(t *testing.T) {
	for _, tc := range []struct {
		name string
		host func(*testing.T) (string, string)
		keys []string
	}{
		{"idle_timeout, then trusted_proxies", cliFix4Idle, []string{"session.idle_timeout", "edge.trusted_proxies"}},
		{"trusted_proxies, then idle_timeout", cliFix4Idle, []string{"edge.trusted_proxies", "session.idle_timeout"}},
		{"trusted_proxies, then backups.enabled", cliFix4Backups, []string{"edge.trusted_proxies", "backups.enabled"}},
		{"backups.enabled, then trusted_proxies", cliFix4Backups, []string{"backups.enabled", "edge.trusted_proxies"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := tc.host(t)
			raw := []byte(mustReadFile(t, cfgPath))
			for i, k := range tc.keys {
				out, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "50s", "--config", cfgPath)
				if code != 1 || !strings.Contains(errOut, "nothing was saved") {
					t.Errorf("set of another key before unset %s: exit %d\n%s%s", k, code, out, errOut)
				}
				out, errOut, code = cliSettingsRun(t, "unset", k, "--config", cfgPath)
				want := "saved as dashboard settings version " + strconv.Itoa(i+2)
				if code != 0 || !cliFix2HasLine(out, want) || !cliFix2HasLine(out, "changed: "+k) {
					t.Fatalf("unset %s: exit %d\n%s%s", k, code, out, errOut)
				}
			}
			vs := cliSettingsVersions(t, dataDir, effTestKey(t))
			if len(vs) != 1+len(tc.keys) || !vs[0].Valid {
				t.Fatalf("versions: %+v", vs)
			}
			if _, _, err := config.Effective(raw, vs[0].Doc, cfgPath); err != nil {
				t.Errorf("after both unsets the config is still refused: %v", err)
			}
			if out, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "50s", "--config", cfgPath); code != 0 {
				t.Errorf("set after both unsets: exit %d\n%s%s", code, out, errOut)
			}
		})
	}
}

// Over a version this release can't read, restore skips the Behind Cloudflare check (config.yaml
// sets edge.client_ip_header only): compared with no settings, every trusted_proxies counts as
// changed. The result is still checked with config.yaml.
func TestCliFix4RestoreOverUnreadableSkipsProxiesCheck(t *testing.T) {
	const cf = "edge:\n  trusted_proxies: [cloudflare]\n"
	for _, tampered := range []bool{false, true} {
		t.Run("tampered="+strconv.FormatBool(tampered), func(t *testing.T) {
			cfgPath, dataDir := cliSettingsHost(t)
			cliEditConfig(t, cfgPath, cliFix2Header(false))
			cliSettingsAppend(t, dataDir, effTestKey(t), cf)
			cliSettingsAppend(t, dataDir, effTestKey(t), cf+"future_key: 1\n")
			newID := int64(3)
			if tampered {
				v := cliSettingsAppend(t, dataDir, effTestKey(t), cf+"monitor:\n  poll_interval: 50s\n")
				cliSettingsTamper(t, dataDir, v.ID)
				newID = 4
			}
			out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath)
			if code != 0 || !cliFix3Before(out, cliFix3Recovery(2), "saved as dashboard settings version "+strconv.FormatInt(newID, 10)) ||
				!cliFix2HasLine(out, "changed: edge.trusted_proxies") {
				t.Fatalf("restore 1: exit %d\n%s%s", code, out, errOut)
			}
			vs := cliSettingsVersions(t, dataDir, effTestKey(t))
			if vs[0].ID != newID || !vs[0].Valid || string(vs[0].Doc) != cf {
				t.Errorf("versions: %+v", vs)
			}
			if code, o, e := docCheck(t, "--config", cfgPath); code != 0 {
				t.Errorf("config check after restore 1: exit %d\n%s%s", code, o, e)
			}
		})
	}

	// Still checked with config.yaml: a restored version without trusted proxies leaves the header
	// refused.
	t.Run("still checked", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		cliEditConfig(t, cfgPath, cliFix2Header(false))
		cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 45s\n")
		cliSettingsAppend(t, dataDir, effTestKey(t), cf+"future_key: 1\n")
		out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath)
		if code != 1 || strings.Contains(errOut, cliFix2ProxiesGuard) || !strings.Contains(errOut, "edge.client_ip_header is set but edge.trusted_proxies is empty") ||
			!cliFix2HasLine(errOut, "nothing was saved: mooring would not start or reload with these settings") {
			t.Errorf("restore 1: exit %d\n%s%s", code, out, errOut)
		}
		if n := len(cliSettingsVersions(t, dataDir, effTestKey(t))); n != 2 {
			t.Errorf("a refused restore stored a version: %d", n)
		}
	})
}

// cliFix4Outbox is the settings_changed rows of dataDir's alert outbox: level, target, summary,
// dedupe key.
func cliFix4Outbox(t *testing.T, dataDir string) [][4]string {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	rows, err := db.Query(`SELECT level, target, summary, dedupe_key FROM alert_outbox WHERE kind = ? ORDER BY id`, settingsstore.AlertChanged)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out [][4]string
	for rows.Next() {
		var r [4]string
		if err := rows.Scan(&r[0], &r[1], &r[2], &r[3]); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// A reset or restore over a version this release can't read queues settings_changed even when no
// security key shows as changed against no settings: the version replaced may have set some.
func TestCliFix4AlertOverUnreadable(t *testing.T) {
	const (
		v1     = "monitor:\n  poll_interval: 40s\n"
		future = "edge:\n  trusted_proxies: [cloudflare]\nalerting:\n  enabled: true\nfuture_key: 1\n"
	)
	// replaced is the version the new one replaces; unread the one compared with. They differ while
	// the newest version fails its check (it is replaced; the newest that verifies is compared with).
	maybe := func(verb string, newID, replaced, unread int) string {
		head := "security settings may have changed by " + cliActor() + " with `mooring settings " + verb + "` (version " +
			strconv.Itoa(newID) + " replaces version " + strconv.Itoa(replaced)
		if replaced == unread {
			return head + ", which can't be read)"
		}
		return head + "; compared with no settings: version " + strconv.Itoa(unread) + " can't be read)"
	}
	for _, tc := range []struct {
		name     string
		tampered bool
		args     []string
		want     string
	}{
		{"reset", false, []string{"reset"}, maybe("reset", 3, 2, 2)},
		{"restore of a version without security keys", false, []string{"restore", "1"}, maybe("restore", 3, 2, 2)},
		{"tampered, reset", true, []string{"reset"}, maybe("reset", 4, 3, 2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliSettingsHost(t)
			cliSettingsAppend(t, dataDir, effTestKey(t), v1)
			cliSettingsAppend(t, dataDir, effTestKey(t), future)
			newID := 3
			if tc.tampered {
				v := cliSettingsAppend(t, dataDir, effTestKey(t), v1)
				cliSettingsTamper(t, dataDir, v.ID)
				newID = 4
			}
			out, errOut, code := cliSettingsRun(t, append(tc.args, "--config", cfgPath)...)
			if code != 0 {
				t.Fatalf("%v: exit %d\n%s%s", tc.args, code, out, errOut)
			}
			a := cliFix4Outbox(t, dataDir)
			if len(a) != 1 || a[0] != [4]string{"warning", "settings", tc.want, settingsstore.AlertChanged + ":" + strconv.Itoa(newID)} {
				t.Errorf("alerts: %q\nwant: %q", a, tc.want)
			}
		})
	}

	// A version this release reads: no security key changed, no alert (as before).
	t.Run("readable", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		cliSettingsAppend(t, dataDir, effTestKey(t), v1)
		if out, errOut, code := cliSettingsRun(t, "reset", "--config", cfgPath); code != 0 {
			t.Fatalf("reset: exit %d\n%s%s", code, out, errOut)
		}
		if a := cliFix4Outbox(t, dataDir); len(a) != 0 {
			t.Errorf("alerts: %q", a)
		}
	})
}

const (
	cliFix4WouldStart = "nothing was saved: mooring would start with these settings (it logs an error), but would not reload with them"
	cliFix4ReadStarts = "the config these settings make is refused: mooring starts with it (it logs an error), but will not reload with it"
)

// When the only problems are of dashboard values config.yaml overrides, the service starts (it logs
// an error): the writers and readers say so, not that it would not start, and name `settings unset`
// of each such stored key. Any other refusal keeps its text.
func TestCliFix4OverriddenOnlyTexts(t *testing.T) {
	t.Run("one stored key", func(t *testing.T) {
		cfgPath, _ := cliFix3Overridden(t, "edge:\n  trusted_proxies: []\nmonitor:\n  poll_interval: 45s\n", false)
		fix := "To fix it: " + cliFix3UnsetProxies

		out, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "50s", "--config", cfgPath)
		if code != 1 || !cliFix2HasLine(errOut, cliFix4WouldStart) || !cliFix2HasLine(errOut, fix) || strings.Contains(errOut, "would not start") ||
			!strings.Contains(errOut, "(edge.trusted_proxies is set in the dashboard settings; config.yaml overrides it)") {
			t.Errorf("set: exit %d\n%s%s", code, out, errOut)
		}
		for _, args := range [][]string{{"list"}, {"get", "monitor.poll_interval"}} {
			out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
			if code != 1 || !cliFix2HasLine(out, cliFix4ReadStarts) || !cliFix2HasLine(out, fix) || strings.Contains(out+errOut, "will not start") {
				t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
			}
		}
		out, errOut, code = cliSettingsRun(t, "verify", "--config", cfgPath)
		if code != 1 || !cliFix2HasLine(out, "the config these settings make with config.yaml is refused: mooring starts with it (it logs an error), but will not reload with it") ||
			!cliFix2HasLine(out, fix) || strings.Contains(out+errOut, "will not start") || strings.Contains(out, "change a dashboard value with") {
			t.Errorf("verify: exit %d\n%s%s", code, out, errOut)
		}
	})

	t.Run("two stored keys", func(t *testing.T) {
		cfgPath, _ := cliFix4Idle(t)
		out, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "50s", "--config", cfgPath)
		fix := "To fix it: remove the dashboard value: sudo mooring settings unset session.idle_timeout; " + cliFix3UnsetProxies
		if code != 1 || !cliFix2HasLine(errOut, cliFix4WouldStart) || !cliFix2HasLine(errOut, fix) {
			t.Errorf("set: exit %d\n%s%s", code, out, errOut)
		}
	})

	// A restore that brings such a value (the stored version doesn't hold it): nothing to unset.
	t.Run("restore brings the value", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		cliSettingsAppend(t, dataDir, effTestKey(t), "edge:\n  trusted_proxies: []\n")
		cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 45s\n")
		cliEditConfig(t, cfgPath, cliFix2Header(true))
		out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath)
		if code != 1 || !cliFix2HasLine(errOut, cliFix4WouldStart) || strings.Contains(errOut, "To fix it") {
			t.Errorf("restore 1: exit %d\n%s%s", code, out, errOut)
		}
	})

	// A problem in force too: the texts stay.
	t.Run("mixed", func(t *testing.T) {
		cfgPath, _ := cliFix3Overridden(t, "edge:\n  trusted_proxies: []\nalerting:\n  eval_interval: 5h\n", false)
		out, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "50s", "--config", cfgPath)
		if code != 1 || !cliFix2HasLine(errOut, "nothing was saved: mooring would not start or reload with these settings") || strings.Contains(errOut, "To fix it") {
			t.Errorf("set: exit %d\n%s%s", code, out, errOut)
		}
		out, errOut, code = cliSettingsRun(t, "list", "--config", cfgPath)
		if code != 1 || !cliFix2HasLine(out, "the config these settings make is refused: mooring will not start or reload with it") {
			t.Errorf("list: exit %d\n%s%s", code, out, errOut)
		}
		out, errOut, code = cliSettingsRun(t, "verify", "--config", cfgPath)
		if code != 1 || !cliFix2HasLine(out, "the config these settings make with config.yaml is refused: mooring will not start or reload with it") ||
			!cliFix2HasLine(out, "change a dashboard value with sudo mooring settings set|unset KEY, or restore a version") {
			t.Errorf("verify: exit %d\n%s%s", code, out, errOut)
		}
	})
}

// A writer reports only the warnings its change brings. The baseline's are read as a start reads
// them (a baseline with a broken value config.yaml overrides still has config.yaml's own), and when
// even a start refuses the baseline, config.yaml's own are not news either.
func TestCliFix4BaselineWarnings(t *testing.T) {
	ownWarning := func(t *testing.T, cfgPath string) {
		t.Helper()
		file, _, err := loadFileAndRaw(cfgPath)
		if err != nil || len(file.LoadWarnings) == 0 {
			t.Fatalf("the fixture's config.yaml has no warning of its own: %v", err)
		}
	}
	// The quiet hours in force before are not news either.
	t.Run("baseline with a value config.yaml overrides", func(t *testing.T) {
		cfgPath, _ := cliFix3Overridden(t, "edge:\n  trusted_proxies: []\nalerting:\n  quiet_start_hour: 5\n  quiet_end_hour: 5\nsession:\n  idle_timeout: 10s\n", true)
		ownWarning(t, cfgPath)
		out, errOut, code := cliSettingsRun(t, "unset", "session.idle_timeout", "--config", cfgPath)
		if code != 0 || strings.Contains(out, "warning:") {
			t.Errorf("unset: exit %d\n%s%s", code, out, errOut)
		}
	})
	t.Run("baseline a start refuses", func(t *testing.T) {
		cfgPath, _ := cliSettingsHost(t)
		cliEditConfig(t, cfgPath, func(s string) string { return strings.Replace(s, "  acme_email: \"ops@example.com\"\n", "", 1) })
		ownWarning(t, cfgPath)
		out, errOut, code := cliSettingsRun(t, "set", "edge.acme_email", "ops@example.com",
			"alerting.quiet_start_hour", "5", "alerting.quiet_end_hour", "5", "--config", cfgPath)
		var warns []string
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "warning: ") {
				warns = append(warns, l)
			}
		}
		// The quiet hours are this change's own warning.
		if code != 0 || len(warns) != 1 || !strings.HasPrefix(warns[0], "warning: alerting.quiet_start_hour and quiet_end_hour are both 5") {
			t.Errorf("set: exit %d\n%s%s", code, out, errOut)
		}
	})
}
