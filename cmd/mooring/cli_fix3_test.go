package main

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/yamldiag"
)

// cliFix3Future is a settings document this release can't read: a key a newer release added.
const cliFix3Future = "monitor:\n  poll_interval: 45s\nfuture_key: 1\n"

// cliFix3Recovery is the line restore and reset print when the version they compare with can't be
// read by this release (frozen text).
func cliFix3Recovery(id int64) string {
	return "version " + strconv.FormatInt(id, 10) + " can't be read by this version of Mooring, so changes are listed against no settings"
}

// cliFix3Before reports whether line a comes before line b in out (both whole lines).
func cliFix3Before(out, a, b string) bool {
	ia, ib := -1, -1
	for i, l := range strings.Split(out, "\n") {
		if l == a && ia < 0 {
			ia = i
		}
		if l == b && ib < 0 {
			ib = i
		}
	}
	return ia >= 0 && ib > ia
}

// restore and reset are the ways out of stored settings that fail their check or that this release
// can't read. When the version they compare with (the newest version that verifies while the newest
// fails its check, else the newest) can't be read, they compare with no settings, say so, and store
// the version: what changed, the warnings it brings, the audit row and the alert are all against no
// settings.
func TestCliFix3RecoveryOverAnUnreadableBaseline(t *testing.T) {
	const v1 = "monitor:\n  poll_interval: 40s\n"
	// tampered: v1, v2 (unreadable, the newest that verifies), v3 (fails its check).
	tampered := func(t *testing.T) (cfgPath, dataDir string) {
		cfgPath, dataDir = cliSettingsHost(t)
		cliSettingsAppend(t, dataDir, effTestKey(t), v1)
		cliSettingsAppend(t, dataDir, effTestKey(t), cliFix3Future)
		v := cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 50s\n")
		cliSettingsTamper(t, dataDir, v.ID)
		return cfgPath, dataDir
	}
	// unreadable: v1, v2 (unreadable, the newest, verifies).
	unreadable := func(t *testing.T) (cfgPath, dataDir string) {
		cfgPath, dataDir = cliSettingsHost(t)
		cliSettingsAppend(t, dataDir, effTestKey(t), v1)
		cliSettingsAppend(t, dataDir, effTestKey(t), cliFix3Future)
		return cfgPath, dataDir
	}
	for _, tc := range []struct {
		name    string
		host    func(t *testing.T) (string, string)
		args    []string
		action  string
		newID   int64
		changed string // the report's line about what changed
		detail  string
		doc     string
		note    bool // the tampered note follows
	}{
		{"tampered, reset", tampered, []string{"reset"}, settingsstore.AuditReset, 4, "no setting changed",
			"version 4 (reset; against no settings: version 2 can't be read): none", "", true},
		{"tampered, restore 1", tampered, []string{"restore", "1"}, settingsstore.AuditRestore, 4, "changed: monitor.poll_interval",
			"version 4 (restored from version 1; against no settings: version 2 can't be read): monitor.poll_interval", v1, true},
		{"not tampered, reset", unreadable, []string{"reset"}, settingsstore.AuditReset, 3, "no setting changed",
			"version 3 (reset; against no settings: version 2 can't be read): none", "", false},
		{"not tampered, restore 1", unreadable, []string{"restore", "1"}, settingsstore.AuditRestore, 3, "changed: monitor.poll_interval",
			"version 3 (restored from version 1; against no settings: version 2 can't be read): monitor.poll_interval", v1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := tc.host(t)
			out, errOut, code := cliSettingsRun(t, append(tc.args, "--config", cfgPath)...)
			if code != 0 {
				t.Fatalf("%v: exit %d\n%s%s", tc.args, code, out, errOut)
			}
			saved := "saved as dashboard settings version " + strconv.FormatInt(tc.newID, 10)
			if !cliFix3Before(out, cliFix3Recovery(2), saved) || !cliFix2HasLine(out, tc.changed) || cliFix2HasLine(out, cliFix2Note) != tc.note {
				t.Errorf("%v:\n%s", tc.args, out)
			}
			// config.yaml's own warning is not news: the change is compared with no settings, not with
			// a version that couldn't be judged.
			if strings.Contains(out, "warning:") || strings.Contains(out, "the newest version that verifies") {
				t.Errorf("%v reports against the wrong baseline:\n%s", tc.args, out)
			}
			vs := cliSettingsVersions(t, dataDir, effTestKey(t))
			if len(vs) != int(tc.newID) || vs[0].ID != tc.newID || !vs[0].Valid || string(vs[0].Doc) != tc.doc {
				t.Errorf("versions: %+v", vs)
			}
			if rows := cliRows(t, dataDir, tc.action); len(rows) != 1 || rows[0].Detail != tc.detail || rows[0].Outcome != "ok" {
				t.Errorf("audit: %+v", rows)
			}
			// The newest version is one this release reads: the config check takes it.
			if code, o, e := docCheck(t, "--config", cfgPath); code != 0 {
				t.Errorf("config check after %v: exit %d\n%s%s", tc.args, code, o, e)
			}
		})
	}

	// A security key the restored version sets is changed against no settings: the alert says so.
	t.Run("alert", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		cliSettingsAppend(t, dataDir, effTestKey(t), "edge:\n  trusted_proxies: [cloudflare]\n"+v1)
		cliSettingsAppend(t, dataDir, effTestKey(t), cliFix3Future)
		out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath)
		if code != 0 || !cliFix2HasLine(out, "changed: monitor.poll_interval, edge.trusted_proxies") && !cliFix2HasLine(out, "changed: edge.trusted_proxies, monitor.poll_interval") {
			t.Fatalf("restore 1: exit %d\n%s%s", code, out, errOut)
		}
		a := cliSettingsAlerts(t, dataDir)
		if len(a) != 1 || !strings.Contains(a[0][1], "(version 3, against no settings: version 2 can't be read): edge.trusted_proxies") {
			t.Errorf("alerts: %v", a)
		}
	})

	// A baseline this release reads: no such line (and the report compares with it, as before).
	t.Run("readable baseline", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		cliSettingsAppend(t, dataDir, effTestKey(t), v1)
		out, errOut, code := cliSettingsRun(t, "reset", "--config", cfgPath)
		if code != 0 || strings.Contains(out, "can't be read") || !cliFix2HasLine(out, "changed: monitor.poll_interval") {
			t.Errorf("reset: exit %d\n%s%s", code, out, errOut)
		}
		if rows := cliRows(t, dataDir, settingsstore.AuditReset); len(rows) != 1 || rows[0].Detail != "version 2 (reset): monitor.poll_interval" {
			t.Errorf("audit: %+v", rows)
		}
	})
}

// cliFix3Overridden stores doc and makes config.yaml set edge.client_ip_header and
// edge.trusted_proxies (and session.idle_timeout when idle): a document trusted_proxies: [] (or an
// idle_timeout out of range) is then a value config.yaml overrides that breaks a rule.
func cliFix3Overridden(t *testing.T, doc string, idle bool) (cfgPath, dataDir string) {
	t.Helper()
	cfgPath, dataDir = cliSettingsHost(t)
	cliSettingsAppend(t, dataDir, effTestKey(t), doc)
	cliEditConfig(t, cfgPath, func(s string) string {
		s = cliFix2Header(true)(s)
		if idle {
			s += "session:\n  idle_timeout: 30m\n"
		}
		return s
	})
	return cfgPath, dataDir
}

const cliFix3UnsetProxies = "remove the dashboard value: sudo mooring settings unset edge.trusted_proxies"

// Every problem is a dashboard value config.yaml overrides (not in force): the service starts with
// such a value, so doctor and config check say that, and the fix is `settings unset` of each key, in
// order. config check still refuses (exit 78: a reload refuses it), and doctor's runtime checks use
// the config the service starts with.
func TestCliFix3OverriddenOnlyAdvice(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		doc  string
		idle bool
		fix  string
	}{
		{"one key", "edge:\n  trusted_proxies: []\nmonitor:\n  poll_interval: 45s\n", false, cliFix3UnsetProxies},
		{"two keys", "edge:\n  trusted_proxies: []\nmonitor:\n  poll_interval: 45s\nsession:\n  idle_timeout: 10s\n", true,
			"remove the dashboard value: sudo mooring settings unset session.idle_timeout; " + cliFix3UnsetProxies},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, _ := cliFix3Overridden(t, tc.doc, tc.idle)
			cfg, _, lines := doctorLoad(ctx, cfgPath)
			c := docMustLine(t, lines, "config")
			head := cfgPath + " is refused together with the dashboard settings (version 1): a dashboard value config.yaml overrides breaks a rule. The service starts (it logs an error), but reloads and dashboard saves other than removals are refused:\n"
			if c.state != "fail" || !strings.HasPrefix(c.detail, head) || !strings.Contains(c.detail, "edge.trusted_proxies is set in the dashboard settings; config.yaml overrides it)") || c.fix != tc.fix {
				t.Errorf("doctor config line:\n state=%s\n detail=%s\n fix=%s", c.state, c.detail, c.fix)
			}
			if cfg == nil || cliSettingsValue(cfg, "monitor.poll_interval") != "45s" {
				t.Errorf("doctor's runtime checks did not use the config the service starts with")
			}
			if !docFails(lines) {
				t.Error("doctor passes")
			}

			code, out, errOut := docCheck(t, "--config", cfgPath)
			closing := cfgPath + " is refused together with the dashboard settings (version 1): mooring starts with them (it logs an error), but will not reload with them."
			if code != config.ExitInvalid || !cliFix2HasLine(errOut, "To fix it: "+tc.fix) || !cliFix2HasLine(errOut, closing) ||
				!strings.Contains(errOut, "edge.trusted_proxies is set in the dashboard settings; config.yaml overrides it)") || strings.Contains(errOut, "will not start") {
				t.Errorf("config check: exit %d\n%s%s", code, out, errOut)
			}

			// The advice can be followed: each unset is stored, in order, and then the config passes.
			for _, f := range strings.Split(tc.fix, "; ") {
				key, ok := strings.CutPrefix(f, "remove the dashboard value: sudo mooring settings unset ")
				if !ok {
					t.Fatalf("not an unset: %q", f)
				}
				if out, errOut, code := cliSettingsRun(t, "unset", key, "--config", cfgPath); code != 0 {
					t.Fatalf("following the advice, unset %s: exit %d\n%s%s", key, code, out, errOut)
				}
			}
			if code, out, errOut := docCheck(t, "--config", cfgPath); code != 0 {
				t.Errorf("config check after the advice: exit %d\n%s%s", code, out, errOut)
			}
			if _, _, lines := doctorLoad(ctx, cfgPath); docFails(lines) {
				t.Errorf("doctor after the advice: %+v", lines)
			}
		})
	}
}

// A refusal with a problem in force and one of a value config.yaml overrides keeps today's text, and
// its fix also names `settings unset` of the overridden key.
func TestCliFix3MixedRefusalAdvice(t *testing.T) {
	cfgPath, _ := cliFix3Overridden(t, "edge:\n  trusted_proxies: []\nalerting:\n  eval_interval: 5h\n", false)
	_, _, lines := doctorLoad(context.Background(), cfgPath)
	c := docMustLine(t, lines, "config")
	if c.state != "fail" || !strings.HasPrefix(c.detail, cfgPath+" is refused together with the dashboard settings (version 1); the service will not start with them:\n") ||
		!strings.HasPrefix(c.fix, "change the key in "+config.DefaultPath+" or in the dashboard settings (Settings page / sudo mooring settings set); "+cliFix3UnsetProxies+", then check again") {
		t.Errorf("doctor config line:\n state=%s\n detail=%s\n fix=%s", c.state, c.detail, c.fix)
	}
	code, out, errOut := docCheck(t, "--config", cfgPath)
	if code != config.ExitInvalid || !cliFix2HasLine(errOut, "To fix it: "+cliFix3UnsetProxies) ||
		!cliFix2HasLine(errOut, cfgPath+" is refused together with the dashboard settings (version 1): mooring will not start or reload with them.") {
		t.Errorf("config check: exit %d\n%s%s", code, out, errOut)
	}
}

// The keys of the overridden problems, in order, each once; and the refusal lines that name a key
// config.yaml overrides, matched exactly.
func TestCliFix3OverriddenKeys(t *testing.T) {
	over := []config.Overridden{{Key: "b.x", Msg: "1"}, {Key: "a.y", Msg: "2"}, {Key: "b.x", Msg: "3"}}
	if got := overriddenKeys(over); strings.Join(got, ",") != "b.x,a.y" {
		t.Errorf("overriddenKeys = %v", got)
	}
	if got := settingsUnsetFix([]string{"b.x", "a.y"}); got != "remove the dashboard value: sudo mooring settings unset b.x; remove the dashboard value: sudo mooring settings unset a.y" {
		t.Errorf("settingsUnsetFix = %q", got)
	}

	// A refusal with problems in force: only a problem whose message ends in the overridden note of a
	// key config.yaml overrides names that key; a mention elsewhere in a line does not.
	cfgPath, _ := cliHost(t)
	raw := []byte(mustReadFile(t, cfgPath))
	doc := []byte("monitor:\n  poll_interval: 45s\nsession:\n  idle_timeout: 30m\nedge:\n  trusted_proxies: [cloudflare]\n")
	src := config.Sources{
		"edge.trusted_proxies":  {Kind: config.SourceFile, Overridden: true},
		"session.idle_timeout":  {Kind: config.SourceFile, Overridden: true},
		"monitor.poll_interval": {Kind: config.SourceDashboard},
	}
	refusal := &yamldiag.Diagnostics{File: cfgPath, Problems: []yamldiag.Problem{
		{Path: "edge.client_ip_header", Msg: "edge.client_ip_header needs edge.trusted_proxies (session.idle_timeout is set in the dashboard settings)"},
		{Path: "monitor.poll_interval", Msg: "monitor.poll_interval: bad (monitor.poll_interval is set in the dashboard settings; config.yaml overrides it)"},
		{Path: "session.idle_timeout", Msg: "session.idle_timeout: bad (session.idle_timeout is set in the dashboard settings; config.yaml overrides it) and more"},
		{Path: "edge.client_ip_header", Msg: "edge.client_ip_header: bad (edge.trusted_proxies is set in the dashboard settings; config.yaml overrides it)"},
		{Path: "edge.client_ip_header", Msg: "edge.client_ip_header: again (edge.trusted_proxies is set in the dashboard settings; config.yaml overrides it)"},
	}}
	if got := overriddenRefusal(raw, doc, cfgPath, refusal, src); got.start != nil || strings.Join(got.keys, ",") != "edge.trusted_proxies" {
		t.Errorf("overriddenRefusal = %+v", got)
	}
}

// Before the first start (no database), with keys missing AND other problems in config.yaml alone,
// every piece of advice names the missing keys (it / them) and says config.yaml is refused for other
// reasons too; with only keys missing, no such words.
func TestCliFix3NoDBMissingAndOtherProblems(t *testing.T) {
	ctx := context.Background()
	const more = "; config.yaml alone is refused for other reasons too (sudo mooring config check says why)"
	noEmail := func(s string) string { return strings.Replace(s, "  acme_email: \"ops@example.com\"\n", "", 1) }
	catchAll := func(s string) string {
		return strings.Replace(s, "  mode: \"managed\"\n", "  mode: \"managed\"\n  catch_all: true\n", 1)
	}
	for _, tc := range []struct {
		name  string
		edit  func(string) string
		other bool
	}{
		{"missing and a pair rule", func(s string) string { return catchAll(noEmail(s)) }, true},
		{"missing only", noEmail, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, _ := docHost(t, tc.edit)
			suffix := ""
			if tc.other {
				suffix = more
			}
			doc := "set edge.acme_email in " + config.DefaultPath + " (there is no database yet, so the first start needs it there)" + suffix
			_, _, lines := doctorLoad(ctx, cfgPath)
			if c := docMustLine(t, lines, "config"); c.state != "fail" || !strings.HasPrefix(c.fix, doc+", then check again") {
				t.Errorf("doctor config line:\n state=%s\n fix=%s", c.state, c.fix)
			}
			code, out, errOut := docCheck(t, "--config", cfgPath)
			if code != config.ExitInvalid || !cliFix2HasLine(errOut, "To fix it: "+doc) {
				t.Errorf("config check: exit %d\n%s%s", code, out, errOut)
			}
			out, errOut, code = cliSettingsRun(t, "set", "monitor.poll_interval", "45s", "--config", cfgPath)
			if code != 1 || !strings.Contains(errOut, ", and the first start needs edge.acme_email: set it in config.yaml (sudo mooring config edit)"+suffix+"\n") {
				t.Errorf("settings set: exit %d\n%s%s", code, out, errOut)
			}
		})
	}
}
