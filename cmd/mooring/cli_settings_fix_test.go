package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// cliEditConfig rewrites cfgPath with edit and returns the new contents.
func cliEditConfig(t *testing.T, cfgPath string, edit func(string) string) string {
	t.Helper()
	raw := mustReadFile(t, cfgPath)
	s := edit(raw)
	if s == raw {
		t.Fatal("fixture: the edit changed nothing")
	}
	if err := os.WriteFile(cfgPath, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

// cliDeleteLines is every line number adopt tells the operator to delete.
func cliDeleteLines(out string) map[int]bool {
	del := map[int]bool{}
	for _, m := range adoptLinesRe.FindAllStringSubmatch(out, -1) {
		from, _ := strconv.Atoi(m[1])
		to := from
		if m[2] != "" {
			to, _ = strconv.Atoi(m[2])
		}
		for l := from; l <= to; l++ {
			del[l] = true
		}
	}
	return del
}

// cliWithout is raw without the lines in del.
func cliWithout(raw string, del map[int]bool) string {
	var keep []string
	for i, l := range strings.Split(raw, "\n") {
		if !del[i+1] {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

// cliFlowEdge is cliHost's edge block as one flow-style line that also holds edge.mode (file-only).
func cliFlowEdge(s string) string {
	return strings.Replace(s, "edge:\n  mode: \"managed\"\n  acme_email: \"ops@example.com\"\n  acme_ca: \"https://acme.example/directory\"\n",
		"trust_proxy: true\ntrusted_proxies: [\"10.0.0.1/32\"]\nedge: {mode: external, acme_email: \"ops@example.com\", acme_ca: \"https://acme.example/directory\"}\n", 1)
}

// cliLineOf is the number of the first line of s that starts with prefix.
func cliLineOf(t *testing.T, s, prefix string) int {
	t.Helper()
	for i, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, prefix) {
			return i + 1
		}
	}
	t.Fatalf("fixture: no line starts with %q", prefix)
	return 0
}

var cliByHandRe = regexp.MustCompile(`(?m)^  by hand +(\S+): `)

// cliByHand is the keys adopt says to delete by hand.
func cliByHand(out string) []string {
	var keys []string
	for _, m := range cliByHandRe.FindAllStringSubmatch(out, -1) {
		keys = append(keys, m[1])
	}
	return keys
}

// C-1: a line that holds an adopted key and a key adopt leaves (a flow-style mapping) is never on
// the list of lines to delete: the key goes to "by hand", and deleting the listed lines keeps the
// config as it is.
func TestCliAdoptLeavesASharedLineToTheOperator(t *testing.T) {
	t.Run("a file-only key on the line", func(t *testing.T) {
		cfgPath, _ := cliSettingsHost(t)
		raw := cliEditConfig(t, cfgPath, func(s string) string {
			return s + "server: {deb_cache_dir: /var/cache/mooring-debs, disk_gc_enabled: false}\n"
		})
		line := cliLineOf(t, raw, "server:")
		out, errOut, code := cliSettingsRun(t, "adopt", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("adopt: exit %d\n%s%s", code, out, errOut)
		}
		if cliDeleteLines(out)[line] {
			t.Errorf("adopt says to delete line %d, which also holds server.deb_cache_dir:\n%s", line, out)
		}
		if got := cliByHand(out); strings.Join(got, ",") != "server.disk_gc_enabled" {
			t.Errorf("by hand: %v\n%s", got, out)
		}
	})

	t.Run("edge.mode on the line", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		raw := cliEditConfig(t, cfgPath, cliFlowEdge)
		out, errOut, code := cliSettingsRun(t, "adopt", "--yes", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("adopt --yes: exit %d\n%s%s", code, out, errOut)
		}
		if got := cliByHand(out); strings.Join(got, ",") != "edge.acme_email,edge.acme_ca" {
			t.Errorf("by hand: %v\n%s", got, out)
		}
		if strings.Contains(out, "warning:") {
			t.Errorf("deleting the listed lines keeps the config, yet a warning:\n%s", out)
		}
		vs := cliSettingsVersions(t, dataDir, effTestKey(t))
		if len(vs) != 1 {
			t.Fatalf("versions %d", len(vs))
		}
		after := cliWithout(raw, cliDeleteLines(out))
		cfg, _, err := config.Effective([]byte(after), vs[0].Doc, cfgPath)
		if err != nil || cfg.Edge.Mode != "external" {
			t.Errorf("after deleting the listed lines: %v, mode %q\n%s", err, cfgModeOf(cfg), after)
		}
	})
}

func cfgModeOf(c *config.Config) string {
	if c == nil {
		return "(refused)"
	}
	return string(c.Edge.Mode)
}

// C-1: the check that deleting the lines keeps every setting compares the whole config, not only the
// dashboard settings: a deleted line that held edge.mode changes the config.
func TestCliAdoptSameAfterDeleteComparesTheWholeConfig(t *testing.T) {
	cfgPath, _ := cliSettingsHost(t)
	raw := cliEditConfig(t, cfgPath, cliFlowEdge)
	line := cliLineOf(t, raw, "edge:")
	doc := []byte(docACMEDoc)
	if !cliSettingsSameAfterDelete(cfgPath, []byte(raw), nil, doc) {
		t.Fatal("deleting nothing changes the config")
	}
	if cliSettingsSameAfterDelete(cfgPath, []byte(raw), []cliSettingsRange{{from: line, to: line}}, doc) {
		t.Error("deleting the line that holds edge.mode is reported to keep the config as it is")
	}
}

// C-2: several KEY VALUE pairs are stored as one version, checked together: two keys the service
// needs together can be set although either alone is refused.
func TestCliSettingsSetSeveralPairsIsOneVersion(t *testing.T) {
	cfgPath, dataDir := docHost(t, docNoACME)
	docEmptyDB(t, dataDir)

	_, _, code := cliSettingsRun(t, "set", "edge.acme_email", "ops@example.com", "--config", cfgPath)
	if code != 1 {
		t.Fatalf("fixture: one key alone must be refused, exit %d", code)
	}
	out, errOut, code := cliSettingsRun(t, "set", "edge.acme_email", "ops@example.com", "edge.acme_ca", "https://acme.example/directory", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("set two pairs: exit %d\n%s%s", code, out, errOut)
	}
	vs := cliSettingsVersions(t, dataDir, effTestKey(t))
	if len(vs) != 1 {
		t.Fatalf("versions %d, want one", len(vs))
	}
	if paths, err := config.ParseDocument(vs[0].Doc); err != nil || strings.Join(paths, ",") != "edge.acme_email,edge.acme_ca" {
		t.Errorf("stored %v (%v)", paths, err)
	}
	if rows := cliRows(t, dataDir, settingsstore.AuditSave); len(rows) != 1 || rows[0].Detail != "version 1: edge.acme_email, edge.acme_ca" {
		t.Errorf("audit: %+v", rows)
	}
	if a := cliSettingsAlerts(t, dataDir); len(a) != 1 || !strings.Contains(a[0][1], "edge.acme_email, edge.acme_ca") {
		t.Errorf("alerts: %v", a)
	}

	for _, args := range [][]string{
		{"set", "monitor.poll_interval", "1m", "git.poll_interval"},
		{"set", "monitor.poll_interval", "1m", "monitor.poll_interval", "2m"},
	} {
		if _, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...); code != 2 {
			t.Errorf("%v: exit %d\n%s", args, code, errOut)
		}
	}
	// one pair refused: nothing is stored
	if _, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "1m", "auth.username", "x", "--config", cfgPath); code != 1 || !strings.Contains(errOut, "auth.username can only be set in config.yaml") {
		t.Errorf("a file-only key among the pairs: exit %d\n%s", code, errOut)
	}
	if _, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "1m", "session.idle_timeout", "1s", "--config", cfgPath); code != 1 {
		t.Errorf("a refused value among the pairs: exit %d\n%s", code, errOut)
	}
	if n := len(cliSettingsVersions(t, dataDir, effTestKey(t))); n != 1 {
		t.Errorf("a refused set stored a version: %d", n)
	}
	if out, _, _ := cliSettingsRun(t, "help"); !strings.Contains(out, "set     KEY VALUE [KEY VALUE…]") {
		t.Errorf("help:\n%s", out)
	}
}

// C-2: keys the service needs that neither config.yaml nor the stored settings set get advice that
// works: config.yaml before the first start (no database: nothing can store settings), else one
// `settings set` with every missing key.
func TestCliMissingKeysAdviceHasAWayOut(t *testing.T) {
	ctx := context.Background()
	const both = "set edge.acme_email and edge.acme_ca in " + config.DefaultPath
	const oneCall = "sudo mooring settings set edge.acme_email VALUE edge.acme_ca VALUE"

	t.Run("no database", func(t *testing.T) {
		cfgPath, _ := docHost(t, docNoACME)
		_, _, lines := doctorLoad(ctx, cfgPath)
		c := docMustLine(t, lines, "config")
		if !strings.HasPrefix(c.fix, both) || !strings.Contains(c.fix, "first start") || strings.Contains(c.fix, "Settings page") || strings.Contains(c.fix, "settings set") {
			t.Errorf("doctor fix %q", c.fix)
		}
		code, _, errOut := docCheck(t, "--config", cfgPath)
		if code != config.ExitInvalid || !strings.Contains(errOut, "To fix it: "+both) || !strings.Contains(errOut, "first start") {
			t.Errorf("config check: exit %d\n%s", code, errOut)
		}
		_, errOut, code = cliSettingsRun(t, "set", "edge.acme_email", "ops@example.com", "--config", cfgPath)
		if code != 1 || !strings.Contains(errOut, "the first start needs edge.acme_email and edge.acme_ca: set them in config.yaml") {
			t.Errorf("set without a database: exit %d\n%s", code, errOut)
		}
	})

	for _, tc := range []struct {
		name string
		doc  string // "" stores nothing
	}{{"nothing stored", ""}, {"other keys stored", "monitor:\n  poll_interval: 45s\n"}} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := docHost(t, docNoACME)
			docEmptyDB(t, dataDir)
			if tc.doc != "" {
				docAppend(t, dataDir, tc.doc)
			}
			_, _, lines := doctorLoad(ctx, cfgPath)
			if c := docMustLine(t, lines, "config"); !strings.HasPrefix(c.fix, both) || !strings.Contains(c.fix, oneCall) {
				t.Errorf("doctor fix %q", c.fix)
			}
			code, _, errOut := docCheck(t, "--config", cfgPath)
			if code != config.ExitInvalid || !strings.Contains(errOut, "To fix it: "+both) || !strings.Contains(errOut, oneCall) {
				t.Errorf("config check: exit %d\n%s", code, errOut)
			}
			// the advice works
			if out, errOut, code := cliSettingsRun(t, "set", "edge.acme_email", "ops@example.com", "edge.acme_ca", "https://acme.example/directory", "--config", cfgPath); code != 0 {
				t.Fatalf("set: exit %d\n%s%s", code, out, errOut)
			}
			if _, _, lines := doctorLoad(ctx, cfgPath); docFails(lines) {
				t.Errorf("after the advice: %+v", lines)
			}
		})
	}
}

// C-3: a configured encryption_key that doesn't open the database's key check is reported as that by
// doctor and config check, not as stored settings that fail their integrity check.
func TestCliWrongKeyIsAKeyMismatchInDoctorAndCheck(t *testing.T) {
	cfgPath, dataDir := docHost(t, nil)
	docEmptyDB(t, dataDir)
	sealKeyCheck(t, dataDir, rotOldKey)
	docAppend(t, dataDir, "monitor:\n  poll_interval: 45s\n")
	setKeys(t, cfgPath, rotOtherKey, nil)

	_, _, lines := doctorLoad(context.Background(), cfgPath)
	s := docMustLine(t, lines, "settings")
	if s.state != "fail" || strings.Contains(s.detail, "integrity") || !strings.Contains(s.detail, "encryption_key does not open this database's key check") ||
		!strings.Contains(s.fix, "sudo mooring verify-key") {
		t.Errorf("settings line %+v", s)
	}
	code, out, errOut := docCheck(t, "--config", cfgPath)
	if code != 0 || strings.Contains(out+errOut, "integrity") || !strings.Contains(out, "warning: the configured encryption_key does not open this database's key check") {
		t.Errorf("config check: exit %d\n%s%s", code, out, errOut)
	}
	if rep := docCheckJSON(t, cfgPath); rep.Settings.State != settingsKeyMismatch || rep.Settings.Version != 1 {
		t.Errorf("settings %+v", rep.Settings)
	}
	if _, errOut, code := cliSettingsRun(t, "export", "--config", cfgPath); code != 1 || strings.Contains(errOut, "integrity") || !strings.Contains(errOut, "verify-key") {
		t.Errorf("export: exit %d\n%s", code, errOut)
	}
	// the right key: real tampering is still called so
	setKeys(t, cfgPath, rotOldKey, nil)
	docTamper(t, dataDir)
	if _, _, lines := doctorLoad(context.Background(), cfgPath); !strings.Contains(docMustLine(t, lines, "settings").detail, settingsTamperedText) {
		t.Errorf("tampered: %+v", lines)
	}
}

// C-4: stored settings that fail their check, with a config.yaml that is refused alone (it leaves
// the ACME keys to the dashboard settings): every piece of advice names config.yaml as a way out.
func TestCliTamperedWithAFileRefusedAloneNamesConfigYAML(t *testing.T) {
	const way = "set the missing keys in config.yaml (edge.acme_email, edge.acme_ca)"
	cfgPath, dataDir := docHost(t, docNoACME)
	docEmptyDB(t, dataDir)
	docAppend(t, dataDir, docACMEDoc)
	docTamper(t, dataDir)

	out, _, code := cliSettingsRun(t, "verify", "--config", cfgPath)
	if code != 1 || !strings.Contains(out, way) {
		t.Errorf("verify: exit %d\n%s", code, out)
	}
	for _, args := range [][]string{{"set", "monitor.poll_interval", "1m"}, {"reset"}, {"restore", "1"}, {"export"}, {"list"}} {
		out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
		if code != 1 || !strings.Contains(out+errOut, way) || strings.Contains(out+errOut, "settings reset`") {
			t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
		}
	}
	_, _, lines := doctorLoad(context.Background(), cfgPath)
	if s := docMustLine(t, lines, "settings"); !strings.Contains(s.fix, way) {
		t.Errorf("doctor settings line %+v", s)
	}
	if c := docMustLine(t, lines, "config"); !strings.Contains(c.fix, "set edge.acme_email and edge.acme_ca in "+config.DefaultPath) || strings.Contains(c.fix, "settings set") {
		t.Errorf("doctor config line %+v", c)
	}
	if code, _, errOut := docCheck(t, "--config", cfgPath); code != config.ExitInvalid || !strings.Contains(errOut, way) {
		t.Errorf("config check: exit %d\n%s", code, errOut)
	}
}

// C-5: a restore over a newest version that fails its check says when each key applies, without the
// old line that contradicted it. What changed is against the newest version that verifies (2 here).
func TestCliRestoreOverATamperedVersionSaysWhatApplies(t *testing.T) {
	cfgPath, dataDir := docHost(t, nil)
	docEmptyDB(t, dataDir)
	docAppend(t, dataDir, "server:\n  build_concurrency: serial\n")
	docAppend(t, dataDir, "monitor:\n  poll_interval: 45s\n")
	docAppend(t, dataDir, "server:\n  build_concurrency: serial\nmonitor:\n  poll_interval: 45s\n")
	docTamper(t, dataDir)
	out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("restore: exit %d\n%s%s", code, out, errOut)
	}
	if !strings.Contains(out, "applies after a reload: server.build_concurrency\n") || !strings.Contains(out, "applies at the next restart: monitor.poll_interval\n") ||
		strings.Contains(out, "until it starts again") || strings.Contains(out, "ignores") {
		t.Errorf("restore:\n%s", out)
	}
	out, _, code = cliSettingsRun(t, "reset", "--config", cfgPath)
	if code != 0 || strings.Contains(out, "until it starts again") || !strings.Contains(out, "applies after a reload: server.build_concurrency\n") {
		t.Errorf("reset: exit %d\n%s", code, out)
	}
}

// C-6: the CLI's audit detail starts with the version, as the dashboard's does.
func TestCliAuditDetailNamesTheVersion(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	for _, args := range [][]string{
		{"set", "monitor.poll_interval", "45s"},
		{"set", "server.build_concurrency", "serial"},
		{"restore", "1"},
		{"reset"},
	} {
		if out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...); code != 0 {
			t.Fatalf("%v: exit %d\n%s%s", args, code, out, errOut)
		}
	}
	detail := func(action string) []string {
		var out []string
		for _, r := range cliRows(t, dataDir, action) {
			out = append(out, r.Detail)
		}
		return out
	}
	if got := strings.Join(detail(settingsstore.AuditSave), " | "); got != "version 1: monitor.poll_interval | version 2: server.build_concurrency" {
		t.Errorf("save details %q", got)
	}
	if got := strings.Join(detail(settingsstore.AuditRestore), " | "); got != "version 3 (restored from version 1): server.build_concurrency" {
		t.Errorf("restore details %q", got)
	}
	if got := strings.Join(detail(settingsstore.AuditReset), " | "); got != "version 4 (reset): monitor.poll_interval" {
		t.Errorf("reset details %q", got)
	}
}

// C-7: `config check --json` on a refusal with the stored settings still says what they added.
func TestCliConfigCheckJSONRefusalHasTheSettings(t *testing.T) {
	path, dataDir := docHost(t, nil)
	docAppend(t, dataDir, "session:\n  idle_timeout: 10s\n")
	code, out, _ := docCheck(t, "--json", "--config", path)
	var rep struct {
		File     string            `json:"file"`
		Problems []json.RawMessage `json:"problems"`
		Settings *settingsSummary  `json:"settings"`
	}
	if code != config.ExitInvalid || json.Unmarshal([]byte(out), &rep) != nil {
		t.Fatalf("exit %d, %q", code, out)
	}
	if rep.File != path || len(rep.Problems) == 0 || rep.Settings == nil || rep.Settings.State != settingsApplied || rep.Settings.Version != 1 ||
		strings.Join(rep.Settings.Keys, ",") != "session.idle_timeout" {
		t.Errorf("--json: %s", out)
	}
}

// C-7: a live key changed with the CLI applies after a reload, not at once.
func TestCliKeyApplyOfALiveKey(t *testing.T) {
	src := config.Sources{"server.build_concurrency": {Kind: config.SourceDashboard}}
	got := keyApply(src, "server.build_concurrency")
	if !strings.Contains(got, "applies after a reload ("+reloadCommand+")") || strings.HasSuffix(got, "it applies at once") {
		t.Errorf("keyApply %q", got)
	}
	if got := keyApply(src, "monitor.poll_interval"); got != ", then "+restartCommand {
		t.Errorf("restart key: %q", got)
	}
	// A live key set in config.yaml, or not set anywhere: a reload applies a config.yaml edit.
	file := config.Sources{"server.build_concurrency": {Kind: config.SourceFile, Line: 3}}
	for name, s := range map[string]config.Sources{"config.yaml": file, "default": {}} {
		if got := keyApply(s, "server.build_concurrency"); got != ", then "+reloadCommand {
			t.Errorf("%s live key: %q", name, got)
		}
		if got := keyApply(s, "monitor.poll_interval"); got != ", then "+restartCommand {
			t.Errorf("%s restart key: %q", name, got)
		}
	}
}

// C-7 and D4: `settings list` and `get` show the value in force (the defaults the service applies)
// and when a change applies, as the root CLI applies it (after a reload, not at once).
func TestCliListShowsTheValueInForce(t *testing.T) {
	cfgPath, _ := cliSettingsHost(t)
	file, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	out, errOut, code := cliSettingsRun(t, "list", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("list: exit %d\n%s%s", code, out, errOut)
	}
	for key, want := range map[string]string{
		"server.build_concurrency":           "auto",
		"server.version_check_enabled":       strconv.FormatBool(file.Server.VersionCheckOn()),
		"server.version_check_interval":      "6h",
		"server.disk_gc_threshold":           strconv.Itoa(file.Server.DiskGCThresholdPct()),
		"server.service_log_max_lines":       strconv.Itoa(file.Server.ServiceLogLimits().MaxLines),
		"server.start_gate.max_settle":       "3m",
		"server.start_gate.cpu_busy_pct":     "85",
		"backups.retention":                  strconv.Itoa(file.BackupRetention()),
		"security_logs.response.mode":        file.SecurityResponseMode(),
		"docker.write_plane_min_mb":          "900",
		"security_logs.blocking.max_entries": strconv.Itoa(file.SecurityLogs.Blocking.MaxEntriesOrDefault()),
	} {
		f := strings.Fields(cliSettingsLine(out, key))
		if len(f) < 3 || f[1] != want || f[2] != "default" {
			t.Errorf("%s row %v, want value %q from default", key, f, want)
		}
	}
	for key, applies := range map[string]string{
		"server.build_concurrency": "after a reload",
		"edge.catch_all":           "off: after a reload; on: at restart",
		"monitor.poll_interval":    "at restart",
	} {
		if l := cliSettingsLine(out, key); !strings.Contains(l, "  "+applies+"  ") {
			t.Errorf("%s row %q, want %q", key, l, applies)
		}
	}
	if strings.Contains(out, " now") {
		t.Errorf("list:\n%s", out)
	}
	out, _, code = cliSettingsRun(t, "get", "server.disk_gc_enabled", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "server.disk_gc_enabled: "+strconv.FormatBool(file.Server.DiskGCOn())+"\n  from: the default\n") {
		t.Errorf("get: exit %d\n%s", code, out)
	}
}

// ExecReload runs `config check --errors-only`: settings it may not read pass (the service reads
// them), any other failure to read them fails the check (the service would not reload).
func TestCliConfigCheckSettingsReadFailure(t *testing.T) {
	path, dataDir := docHost(t, nil)
	if err := os.Mkdir(filepath.Join(dataDir, "mooring.db"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--errors-only"}, {}, {"--quiet"}} {
		code, out, errOut := docCheck(t, append(args, "--config", path)...)
		if code != 2 {
			t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
		}
		if len(args) == 0 && !strings.Contains(errOut, "the dashboard settings can't be read") {
			t.Errorf("message: %s", errOut)
		}
	}
	code, out, _ := docCheck(t, "--json", "--config", path)
	var rep configCheckUnjudged
	if code != 2 || json.Unmarshal([]byte(out), &rep) != nil || rep.OK || !strings.Contains(rep.Error, "the dashboard settings can't be read") {
		t.Errorf("--json: exit %d %q", code, out)
	}
}

// The root CLI refuses to change Behind Cloudflare (edge.trusted_proxies) while config.yaml sets
// edge.client_ip_header, as the dashboard does.
func TestCliCloudflareSwitchWithAFileClientIPHeader(t *testing.T) {
	const msg = "config.yaml sets edge.client_ip_header, so Behind Cloudflare can't be changed here"
	cfgPath, dataDir := cliSettingsHost(t)
	cliAppendID := cliSettingsAppend(t, dataDir, effTestKey(t), "edge:\n  trusted_proxies: [cloudflare]\n").ID
	cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 45s\n")
	cliEditConfig(t, cfgPath, func(s string) string {
		return strings.Replace(s, "  mode: \"managed\"\n", "  mode: \"managed\"\n  client_ip_header: CF-Connecting-IP\n", 1)
	})
	imp := filepath.Join(t.TempDir(), "s.yaml")
	if err := os.WriteFile(imp, []byte("edge:\n  trusted_proxies: [cloudflare]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"set", "edge.trusted_proxies", "[cloudflare]"},
		{"import", imp},
		{"restore", strconv.FormatInt(cliAppendID, 10)},
	} {
		_, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
		if code != 1 || !strings.Contains(errOut, msg) {
			t.Errorf("%v: exit %d\n%s", args, code, errOut)
		}
	}
	if n := len(cliSettingsVersions(t, dataDir, effTestKey(t))); n != 2 {
		t.Errorf("a refused write stored a version: %d", n)
	}
	// a change of another key is not refused
	if out, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "1m", "--config", cfgPath); code == 1 && strings.Contains(errOut, msg) {
		t.Errorf("another key: exit %d\n%s%s", code, out, errOut)
	}
}

// restore and reset leave an open settings_tampered alert open (owner decision): the service runs on
// the stored settings only after a reload or a restart, which close it. They say so.
func TestCliRestoreAndResetLeaveTheTamperedAlertOpen(t *testing.T) {
	ctx := context.Background()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	open := func(t *testing.T, dataDir string) map[string]string {
		t.Helper()
		db := openTestDB(t, dataDir)
		defer db.Close()
		m, err := alertstore.New(db, cipherOf(t, effTestKey(t), nil)).OpenInfraAlerts(ctx, settingsstore.AlertTampered)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, args := range [][]string{{"reset"}, {"restore", "1"}} {
		t.Run(args[0], func(t *testing.T) {
			cfgPath, dataDir := cliSettingsHost(t)
			cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 45s\n")
			v := cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 50s\n")
			cliSettingsTamper(t, dataDir, v.ID)
			db := openTestDB(t, dataDir)
			raiseSettingsTampered(infraAlertsOf(alertstore.New(db, cipherOf(t, effTestKey(t), nil))), v, quiet)
			db.Close()
			if len(open(t, dataDir)) != 1 {
				t.Fatal("fixture: no open settings_tampered alert")
			}
			out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
			if code != 0 {
				t.Fatalf("%v: exit %d\n%s%s", args, code, out, errOut)
			}
			if !cliFix2HasLine(out, cliFix2Note) {
				t.Errorf("%v does not say when the alert closes:\n%s", args, out)
			}
			if m := open(t, dataDir); len(m) != 1 {
				t.Errorf("open after %v: %v", args, m)
			}
			db = openTestDB(t, dataDir)
			var n int
			err := db.QueryRow(`SELECT COUNT(*) FROM alert_outbox WHERE kind = ? AND transition = 'resolved'`, settingsstore.AlertTampered).Scan(&n)
			db.Close()
			if err != nil || n != 0 {
				t.Errorf("%v queued %d resolve(s) of %s (%v)", args, n, settingsstore.AlertTampered, err)
			}
		})
	}
}

// The root CLI shows and exports alerting.dead_mans_url in full (owner decision: only the dashboard
// masks it).
func TestCliDeadMansURLInFull(t *testing.T) {
	const url = "https://hc-ping.example/0123456789abcdef"
	cfgPath, _ := cliSettingsHost(t)
	if out, errOut, code := cliSettingsRun(t, "set", "alerting.dead_mans_url", url, "--config", cfgPath); code != 0 {
		t.Fatalf("set: exit %d\n%s%s", code, out, errOut)
	}
	if out, _, code := cliSettingsRun(t, "get", "alerting.dead_mans_url", "--config", cfgPath); code != 0 || !strings.Contains(out, "alerting.dead_mans_url: "+url+"\n") {
		t.Errorf("get: exit %d\n%s", code, out)
	}
	if out, _, code := cliSettingsRun(t, "export", "--config", cfgPath); code != 0 || !strings.Contains(out, url) {
		t.Errorf("export: exit %d\n%s", code, out)
	}
}
