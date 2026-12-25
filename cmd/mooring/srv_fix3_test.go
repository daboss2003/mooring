package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// --- a dashboard value config.yaml overrides that breaks a rule: the start runs (owner decision) ---

const (
	srvOverriddenStartMsg = "settings: a dashboard value config.yaml overrides breaks a rule; it is not in force, so Mooring starts, but reloads and dashboard saves other than removals are refused until it is removed"
	srvProxiesProblem     = "edge.client_ip_header is set but edge.trusted_proxies is empty (the header is read only from a trusted proxy) (edge.trusted_proxies is set in the dashboard settings; config.yaml overrides it)"
	srvUnsetHintSuffix    = `; remove a dashboard value marked "config.yaml overrides it" with sudo mooring settings unset <key>`
	srvRefusedHint        = "run: " + checkCommand + " (it checks config.yaml with the dashboard settings); the dashboard settings: " + settingsListCommand
)

// srvProxyKeys makes cliHost's config.yaml set both edge.trusted_proxies and edge.client_ip_header.
func srvProxyKeys(t *testing.T, cfgPath string) {
	t.Helper()
	srvEdit(t, cfgPath, func(s string) string {
		return strings.Replace(s, "edge:\n", "edge:\n  trusted_proxies: [\"10.0.0.0/8\"]\n  client_ip_header: X-Real-IP\n", 1)
	})
	if _, err := config.Load(cfgPath); err != nil {
		t.Fatalf("fixture: %v", err)
	}
}

// srvStartJSON is srvStart with serve's log as JSON lines, so a line's attributes can be compared
// exactly. It returns the ERROR lines.
func srvStartJSON(t *testing.T, cfgPath, dataDir string) (*serveSettings, []map[string]any, error) {
	t.Helper()
	file, raw, err := loadFileAndRaw(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dataDir)
	defer db.Close()
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	ctx := context.Background()
	cipher, err := serveKeyStart(ctx, file, db, log)
	if err != nil {
		t.Fatalf("key start: %v\n%s", err, buf.String())
	}
	s, err := startServeSettings(ctx, cfgPath, raw, file, db, infraAlertsOf(alertstore.New(db, cipher)), log)
	return s, srvJSONLevel(t, buf.String(), "ERROR"), err
}

// srvJSONLevel is the lines of a JSON log at level.
func srvJSONLevel(t *testing.T, log, level string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(log, "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line %q: %v", l, err)
		}
		if m["level"] == level {
			out = append(out, m)
		}
	}
	return out
}

// srvAttrNames is a JSON log line's attribute names, sorted.
func srvAttrNames(m map[string]any) string {
	var names []string
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, " ")
}

// config.yaml sets both proxy keys, and the stored settings hold edge.trusted_proxies: [] (not in
// force): the start runs on config.yaml's proxies and logs one ERROR line per such problem, with the
// key, the problem and the fix; no integrity alert. A reload (config.Effective) still refuses it.
func TestSrvStartRunsOnAnOverriddenProblem(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	srvProxyKeys(t, cfgPath)
	srvAppend(t, dataDir, rotOldKey, "edge:\n  trusted_proxies: []\n")

	s, errs, err := srvStartJSON(t, cfgPath, dataDir)
	if err != nil {
		t.Fatalf("the start was refused over a value that is not in force: %v", err)
	}
	if s == nil || s.tampered || len(s.cfg.Edge.TrustedProxies) != 1 || s.cfg.Edge.TrustedProxies[0] != "10.0.0.0/8" ||
		!s.sources["edge.trusted_proxies"].Overridden {
		t.Fatalf("the start must run on config.yaml's proxies: %+v", s)
	}
	if len(errs) != 1 {
		t.Fatalf("want one ERROR line, got %d: %v", len(errs), errs)
	}
	e := errs[0]
	if got := srvAttrNames(e); got != "fix key level msg problem time" {
		t.Errorf("attributes %q, want key, problem and fix", got)
	}
	if e["msg"] != srvOverriddenStartMsg || e["key"] != "edge.trusted_proxies" || e["problem"] != srvProxiesProblem ||
		e["fix"] != "remove the dashboard value: sudo mooring settings unset edge.trusted_proxies" {
		t.Errorf("the ERROR line: %v", e)
	}
	if rows := srvAlertRows(t, dataDir); len(rows) != 0 {
		t.Errorf("alert rows %v", rows)
	}

	// The SIGHUP reload keeps refusing it.
	db := openTestDB(t, dataDir)
	defer db.Close()
	st, err := settingsstore.New(db, rotOldKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := loadEffectiveWith(context.Background(), cfgPath, st); err == nil {
		t.Error("the reload accepted a dashboard value config.yaml overrides that breaks a rule")
	}
}

// Several such problems: one ERROR line each, in the order config.EffectiveAtStart gives them.
func TestSrvStartLogsEveryOverriddenProblem(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	srvProxyKeys(t, cfgPath)
	srvEdit(t, cfgPath, func(s string) string { return s + "backups:\n  enabled: false\n  s3:\n    bucket: b\n" })
	const doc = "edge:\n  trusted_proxies: []\nbackups:\n  enabled: true\n"
	srvAppend(t, dataDir, rotOldKey, doc)
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _, over, err := config.EffectiveAtStart(raw, []byte(doc), cfgPath)
	if err != nil || len(over) < 2 {
		t.Fatalf("fixture: want at least two overridden problems: %v %v", over, err)
	}

	_, errs, err := srvStartJSON(t, cfgPath, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(errs) != len(over) {
		t.Fatalf("want %d ERROR lines, got %v", len(over), errs)
	}
	for i, o := range over {
		e := errs[i]
		if e["msg"] != srvOverriddenStartMsg || e["key"] != o.Key || e["problem"] != o.Msg ||
			e["fix"] != "remove the dashboard value: sudo mooring settings unset "+o.Key {
			t.Errorf("line %d: %v, want %+v", i, e, o)
		}
	}
}

// A problem in force refuses the start as before (exit 78); when an overridden value breaks a rule too,
// the hint says how to remove it. Without one, the hint is unchanged.
func TestSrvStartRefusalNamesSettingsUnset(t *testing.T) {
	for _, tc := range []struct {
		name, doc, hint string
	}{
		{"in force and overridden", "edge:\n  trusted_proxies: []\nmonitor:\n  poll_interval: -5s\n", srvRefusedHint + srvUnsetHintSuffix},
		{"in force only", "monitor:\n  poll_interval: -5s\n", srvRefusedHint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			srvProxyKeys(t, cfgPath)
			srvAppend(t, dataDir, rotOldKey, tc.doc)
			_, errs, err := srvStartJSON(t, cfgPath, dataDir)
			var w bytes.Buffer
			if got := exitStatus("serve", err, &w); got != config.ExitInvalid || w.Len() != 0 {
				t.Errorf("exit %d, printed %q: %v", got, w.String(), err)
			}
			if len(errs) != 1 || errs[0]["msg"] != settingsEffectiveRefused {
				t.Fatalf("want one ERROR line %q: %v", settingsEffectiveRefused, errs)
			}
			if got := errs[0]["hint"]; got != tc.hint {
				t.Errorf("hint %q\nwant %q", got, tc.hint)
			}
			if d, _ := errs[0]["detail"].(string); !strings.Contains(d, "monitor.poll_interval") {
				t.Errorf("detail %q", d)
			}
		})
	}
}

// The Restart button predicts the start: it restarts with an overridden value that breaks a rule, and
// still refuses a problem in force.
func TestSrvRestartCheckAcceptsAnOverriddenProblem(t *testing.T) {
	t.Run("overridden only", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		srvProxyKeys(t, cfgPath)
		srvAppend(t, dataDir, rotOldKey, "edge:\n  trusted_proxies: []\n")
		r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
		if _, err := r.Restart(context.Background(), "owner"); err != nil {
			t.Fatalf("the start runs, so Restart must too: %v", err)
		}
		srvWaitCancels(t, n, 1)
	})
	t.Run("in force and overridden", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		srvProxyKeys(t, cfgPath)
		srvAppend(t, dataDir, rotOldKey, "edge:\n  trusted_proxies: []\nmonitor:\n  poll_interval: -5s\n")
		r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
		_, err := r.Restart(context.Background(), "owner")
		if err == nil || !strings.Contains(err.Error(), "would not start") || !strings.Contains(err.Error(), "monitor.poll_interval") {
			t.Fatalf("err %v", err)
		}
		srvWaitCancels(t, n, 0)
	})
}

// While the stored settings fail their check, the alert engine stays off only when config.yaml really
// writes alerting.enabled (a line in its index). A config.yaml over 1 MiB counts every key as set with no
// line: the engine runs and says so.
func TestSrvAlertEngineOnlyOffWhenConfigWritesIt(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  config.Source
		on   bool
		msg  string
	}{
		{"config.yaml over 1 MiB", config.Source{Kind: config.SourceFile}, true, settingsTamperedAlertingMsg},
		{"config.yaml writes false", config.Source{Kind: config.SourceFile, Line: 12}, false, settingsTamperedAlertingOffMsg},
	} {
		s := &serveSettings{cfg: &config.Config{}, sources: config.Sources{"alerting.enabled": tc.src}, tampered: true}
		log, buf := textLog()
		if got := s.alertEngineOn(log); got != tc.on {
			t.Errorf("%s: engine on %v, want %v", tc.name, got, tc.on)
		}
		if info := logLines(buf.String(), "INFO"); len(info) != 1 || !strings.Contains(info[0], `msg="`+tc.msg+`"`) {
			t.Errorf("%s: want one INFO line %q:\n%s", tc.name, tc.msg, buf.String())
		}
	}

	// The real start: a config.yaml over 1 MiB that writes alerting.enabled: false.
	cfgPath, dataDir := cliHost(t)
	srvEdit(t, cfgPath, func(s string) string {
		return s + "alerting:\n  enabled: false\n# " + strings.Repeat("x", 1<<20) + "\n"
	})
	srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
	srvTamper(t, dataDir)
	s, _, err := srvStart(t, cfgPath, dataDir)
	if err != nil || !s.tampered {
		t.Fatalf("tampered start: %v", err)
	}
	if src := s.sources["alerting.enabled"]; src.Kind != config.SourceFile || src.Line != 0 {
		t.Fatalf("fixture: a file over 1 MiB: source %+v", src)
	}
	log, buf := textLog()
	if !s.alertEngineOn(log) || !strings.Contains(buf.String(), settingsTamperedAlertingMsg) {
		t.Errorf("a config.yaml over 1 MiB: the engine must run and say so:\n%s", buf.String())
	}
}
