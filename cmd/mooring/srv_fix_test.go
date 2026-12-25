package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/retention"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/web"
)

// --- the Restart Mooring button refuses what the next start would refuse ---

// srvSandboxMissing makes the setup sandbox unavailable for the test.
func srvSandboxMissing(t *testing.T) {
	t.Helper()
	prev := sandboxAvailable
	sandboxAvailable = func() (bool, string) { return false, "no docker CLI here" }
	t.Cleanup(func() { sandboxAvailable = prev })
}

// srvSetupOn turns setup.enabled on in cliHost's config.yaml.
func srvSetupOn(t *testing.T, cfgPath string) {
	t.Helper()
	srvEdit(t, cfgPath, func(s string) string {
		return s + "setup:\n  enabled: true\n  image: \"example.invalid/jail@sha256:" + strings.Repeat("a", 64) + "\"\n"
	})
	if _, err := config.Load(cfgPath); err != nil {
		t.Fatalf("fixture: %v", err)
	}
}

// The Restart button checks config.yaml as it is now against what the start checks besides the config:
// the key check of this database, an unfinished key change, and the setup sandbox. Each refusal says
// what to fix, stops nothing and writes nothing; the start with the same config.yaml is refused too.
func TestServeRestartRefusesWhatTheNextStartRefuses(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, cfgPath, dataDir string)
		want  []string
		start string // the start's refusal (serveKeyStart's ERROR line); "" = not a key refusal
	}{
		{"encryption_key changed without encryption_key_previous",
			func(t *testing.T, cfgPath, _ string) { setKeys(t, cfgPath, rotNewKey, nil) },
			[]string{"encryption_key in config.yaml does not open this database", "would not start", "encryption_key_previous"},
			"encryption_key does not match the database; not starting"},
		{"neither key opens the database",
			func(t *testing.T, cfgPath, _ string) { setKeys(t, cfgPath, rotOtherKey, rotNewKey) },
			[]string{"neither encryption_key nor encryption_key_previous", "would not start"},
			"encryption_key does not match the database; not starting"},
		{"an unfinished key change, the old key alone",
			func(t *testing.T, _, dataDir string) { putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving) },
			[]string{"a change of encryption_key has not finished", "would not start", "encryption_key_previous to the old key"},
			"a change of encryption_key has not finished; not starting"},
		{"an unfinished key change, another pair",
			func(t *testing.T, cfgPath, dataDir string) {
				putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
				setKeys(t, cfgPath, rotOldKey, rotOtherKey)
			},
			[]string{"not the two keys of the unfinished key change", "would not start"},
			"encryption_key and encryption_key_previous are not the two keys of the unfinished key change; not starting"},
		{"setup.enabled without a sandbox",
			func(t *testing.T, cfgPath, _ string) { srvSandboxMissing(t); srvSetupOn(t, cfgPath) },
			[]string{"setup.enabled is set", "no working sandbox", "no docker CLI here", "setup.enabled: false"},
			""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			if _, log, err := srvStart(t, cfgPath, dataDir); err != nil { // the key check is stored under rotOldKey
				t.Fatalf("%v\n%s", err, log.String())
			}
			tc.setup(t, cfgPath, dataDir)
			before := settingsSnapshot(t, dataDir)
			r, n, log, _ := srvRestarter(t, cfgPath, dataDir)
			_, err := r.Restart(context.Background(), "owner")
			if err == nil {
				t.Fatal("Restart accepted a config.yaml the next start refuses")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("the refusal lacks %q: %v", w, err)
				}
			}
			for _, k := range [][]byte{rotOldKey, rotNewKey, rotOtherKey} {
				if strings.Contains(err.Error(), b64(k)) {
					t.Error("the refusal carries a key")
				}
			}
			srvWaitCancels(t, n, 0)
			if r.requested.Load() || log.Len() != 0 {
				t.Errorf("a refused restart was recorded or logged:\n%s", log.String())
			}
			if after := settingsSnapshot(t, dataDir); after != before {
				t.Errorf("the check wrote to the database:\nbefore %s\nafter  %s", before, after)
			}
			if tc.start == "" {
				return
			}
			// The premise: the start with this config.yaml is refused (exit 78).
			file, _, ferr := loadFileAndRaw(cfgPath)
			if ferr != nil {
				t.Fatal(ferr)
			}
			db := openTestDB(t, dataDir)
			defer db.Close()
			klog, buf := textLog()
			_, kerr := serveKeyStart(context.Background(), file, db, klog)
			srvExit(t, kerr, buf, config.ExitInvalid, tc.start)
		})
	}
}

// What the start accepts, the Restart button accepts, and its check writes nothing the start would
// write: a key change with both keys (the start records it and runs the pass), a database without a
// key check (the start stores one), setup with a working sandbox.
func TestServeRestartAcceptsWhatTheNextStartAccepts(t *testing.T) {
	t.Run("a key change with both keys", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		if _, _, err := srvStart(t, cfgPath, dataDir); err != nil {
			t.Fatal(err)
		}
		srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		before := settingsSnapshot(t, dataDir)
		r, n, log, _ := srvRestarter(t, cfgPath, dataDir)
		if _, err := r.Restart(context.Background(), "owner"); err != nil {
			t.Fatal(err)
		}
		srvWaitCancels(t, n, 1)
		if strings.Contains(log.String(), "integrity check") {
			t.Errorf("settings under encryption_key_previous verify at the start:\n%s", log.String())
		}
		if settingsSnapshot(t, dataDir) != before || recordOf(t, dataDir) != nil {
			t.Error("the check wrote the key-change record")
		}
	})
	t.Run("a database without a key check", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
		if _, err := r.Restart(context.Background(), "owner"); err != nil {
			t.Fatal(err)
		}
		srvWaitCancels(t, n, 1)
		if _, ok := settingsRow(t, dataDir, keyCheckSetting); ok {
			t.Error("the check stored a key check")
		}
	})
	t.Run("setup with a working sandbox", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		prev := sandboxAvailable
		sandboxAvailable = func() (bool, string) { return true, "" }
		t.Cleanup(func() { sandboxAvailable = prev })
		srvSetupOn(t, cfgPath)
		r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
		if _, err := r.Restart(context.Background(), "owner"); err != nil {
			t.Fatal(err)
		}
		srvWaitCancels(t, n, 1)
	})
}

// --- the integrity alert is resolved by a reload that finds settings that verify ---

// srvAlertSummaries are the summaries of the settings_tampered alert rows, oldest first.
func srvAlertSummaries(t *testing.T, dataDir string) []string {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	rows, err := db.Query(`SELECT summary FROM alert_outbox WHERE kind = ? ORDER BY id`, settingsstore.AlertTampered)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

// Started on tampered settings: a reload while they still fail changes nothing; a reload after a
// version that verifies was stored resolves the alert once, and says that the pauses of this process
// last until the next restart.
func TestServeReloadResolvesTheIntegrityAlert(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
	srvTamper(t, dataDir)
	s, _, err := srvStart(t, cfgPath, dataDir)
	if err != nil || !s.tampered {
		t.Fatalf("tampered start: %v", err)
	}
	db := openTestDB(t, dataDir)
	defer db.Close()
	st, err := settingsstore.New(db, rotOldKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := web.New(s.cfg, web.Deps{DB: db, ConfigPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	log, buf := textLog()
	live := &serveLive{web: srv, log: log}
	alerts := infraAlertsOf(alertstore.New(db, cipherOf(t, rotOldKey, nil)))
	reload := func() {
		rl := srvReload(cfgPath, st, srv, live, func(v *settingsstore.Version) { raiseSettingsTampered(alerts, v, log) }, log)
		rl.verified = settingsReloadVerified(alerts, s.tampered, log)
		reloadConfig(context.Background(), rl)
	}

	reload()
	if rows := srvAlertRows(t, dataDir); len(rows) != 1 || rows[0] != "firing" {
		t.Fatalf("a reload while still tampered: alert rows %v", rows)
	}
	srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 50s\n") // a restore
	for i := 0; i < 2; i++ {
		reload()
	}
	rows := srvAlertRows(t, dataDir)
	if len(rows) != 2 || rows[1] != "resolved" {
		t.Fatalf("alert rows %v, want firing then one resolved\n%s", rows, buf.String())
	}
	if sums := srvAlertSummaries(t, dataDir); !strings.Contains(sums[1], "reload") || !strings.Contains(sums[1], "paused") {
		t.Errorf("resolve summary %q", sums[1])
	}
	if n := strings.Count(buf.String(), settingsResolvedMsg); n != 1 {
		t.Errorf("want one INFO line for the resolve, got %d:\n%s", n, buf.String())
	}
}

// --- while the stored settings fail their check: the alert engine runs, deletions pause ---

// alerting.enabled lived in the dashboard settings, which now fail their check, so the effective
// config has it off: the alert engine runs anyway (one INFO line), so the critical alert is sent.
// config.yaml's own alerting.enabled is obeyed: false keeps the engine off (one INFO line), true
// runs it with nothing said.
func TestServeTamperedStartRunsTheAlertEngine(t *testing.T) {
	for _, file := range []string{"false", "true"} {
		cfgPath, dataDir := cliHost(t)
		srvEdit(t, cfgPath, func(s string) string { return s + "alerting:\n  enabled: " + file + "\n" })
		srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
		srvTamper(t, dataDir)
		s, _, err := srvStart(t, cfgPath, dataDir)
		if err != nil || !s.tampered || s.cfg.Alerting.Enabled != (file == "true") {
			t.Fatalf("tampered start, config.yaml alerting.enabled %s: %v", file, err)
		}
		log, buf := textLog()
		on := s.alertEngineOn(log)
		info := logLines(buf.String(), "INFO")
		switch file {
		case "false":
			if on {
				t.Error("config.yaml sets alerting.enabled: false: the engine must stay off while tampered")
			}
			const want = "settings: config.yaml sets alerting.enabled: false, so the alert engine stays off; the failed integrity check shows on the Settings page and in sudo mooring doctor"
			if len(info) != 1 || !strings.Contains(info[0], `msg="`+want+`"`) {
				t.Errorf("want one INFO line %q:\n%s", want, buf.String())
			}
		case "true":
			if !on || buf.Len() != 0 {
				t.Errorf("config.yaml sets alerting.enabled: true: the engine runs (%v), nothing said:\n%s", on, buf.String())
			}
		}
	}
	cfgPath, dataDir := cliHost(t)
	srvAppend(t, dataDir, rotOldKey, "alerting:\n  enabled: true\n")
	s, _, err := srvStart(t, cfgPath, dataDir)
	if err != nil || s.tampered || !s.cfg.Alerting.Enabled {
		t.Fatalf("fixture: %v %+v", err, s)
	}
	log, buf := textLog()
	if !s.alertEngineOn(log) || buf.Len() != 0 {
		t.Errorf("alerting on from the dashboard settings: the engine runs, nothing said:\n%s", buf.String())
	}

	srvTamper(t, dataDir)
	if s, _, err = srvStart(t, cfgPath, dataDir); err != nil || !s.tampered || s.cfg.Alerting.Enabled {
		t.Fatalf("tampered start: %v %+v", err, s)
	}
	log, buf = textLog()
	if !s.alertEngineOn(log) {
		t.Error("tampered, alerting.enabled not set in config.yaml: the engine must run")
	}
	if info := logLines(buf.String(), "INFO"); len(info) != 1 || !strings.Contains(info[0], settingsTamperedAlertingMsg) {
		t.Errorf("want one INFO line:\n%s", buf.String())
	}

	cfgPath, dataDir = cliHost(t)
	if s, _, err = srvStart(t, cfgPath, dataDir); err != nil {
		t.Fatal(err)
	}
	log, buf = textLog()
	if s.alertEngineOn(log) || buf.Len() != 0 {
		t.Error("alerting off and settings that verify: no engine")
	}
}

// srvOldEvents puts n audit rows 400 days old into dataDir's database.
func srvOldEvents(t *testing.T, dataDir string, n int) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	ts := time.Now().Add(-400 * 24 * time.Hour).Unix()
	for i := 0; i < n; i++ {
		if _, err := db.Exec(`INSERT INTO events(ts, actor, ip, action, target, outcome, level, detail) VALUES(?, 'op', '', 'old', 't', 'ok', 'info', 'd')`, ts+int64(i)); err != nil {
			t.Fatal(err)
		}
	}
}

// A start on tampered settings pauses audit retention and backup pruning for the process (one INFO line
// each); a start on settings that verify does neither.
func TestServeTamperedStartPausesDeletes(t *testing.T) {
	for _, tampered := range []bool{true, false} {
		cfgPath, dataDir := cliHost(t)
		srvAppend(t, dataDir, rotOldKey, "retention:\n  events_max_age: 720h\nbackups:\n  retention: 30\n")
		if tampered {
			srvTamper(t, dataDir)
		}
		s, _, err := srvStart(t, cfgPath, dataDir)
		if err != nil || s.tampered != tampered {
			t.Fatalf("start (tampered %v): %v", tampered, err)
		}
		srvOldEvents(t, dataDir, 3)
		db := openTestDB(t, dataDir)
		ret := retention.New(db, slogDiscard(), dataDir, toRetentionConfig(s.cfg))
		log, buf := textLog()
		s.pauseRetention(ret, log)
		n, err := ret.Pass(context.Background())
		db.Close()
		keep := s.keepAllBackups(log)
		lines := logLines(buf.String(), "INFO")
		if tampered {
			if err != nil || n != 0 {
				t.Errorf("tampered: retention pruned %d rows (%v)", n, err)
			}
			if !keep {
				t.Error("tampered: backups are pruned")
			}
			if len(lines) != 2 || !strings.Contains(lines[0], settingsTamperedRetentionMsg) || !strings.Contains(lines[1], settingsTamperedBackupsMsg) {
				t.Errorf("want one INFO line each:\n%s", buf.String())
			}
			continue
		}
		if err != nil || n != 3 || keep || buf.Len() != 0 {
			t.Errorf("settings that verify: pruned %d (%v), keep all backups %v\n%s", n, err, keep, buf.String())
		}
	}
}

// slogDiscard is a logger that writes nowhere.
func slogDiscard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// --- the edge: catch-all consent by config.CatchAllConsent ---

// A pending change of a namespace's domain (it applies at the next restart) keeps its catch-all
// served; catch_all turned off on the same namespace (by name) drops it at once.
func TestCatchAllConsentKeepsAPendingDomainChange(t *testing.T) {
	ns := func(def, shop string, defCatch, shopCatch bool) *config.Config {
		c := &config.Config{}
		c.Edge.BaseDomain = def
		c.Edge.DNS01 = &config.EdgeDNS01{Provider: "cloudflare"}
		c.Edge.CatchAll = defCatch
		c.Edge.BaseDomains = []config.EdgeBaseDomain{{Name: "shop", Domain: shop, DNS01: &config.EdgeDNS01{Provider: "cloudflare"}, CatchAll: shopCatch}}
		return c
	}
	boot := ns("apps.example.com", "shop.example.net", true, true)
	var live *config.Config
	consent := catchAllConsent(boot, func() *config.Config { return live })

	live = ns("new.example.com", "shop2.example.net", true, true) // both domains changed in the dashboard
	if !consent("apps.example.com") || !consent("shop.example.net") {
		t.Error("a pending domain change revoked the running catch-all")
	}
	if consent("new.example.com") || consent("shop2.example.net") {
		t.Error("a new domain got a catch-all before the restart")
	}
	live = ns("new.example.com", "shop2.example.net", true, false) // and catch_all off on shop
	if !consent("apps.example.com") || consent("shop.example.net") {
		t.Error("catch_all off on the renamed namespace must revoke only that one")
	}
	live = ns("apps.example.com", "shop.example.net", false, true)
	if consent("apps.example.com") || !consent("shop.example.net") {
		t.Error("catch_all off on the default namespace must revoke only that one")
	}
}

// --- restore-volume: backups.helper_image from the effective config ---

func TestRestoreVolumeHelperImageFromTheEffectiveConfig(t *testing.T) {
	const dash = "registry.example/tools/tar:1.2"
	def := (&config.Config{}).BackupHelperImage() // the pinned busybox
	cases := []struct {
		name  string
		file  string // appended to config.yaml
		setup func(t *testing.T, dataDir string)
		want  string
		note  string // in the one line printed; "" = nothing printed
	}{
		{"set in the dashboard", "", func(t *testing.T, d string) {
			srvAppend(t, d, rotOldKey, "backups:\n  helper_image: \""+dash+"\"\n")
		}, dash, ""},
		{"config.yaml wins", "backups:\n  helper_image: \"busybox:1.37\"\n", func(t *testing.T, d string) {
			srvAppend(t, d, rotOldKey, "backups:\n  helper_image: \""+dash+"\"\n")
		}, "busybox:1.37", ""},
		{"no stored settings", "", func(*testing.T, string) {}, def, ""},
		{"tampered", "", func(t *testing.T, d string) {
			srvAppend(t, d, rotOldKey, "backups:\n  helper_image: \""+dash+"\"\n")
			srvTamper(t, d)
		}, def, "integrity check"},
		{"refused with config.yaml", "", func(t *testing.T, d string) {
			srvAppend(t, d, rotOldKey, "backups:\n  helper_image: \""+dash+"\"\nmonitor:\n  poll_interval: -5s\n")
		}, def, "not valid"},
		{"unreadable", "", func(t *testing.T, d string) {
			db := openTestDB(t, d)
			defer db.Close()
			if _, err := db.Exec(`DROP TABLE settings_versions; CREATE TABLE settings_versions(id INTEGER PRIMARY KEY)`); err != nil {
				t.Fatal(err)
			}
		}, def, "can't be read"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			if tc.file != "" {
				srvEdit(t, cfgPath, func(s string) string { return s + tc.file })
			}
			tc.setup(t, dataDir)
			file, err := config.Load(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if got := restoreHelperImage(context.Background(), cfgPath, file, &out); got != tc.want {
				t.Errorf("helper image %q, want %q", got, tc.want)
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			switch {
			case tc.note == "" && out.Len() != 0:
				t.Errorf("printed %q", out.String())
			case tc.note != "" && (len(lines) != 1 || !strings.Contains(lines[0], tc.note) || !strings.Contains(lines[0], "config.yaml alone")):
				t.Errorf("want one line with %q: %q", tc.note, out.String())
			}
			if strings.Contains(out.String(), dash) {
				t.Error("the line shows a value of settings that were not applied")
			}
		})
	}
}
