package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/retention"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
	"github.com/daboss2003/mooring/internal/web"
)

// --- helpers ---

// srvAppend stores doc as the newest dashboard settings version of dataDir's database, signed under
// key (cliHost's key: rotOldKey).
func srvAppend(t *testing.T, dataDir string, key []byte, doc string) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	st, err := settingsstore.New(db, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	var newest int64
	if err := db.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM settings_versions`).Scan(&newest); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Append(context.Background(), []byte(doc), "root", settingsstore.SourceCLI, "", newest); err != nil {
		t.Fatal(err)
	}
}

// srvTamper changes the newest version's note in the database, so its mac no longer verifies.
func srvTamper(t *testing.T, dataDir string) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if _, err := db.Exec(`UPDATE settings_versions SET note = 'edited' WHERE id = (SELECT MAX(id) FROM settings_versions)`); err != nil {
		t.Fatal(err)
	}
}

// srvMarkSent marks every settings_tampered alert row delivered, as the notifier does. The store drops
// a row identical to its newest unsent one by itself, so only after a delivery does a second firing
// row show that serve raised the alert again.
func srvMarkSent(t *testing.T, dataDir string) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if _, err := db.Exec(`UPDATE alert_outbox SET sent_at = ? WHERE kind = ? AND sent_at = 0`, time.Now().Unix(), settingsstore.AlertTampered); err != nil {
		t.Fatal(err)
	}
}

// srvEdit rewrites config.yaml at path with edit applied.
func srvEdit(t *testing.T, path string, edit func(string) string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(edit(mustReadFile(t, path))), 0o600); err != nil {
		t.Fatal(err)
	}
}

// srvNoACME removes edge.acme_email and edge.acme_ca from cliHost's config.yaml.
func srvNoACME(t *testing.T, path string) {
	t.Helper()
	srvEdit(t, path, func(s string) string {
		var keep []string
		for _, l := range strings.SplitAfter(s, "\n") {
			if !strings.HasPrefix(l, "  acme_email:") && !strings.HasPrefix(l, "  acme_ca:") {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "")
	})
	if _, err := config.Load(path); err != nil {
		t.Fatalf("fixture: the file phase must accept a file without acme_*: %v", err)
	}
}

const srvACMEDoc = "edge:\n  acme_email: dash@example.com\n  acme_ca: \"https://acme.example/dir\"\n"

// srvStart runs serve's start up to and including the settings step on cfgPath: the file phase, the
// key start (with the key-change pass when encryption_key_previous is set) and startServeSettings.
func srvStart(t *testing.T, cfgPath, dataDir string) (*serveSettings, *bytes.Buffer, error) {
	t.Helper()
	file, raw, err := loadFileAndRaw(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dataDir)
	defer db.Close()
	log, buf := textLog()
	ctx := context.Background()
	cipher, err := serveKeyStart(ctx, file, db, log)
	if err != nil {
		t.Fatalf("key start: %v\n%s", err, buf.String())
	}
	s, err := startServeSettings(ctx, cfgPath, raw, file, db, infraAlertsOf(alertstore.New(db, cipher)), log)
	return s, buf, err
}

// srvAlertRows are the transitions of the settings_tampered alert rows, oldest first.
func srvAlertRows(t *testing.T, dataDir string) []string {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	rows, err := db.Query(`SELECT transition, level, dedupe_key FROM alert_outbox WHERE kind = ? ORDER BY id`, settingsstore.AlertTampered)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var tr, level, key string
		if err := rows.Scan(&tr, &level, &key); err != nil {
			t.Fatal(err)
		}
		if key != settingsTamperedKey || level != "critical" {
			t.Errorf("alert row key %q level %q", key, level)
		}
		out = append(out, tr)
	}
	return out
}

// srvExit fails unless err is exit status code with nothing more printed, and log has one ERROR line
// with msg.
func srvExit(t *testing.T, err error, log *bytes.Buffer, code int, msg string) string {
	t.Helper()
	var w bytes.Buffer
	if got := exitStatus("serve", err, &w); got != code || w.Len() != 0 {
		t.Errorf("exit %d, main printed %q (want %d and nothing): %v", got, w.String(), code, err)
	}
	errs := logLines(log.String(), "ERROR")
	if len(errs) != 1 || !strings.Contains(errs[0], `msg="`+msg+`"`) || !strings.Contains(errs[0], " hint=") {
		t.Fatalf("want one ERROR line %q with a hint:\n%s", msg, log.String())
	}
	return errs[0]
}

// --- start-up ---

// A config.yaml without stored settings starts as before: the effective config is the file with the
// defaults, nothing is said about settings and no alert is raised.
func TestServeSettingsStartFileOnly(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	s, log, err := srvStart(t, cfgPath, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	file, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if s.tampered || s.store == nil || s.cfg.Edge.ACMEEmail != file.Edge.ACMEEmail || s.cfg.Monitor.PollInterval != file.Monitor.PollInterval ||
		s.cfg.DataDir != file.DataDir || s.cfg.Retention != file.Retention {
		t.Errorf("start without settings: %+v", s)
	}
	if src := s.sources["edge.acme_email"]; src.Kind != config.SourceFile {
		t.Errorf("edge.acme_email from %+v", src)
	}
	if src := s.sources["monitor.poll_interval"]; src.Kind != config.SourceDefault {
		t.Errorf("monitor.poll_interval from %+v", src)
	}
	if strings.Contains(log.String(), "level=ERROR") || strings.Contains(log.String(), "settings") {
		t.Errorf("nothing to say about settings:\n%s", log.String())
	}
	if rows := srvAlertRows(t, dataDir); len(rows) != 0 {
		t.Errorf("alert rows %v", rows)
	}
}

// edge.acme_* only in the dashboard settings: the file phase accepts config.yaml, and the effective
// config the service runs on has the dashboard's values.
func TestServeSettingsStartDocumentFillsACME(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	srvNoACME(t, cfgPath)
	srvAppend(t, dataDir, rotOldKey, srvACMEDoc)
	s, _, err := srvStart(t, cfgPath, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if s.cfg.Edge.ACMEEmail != "dash@example.com" || s.cfg.Edge.ACMECA != "https://acme.example/dir" {
		t.Errorf("acme %q %q", s.cfg.Edge.ACMEEmail, s.cfg.Edge.ACMECA)
	}
	if s.sources["edge.acme_email"].Kind != config.SourceDashboard || s.sources["edge.acme_ca"].Kind != config.SourceDashboard {
		t.Errorf("sources %+v %+v", s.sources["edge.acme_email"], s.sources["edge.acme_ca"])
	}
}

// A key both places set: config.yaml wins, and the source says the dashboard's value is overridden.
func TestServeSettingsStartFileWins(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	srvEdit(t, cfgPath, func(s string) string { return s + "monitor:\n  poll_interval: 20s\n" })
	srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\nretention:\n  interval: 3h\n")
	s, _, err := srvStart(t, cfgPath, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if s.cfg.Monitor.PollInterval.D() != 20*time.Second || !s.sources["monitor.poll_interval"].Overridden || s.sources["monitor.poll_interval"].Kind != config.SourceFile {
		t.Errorf("poll interval %s from %+v", s.cfg.Monitor.PollInterval.D(), s.sources["monitor.poll_interval"])
	}
	if s.cfg.Retention.Interval.D() != 3*time.Hour || s.sources["retention.interval"].Kind != config.SourceDashboard {
		t.Errorf("retention interval %s from %+v", s.cfg.Retention.Interval.D(), s.sources["retention.interval"])
	}
}

// The newest version fails its check (owner decision "ignore + alert"): the service runs on config.yaml
// and the defaults alone, says so in one ERROR line, tells the dashboard, and raises the critical alert
// once however many starts find it; a start that finds a version that verifies resolves it, once.
func TestServeSettingsStartTampered(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
	srvTamper(t, dataDir)

	s, log, err := srvStart(t, cfgPath, dataDir)
	if err != nil {
		t.Fatalf("a tampered version must not stop the start: %v\n%s", err, log.String())
	}
	if !s.tampered || s.cfg.Monitor.PollInterval.D() == 45*time.Second || s.sources["monitor.poll_interval"].Kind != config.SourceDefault {
		t.Errorf("tampered %v, poll %s from %+v: the tampered value must not apply", s.tampered, s.cfg.Monitor.PollInterval.D(), s.sources["monitor.poll_interval"])
	}
	errs := logLines(log.String(), "ERROR")
	if len(errs) != 1 || !strings.Contains(errs[0], `msg="`+settingsTamperedStartMsg+`"`) || !strings.Contains(errs[0], "version=1") ||
		!strings.Contains(errs[0], settingsVerifyCommand) {
		t.Errorf("want one ERROR line:\n%s", log.String())
	}
	if rows := srvAlertRows(t, dataDir); len(rows) != 1 || rows[0] != "firing" {
		t.Fatalf("alert rows %v, want one firing", rows)
	}
	// Another start while it lasts, after the alert was sent: no second alert.
	srvMarkSent(t, dataDir)
	if s, _, err = srvStart(t, cfgPath, dataDir); err != nil || !s.tampered {
		t.Fatalf("second start: %v", err)
	}
	if rows := srvAlertRows(t, dataDir); len(rows) != 1 {
		t.Errorf("alert rows %v after a second start, want the one firing", rows)
	}

	// A version that verifies (a restore or a reset appends one): the next start runs on it and
	// resolves the alert, once.
	srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 50s\n")
	for i := 0; i < 2; i++ {
		s, log, err = srvStart(t, cfgPath, dataDir)
		if err != nil || s.tampered || s.cfg.Monitor.PollInterval.D() != 50*time.Second {
			t.Fatalf("start %d after a valid version: %v %+v\n%s", i, err, s, log.String())
		}
	}
	if rows := srvAlertRows(t, dataDir); len(rows) != 2 || rows[1] != "resolved" {
		t.Errorf("alert rows %v, want firing then one resolved", rows)
	}
}

// Tampered, and config.yaml alone (with the defaults) is refused because a key it needs lived only in
// the dashboard settings: the start is refused (exit 78) with the integrity message and what to do.
func TestServeSettingsStartTamperedAndFileRefused(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	srvNoACME(t, cfgPath)
	srvAppend(t, dataDir, rotOldKey, srvACMEDoc)
	srvTamper(t, dataDir)
	_, log, err := srvStart(t, cfgPath, dataDir)
	line := srvExit(t, err, log, config.ExitInvalid, settingsTamperedRefusedMsg)
	for _, want := range []string{settingsVerifyCommand, "settings restore", "edge.acme_email"} {
		if !strings.Contains(line, want) {
			t.Errorf("the line lacks %q:\n%s", want, line)
		}
	}
	if strings.Contains(log.String(), "dash@example.com") {
		t.Error("the line shows a value of the tampered version")
	}
}

// The same through serve itself, which returns before anything is started.
func TestServeRefusesTamperedSettingsWhenTheFileAloneIsRefused(t *testing.T) {
	cfgPath, dataDir := serveHost(t, "")
	// client_ip_header needs edge.trusted_proxies, which only the dashboard settings set here.
	srvEdit(t, cfgPath, func(s string) string {
		return strings.Replace(s, `mode: "external"`, "mode: \"external\"\n  client_ip_header: \"CF-Connecting-IP\"", 1)
	})
	if _, err := config.Load(cfgPath); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	srvAppend(t, dataDir, rotOldKey, "edge:\n  trusted_proxies:\n    - cloudflare\n")
	srvTamper(t, dataDir)
	log := captureServeLog(t)
	wantRefusedStart(t, "tampered", cmdServe([]string{"--config", cfgPath}), log, settingsTamperedRefusedMsg)
	if !strings.Contains(log.String(), "edge.client_ip_header") {
		t.Errorf("the line names the key:\n%s", log.String())
	}
}

// A value from the dashboard settings that the effective config refuses: exit 78, one ERROR line that
// names the key and says it is set in the dashboard settings, and the hint to list them.
func TestServeRefusesAnEffectiveConfigFromTheDashboard(t *testing.T) {
	cfgPath, dataDir := serveHost(t, "")
	srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: -5s\n")
	log := captureServeLog(t)
	wantRefusedStart(t, "effective", cmdServe([]string{"--config", cfgPath}), log, settingsEffectiveRefused)
	for _, want := range []string{"monitor.poll_interval", "set in the dashboard settings", settingsListCommand, checkCommand} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the line lacks %q:\n%s", want, log.String())
		}
	}
}

// edge.acme_* set in neither place: the effective phase refuses (exit 78) naming both places.
func TestServeSettingsStartACMEInNeitherPlace(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	srvNoACME(t, cfgPath)
	_, log, err := srvStart(t, cfgPath, dataDir)
	line := srvExit(t, err, log, config.ExitInvalid, "config.yaml is not valid; not starting")
	if !strings.Contains(line, "edge.acme_email") || !strings.Contains(line, "config.yaml or in the dashboard settings") {
		t.Errorf("the line names the key and both places:\n%s", line)
	}
}

// Settings the database can't give (not tampering): a database failure, exit 1 (retried).
func TestServeSettingsStartUnreadable(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	file, raw, err := loadFileAndRaw(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dataDir)
	if _, err := db.Exec(`DROP TABLE settings_versions`); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	log, buf := textLog()
	_, err = startServeSettings(context.Background(), cfgPath, raw, file, db, nil, log)
	srvExit(t, err, buf, 1, settingsUnreadableMsg)
}

// --- the Restart Mooring button ---

// srvRestarter is serve's Restart on cfgPath and dataDir's database, with a cancel that counts.
func srvRestarter(t *testing.T, cfgPath, dataDir string) (*serveRestart, *atomic.Int32, *bytes.Buffer, *store.DB) {
	t.Helper()
	prev := restartDelay
	restartDelay = 20 * time.Millisecond
	t.Cleanup(func() { restartDelay = prev })
	db := openTestDB(t, dataDir)
	t.Cleanup(func() { db.Close() })
	n := new(atomic.Int32)
	log, buf := textLog()
	r := &serveRestart{path: cfgPath, db: db, log: log, cancel: func() { n.Add(1) }}
	return r, n, buf, db
}

// srvWaitCancels waits (bounded) until cancels reaches want, then a little longer to see no more.
func srvWaitCancels(t *testing.T, n *atomic.Int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && n.Load() < want {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(5 * restartDelay)
	if got := n.Load(); got != want {
		t.Errorf("serve was stopped %d times, want %d", got, want)
	}
}

// Restart with a config the service starts with: one INFO line with the actor, serve is stopped once
// (after the delay), and serve then exits 75 with nothing printed.
func TestServeRestartStopsServeWithExit75(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	r, n, log, _ := srvRestarter(t, cfgPath, dataDir)
	if _, err := r.Restart(context.Background(), "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Restart(context.Background(), "owner"); err != nil {
		t.Fatalf("a second press while the first is on its way: %v", err)
	}
	srvWaitCancels(t, n, 1)
	if !r.requested.Load() {
		t.Error("the restart was not recorded")
	}
	if info := logLines(log.String(), "INFO"); len(info) != 1 || !strings.Contains(info[0], "actor=owner") {
		t.Errorf("want one INFO line with the actor:\n%s", log.String())
	}

	stopLog, sbuf := textLog()
	err := serveExit(stopLog, nil, r.requested.Load())
	var w bytes.Buffer
	if got := exitStatus("serve", err, &w); got != 75 || w.Len() != 0 {
		t.Errorf("exit %d, printed %q; want 75 and nothing", got, w.String())
	}
	if !strings.Contains(sbuf.String(), "exit_status=75") {
		t.Errorf("the stop line:\n%s", sbuf.String())
	}
	if err := serveExit(stopLog, nil, false); err != nil {
		t.Errorf("a plain stop: %v", err)
	}
	if got := exitStatus("serve", serveExit(stopLog, errors.New("listen tcp: address already in use"), true), &w); got != 1 {
		t.Errorf("a server failure during a restart exits %d, want 1", got)
	}
}

// Restart refuses, and stops nothing, when the service would not start with config.yaml and the newest
// stored settings as they are now.
func TestServeRestartRefusesAConfigThatWouldNotStart(t *testing.T) {
	t.Run("refused effective config", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
		srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: -5s\n")
		_, err := r.Restart(context.Background(), "owner")
		if err == nil || !strings.Contains(err.Error(), "monitor.poll_interval") || !strings.Contains(err.Error(), "would not start") {
			t.Fatalf("err %v", err)
		}
		srvWaitCancels(t, n, 0)
		if r.requested.Load() {
			t.Error("a refused restart was recorded")
		}
	})
	t.Run("refused config.yaml", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
		srvEdit(t, cfgPath, func(s string) string { return s + "no_such_key: 1\n" })
		if _, err := r.Restart(context.Background(), "owner"); err == nil {
			t.Fatal("a refused config.yaml restarted")
		}
		srvWaitCancels(t, n, 0)
	})
	t.Run("tampered and config.yaml alone refused", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		srvNoACME(t, cfgPath)
		srvAppend(t, dataDir, rotOldKey, srvACMEDoc)
		r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
		srvTamper(t, dataDir)
		_, err := r.Restart(context.Background(), "owner")
		if err == nil || !strings.Contains(err.Error(), "integrity check") {
			t.Fatalf("err %v", err)
		}
		srvWaitCancels(t, n, 0)
	})
	t.Run("tampered, config.yaml alone starts", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
		r, n, log, _ := srvRestarter(t, cfgPath, dataDir)
		srvTamper(t, dataDir)
		if _, err := r.Restart(context.Background(), "owner"); err != nil {
			t.Fatalf("the service starts on config.yaml and the defaults alone: %v", err)
		}
		srvWaitCancels(t, n, 1)
		if !strings.Contains(log.String(), "integrity check") {
			t.Errorf("the line says the settings won't apply:\n%s", log.String())
		}
	})
}

// --- SIGHUP and the live keys ---

// srvRetention records the retention policies it is given.
type srvRetention struct {
	mu  sync.Mutex
	got []retention.Config
}

func (r *srvRetention) set(c retention.Config) { r.mu.Lock(); r.got = append(r.got, c); r.mu.Unlock() }

// srvReload is serve's SIGHUP reload on cfgPath, with the given store and live config.
func srvReload(cfgPath string, st *settingsstore.Store, srv *web.Server, live *serveLive, tampered func(*settingsstore.Version), log *slog.Logger) configReload {
	return configReload{
		path: cfgPath, reload: srv.ReloadWith, rejected: srv.ReloadRejected, live: live, log: log, tampered: tampered,
		load: func(c context.Context, path string) (*config.Config, settingsState, error) {
			cfg, _, s, _, err := loadEffectiveWith(c, path, st)
			return cfg, s, err
		},
		apply: func(*config.Config) {},
	}
}

// A `mooring settings set` of a live key followed by `systemctl reload`: the dashboard's live config
// and the retention runner get the new value; the config the service started with (restart keys) is
// not changed. Tampered at a later reload: nothing changes, and the alert is raised once.
func TestServeReloadAppliesLiveSettings(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	s, _, err := srvStart(t, cfgPath, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	boot := s.cfg
	bootRetention, bootPoll := boot.Retention.Interval.D(), boot.Monitor.PollInterval.D()
	db := openTestDB(t, dataDir)
	defer db.Close()
	st, err := settingsstore.New(db, rotOldKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := web.New(boot, web.Deps{DB: db, ConfigPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	ret := &srvRetention{}
	log, buf := textLog()
	live := &serveLive{web: srv, retention: ret.set, log: log}
	alerts := infraAlertsOf(alertstore.New(db, cipherOf(t, rotOldKey, nil)))
	tampered := func(v *settingsstore.Version) { raiseSettingsTampered(alerts, v, log) }

	// The CLI writes the settings (a live key and a restart key), then a reload.
	srvAppend(t, dataDir, rotOldKey, "retention:\n  interval: 3h\nmonitor:\n  poll_interval: 45s\n")
	reloadConfig(context.Background(), srvReload(cfgPath, st, srv, live, tampered, log))
	if got := srv.Live().Retention.Interval.D(); got != 3*time.Hour || srv.Live() == boot {
		t.Fatalf("live retention.interval %s after the reload\n%s", got, buf.String())
	}
	if len(ret.got) != 1 || ret.got[0].Interval != 3*time.Hour {
		t.Errorf("retention runner got %+v", ret.got)
	}
	if boot.Retention.Interval.D() != bootRetention || boot.Monitor.PollInterval.D() != bootPoll {
		t.Error("the config the service started with was changed")
	}
	if strings.Contains(buf.String(), "level=ERROR") {
		t.Errorf("reload:\n%s", buf.String())
	}

	// The newest version is then changed in the database: two reloads change nothing, one alert.
	srvAppend(t, dataDir, rotOldKey, "retention:\n  interval: 5h\n")
	srvTamper(t, dataDir)
	before := srv.Live()
	for i := 0; i < 2; i++ {
		reloadConfig(context.Background(), srvReload(cfgPath, st, srv, live, tampered, log))
		srvMarkSent(t, dataDir)
	}
	if srv.Live() != before || len(ret.got) != 1 {
		t.Errorf("a tampered reload changed the live config (%s) or retention (%+v)", srv.Live().Retention.Interval.D(), ret.got)
	}
	if rows := srvAlertRows(t, dataDir); len(rows) != 1 || rows[0] != "firing" {
		t.Errorf("alert rows %v, want one firing", rows)
	}
	if n := strings.Count(buf.String(), settingsReloadTamperedMsg); n != 2 {
		t.Errorf("want an ERROR line per tampered reload, got %d:\n%s", n, buf.String())
	}
}

// srvBlockingWeb records SetLive calls by the config's retention interval.
type srvBlockingWeb struct {
	mu  sync.Mutex
	got []time.Duration
}

func (w *srvBlockingWeb) SetLive(c *config.Config) {
	w.mu.Lock()
	w.got = append(w.got, c.Retention.Interval.D())
	w.mu.Unlock()
}

func (w *srvBlockingWeb) list() []time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]time.Duration(nil), w.got...)
}

// A dashboard save (ApplyLive) while a SIGHUP reload that read the settings before the save is under
// way: the save waits for the reload and is applied after it, so the newest settings are in force
// everywhere at the end (not the reload's older read).
func TestServeLiveApplyAndReloadSerialized(t *testing.T) {
	old := &config.Config{Retention: config.RetentionConfig{Interval: config.Duration(time.Hour)}}
	saved := &config.Config{Retention: config.RetentionConfig{Interval: config.Duration(2 * time.Hour)}}
	w := &srvBlockingWeb{}
	ret := &srvRetention{}
	log, _ := textLog()
	live := &serveLive{web: w, retention: ret.set, log: log}

	loading, release := make(chan struct{}), make(chan struct{})
	reloaded := make(chan struct{})
	go func() {
		defer close(reloaded)
		reloadConfig(context.Background(), configReload{
			path: "config.yaml", live: live, log: log,
			load: func(context.Context, string) (*config.Config, settingsState, error) {
				close(loading)
				<-release // the save commits and is applied meanwhile
				return old, settingsState{}, nil
			},
			reload:   func(context.Context, *config.Config) error { return nil },
			rejected: func(context.Context) {},
			tampered: func(*settingsstore.Version) {},
			apply:    func(*config.Config) {},
		})
	}()
	<-loading
	applied := make(chan struct{})
	go func() { defer close(applied); live.ApplyLive(saved) }()
	select {
	case <-applied:
		t.Fatal("ApplyLive ran while a reload was between its read and its apply")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	<-reloaded
	<-applied
	got := w.list()
	if len(got) != 2 || got[0] != time.Hour || got[1] != 2*time.Hour {
		t.Errorf("live configs set in the order %v; want the reload's then the save's", got)
	}
	if len(ret.got) != 2 || ret.got[1].Interval != 2*time.Hour {
		t.Errorf("retention runner got %+v; the save's policy must be last", ret.got)
	}
}

// --- key change ---

// Versions signed under encryption_key_previous are never reported tampered while it is set (even
// when the pass's settings step fails), the pass signs them again under encryption_key and logs it,
// and afterwards they verify with encryption_key alone.
func TestKeyChangeSettingsStep(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")

	// The pass's settings step fails: the change stays unfinished, the versions are still under the
	// old key, and the start still applies them.
	withPass(t, &fakePass{settingsErr: errors.New("database is locked")})
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	s, log, err := srvStart(t, cfgPath, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if s.tampered || s.cfg.Monitor.PollInterval.D() != 45*time.Second || strings.Contains(log.String(), settingsTamperedStartMsg) {
		t.Fatalf("versions under the previous key: tampered %v, poll %s\n%s", s.tampered, s.cfg.Monitor.PollInterval.D(), log.String())
	}
	wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)

	// The real pass.
	serveRekeySteps = realRekeySteps
	s, log, err = srvStart(t, cfgPath, dataDir)
	if err != nil || s.tampered {
		t.Fatalf("%v %+v", err, s)
	}
	if !strings.Contains(log.String(), rekeyDoneMsg) || !strings.Contains(log.String(), "settings_resigned=1 settings_invalid=0") {
		t.Errorf("want the counts line with the settings step:\n%s", log.String())
	}
	wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)

	db := openTestDB(t, dataDir)
	st, err := settingsstore.New(db, rotNewKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	v, err := st.Latest(context.Background())
	db.Close()
	if err != nil || v == nil || !v.Valid {
		t.Fatalf("under encryption_key alone: %+v, %v", v, err)
	}

	// encryption_key_previous removed: the settings still apply.
	setKeys(t, cfgPath, rotNewKey, nil)
	if s, log, err = srvStart(t, cfgPath, dataDir); err != nil || s.tampered || s.cfg.Monitor.PollInterval.D() != 45*time.Second {
		t.Fatalf("after the change: %v %+v\n%s", err, s, log.String())
	}
}

// --- the edge ---

// A catch-all is served only while the config serve started with and the live config both consent:
// consent turned off live drops it; consent turned on live alone (without a restart) does not add it.
// (config.CatchAllConsent: a live config that drops dns01 has catch_all off too, since catch_all needs
// dns01; with no live config the start config decides.)
func TestCatchAllConsentNeedsBootAndLive(t *testing.T) {
	ns := func(catchAll, dns bool) *config.Config {
		c := &config.Config{}
		c.Edge.BaseDomain = "apps.example.com"
		c.Edge.CatchAll = catchAll
		if dns {
			c.Edge.DNS01 = &config.EdgeDNS01{Provider: "cloudflare"}
		}
		return c
	}
	cases := []struct {
		name       string
		boot, live *config.Config
		want       bool
	}{
		{"both consent", ns(true, true), ns(true, true), true},
		{"revoked live", ns(true, true), ns(false, true), false},
		{"dns01 dropped live", ns(true, true), ns(false, false), false},
		{"granted live only", ns(false, true), ns(true, true), false},
		{"no live config", ns(true, true), nil, true},
	}
	for _, tc := range cases {
		live := tc.live
		if got := catchAllConsent(tc.boot, func() *config.Config { return live })("Apps.Example.com"); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if catchAllConsent(ns(true, true), func() *config.Config { return ns(true, true) })("other.example.com") {
		t.Error("an apex no namespace has")
	}
}

// A dashboard base domain that refers to a named credential gets its provider's wildcard (and so its
// DNS plugin) from the effective config, and every named credential's token is kept out of Caddy's log,
// used or not.
func TestEdgeTokensFromTheEffectiveConfig(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	cf, r53 := "tok-"+"cf-effective-test", "tok-"+"r53-effective-test"
	srvEdit(t, cfgPath, func(s string) string {
		return strings.Replace(s, `mode: "managed"`, "mode: \"managed\"\n  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: \""+cf+
			"\"\n    - name: r53\n      provider: route53\n      api_token: \""+r53+"\"", 1)
	})
	srvAppend(t, dataDir, rotOldKey, "edge:\n  base_domains:\n    - name: shop\n      domain: shop.example.net\n      dns01:\n        credential: cf\n")
	s, log, err := srvStart(t, cfgPath, dataDir)
	if err != nil {
		t.Fatalf("%v\n%s", err, log.String())
	}
	w := edgeWildcards(s.cfg)
	if len(w) != 1 || w[0].Domain != "shop.example.net" || w[0].DNS01Provider != "cloudflare" || w[0].DNS01Token != cf {
		t.Fatalf("wildcards %+v", w)
	}
	tokens := edgeRedactTokens(s.cfg, w)
	for _, want := range []string{cf, r53} {
		found := false
		for _, tok := range tokens {
			found = found || tok == want
		}
		if !found {
			t.Errorf("token %s is not redacted (%d tokens)", want[:7], len(tokens))
		}
	}
	var out bytes.Buffer
	_, _ = edge.NewRedactWriter(&out, tokens).Write([]byte("refused: " + r53 + "\n"))
	if strings.Contains(out.String(), r53) {
		t.Error("an unused credential's token reached the log")
	}
}

// --- the unit ---

// The shipped unit restarts serve after the Restart Mooring button (exit 75) and counts that as a
// clean exit; 78 still stops it for good.
func TestShippedUnitRestartsOnTheRestartButton(t *testing.T) {
	props := shippedUnitService(t)
	code := strconv.Itoa(settingsstore.ExitRestart)
	for _, k := range []string{"RestartForceExitStatus", "SuccessExitStatus"} {
		if got := props[k]; len(got) != 1 || got[0] != code {
			t.Errorf("%s = %q, want exactly %s", k, got, code)
		}
	}
	if got := props["RestartPreventExitStatus"]; len(got) != 1 || got[0] != strconv.Itoa(config.ExitInvalid) {
		t.Errorf("RestartPreventExitStatus = %q", got)
	}
}

func TestServeLiveOnLive(t *testing.T) {
	log, _ := textLog()
	l := &serveLive{log: log}
	var early, late []*config.Config
	l.onLive(func(c *config.Config) { early = append(early, c) })
	if len(early) != 0 {
		t.Fatalf("a part added before any change got %d configs; it was built from the start config", len(early))
	}
	c1, c2 := &config.Config{}, &config.Config{}
	l.ApplyLive(c1)
	l.onLive(func(c *config.Config) { late = append(late, c) })
	if len(late) != 1 || late[0] != c1 {
		t.Fatalf("a part added after a change must get that change at once: %v", late)
	}
	l.mu.Lock()
	l.setLocked(c2)
	l.mu.Unlock()
	if len(early) != 2 || early[0] != c1 || early[1] != c2 || len(late) != 2 || late[1] != c2 {
		t.Fatalf("every part gets every change in order: early %v, late %v", early, late)
	}
}
