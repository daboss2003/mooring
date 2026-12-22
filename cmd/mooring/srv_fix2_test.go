package main

import (
	"context"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/siem/archive"
	siemstore "github.com/daboss2003/mooring/internal/siem/store"
)

// --- while the stored settings fail their check: security logs are not removed for their age ---

// srvSecLogsOptions opens security logs (with an S3 archive) the way serve does with keepAged and
// returns the options the on-host store and the archive were opened with.
func srvSecLogsOptions(t *testing.T, keepAged bool) (siemstore.Options, archive.Options) {
	t.Helper()
	var so siemstore.Options
	var ao archive.Options
	prevStore, prevArch := openSecurityLogStore, newSecurityLogArchive
	t.Cleanup(func() { openSecurityLogStore, newSecurityLogArchive = prevStore, prevArch })
	openSecurityLogStore = func(o siemstore.Options) (*siemstore.Store, error) { so = o; return prevStore(o) }
	newSecurityLogArchive = func(o archive.Options) *archive.Archiver { ao = o; return prevArch(o) }

	cfg := serveSecLogsConfig(t)
	// No request is sent: the bucket check waits s3CheckDelay and no segment is due.
	cfg.SecurityLogs.Archive.S3 = &config.BackupS3{Bucket: "logs", Endpoint: "127.0.0.1:9", Region: "r1",
		AccessKeyID: "id", SecretAccessKey: "word", Prefix: "siem/", Insecure: true}
	db, alerts := serveAlerts(t)
	s := openSecurityLogsKeeping(context.Background(), cfg, alerts, db, serveQuietLog(), keepAged)
	defer s.close()
	if !s.running() || s.arch == nil {
		t.Fatalf("security logs not running (%q) or no archive", s.failed)
	}
	return so, ao
}

// Serve opens the security-log store with KeepAged and the archive with KeepAll exactly when it was
// asked to keep aged logs, and the default open keeps neither.
func TestSrvSecurityLogsKeepAgedReachesStoreAndArchive(t *testing.T) {
	for _, keep := range []bool{true, false} {
		so, ao := srvSecLogsOptions(t, keep)
		if so.KeepAged != keep || ao.KeepAll != keep {
			t.Errorf("keepAged %v: store KeepAged %v, archive KeepAll %v", keep, so.KeepAged, ao.KeepAll)
		}
		if so.MaxDiskBytes <= 0 || so.HotRetention <= 0 || ao.Retention <= 0 {
			t.Errorf("keepAged %v: the cap and the retentions must still be set: %+v / %s", keep, so, ao.Retention)
		}
	}
}

// keepSecurityLogs is true exactly when serve started on settings that fail their check, with one
// INFO line when security logs are on.
func TestSrvTamperedStartKeepsSecurityLogs(t *testing.T) {
	const want = "settings: security logs are not removed for their age until Mooring starts with dashboard settings that verify; the disk cap still applies"
	for _, tc := range []struct {
		name           string
		tampered, logs bool
		lines          int
	}{
		{"tampered", true, true, 1},
		{"tampered, security logs off", true, false, 0},
		{"settings that verify", false, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			if !tc.logs {
				srvEdit(t, cfgPath, func(s string) string { return s + "security_logs:\n  enabled: false\n" })
			}
			srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
			if tc.tampered {
				srvTamper(t, dataDir)
			}
			s, _, err := srvStart(t, cfgPath, dataDir)
			if err != nil || s.tampered != tc.tampered || s.cfg.SecurityLogs.On() != tc.logs {
				t.Fatalf("start: %v", err)
			}
			log, buf := textLog()
			if got := s.keepSecurityLogs(log); got != tc.tampered {
				t.Errorf("keepSecurityLogs = %v", got)
			}
			info := logLines(buf.String(), "INFO")
			if len(info) != tc.lines || (tc.lines == 1 && !strings.Contains(info[0], `msg="`+want+`"`)) {
				t.Errorf("want %d INFO line %q:\n%s", tc.lines, want, buf.String())
			}
		})
	}
}

// The backups line names app backups (Mooring's own state backups are not paused).
func TestSrvTamperedBackupsLine(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
	srvTamper(t, dataDir)
	s, _, err := srvStart(t, cfgPath, dataDir)
	if err != nil || !s.tampered {
		t.Fatalf("tampered start: %v", err)
	}
	log, buf := textLog()
	if !s.keepAllBackups(log) {
		t.Fatal("tampered: app backups are pruned")
	}
	const want = "settings: old scheduled app backups are kept until Mooring starts with dashboard settings that verify; backups.retention is not applied meanwhile"
	if info := logLines(buf.String(), "INFO"); len(info) != 1 || !strings.Contains(info[0], `msg="`+want+`"`) {
		t.Errorf("want one INFO line %q:\n%s", want, buf.String())
	}
}

// --- a dashboard save after a CLI restore closes the integrity alert ---

const srvResolvedByReload = "The newest dashboard settings verify again; a config reload applied them. Settings that apply at a restart take effect at the next restart."

// The service started on settings that fail their check (alert open). `sudo mooring settings
// restore` stores a version that verifies and leaves the alert open; the next dashboard save of a
// live key applies settings that verify through ApplyLive, which closes the alert once, with the
// reload's summary and the pauses this process keeps. A later save finds nothing open and adds
// nothing.
func TestSrvDashboardSaveAfterCLIRestoreResolvesTheAlert(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
	srvTamper(t, dataDir)
	s, _, err := srvStart(t, cfgPath, dataDir)
	if err != nil || !s.tampered {
		t.Fatalf("tampered start: %v", err)
	}
	if rows := srvAlertRows(t, dataDir); len(rows) != 1 || rows[0] != "firing" {
		t.Fatalf("alert rows after the start: %v", rows)
	}
	srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 50s\n") // the CLI restore

	db := openTestDB(t, dataDir)
	defer db.Close()
	log, buf := textLog()
	ret := &srvRetention{}
	live := newServeLive(ret.set, infraAlertsOf(alertstore.New(db, cipherOf(t, rotOldKey, nil))), s.tampered, log)
	st, err := settingsstore.New(db, rotOldKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		srvAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 50s\nretention:\n  interval: 3h\n") // the dashboard save
		cfg, _, state, _, err := loadEffectiveWith(context.Background(), cfgPath, st)
		if err != nil || state.Tampered {
			t.Fatalf("effective config after the save: %v (tampered %v)", err, state.Tampered)
		}
		live.ApplyLive(cfg)
	}
	if len(ret.got) != 2 {
		t.Errorf("the retention runner got %d changes, want 2", len(ret.got))
	}
	rows := srvAlertRows(t, dataDir)
	if len(rows) != 2 || rows[1] != "resolved" {
		t.Fatalf("alert rows %v, want firing then one resolved\n%s", rows, buf.String())
	}
	const want = srvResolvedByReload + " Until then audit retention, app backup pruning and security-log retention stay paused."
	if sums := srvAlertSummaries(t, dataDir); sums[1] != want {
		t.Errorf("resolve summary\n got %q\nwant %q", sums[1], want)
	}
	if n := strings.Count(buf.String(), settingsResolvedMsg); n != 1 {
		t.Errorf("want one INFO line for the resolve, got %d:\n%s", n, buf.String())
	}
}

// A process that started on settings that verify: a save closes an alert a reload raised (no pauses
// named), and with nothing open a save adds no alert row.
func TestSrvDashboardSaveResolveWithoutPauses(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	s, _, err := srvStart(t, cfgPath, dataDir)
	if err != nil || s.tampered {
		t.Fatalf("start: %v", err)
	}
	db := openTestDB(t, dataDir)
	defer db.Close()
	alerts := infraAlertsOf(alertstore.New(db, cipherOf(t, rotOldKey, nil)))
	log, _ := textLog()
	live := newServeLive(nil, alerts, s.tampered, log)
	cfg := s.cfg
	live.ApplyLive(cfg)
	if rows := srvAlertRows(t, dataDir); len(rows) != 0 {
		t.Fatalf("nothing open: a save added alert rows %v", rows)
	}
	raiseSettingsTampered(alerts, nil, log) // a reload found the newest version failing
	live.ApplyLive(cfg)
	if rows := srvAlertRows(t, dataDir); len(rows) != 2 || rows[1] != "resolved" {
		t.Fatalf("alert rows %v", rows)
	}
	if sums := srvAlertSummaries(t, dataDir); sums[1] != srvResolvedByReload {
		t.Errorf("resolve summary %q, want %q", sums[1], srvResolvedByReload)
	}
}
