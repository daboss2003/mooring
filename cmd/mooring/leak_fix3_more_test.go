package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
)

// The reviewer's probe R3-E: the settings_tampered alert about a version signed with the leaked key says
// what applies now. When the key change completes (or turns unfinished again), the next start raises the
// alert with the current words and closes the other one without a notification; the same words at the
// next start raise nothing new.
func TestFix3LeakAlertFollowsTheChange(t *testing.T) {
	v := &settingsstore.Version{ID: 1}
	for _, tc := range []struct {
		name          string
		first, second bool // the record done at the first and at the second start
	}{{"unfinished, then complete", false, true}, {"complete, then unfinished", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
			leakFlag(t, cfgPath)
			leakRecord(t, dataDir, true, tc.first)
			if _, log, err := leakStartSettings(t, cfgPath, dataDir); err != nil {
				t.Fatalf("%v\n%s", err, log)
			}
			srvMarkSent(t, dataDir)
			leakRecord(t, dataDir, true, tc.second)
			for range 2 {
				if _, log, err := leakStartSettings(t, cfgPath, dataDir); err != nil {
					t.Fatalf("%v\n%s", err, log)
				}
			}
			now, was := settingsLeakedAlert(v, !tc.second), settingsLeakedAlert(v, !tc.first)
			if now.DedupeKey == was.DedupeKey {
				t.Fatalf("one dedupe key for both: %q", now.DedupeKey)
			}
			open, _ := openSettingsAlerts(t, dataDir)
			if len(open) != 1 || open[now.DedupeKey] == "" {
				t.Errorf("open %v; want %s alone", open, now.DedupeKey)
			}
			if sums := leakAlertSummaries(t, dataDir); len(sums) != 2 || sums[0] != was.Summary || sums[1] != now.Summary {
				t.Errorf("firing summaries %q", sums)
			}
			// Closed without a notification: its "resolved" is recorded as sent.
			db := openTestDB(t, dataDir)
			defer db.Close()
			var closed, unsent int
			if err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(sent_at = 0), 0) FROM alert_outbox WHERE dedupe_key = ? AND transition = 'resolved'`, was.DedupeKey).Scan(&closed, &unsent); err != nil {
				t.Fatal(err)
			}
			if closed != 1 || unsent != 0 {
				t.Errorf("the replaced alert: %d resolved rows, %d to send", closed, unsent)
			}
			// It is closed in the words of the state now (mutant MA05 gives the other state's).
			var summary string
			if err := db.QueryRow(`SELECT summary FROM alert_outbox WHERE dedupe_key = ? AND transition = 'resolved'`, was.DedupeKey).Scan(&summary); err != nil {
				t.Fatal(err)
			}
			want := "The key change is not complete; "
			if tc.second {
				want = "The key change is complete; "
			}
			if summary != settingsLeakReplacedSummary(!tc.second) || !strings.HasPrefix(summary, want) {
				t.Errorf("the replaced alert's resolve: %q; want it to start %q", summary, want)
			}
		})
	}
}

// A start on settings that verify resolves the leak alert in either words.
func TestFix3ResolveClosesEveryLeakAlert(t *testing.T) {
	_, dataDir := leakHost(t)
	db := openTestDB(t, dataDir)
	alerts := infraAlertsOf(alertstore.New(db, cipherOf(t, rotNewKey, nil)))
	v := &settingsstore.Version{ID: 4}
	for _, o := range []alert.Outbox{settingsTamperedAlert(v), settingsLeakedAlert(v, false), settingsLeakedAlert(v, true)} {
		if _, err := fireInfraOnce(alerts, o); err != nil {
			t.Fatal(err)
		}
	}
	if open, err := alerts.OpenInfraAlerts(context.Background(), settingsstore.AlertTampered); err != nil || len(open) != 3 {
		t.Fatalf("fixture: open %v, %v", open, err)
	}
	resolveSettingsTampered(alerts, discardLog())
	db.Close()
	if open, _ := openSettingsAlerts(t, dataDir); len(open) != 0 {
		t.Errorf("still open: %v", open)
	}
}

// restoreRefusedWith fails unless `restore --from archive --force` is refused for the leaked encryption_key with
// hint, the live database untouched.
func restoreRefusedWith(t *testing.T, cfgPath, dataDir, archive, hint string) {
	t.Helper()
	fix2WantRestoreRefused(t, cfgPath, dataDir, archive, "encryption_key is a key declared leaked (nothing was restored); "+hint)
}

// restore's and restore-volume's refusal of a leaked encryption_key gives serve's way out in their own
// words: after a completed change to encryption_key_previous, set encryption_key to it; during an unfinished
// change from the leaked key, its new key as encryption_key and the leaked key as encryption_key_previous.
// Each hint, followed, restores.
func TestFix3RestoreLeakedKeyHints(t *testing.T) {
	underK1 := restoreBackupWith(t, rotOldKey, func(db *store.DB) {
		if err := initSentinel(cipherOf(t, rotOldKey, nil), db); err != nil {
			t.Fatal(err)
		}
	})
	underK2 := restoreBackupWith(t, rotNewKey, func(db *store.DB) {
		if err := initSentinel(cipherOf(t, rotNewKey, nil), db); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("going back after a completed change after a leak", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			prev    []byte
			archive string
			warned  bool
		}{{"encryption_key_previous removed", nil, underK2, false}, {"a backup made with the leaked key", rotOldKey, underK1, true}} {
			t.Run(tc.name, func(t *testing.T) {
				cfgPath, dataDir := cliHost(t)
				sealKeyCheck(t, dataDir, rotNewKey)
				restoreLiveLeaked(t, dataDir, leakedKeys{keyFingerprint(rotOldKey): true}, leakedChange())
				setKeys(t, cfgPath, rotOldKey, rotNewKey)
				restoreRefusedWith(t, cfgPath, dataDir, underK2, restoreLeakedKeyBackHint)
				// The hint, followed.
				setKeys(t, cfgPath, rotNewKey, tc.prev)
				if out := restoreLeakOutput(t, cfgPath, tc.archive); strings.Contains(out, leakedBackupWarning) != tc.warned {
					t.Errorf("output:\n%s", out)
				}
			})
		}
	})
	t.Run("going back from an unfinished change after a leak", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		moving := newKeyChange(rotOldKey, rotNewKey, true, false)
		restoreLiveLeaked(t, dataDir, leakedKeys{keyFingerprint(rotOldKey): true}, &moving)
		setKeys(t, cfgPath, rotOldKey, rotNewKey)
		restoreRefusedWith(t, cfgPath, dataDir, underK1, restoreKeyChangeLeakHint)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		if out := restoreLeakOutput(t, cfgPath, underK1); !strings.Contains(out, leakedBackupWarning) {
			t.Errorf("output:\n%s", out)
		}
	})
	t.Run("listed, no change to or from it", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		restoreLiveLeaked(t, dataDir, leakedKeys{keyFingerprint(rotOldKey): true}, nil)
		restoreRefusedWith(t, cfgPath, dataDir, underK1, restoreLeakedKeyHint)
	})
	t.Run("restore-volume, going back after a completed change", func(t *testing.T) {
		cfgPath, dataDir, id, calls := restoreVolumeHost(t, rotNewKey)
		restoreLiveLeaked(t, dataDir, leakedKeys{keyFingerprint(rotOldKey): true}, leakedChange())
		setKeys(t, cfgPath, rotOldKey, rotNewKey)
		var out bytes.Buffer
		err := restoreVolumeRun(context.Background(), []string{"--config", cfgPath, "--backup", id, "--force"}, &out)
		if !errors.Is(err, errLeakedKeyCurrent) || !strings.HasSuffix(err.Error(), "(the volume was NOT touched); "+restoreLeakedKeyBackHint) || len(*calls) != 0 {
			t.Fatalf("err %v, calls %v\n%s", err, *calls, out.String())
		}
		setKeys(t, cfgPath, rotNewKey, nil)
		restoreVolumeOutput(t, cfgPath, id)
		if len(*calls) != 1 {
			t.Errorf("calls %v", *calls)
		}
	})
	t.Run("restore-volume, going back from an unfinished change", func(t *testing.T) {
		cfgPath, dataDir, id, calls := restoreVolumeHost(t, rotNewKey)
		moving := newKeyChange(rotOldKey, rotNewKey, true, false)
		restoreLiveLeaked(t, dataDir, leakedKeys{keyFingerprint(rotOldKey): true}, &moving)
		setKeys(t, cfgPath, rotOldKey, rotNewKey)
		var out bytes.Buffer
		err := restoreVolumeRun(context.Background(), []string{"--config", cfgPath, "--backup", id, "--force"}, &out)
		if !errors.Is(err, errLeakedKeyCurrent) || !strings.HasSuffix(err.Error(), "(the volume was NOT touched); "+restoreKeyChangeLeakHint) || len(*calls) != 0 {
			t.Fatalf("err %v, calls %v\n%s", err, *calls, out.String())
		}
	})
	for _, h := range []string{restoreLeakedKeyHint, restoreLeakedKeyBackHint, restoreKeyChangeLeakHint} {
		if !strings.HasSuffix(h, "run this command again") || strings.Contains(h, restartCommand) {
			t.Errorf("hint %q", h)
		}
	}
}
