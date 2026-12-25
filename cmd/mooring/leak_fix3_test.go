package main

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
)

// Round 3 of the after-a-leak review (owner decisions 2026-12-25, re-audit round 3).

// The reviewer's probe R3-A: a change of encryption_key made outside the key-change record (the key check
// already under K2, a value still under K1, no record), then a change after a leak of K1 with K2 + K1 + the
// flag. A value opens only with encryption_key_previous, so the keys are not swapped: every check passes,
// the start moves the value to K2, lists K1 (not K2) and strands nothing.
func TestFix3UnrecordedChangeThenLeak(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	envUnder(t, dataDir, "shop", "under-k1", cipherOf(t, rotOldKey, nil))
	sealKeyCheck(t, dataDir, rotNewKey)
	setKeys(t, cfgPath, rotNewKey, nil)
	if log, err := gapStart(t, cfgPath, dataDir); err != nil || !strings.Contains(log.String(), "set encryption_key_previous to the old key") {
		t.Fatalf("the start without encryption_key_previous: %v\n%s", err, log)
	}
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	setLeakFlag(t, cfgPath, true)
	a := fix2Answers(t, cfgPath, dataDir)
	if a.verifyKey != nil || a.edit != nil || a.restart != nil || a.check != 0 || a.checkQuietC != 0 {
		t.Errorf("verify-key %v, config edit %v, Restart %v, config check exit %d %s", a.verifyKey, a.edit, a.restart, a.check, a.checkErr)
	}
	log, err := serveStart(t, cfgPath, dataDir)
	if err != nil || !strings.Contains(log.String(), leakDoneMsg) || !strings.Contains(log.String(), "values_rekeyed=1 values_unreadable=0") {
		t.Fatalf("start: %v\n%s", err, log)
	}
	if l := restoreListOf(t, dataDir); !l[keyFingerprint(rotOldKey)] || l[keyFingerprint(rotNewKey)] || len(l) != 1 {
		t.Errorf("list %v; want K1 alone", l)
	}
	wantRecordIs(t, dataDir, newKeyChange(rotOldKey, rotNewKey, true, true))
	envReads(t, dataDir, "shop", "under-k1", rotNewKey)
}

// dropValuesTable makes the swapped-keys scan of dataDir's database fail: the last table it reads is gone.
func dropValuesTable(t *testing.T, dataDir string) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if _, err := db.Exec(`DROP TABLE github_connection`); err != nil {
		t.Fatal(err)
	}
}

// The scan the swapped-keys rule decides on runs only when the keys look swapped and serve has no earlier
// refusal for them. When it fails, serve fails with a plain error (exit 1, retried) before it writes
// anything, verify-key fails, the Restart check says the service might not start, config edit can't
// read, and config check does not judge the file (exit 2), in its own words for the values (round 4). An
// earlier refusal is given without the scan.
func TestFix3SwapScanError(t *testing.T) {
	t.Run("the scan fails", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		setKeys(t, cfgPath, rotOldKey, rotNewKey)
		setLeakFlag(t, cfgPath, true)
		dropValuesTable(t, dataDir)
		var a fix2KeyAnswers
		a.check, _, a.checkErr = docCheck(t, "--config", cfgPath)
		jcode, jout, _ := docCheck(t, "--json", "--config", cfgPath)
		file, _, err := loadFileAndRaw(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		edit := readSettingsReadOnly(context.Background(), file)
		db := openTestDB(t, dataDir)
		_, a.restart = restartKeyCheck(context.Background(), file, db, rotOldKey, rotNewKey)
		db.Close()
		_, a.verifyKey = verifyKey(t, cfgPath)
		before := keyGapDump(t, dataDir)
		log, err := serveStart(t, cfgPath, dataDir)
		var ee *exitError
		if err == nil || errors.As(err, &ee) || errors.Is(err, errKeysSwapped) || !strings.Contains(err.Error(), "github_connection") {
			t.Errorf("serve: %v; want the scan's plain error\n%s", err, log)
		}
		if keyGapDump(t, dataDir) != before {
			t.Error("the failed start wrote to the database")
		}
		if a.verifyKey == nil || errors.Is(a.verifyKey, errKeysSwapped) || !strings.Contains(a.verifyKey.Error(), "github_connection") {
			t.Errorf("verify-key: %v", a.verifyKey)
		}
		if a.restart == nil || errors.Is(a.restart, errKeysSwapped) || !strings.HasPrefix(a.restart.Error(), "the service might not start: ") {
			t.Errorf("Restart: %v", a.restart)
		}
		if edit.ReadErr == nil || edit.KeyRefused != nil || !strings.Contains(edit.ReadErr.Error(), "github_connection") {
			t.Errorf("config edit: read %v, refused %v", edit.ReadErr, edit.KeyRefused)
		}
		if a.check != 2 || !strings.Contains(a.checkErr, keysValuesUnreadText) || !strings.Contains(a.checkErr, "github_connection") {
			t.Errorf("config check: exit %d %s", a.check, a.checkErr)
		}
		if jcode != 2 || !strings.Contains(jout, keysValuesUnreadText) {
			t.Errorf("config check --json: exit %d %s", jcode, jout)
		}
	})
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, cfgPath, dataDir string)
		serve error // serve's refusal (exit 78)
		vk    error // verify-key's
	}{
		{"an unfinished change with other keys", func(t *testing.T, _, dataDir string) {
			putRecord(t, dataDir, rotOldKey, rotOtherKey, keyChangeMoving)
		}, errKeyChangePair, errKeyChangeUnfinished},
		{"encryption_key declared leaked", func(t *testing.T, _, dataDir string) {
			leakList(t, dataDir, rotOldKey)
		}, errLeakedKeyCurrent, errLeakedKeyCurrent},
	} {
		t.Run("not scanned: "+tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
			tc.setup(t, cfgPath, dataDir)
			dropValuesTable(t, dataDir)
			a := fix2Answers(t, cfgPath, dataDir)
			answer, log, err := fix2ServeAnswer(t, cfgPath, dataDir)
			var ee *exitError
			if !errors.Is(err, tc.serve) || !errors.As(err, &ee) || ee.code != config.ExitInvalid {
				t.Fatalf("serve: %v\n%s", err, log)
			}
			if !errors.Is(a.verifyKey, tc.vk) {
				t.Errorf("verify-key: %v", a.verifyKey)
			}
			if a.edit == nil || a.edit.Error() != answer || a.restart == nil || a.restart.Error() != answer {
				t.Errorf("config edit %v\nRestart %v\nserve %s", a.edit, a.restart, answer)
			}
			if a.check != config.ExitInvalid || !strings.Contains(a.checkErr, answer) {
				t.Errorf("config check: exit %d %s", a.check, a.checkErr)
			}
		})
	}
}

// The reviewer's probe R3-B: going back from an unfinished routine change K1 -> K2 (nothing under K2 yet)
// because K2 leaked, with K1 + K2 + the flag, is refused by every check, verify-key included, with the
// hint for both causes (round 4: errKeysBackOutLeaked, keysBackOutHint). Its second branch, followed: the
// change finishes, then a change after a leak from K2 lists K2 and moves every value to the new key.
func TestFix3BackOutOfAnUnfinishedRoutineChange(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	envUnder(t, dataDir, "shop", "secret-1", cipherOf(t, rotOldKey, nil))
	putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
	setKeys(t, cfgPath, rotOldKey, rotNewKey)
	setLeakFlag(t, cfgPath, true)
	a := fix2Answers(t, cfgPath, dataDir)
	before := keyGapDump(t, dataDir)
	answer, log, err := fix2ServeAnswer(t, cfgPath, dataDir)
	var ee *exitError
	if !errors.Is(err, errKeysBackOutLeaked) || !errors.As(err, &ee) || ee.code != config.ExitInvalid || !strings.HasSuffix(answer, "To fix: "+keysBackOutHint) {
		t.Fatalf("serve: %v %q\n%s", err, answer, log)
	}
	if keyGapDump(t, dataDir) != before {
		t.Error("the refused start wrote to the database")
	}
	if !errors.Is(a.verifyKey, errKeysBackOutLeaked) || !strings.HasSuffix(a.verifyKey.Error(), keysBackOutHint) {
		t.Errorf("verify-key: %v", a.verifyKey)
	}
	if a.edit == nil || a.edit.Error() != answer || a.restart == nil || a.restart.Error() != answer || a.check != config.ExitInvalid || a.checkJSON != answer {
		t.Errorf("config edit %v\nRestart %v\nconfig check %d %s\nserve %s", a.edit, a.restart, a.check, a.checkJSON, answer)
	}

	// 1. Finish the change: the keys swapped, without the flag.
	setLeakFlag(t, cfgPath, false)
	if log, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey); err != nil || !strings.Contains(log.String(), "key change: the move to encryption_key is complete") {
		t.Fatalf("finishing the change: %v\n%s", err, log)
	}
	wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
	// 2. A change after a leak from its new key.
	setLeakFlag(t, cfgPath, true)
	if log, err := startWith(t, cfgPath, dataDir, rotOtherKey, rotNewKey); err != nil || !strings.Contains(log.String(), leakDoneMsg) {
		t.Fatalf("the change after a leak: %v\n%s", err, log)
	}
	if l := restoreListOf(t, dataDir); !l[keyFingerprint(rotNewKey)] || l[keyFingerprint(rotOldKey)] {
		t.Errorf("list %v; want K2 and not K1", l)
	}
	envReads(t, dataDir, "shop", "secret-1", rotOtherKey)
}

// A database file that was never migrated (0 bytes, or a SQLite file without Mooring's tables) has no key
// check and records nothing about the keys: config check passes it (no_table), as before the key checks,
// config edit refuses nothing, neither writes it, and serve migrates it and starts. A migrated database
// without a key check passes too. Also with encryption_key_previous set: the record and the list of a
// database without the settings table read as nothing recorded (settingsstore.ErrNoSettings).
func TestFix3NeverMigratedDatabase(t *testing.T) {
	for _, tc := range []struct {
		name  string
		make  func(t *testing.T, dbPath string)
		state string
		prevs []bool
	}{
		{"0 bytes", func(t *testing.T, dbPath string) {
			if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, settingsNoTable, []bool{false, true}},
		{"a SQLite file without Mooring's tables", func(t *testing.T, dbPath string) {
			raw, err := sql.Open("sqlite", "file:"+dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			if _, err := raw.Exec(`CREATE TABLE notes (body TEXT)`); err != nil {
				t.Fatal(err)
			}
		}, settingsNoTable, []bool{false, true}},
		{"migrated, without a key check", func(t *testing.T, dbPath string) {
			docEmptyDB(t, filepath.Dir(dbPath))
		}, settingsNone, []bool{false, true}},
	} {
		for _, prev := range tc.prevs {
			name := tc.name
			if prev {
				name += ", encryption_key_previous set"
			}
			t.Run(name, func(t *testing.T) {
				cfgPath, dataDir := cliHost(t)
				dbPath := filepath.Join(dataDir, "mooring.db")
				tc.make(t, dbPath)
				if prev {
					setKeys(t, cfgPath, rotNewKey, rotOldKey)
				}
				raw, err := os.ReadFile(dbPath)
				if err != nil {
					t.Fatal(err)
				}
				code, out, errOut := docCheck(t, "--config", cfgPath)
				if code != 0 {
					t.Errorf("config check: exit %d\n%s%s", code, out, errOut)
				}
				if rep := docCheckJSON(t, cfgPath); rep.Settings.State != tc.state || rep.KeysNote != "" {
					t.Errorf("config check --json: settings %+v, keys note %q", rep.Settings, rep.KeysNote)
				}
				file, _, err := loadFileAndRaw(cfgPath)
				if err != nil {
					t.Fatal(err)
				}
				if st := readSettingsReadOnly(context.Background(), file); st.ReadErr != nil || st.KeyRefused != nil {
					t.Errorf("config edit: read %v, refused %v", st.ReadErr, st.KeyRefused)
				}
				if now, err := os.ReadFile(dbPath); err != nil || string(now) != string(raw) {
					t.Errorf("the database file changed (%v)", err)
				}
				for _, side := range []string{"-wal", "-shm", "-journal"} {
					if _, err := os.Lstat(dbPath + side); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("%s left behind (%v)", side, err)
					}
				}
				if log, err := serveStart(t, cfgPath, dataDir); err != nil {
					t.Errorf("serve: %v\n%s", err, log)
				}
			})
		}
	}
}

// verify-key reads what the database records about the keys before the key check, as serve does: a corrupt
// list or record together with a key that doesn't open the key check is the list or the record, in both.
func TestFix3VerifyKeyReadsTheKeyStateFirst(t *testing.T) {
	for _, tc := range []struct {
		name string
		put  func(t *testing.T, dataDir string)
		why  error
	}{
		{"a corrupt list", func(t *testing.T, dataDir string) { fix2PutRawList(t, dataDir, `null`) }, errLeakedKeysCorrupt},
		{"a corrupt record", func(t *testing.T, dataDir string) { restoreLeakRecord(t, dataDir, nil, `{"from":"x"}`) }, errKeyChangeCorrupt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, rotOtherKey)
			tc.put(t, dataDir)
			setKeys(t, cfgPath, rotOldKey, nil)
			if _, err := serveStart(t, cfgPath, dataDir); !errors.Is(err, tc.why) {
				t.Fatalf("serve: %v", err)
			}
			if _, err := verifyKey(t, cfgPath); !errors.Is(err, tc.why) || errors.Is(err, errKeyMismatch) {
				t.Errorf("verify-key: %v", err)
			}
		})
	}
}

// With encryption_key_previous set, a key-change record that can't be read is what config check names
// (not judged, exit 2), not the dashboard settings: serve's key start fails on it first.
func TestFix3ConfigCheckNamesTheKeyChangeRecord(t *testing.T) {
	for _, flag := range []bool{false, true} {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		restoreLeakRecord(t, dataDir, nil, `{"from":"x"}`)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		setLeakFlag(t, cfgPath, flag)
		code, out, errOut := docCheck(t, "--config", cfgPath)
		const want = "what the database records about the keys can't be read (" + "the key-change record in the database is corrupt" + ")"
		if code != 2 || !strings.Contains(errOut, want) || strings.Contains(out+errOut, "dashboard settings can't be read") {
			t.Errorf("flag %v: exit %d\n%s%s", flag, code, out, errOut)
		}
		if code, out, _ := docCheck(t, "--json", "--config", cfgPath); code != 2 || !strings.Contains(out, want) {
			t.Errorf("flag %v: --json exit %d %s", flag, code, out)
		}
		var ee *exitError
		if _, err := serveStart(t, cfgPath, dataDir); !errors.Is(err, errKeyChangeCorrupt) || errors.As(err, &ee) {
			t.Errorf("flag %v: serve %v", flag, err)
		}
	}
}
