package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
)

// Round 4 of the after-a-leak review (owner decisions 2026-12-25, re-audit round 4).

// fix4BackOutStates are states of an unfinished routine change K1 -> K2 (rotOldKey -> rotNewKey) that
// config.yaml can go back from (encryption_key K1, encryption_key_previous K2).
var fix4BackOutStates = []struct {
	name  string
	setup func(t *testing.T, cfgPath, dataDir string)
}{
	{"nothing moved", func(t *testing.T, _, dataDir string) {
		sealKeyCheck(t, dataDir, rotOldKey)
		envUnder(t, dataDir, "shop", "secret-1", cipherOf(t, rotOldKey, nil))
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
	}},
	{"values moved", func(t *testing.T, cfgPath, dataDir string) {
		// The routine pass moved the values and stopped at its Caddy step (as it does every time when the
		// service runs as root with a record).
		sealKeyCheck(t, dataDir, rotOldKey)
		envUnder(t, dataDir, "shop", "secret-1", cipherOf(t, rotOldKey, nil))
		withCaddyFailing(t)
		if log, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey); err != nil {
			t.Fatalf("the routine start: %v\n%s", err, log)
		}
		serveRekeySteps = realRekeySteps
		wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
		envReads(t, dataDir, "shop", "secret-1", rotNewKey)
	}},
	{"values under both keys", func(t *testing.T, _, dataDir string) {
		sealKeyCheck(t, dataDir, rotOldKey)
		envUnder(t, dataDir, "shop", "secret-1", cipherOf(t, rotOldKey, nil))
		envUnder(t, dataDir, "blog", "secret-2", cipherOf(t, rotNewKey, nil))
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
	}},
	{"the key check under the new key", func(t *testing.T, _, dataDir string) {
		// A change that started on a database without a key check: the start stored it under encryption_key.
		sealKeyCheck(t, dataDir, rotNewKey)
		envUnder(t, dataDir, "shop", "secret-1", cipherOf(t, rotOldKey, nil))
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
	}},
	{"nothing moved, a table of values gone", func(t *testing.T, _, dataDir string) {
		// No stored value is read in this state: a scan would fail on the missing table.
		sealKeyCheck(t, dataDir, rotOldKey)
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
		dropValuesTable(t, dataDir)
	}},
}

// fix4WantBackOutRefused fails unless err is serve's refusal of encryption_key_previous_leaked while the
// keys go back from an unfinished change (exit 78), with its ERROR line and the two-cause hint.
func fix4WantBackOutRefused(t *testing.T, err error, log string) {
	t.Helper()
	var ee *exitError
	if !errors.Is(err, errKeysBackOutLeaked) || errors.Is(err, errKeysSwapped) || !errors.As(err, &ee) || ee.code != config.ExitInvalid {
		t.Fatalf("serve: %v; want the back-out refusal (exit 78)\n%s", err, log)
	}
	if !strings.Contains(log, `msg="`+keysBackOutStartMsg+`"`) || !strings.Contains(log, `hint="`+keysBackOutHint+`"`) {
		t.Errorf("serve's ERROR line:\n%s", log)
	}
}

// The reviewer's probe R4-A: going back from an unfinished routine change with
// encryption_key_previous_leaked (encryption_key its old key, encryption_key_previous its new one) is
// refused whatever values the change has moved (owner decision 2026-12-25, round 4: the database can't
// tell "the old key leaked and was left in encryption_key" from "the new key leaked"). serve (before any
// write), verify-key, the Restart check, config edit and config check give one reason and the hint for
// both causes, and none of them reads a stored value for it.
func TestFix4BackOutWithFlagRefused(t *testing.T) {
	answer := keyStartRefusal(errKeysBackOutLeaked, keysBackOutHint).Error()
	for _, tc := range fix4BackOutStates {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			tc.setup(t, cfgPath, dataDir)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
			a := fix2Answers(t, cfgPath, dataDir)
			before := keyGapDump(t, dataDir)
			got, log, err := fix2ServeAnswer(t, cfgPath, dataDir)
			fix4WantBackOutRefused(t, err, log)
			if got != answer {
				t.Errorf("serve: %s\nwant   %s", got, answer)
			}
			if keyGapDump(t, dataDir) != before {
				t.Error("the refused start wrote to the database")
			}
			if !errors.Is(a.verifyKey, errKeysBackOutLeaked) || !strings.HasSuffix(a.verifyKey.Error(), ", so the service would not start: "+keysBackOutHint) {
				t.Errorf("verify-key: %v", a.verifyKey)
			}
			if a.edit == nil || a.edit.Error() != answer {
				t.Errorf("config edit: %v", a.edit)
			}
			if !a.restartRan || a.restart == nil || a.restart.Error() != answer {
				t.Errorf("Restart: %v", a.restart)
			}
			if a.check != config.ExitInvalid || !strings.Contains(a.checkErr, answer+"\n") || a.checkJSON != answer {
				t.Errorf("config check: exit %d\n%s\njson %q", a.check, a.checkErr, a.checkJSON)
			}
			if a.checkQuietC != config.ExitInvalid || a.checkQuiet != "" {
				t.Errorf("config check --quiet: exit %d, %q", a.checkQuietC, a.checkQuiet)
			}
		})
	}
}

// The hint of the back-out refusal, each branch followed end to end, from a change that moved nothing and
// from one that moved the values: the key that leaked ends up listed, and a dashboard settings version it
// signed is not accepted. encryption_key leaked: swap the keys and keep the flag (a change after a leak of
// it, declared late). encryption_key_previous leaked: swap them without the flag, let the change finish,
// then change from that key after a leak. Probe R4-C is the first branch, nothing moved.
func TestFix4BackOutHintFollowed(t *testing.T) {
	for _, state := range fix4BackOutStates[:2] {
		for _, curLeaked := range []bool{true, false} {
			name := state.name + ", encryption_key_previous leaked"
			leakedKey := rotNewKey
			if curLeaked {
				name = state.name + ", encryption_key leaked"
				leakedKey = rotOldKey
			}
			t.Run(name, func(t *testing.T) {
				cfgPath, dataDir := cliHost(t)
				state.setup(t, cfgPath, dataDir)
				forged := cliSettingsAppend(t, dataDir, leakedKey, "monitor:\n  poll_interval: 45s\n")
				setKeys(t, cfgPath, rotOldKey, rotNewKey)
				setLeakFlag(t, cfgPath, true)
				if log, err := serveStart(t, cfgPath, dataDir); !errors.Is(err, errKeysBackOutLeaked) {
					t.Fatalf("the refused start: %v\n%s", err, log)
				}
				var final []byte
				if curLeaked {
					log, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey)
					if err != nil || !strings.Contains(log.String(), leakDoneMsg) || !strings.Contains(log.String(), leakLateMsg) {
						t.Fatalf("the keys swapped, the flag kept: %v\n%s", err, log)
					}
					wantRecordIs(t, dataDir, newKeyChange(rotOldKey, rotNewKey, true, true))
					final = rotNewKey
				} else {
					setLeakFlag(t, cfgPath, false)
					log, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey)
					if err != nil || !strings.Contains(log.String(), "key change: the move to encryption_key is complete") {
						t.Fatalf("the keys swapped without the flag: %v\n%s", err, log)
					}
					wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
					setLeakFlag(t, cfgPath, true)
					if log, err = startWith(t, cfgPath, dataDir, rotOtherKey, rotNewKey); err != nil || !strings.Contains(log.String(), leakDoneMsg) {
						t.Fatalf("the change after a leak from it: %v\n%s", err, log)
					}
					wantRecordIs(t, dataDir, newKeyChange(rotNewKey, rotOtherKey, true, true))
					final = rotOtherKey
				}
				if l := restoreListOf(t, dataDir); !l[keyFingerprint(leakedKey)] || len(l) != 1 {
					t.Errorf("list %v; want the leaked key alone", l)
				}
				if state.name != fix4BackOutStates[0].name || !curLeaked {
					envReads(t, dataDir, "shop", "secret-1", final)
				}
				cfg, err := config.Load(cfgPath)
				if err != nil {
					t.Fatal(err)
				}
				db := openTestDB(t, dataDir)
				defer db.Close()
				sigPrev, err := serveSignaturePrevious(cfg, db)
				if err != nil || sigPrev != nil {
					t.Errorf("the key for signatures besides encryption_key: %v, %v; want none", sigPrev != nil, err)
				}
				st, err := settingsstore.New(db, final, sigPrev)
				if err != nil {
					t.Fatal(err)
				}
				if v, err := st.Latest(context.Background()); !errors.Is(err, settingsstore.ErrTampered) || v == nil || v.ID != forged.ID {
					t.Errorf("the version the leaked key signed: %+v, %v; want it refused", v, err)
				}
			})
		}
	}
}

// Going back from an unfinished change without the flag is allowed (it turns the change round):
// verify-key says the next start goes back to the old key, and it does. Finishing the change keeps the
// line about finishing it.
func TestFix4VerifyKeyBackOutLine(t *testing.T) {
	for _, tc := range []struct {
		name    string
		listNew bool // the change's new key is already declared leaked on the database
		line    string
	}{
		{"going back", false, "verify-key: " + verifyKeyBackOut + " (the configured keys are the change's two keys).\n"},
		{"going back, the new key declared leaked", true, "verify-key: " + verifyKeyBackOutLeaked + " (the configured keys are the change's two keys).\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, rotOldKey)
			envUnder(t, dataDir, "shop", "secret-1", cipherOf(t, rotOldKey, nil))
			envUnder(t, dataDir, "blog", "secret-2", cipherOf(t, rotNewKey, nil))
			putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
			if tc.listNew {
				leakList(t, dataDir, rotNewKey)
			}
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			out, err := verifyKey(t, cfgPath)
			if err != nil || !strings.Contains(out, tc.line) || strings.Contains(out, "encryption_key set to the new key") {
				t.Errorf("verify-key: %v\n%s", err, out)
			}
			if log, err := serveStart(t, cfgPath, dataDir); err != nil {
				t.Fatalf("serve: %v\n%s", err, log)
			}
			wantRecordIs(t, dataDir, newKeyChange(rotNewKey, rotOldKey, tc.listNew, true))
			envReads(t, dataDir, "blog", "secret-2", rotOldKey)
		})
	}
	t.Run("finishing", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		out, err := verifyKey(t, cfgPath)
		const want = "verify-key: the key change has not finished: start the service with encryption_key set to the new key and encryption_key_previous to the old key (the configured keys are the change's two keys).\n"
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("verify-key: %v\n%s", err, out)
		}
	})
}

// The reviewer's probe R4-B: a migrated database whose settings table a database writer dropped is not a
// database that was never migrated. serve fails on it (a plain error, retried); config check does not
// judge the file (exit 2); config edit says what it could not read; a process that has not opened the
// database does not trust encryption_key_previous, which the database lists, for a signature.
func TestFix4DroppedSettingsTable(t *testing.T) {
	for _, withPrev := range []bool{true, false} {
		name := "without encryption_key_previous"
		if withPrev {
			name = "encryption_key_previous set"
		}
		t.Run(name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, rotNewKey)
			leakRecord(t, dataDir, true, true)
			leakList(t, dataDir, rotOldKey)
			if withPrev {
				setKeys(t, cfgPath, rotNewKey, rotOldKey) // the flag removed after the first start (allowed)
			} else {
				setKeys(t, cfgPath, rotNewKey, nil)
			}
			db := openTestDB(t, dataDir)
			if _, err := db.Exec(`DROP TABLE settings`); err != nil {
				t.Fatal(err)
			}
			db.Close()
			code, out, errOut := docCheck(t, "--config", cfgPath)
			if code != 2 || !strings.Contains(out+errOut, "no such table: settings") {
				t.Errorf("config check: exit %d\n%s%s", code, out, errOut)
			}
			file, _, err := loadFileAndRaw(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			st := readSettingsReadOnly(context.Background(), file)
			if st.KeyRefused != nil || (withPrev && st.ReadErr == nil) || (!withPrev && st.KeysErr == nil) {
				t.Errorf("config edit: read %v, keys %v, refused %v", st.ReadErr, st.KeysErr, st.KeyRefused)
			}
			if sp, err := signaturePreviousFile(context.Background(), file, settingsDBPath(file)); withPrev && (err == nil || sp != nil) {
				t.Errorf("signaturePreviousFile: trusted %v, %v; want an error", sp != nil, err)
			}
			if _, err := verifyKey(t, cfgPath); err == nil {
				t.Error("verify-key passed")
			}
			var ee *exitError
			if log, err := serveStart(t, cfgPath, dataDir); err == nil || errors.As(err, &ee) {
				t.Errorf("serve: %v; want a plain error\n%s", err, log)
			}
		})
	}
}

// config check names a database that was never migrated as such (the service sets it up at its next
// start), not as one from before v0.37.0, which keeps its own line.
func TestFix4NeverMigratedCheckLine(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func(t *testing.T, dbPath string)
		line string
		note string
	}{
		{"0 bytes", func(t *testing.T, dbPath string) {
			if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "Dashboard settings: none (" + settingsNotMigratedText + ")\n", settingsNotMigratedText},
		{"a SQLite file without Mooring's tables", func(t *testing.T, dbPath string) {
			raw, err := sql.Open("sqlite", "file:"+dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			if _, err := raw.Exec(`CREATE TABLE notes (body TEXT)`); err != nil {
				t.Fatal(err)
			}
		}, "Dashboard settings: none (" + settingsNotMigratedText + ")\n", settingsNotMigratedText},
		{"from before v0.37.0", func(t *testing.T, dbPath string) {
			db, err := store.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec(`DROP TABLE settings_versions`); err != nil {
				t.Fatal(err)
			}
		}, "Dashboard settings: none (the database is from before v0.37.0)\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			tc.make(t, filepath.Join(dataDir, "mooring.db"))
			code, out, errOut := docCheck(t, "--config", cfgPath)
			if code != 0 || !strings.Contains(out, tc.line) {
				t.Errorf("config check: exit %d\n%s%s", code, out, errOut)
			}
			if rep := docCheckJSON(t, cfgPath); rep.Settings.State != settingsNoTable || rep.Settings.Note != tc.note {
				t.Errorf("config check --json: %+v", rep.Settings)
			}
		})
	}
}

// settings list, verify and history name a database that was never migrated as config check does; one
// from before v0.37.0 keeps its own lines.
func TestFix4NeverMigratedSettingsLine(t *testing.T) {
	for _, tc := range []struct {
		name  string
		make  func(t *testing.T, dbPath string)
		line  string
		other string // the first line of verify and history
	}{
		{"0 bytes", func(t *testing.T, dbPath string) {
			if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "dashboard settings: none (" + settingsNotMigratedText + "): config.yaml and the defaults apply",
			"no dashboard settings are stored (" + settingsNotMigratedText + ")\n"},
		{"from before v0.37.0", func(t *testing.T, dbPath string) {
			db, err := store.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec(`DROP TABLE settings_versions`); err != nil {
				t.Fatal(err)
			}
		}, "dashboard settings: none yet (the database is from before v0.37.0; the service adds the table at its next start)",
			"no dashboard settings are stored (the database is from before v0.37.0)\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			tc.make(t, filepath.Join(dataDir, "mooring.db"))
			if out, errOut, code := cliSettingsRun(t, "list", "--config", cfgPath); code != 0 || !strings.Contains(out, tc.line) {
				t.Errorf("settings list: exit %d\n%s%s", code, out, errOut)
			}
			for _, cmd := range []string{"verify", "history"} {
				if out, errOut, code := cliSettingsRun(t, cmd, "--config", cfgPath); code != 0 || !strings.HasPrefix(out, tc.other) {
					t.Errorf("settings %s: exit %d\n%q%s", cmd, code, out, errOut)
				}
			}
		})
	}
}

// settings history on a database whose settings_versions table is gone and whose schema_meta can't be
// read: not "never set up" (that is only a database without Mooring's tables), but the read failure, in
// the words settings verify uses (round 6).
func TestFix4HistorySchemaUnreadable(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	db, err := store.Open(filepath.Join(dataDir, "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE settings_versions; DROP TABLE schema_meta; CREATE TABLE schema_meta (name TEXT)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	out, errOut, code := cliSettingsRun(t, "history", "--config", cfgPath)
	if code != 1 || strings.Contains(out, "no dashboard settings are stored") || !strings.Contains(errOut, "the dashboard settings can't be read: ") {
		t.Errorf("settings history: exit %d\n%s%s", code, out, errOut)
	}
}

// config check's words when the scan of the stored values (keys that look swapped) fails: not those of a
// key-change record or list that can't be read.
func TestFix4KeysUnjudgedScanWording(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	setKeys(t, cfgPath, rotOldKey, rotNewKey)
	setLeakFlag(t, cfgPath, true)
	dropValuesTable(t, dataDir)
	code, out, errOut := docCheck(t, "--config", cfgPath)
	if code != 2 || !strings.Contains(errOut, keysValuesUnreadText+" (") || !strings.Contains(errOut, "github_connection") ||
		strings.Contains(out+errOut, "what the database records about the keys") {
		t.Errorf("config check: exit %d\n%s%s", code, out, errOut)
	}
	if code, out, _ := docCheck(t, "--json", "--config", cfgPath); code != 2 || !strings.Contains(out, keysValuesUnreadText) {
		t.Errorf("--json: exit %d %s", code, out)
	}
}

// The Restart check says the service would not start over a corrupt key-change record (serve fails on it
// at every start); a database that can't be read at all keeps "might not start".
func TestFix4RestartCheckCorruptRecord(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	restoreLeakRecord(t, dataDir, nil, `{"from":"x"}`)
	file, _, err := loadFileAndRaw(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, prev := range [][]byte{nil, rotNewKey} {
		db := openTestDB(t, dataDir)
		_, rerr := restartKeyCheck(context.Background(), file, db, rotOldKey, prev)
		db.Close()
		if !errors.Is(rerr, errKeyChangeCorrupt) || !strings.HasPrefix(rerr.Error(), "the service would not start: ") {
			t.Errorf("previous set %v: %v", prev != nil, rerr)
		}
	}
	if _, err := serveStart(t, cfgPath, dataDir); !errors.Is(err, errKeyChangeCorrupt) {
		t.Errorf("serve: %v", err)
	}
	db := openTestDB(t, dataDir)
	db.Close()
	if _, rerr := restartKeyCheck(context.Background(), file, db, rotOldKey, nil); rerr == nil || !strings.HasPrefix(rerr.Error(), "the service might not start: ") {
		t.Errorf("a database that can't be read: %v", rerr)
	}
}

// The reviewer's probe R4-D, for restore: after a completed change after a leak K1 -> K2, a config.yaml with
// the leaked key alone (or with a key other than K2 as encryption_key_previous) is refused with the hint
// to set encryption_key to the key the live database uses now, and to put the leaked key in
// encryption_key_previous only to restore a backup made with it. Each way of following it restores.
func TestFix4RestoreLeakedKeyAloneHint(t *testing.T) {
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
	done := newKeyChange(rotOldKey, rotNewKey, true, true)
	done.State = keyChangeDone // after a start without encryption_key_previous
	for _, tc := range []struct {
		name    string
		refused []byte // encryption_key_previous of the refused config.yaml
		prev    []byte // of the config.yaml that follows the hint
		archive string
		warned  bool
	}{
		{"the leaked key alone, a backup made with the live database's key", nil, nil, underK2, false},
		{"the leaked key alone, a backup made with the leaked key", nil, rotOldKey, underK1, true},
		{"another key as encryption_key_previous", rotOtherKey, nil, underK2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, rotNewKey)
			restoreLiveLeaked(t, dataDir, leakedKeys{keyFingerprint(rotOldKey): true}, &done)
			setKeys(t, cfgPath, rotOldKey, tc.refused)
			restoreRefusedWith(t, cfgPath, dataDir, tc.archive, restoreLeakedKeyFromHint)
			setKeys(t, cfgPath, rotNewKey, tc.prev)
			if out := restoreLeakOutput(t, cfgPath, tc.archive); strings.Contains(out, leakedBackupWarning) != tc.warned {
				t.Errorf("output:\n%s", out)
			}
		})
	}
	if !strings.HasSuffix(restoreLeakedKeyFromHint, "run this command again") || strings.Contains(restoreLeakedKeyFromHint, restartCommand) {
		t.Errorf("hint %q", restoreLeakedKeyFromHint)
	}
	// The hint says encryption_key is the key the last change moved away from: not given for a key declared
	// leaked two changes back (the last change, routine, went from K2 to K3).
	t.Run("a key declared leaked two changes back", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOtherKey)
		last := newKeyChange(rotNewKey, rotOtherKey, false, true)
		restoreLiveLeaked(t, dataDir, leakedKeys{keyFingerprint(rotOldKey): true}, &last)
		setKeys(t, cfgPath, rotOldKey, nil)
		before, err := os.ReadFile(filepath.Join(dataDir, "mooring.db"))
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = restoreRun(context.Background(), []string{"--config", cfgPath, "--from", underK1, "--force"}, &out)
		if err == nil || !strings.Contains(err.Error(), "encryption_key is a key declared leaked (nothing was restored); ") ||
			strings.Contains(err.Error(), restoreLeakedKeyFromHint) {
			t.Errorf("err = %v\n%s", err, out.String())
		}
		restoreUntouched(t, dataDir, before)
	})
}

// The scan of the stored values runs only when the keys look swapped (probe zz_r4_noscan, mutant MA03): a
// start of a change with the keys the right way round, routine or after a leak, on a database whose
// stored values can't all be read still starts (its pass fails and logs), and the checks agree.
func TestFix4NoScanUnlessSuspect(t *testing.T) {
	for _, flag := range []bool{false, true} {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		envUnder(t, dataDir, "shop", "v", cipherOf(t, rotNewKey, nil)) // moved by an earlier pass
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
		dropValuesTable(t, dataDir)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		setLeakFlag(t, cfgPath, flag)
		a := fix2Answers(t, cfgPath, dataDir)
		if a.verifyKey != nil || a.edit != nil || a.restart != nil || a.check != 0 {
			t.Errorf("flag %v: verify-key %v, config edit %v, Restart %v, config check exit %d %s", flag, a.verifyKey, a.edit, a.restart, a.check, a.checkErr)
		}
		if log, err := serveStart(t, cfgPath, dataDir); err != nil {
			t.Errorf("flag %v: the start failed: %v\n%s", flag, err, log)
		}
	}
}
