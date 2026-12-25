package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
)

// Round 5 of the after-a-leak review (owner decisions 2026-12-25, re-audit round 5).

// fix5DoneBackStates are states of a completed routine change K1 -> K2 (rotOldKey -> rotNewKey) whose keys
// config.yaml can swap back (encryption_key K1, encryption_key_previous K2).
var fix5DoneBackStates = []struct {
	name  string
	setup func(t *testing.T, dataDir string)
}{
	{"the reviewer's probe: the key check and a value under the new key, a version forged with the old key", func(t *testing.T, dataDir string) {
		sealKeyCheck(t, dataDir, rotNewKey)
		envUnder(t, dataDir, "shop", "secret-1", cipherOf(t, rotNewKey, nil))
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
		cliSettingsAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
	}},
	{"nothing stored", func(t *testing.T, dataDir string) {
		sealKeyCheck(t, dataDir, rotNewKey)
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
	}},
	{"no key check", func(t *testing.T, dataDir string) {
		// The refusal doesn't depend on the key check (round 6: a rule limited to databases that have one
		// survived every test).
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
	}},
	{"the key check under the old key, a value under the new key", func(t *testing.T, dataDir string) {
		// Not what a completed change leaves (it stores the key check under its new key last). The value
		// under encryption_key_previous would let the keys through the values rule.
		sealKeyCheck(t, dataDir, rotOldKey)
		envUnder(t, dataDir, "shop", "secret-1", cipherOf(t, rotNewKey, nil))
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
	}},
	{"the key check under the old key, a table of values gone", func(t *testing.T, dataDir string) {
		// No stored value is read in this state: a scan would fail on the missing table.
		sealKeyCheck(t, dataDir, rotOldKey)
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
		dropValuesTable(t, dataDir)
	}},
}

// fix5WantDoneBackRefused fails unless err is serve's refusal of encryption_key_previous_leaked while the
// keys go back from the last, completed key change (exit 78), with its ERROR line and the two-cause hint.
func fix5WantDoneBackRefused(t *testing.T, err error, log string) {
	t.Helper()
	var ee *exitError
	if !errors.Is(err, errKeysDoneBackLeaked) || errors.Is(err, errKeysSwapped) || errors.Is(err, errKeysBackOutLeaked) ||
		!errors.As(err, &ee) || ee.code != config.ExitInvalid {
		t.Fatalf("serve: %v; want the refusal of the keys of the last change swapped back (exit 78)\n%s", err, log)
	}
	if !strings.Contains(log, `msg="`+keysDoneBackStartMsg+`"`) || !strings.Contains(log, `hint="`+keysDoneBackHint+`"`) {
		t.Errorf("serve's ERROR line:\n%s", log)
	}
}

// The reviewer's probe (round 5, "done swap"): after a completed routine change K1 -> K2, K1 + K2 with
// encryption_key_previous_leaked is refused (owner decision 2026-12-25, round 5: "Refuse it"), whatever
// the key check and the values are under: the database can't tell "K1 leaked and was left in
// encryption_key" from "K2 leaked". serve (before any write), verify-key, the Restart check, config edit
// and config check give one reason and the hint for both causes, and none of them reads a stored value for
// it. Before, the start listed K2, moved the database back to K1 and accepted a version forged with K1.
func TestFix5DoneBackWithFlagRefused(t *testing.T) {
	answer := keyStartRefusal(errKeysDoneBackLeaked, keysDoneBackHint).Error()
	for _, tc := range fix5DoneBackStates {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			tc.setup(t, dataDir)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
			a := fix2Answers(t, cfgPath, dataDir)
			before := keyGapDump(t, dataDir)
			got, log, err := fix2ServeAnswer(t, cfgPath, dataDir)
			fix5WantDoneBackRefused(t, err, log)
			if got != answer {
				t.Errorf("serve: %s\nwant   %s", got, answer)
			}
			if keyGapDump(t, dataDir) != before {
				t.Error("the refused start wrote to the database")
			}
			if l := restoreListOf(t, dataDir); len(l) != 0 {
				t.Errorf("listed %v", l)
			}
			wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
			if !errors.Is(a.verifyKey, errKeysDoneBackLeaked) || !strings.HasSuffix(a.verifyKey.Error(), ", so the service would not start: "+keysDoneBackHint) {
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

// The same keys are allowed without the flag (a routine change back to the old key), and with the flag
// when encryption_key_previous is already declared leaked on the database (the flag declares nothing new),
// as for an unfinished change. Every check agrees with serve, which starts.
func TestFix5DoneBackAllowed(t *testing.T) {
	done := func(t *testing.T, dataDir string) {
		sealKeyCheck(t, dataDir, rotNewKey)
		envUnder(t, dataDir, "shop", "secret-1", cipherOf(t, rotNewKey, nil))
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, cfgPath, dataDir string)
		after func(t *testing.T, dataDir string) // what the start leaves
	}{
		{"without the flag: a routine change back to the old key", func(t *testing.T, cfgPath, dataDir string) {
			done(t, dataDir)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
		}, func(t *testing.T, dataDir string) {
			wantRecord(t, dataDir, rotNewKey, rotOldKey, keyChangeDone)
			if l := restoreListOf(t, dataDir); len(l) != 0 {
				t.Errorf("listed %v", l)
			}
			envReads(t, dataDir, "shop", "secret-1", rotOldKey)
		}},
		{"encryption_key_previous already declared leaked", func(t *testing.T, cfgPath, dataDir string) {
			done(t, dataDir)
			leakList(t, dataDir, rotNewKey)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
		}, func(t *testing.T, dataDir string) {
			wantRecordIs(t, dataDir, newKeyChange(rotNewKey, rotOldKey, true, true))
			if l := restoreListOf(t, dataDir); !l[keyFingerprint(rotNewKey)] || len(l) != 1 {
				t.Errorf("list %v; want K2 alone", l)
			}
			envReads(t, dataDir, "shop", "secret-1", rotOldKey)
		}},
		// No encryption_key_previous: there is nothing to declare. K1 is the all-zero key, whose fingerprint
		// is that of no key (HMAC pads a key with zeros), so a change back to it (K2 -> K1) with K2 alone
		// matches "encryption_key is the old key, encryption_key_previous the new one" unless the rule asks
		// for encryption_key_previous first. A database without a key check, so that K2 opens it.
		{"the flag left set without encryption_key_previous", func(t *testing.T, cfgPath, dataDir string) {
			docEmptyDB(t, dataDir)
			putRecord(t, dataDir, rotNewKey, rotOldKey, keyChangeDone)
			setKeys(t, cfgPath, rotNewKey, nil)
			setLeakFlag(t, cfgPath, true)
		}, func(t *testing.T, dataDir string) {
			wantRecord(t, dataDir, rotNewKey, rotOldKey, keyChangeDone)
			if !keyCheckUnder(t, dataDir, rotNewKey) {
				t.Error("no key check under encryption_key")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			tc.setup(t, cfgPath, dataDir)
			a := fix2Answers(t, cfgPath, dataDir)
			if a.verifyKey != nil || a.edit != nil || a.restart != nil || a.check != 0 || a.checkQuietC != 0 {
				t.Errorf("verify-key %v, config edit %v, Restart %v, config check exit %d %s", a.verifyKey, a.edit, a.restart, a.check, a.checkErr)
			}
			if log, err := serveStart(t, cfgPath, dataDir); err != nil {
				t.Fatalf("serve: %v\n%s", err, log)
			}
			tc.after(t, dataDir)
		})
	}
}

// A record of a completed change after a leak of K1 (done-leaked, or done with leaked kept after a start
// without encryption_key_previous): K1 + K2 with the flag is refused earlier, as a key declared leaked in
// encryption_key, with the hint to set encryption_key to the key the database uses now; every check agrees.
func TestFix5DoneLeakedRecordRefusedAsLeakedKey(t *testing.T) {
	doneLeaked := newKeyChange(rotOldKey, rotNewKey, true, true)
	leakedKept := doneLeaked
	leakedKept.State = keyChangeDone
	for name, rec := range map[string]keyChange{"done-leaked": doneLeaked, "done, leaked kept": leakedKept} {
		t.Run(name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, rotNewKey)
			putLeakedRecord(t, dataDir, rec)
			leakList(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
			a := fix2Answers(t, cfgPath, dataDir)
			answer, log, err := fix2ServeAnswer(t, cfgPath, dataDir)
			var ee *exitError
			if !errors.Is(err, errLeakedKeyCurrent) || errors.Is(err, errKeysDoneBackLeaked) || !errors.As(err, &ee) || ee.code != config.ExitInvalid ||
				!strings.Contains(log, `hint="`+leakedKeyBackHint+`"`) {
				t.Fatalf("serve: %v; want the leaked-key refusal\n%s", err, log)
			}
			if !errors.Is(a.verifyKey, errLeakedKeyCurrent) || errors.Is(a.verifyKey, errKeysDoneBackLeaked) {
				t.Errorf("verify-key: %v", a.verifyKey)
			}
			if a.edit == nil || a.edit.Error() != answer || a.restart == nil || a.restart.Error() != answer {
				t.Errorf("config edit %v, Restart %v\nserve %s", a.edit, a.restart, answer)
			}
			if a.check != config.ExitInvalid || a.checkJSON != answer {
				t.Errorf("config check: exit %d %q", a.check, a.checkJSON)
			}
		})
	}
}

// The hint of the refusal, each branch followed end to end. encryption_key (K1) leaked: swap the keys and
// keep the flag (a change after a leak of K1, declared late): K1 is listed, the database stays under K2,
// and a dashboard settings version forged with K1 is not accepted. encryption_key_previous (K2, the key the
// database uses) leaked: a new key K3 in encryption_key, K2 kept with the flag: K2 is listed, the database
// moves to K3, and a version forged with K1 or with K2 is not accepted.
func TestFix5DoneBackHintFollowed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		forger    []byte // the key the dashboard settings version is forged with
		curLeaked bool
	}{
		{"encryption_key leaked", rotOldKey, true},
		{"encryption_key_previous leaked, a version forged with the old key", rotOldKey, false},
		{"encryption_key_previous leaked, a version forged with it", rotNewKey, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, rotNewKey)
			envUnder(t, dataDir, "shop", "secret-1", cipherOf(t, rotNewKey, nil))
			putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
			forged := cliSettingsAppend(t, dataDir, tc.forger, "monitor:\n  poll_interval: 45s\n")
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
			if log, err := serveStart(t, cfgPath, dataDir); !errors.Is(err, errKeysDoneBackLeaked) {
				t.Fatalf("the refused start: %v\n%s", err, log)
			}
			leakedKey, final := rotOldKey, rotNewKey
			if tc.curLeaked {
				log, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey)
				if err != nil || !strings.Contains(log.String(), leakDoneMsg) || !strings.Contains(log.String(), leakLateMsg) {
					t.Fatalf("the keys swapped, the flag kept: %v\n%s", err, log)
				}
				wantRecordIs(t, dataDir, newKeyChange(rotOldKey, rotNewKey, true, true))
			} else {
				leakedKey, final = rotNewKey, rotOtherKey
				log, err := startWith(t, cfgPath, dataDir, rotOtherKey, rotNewKey)
				if err != nil || !strings.Contains(log.String(), leakDoneMsg) || strings.Contains(log.String(), leakLateMsg) {
					t.Fatalf("a new key, encryption_key_previous and the flag kept: %v\n%s", err, log)
				}
				wantRecordIs(t, dataDir, newKeyChange(rotNewKey, rotOtherKey, true, true))
			}
			if l := restoreListOf(t, dataDir); !l[keyFingerprint(leakedKey)] || len(l) != 1 {
				t.Errorf("list %v; want the leaked key alone", l)
			}
			envReads(t, dataDir, "shop", "secret-1", final)
			if !keyCheckUnder(t, dataDir, final) {
				t.Error("the key check is not under the database's key")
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
				t.Errorf("the forged version: %+v, %v; want it refused", v, err)
			}
		})
	}
}

// fix5RawExec runs stmts on dataDir's database as a database writer would, then checkpoints its log.
func fix5RawExec(t *testing.T, dataDir, stmts string) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if _, err := db.Exec(stmts); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
}

// fix5BrokenSchemaMeta replaces schema_meta with one that has no version column: store.Migrated can't read it.
const fix5BrokenSchemaMeta = `DROP TABLE schema_meta; CREATE TABLE schema_meta (name TEXT); INSERT INTO schema_meta VALUES ('x')`

// The reviewer's probe (round 5, "tables"): after a completed change after a leak K1 -> K2 (K1 listed,
// config.yaml K2 + K1, the flag removed), a database writer drops the settings table and empties, drops or
// breaks schema_meta. The database still has Mooring's tables, so it is not one that was never set up (owner
// decision 2026-12-25, round 5): config check does not judge the file (exit 2), config edit, settings list
// and restore say what they could not read, and nothing trusts K1 for a signature (a dashboard settings
// version forged with it is not applied). serve fails at store.Open.
func TestFix5MooringTablesWithoutSchemaVersion(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stmts string
	}{
		{"schema_meta emptied", `DROP TABLE settings; DELETE FROM schema_meta`},
		{"schema_meta dropped", `DROP TABLE settings; DROP TABLE schema_meta`},
		{"schema_meta without a version column", `DROP TABLE settings; ` + fix5BrokenSchemaMeta},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, rotNewKey)
			done := newKeyChange(rotOldKey, rotNewKey, true, true)
			done.State = keyChangeDone // after a start without encryption_key_previous
			putLeakedRecord(t, dataDir, done)
			leakList(t, dataDir, rotOldKey)
			forged := cliSettingsAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			fix5RawExec(t, dataDir, tc.stmts)

			if code, out, errOut := docCheck(t, "--config", cfgPath); code != 2 || !strings.Contains(errOut, "can't be read") {
				t.Errorf("config check: exit %d\n%s%s", code, out, errOut)
			}
			file, _, err := loadFileAndRaw(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			st := readSettingsReadOnly(context.Background(), file)
			if st.ReadErr == nil || st.KeyRefused != nil || st.Version != nil || st.NotMigrated || st.NoTable {
				t.Errorf("config edit: read %v, refused %v, version %+v (forged %d), not migrated %v", st.ReadErr, st.KeyRefused, st.Version, forged.ID, st.NotMigrated)
			}
			if sp, err := signaturePreviousFile(context.Background(), file, settingsDBPath(file)); err == nil || sp != nil {
				t.Errorf("signaturePreviousFile: trusted %v, %v; want an error", sp != nil, err)
			}
			if _, _, st, _, _ := loadEffectiveReadOnly(context.Background(), cfgPath); st.ReadErr == nil || st.Version != nil || st.NotMigrated {
				t.Errorf("loadEffectiveReadOnly: read %v, version %+v", st.ReadErr, st.Version)
			}
			if out, errOut, code := cliSettingsRun(t, "list", "--config", cfgPath); !strings.Contains(out, "dashboard settings: can't be read (") ||
				strings.Contains(out+errOut, settingsNotMigratedText) || strings.Contains(out, "poll_interval: 45s (dashboard") {
				t.Errorf("settings list: exit %d\n%s%s", code, out, errOut)
			}
			if live := readLiveKeyStateFile(context.Background(), settingsDBPath(file)); live.recErr == nil || live.listErr == nil {
				t.Errorf("restore's read of the live database: record %v, list %v", live.recErr, live.listErr)
			}
			if db, err := store.Open(filepath.Join(dataDir, "mooring.db")); err == nil {
				db.Close()
				t.Error("serve's store.Open passed")
			}
		})
	}
}

// The reviewer's probe (round 5, "migerr"): a schema_meta that can't be read is a read failure for config
// check, never a database that was never set up (which records nothing): encryption_key K1, declared
// leaked in the settings table the writer dropped, alone in config.yaml. serve fails at store.Open.
func TestFix5SchemaMetaUnreadable(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	leakList(t, dataDir, rotOldKey)
	fix5RawExec(t, dataDir, `DROP TABLE settings; `+fix5BrokenSchemaMeta)
	setKeys(t, cfgPath, rotOldKey, nil)
	file, _, err := loadFileAndRaw(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if refused, unread := startKeysCheck(context.Background(), file); refused != nil || unread == nil || !strings.Contains(unread.Error(), "no such column: version") {
		t.Errorf("startKeysCheck: refused %v, unread %v", refused, unread)
	}
	if code, out, errOut := docCheck(t, "--config", cfgPath); code != 2 || !strings.Contains(errOut, "what the database records about the keys can't be read") {
		t.Errorf("config check: exit %d\n%s%s", code, out, errOut)
	}
	if st := readSettingsReadOnly(context.Background(), file); st.KeysErr == nil || st.NotMigrated {
		t.Errorf("config edit: keys %v, not migrated %v", st.KeysErr, st.NotMigrated)
	}
	if _, err := store.Open(filepath.Join(dataDir, "mooring.db")); err == nil || !strings.Contains(err.Error(), "read schema version") {
		t.Errorf("serve's store.Open: %v", err)
	}
}
