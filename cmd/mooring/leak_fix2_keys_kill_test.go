package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
)

// Kills K01 (writeKeyChangeLeaked drops the list it read): two declarations over time leave both keys
// listed, and the first stays leaked when it is encryption_key_previous again without the flag.
func TestProbeTwoLeaksListUnion(t *testing.T) {
	cfgPath, dataDir, _ := leakListFixture(t)
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	setLeakFlag(t, cfgPath, true)
	if _, err := serveStart(t, cfgPath, dataDir); err != nil {
		t.Fatal(err)
	}
	setLeakFlag(t, cfgPath, false)
	if _, err := startWith(t, cfgPath, dataDir, rotNewKey, nil); err != nil {
		t.Fatal(err)
	}
	// K2 leaked too: K2 -> K3 with the flag.
	setKeys(t, cfgPath, rotOtherKey, rotNewKey)
	setLeakFlag(t, cfgPath, true)
	log, err := serveStart(t, cfgPath, dataDir)
	if err != nil || !strings.Contains(log.String(), leakDoneMsg) {
		t.Fatalf("K2->K3: %v\n%s", err, log.String())
	}
	if got, _ := settingsRow(t, dataDir, leakedKeysSetting); got != leakedListOf(rotOldKey, rotNewKey) {
		t.Errorf("list %s; want both K1 and K2", got)
	}
	setLeakFlag(t, cfgPath, false)
	if _, err := startWith(t, cfgPath, dataDir, rotOtherKey, nil); err != nil {
		t.Fatal(err)
	}
	// K1 as previous again, no flag: still leaked.
	log, err = startWith(t, cfgPath, dataDir, rotOtherKey, rotOldKey)
	if err != nil || !strings.Contains(log.String(), leakDoneMsg) || strings.Contains(log.String(), rekeyDoneMsg) {
		t.Errorf("K1 as previous again after the second declaration: %v\n%s", err, log.String())
	}
}

// Kills S02 (serveKeyStart decides "leaked" from the flag alone): a change from a key the database lists,
// without the flag, whose pass did not finish is recorded "moving-leaked" (older versions refuse it).
func TestProbeListOnlyDeclarationRecordedLeakedWhenPassFails(t *testing.T) {
	f := newLeakFixture(t)
	putLeakedList(t, f.dataDir, rotOldKey)
	setKeys(t, f.cfgPath, rotNewKey, rotOldKey)
	withLeakValuesFailing(t)
	if _, err := serveStart(t, f.cfgPath, f.dataDir); err != nil {
		t.Fatal(err)
	}
	wantRecordIs(t, f.dataDir, newKeyChange(rotOldKey, rotNewKey, true, false))
	raw, _ := settingsRow(t, f.dataDir, keyChangeSetting)
	if _, ok := olderVersionRecord(raw); ok {
		t.Errorf("older versions accept %s mid-change", raw)
	}
}

// Kills S05 (the record written after initSentinel): on a database without a key check, a record that
// can't be written leaves no key check either; nothing is written under encryption_key before the record.
func TestProbeNoKeyCheckBeforeTheRecord(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	db := openTestDB(t, dataDir)
	if _, err := db.Exec(`CREATE TRIGGER no_rec BEFORE INSERT ON settings WHEN NEW.key = 'key_change' BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	if _, err := serveStart(t, cfgPath, dataDir); err == nil {
		t.Fatal("want the record failure")
	}
	if _, ok := settingsRow(t, dataDir, keyCheckSetting); ok {
		t.Error("the key check was stored under encryption_key before the record of the change")
	}
}

// config edit judges with the leak the database records: a completed change after a leak, the flag
// removed, and a newest settings version signed with the leaked key that supplies edge.acme_email. serve
// refuses the start (config.yaml alone is not valid), and config edit refuses the same file.
func TestConfigEditSeesALeakDeclaredOnTheDatabase(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	srvNoACME(t, cfgPath)
	cliSettingsAppend(t, dataDir, rotOldKey, srvACMEDoc)
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	leakRecord(t, dataDir, true, true) // the flag is not set: the record alone declares K1 leaked
	file, raw, err := loadFileAndRaw(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st := readSettingsReadOnly(context.Background(), file)
	if !st.Tampered || !st.Leaked || st.doc() != nil || st.ReadErr != nil {
		t.Errorf("config edit: %+v; want the version not used, as signed with a leaked key", st)
	}
	if _, _, eerr := config.Effective(raw, st.doc(), cfgPath); eerr == nil {
		t.Error("config edit: config.yaml alone is not valid, so the file must be refused")
	}
	db := openTestDB(t, dataDir)
	defer db.Close()
	log, buf := textLog()
	if _, serr := startServeSettings(context.Background(), cfgPath, raw, file, db, nil, log); serr == nil {
		t.Errorf("serve started:\n%s", buf.String())
	}
}

// config edit doesn't trust encryption_key_previous for a signature when the key-change record can't be
// read: the settings are not used (a read failure, said in the note), never verified under it.
func TestConfigEditUnreadableRecordTrustsNoPreviousKey(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	cliSettingsAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
	restoreLeakRecord(t, dataDir, nil, `{"from":"x"}`)
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	file, _, err := loadFileAndRaw(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st := readSettingsReadOnly(context.Background(), file)
	if !errors.Is(st.ReadErr, errKeyChangeCorrupt) || st.doc() != nil || st.KeyRefused != nil {
		t.Errorf("config edit: %+v; want the record's read failure and the version not used", st)
	}
}

// config edit: a key check that can't be read with encryption_key_previous set is a read failure (whether
// the keys are swapped is not known); without it the keys are judged as serve judges them.
func TestConfigEditUnreadableKeyCheck(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	fix2PutRawCheck(t, dataDir, "not base64")
	setKeys(t, cfgPath, rotOldKey, rotNewKey)
	setLeakFlag(t, cfgPath, true)
	file, _, err := loadFileAndRaw(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if st := readSettingsReadOnly(context.Background(), file); st.ReadErr == nil || st.KeyRefused != nil {
		t.Errorf("with encryption_key_previous: %+v; want a read failure", st)
	}
	setKeys(t, cfgPath, rotOldKey, nil)
	setLeakFlag(t, cfgPath, false)
	putLeakedList(t, dataDir, rotOldKey)
	if file, _, err = loadFileAndRaw(cfgPath); err != nil {
		t.Fatal(err)
	}
	if st := readSettingsReadOnly(context.Background(), file); st.ReadErr != nil || !errors.Is(st.KeyRefused, errLeakedKeyCurrent) {
		t.Errorf("without encryption_key_previous: %+v; want the listed key refused", st)
	}
}

// fix2PutRawCheck stores raw as dataDir's key check, as it is.
func fix2PutRawCheck(t *testing.T, dataDir, raw string) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if _, err := db.Exec(upsertSetting, keyCheckSetting, raw); err != nil {
		t.Fatal(err)
	}
}
