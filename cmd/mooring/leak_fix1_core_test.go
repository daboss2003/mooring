package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
)

// wantLeakRefusal fails unless err is serve's refusal of a key declared leaked (exit 78), with one log
// line: the ERROR line with detail and hint.
func wantLeakRefusal(t *testing.T, err error, log *bytes.Buffer, detail, hint string) {
	t.Helper()
	var ee *exitError
	if !errors.Is(err, errLeakedKeyCurrent) || !errors.As(err, &ee) || ee.code != config.ExitInvalid {
		t.Fatalf("err %v; want the refusal of a leaked encryption_key (exit 78)\n%s", err, log.String())
	}
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "level=ERROR") || !strings.Contains(lines[0], `msg="`+leakedKeyStartMsg+`"`) ||
		!strings.Contains(lines[0], `detail="`+detail+`"`) || !strings.Contains(lines[0], `hint="`+hint+`"`) {
		t.Errorf("want one ERROR line with\n  detail %q\n  hint %q\ngot:\n%s", detail, hint, log.String())
	}
}

// leakedListOf is the stored list of keys declared leaked holding keys.
func leakedListOf(keys ...[]byte) string {
	l := leakedKeys{}
	for _, k := range keys {
		l[keyFingerprint(k)] = true
	}
	return l.encode()
}

// putLeakedList stores the list of keys declared leaked of dataDir's database (as restore copies it in).
func putLeakedList(t *testing.T, dataDir string, keys ...[]byte) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if _, err := db.Exec(upsertSetting, leakedKeysSetting, leakedListOf(keys...)); err != nil {
		t.Fatal(err)
	}
}

// verifyKey runs verify-key on cfgPath and returns its output and error.
func verifyKey(t *testing.T, cfgPath string) (string, error) {
	t.Helper()
	var err error
	out := captureStdout(t, func() { err = cmdVerifyKey([]string{"--config", cfgPath}) })
	return out, err
}

// secretWriteCheck runs checkKeyForSecretWrite with cfgPath's keys on dataDir's database.
func secretWriteCheck(t *testing.T, cfgPath, dataDir string) error {
	t.Helper()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dataDir)
	defer db.Close()
	return checkKeyForSecretWrite(cfg, db)
}

// Going back from an unfinished change after a leak (encryption_key the leaked key, encryption_key_previous
// the new one) is refused, with the flag and without, and writes nothing: the leaked key would otherwise
// be the database's key again, and a later change from the new key would sign again what it forged. The
// change then finishes forward without the flag, as a change after a leak: nothing is signed again.
func TestLeakBackOutRefused(t *testing.T) {
	f := newLeakFixture(t)
	setKeys(t, f.cfgPath, rotNewKey, rotOldKey)
	setLeakFlag(t, f.cfgPath, true)
	withLeakValuesFailing(t)
	if _, err := serveStart(t, f.cfgPath, f.dataDir); err != nil {
		t.Fatal(err)
	}
	moving := newKeyChange(rotOldKey, rotNewKey, true, false)
	wantRecordIs(t, f.dataDir, moving)
	serveRekeySteps = realRekeySteps

	for _, flag := range []bool{false, true} {
		setLeakFlag(t, f.cfgPath, flag)
		before := keyGapDump(t, f.dataDir)
		log, err := startWith(t, f.cfgPath, f.dataDir, rotOldKey, rotNewKey)
		wantLeakRefusal(t, err, log, "encryption_key is a key declared leaked: it is the old key of the unfinished key change", keyChangeLeakHint)
		if keyGapDump(t, f.dataDir) != before {
			t.Errorf("flag %v: the refused back-out wrote to the database", flag)
		}
		wantRecordIs(t, f.dataDir, moving)
		if out, verr := verifyKey(t, f.cfgPath); !errors.Is(verr, errLeakedKeyCurrent) || !strings.Contains(verr.Error(), keyChangeLeakHint) {
			t.Errorf("flag %v: verify-key %q, %v; want the refusal with the hint to finish the change", flag, out, verr)
		}
	}

	setLeakFlag(t, f.cfgPath, false)
	log, err := startWith(t, f.cfgPath, f.dataDir, rotNewKey, rotOldKey)
	if err != nil || !strings.Contains(log.String(), leakDoneMsg) || strings.Contains(log.String(), rekeyDoneMsg) {
		t.Fatalf("forward without the flag: %v\n%s", err, log.String())
	}
	f.signedOnlyByK1(t)
	wantRecordIs(t, f.dataDir, newKeyChange(rotOldKey, rotNewKey, true, true))
}

// encryption_key_previous_leaked with encryption_key the same key as encryption_key_previous: the key in
// use is the one declared leaked. serve refuses and writes nothing; verify-key and the CLIs that write
// encrypted values refuse too.
func TestLeakSameKeyRefused(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	envUnder(t, dataDir, "shop", "postgres://db.example.com/shop", cipherOf(t, rotOldKey, nil))
	setKeys(t, cfgPath, rotOldKey, rotOldKey)
	setLeakFlag(t, cfgPath, true)
	before := keyGapDump(t, dataDir)
	log, err := serveStart(t, cfgPath, dataDir)
	wantLeakRefusal(t, err, log, "encryption_key is a key declared leaked: encryption_key_previous_leaked is set and encryption_key is the same key as encryption_key_previous", leakedKeyHint)
	if keyGapDump(t, dataDir) != before {
		t.Error("the refused start wrote to the database")
	}
	if out, verr := verifyKey(t, cfgPath); !errors.Is(verr, errLeakedKeyCurrent) || !strings.Contains(verr.Error(), leakedKeyHint) {
		t.Errorf("verify-key %q, %v; want the refusal", out, verr)
	}
	if werr := secretWriteCheck(t, cfgPath, dataDir); !errors.Is(werr, errLeakedKeyCurrent) || !strings.Contains(werr.Error(), leakedKeyHint) {
		t.Errorf("secret write: %v; want the refusal", werr)
	}

	// Without the flag the same key twice declares nothing.
	setLeakFlag(t, cfgPath, false)
	if _, err := serveStart(t, cfgPath, dataDir); errors.Is(err, errLeakedKeyCurrent) {
		t.Errorf("without the flag: %v", err)
	}
}

// The leaked key is listed in the same transaction as the record of the change: a list that can't be
// written leaves the record as it was too, and the start fails (a database failure, retried).
func TestLeakedKeyListedWithTheRecord(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	db := openTestDB(t, dataDir)
	if _, err := db.Exec(`CREATE TRIGGER no_list BEFORE INSERT ON settings WHEN NEW.key = 'leaked_keys' BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	setLeakFlag(t, cfgPath, true)
	before := settingsSnapshot(t, dataDir)
	_, err := serveStart(t, cfgPath, dataDir)
	var ee *exitError
	if err == nil || !strings.Contains(err.Error(), "disk I/O error") || errors.As(err, &ee) {
		t.Fatalf("err %v; want the database failure (retried, not exit 78)", err)
	}
	if settingsSnapshot(t, dataDir) != before {
		t.Errorf("the record was written without the list:\n%s", settingsSnapshot(t, dataDir))
	}

	db = openTestDB(t, dataDir)
	if _, err := db.Exec(`DROP TRIGGER no_list`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := serveStart(t, cfgPath, dataDir); err != nil {
		t.Fatal(err)
	}
	if got, _ := settingsRow(t, dataDir, leakedKeysSetting); got != leakedListOf(rotOldKey) {
		t.Errorf("list %s; want the leaked key", got)
	}
}

// leakListFixture is cliHost's database under K1 with the key check, an environment value of shop and a
// dashboard settings version (no Caddy record: a routine change later in the test signs records again).
func leakListFixture(t *testing.T) (cfgPath, dataDir string, settingsID int64) {
	t.Helper()
	cfgPath, dataDir = cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	envUnder(t, dataDir, "shop", "postgres://db.example.com/shop", cipherOf(t, rotOldKey, nil))
	db := openTestDB(t, dataDir)
	defer db.Close()
	st, err := settingsstore.New(db, rotOldKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	v, err := st.Append(context.Background(), []byte("monitor:\n  poll_interval: 45s\n"), "admin", settingsstore.SourceDashboard, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	return cfgPath, dataDir, v.ID
}

// A key declared leaked stays leaked on the database: after the flag is removed and after a later routine
// change (K2 to K3) has overwritten the record. Set as encryption_key_previous again, it is not trusted for
// a signature, and the start runs the pass of a change after a leak (nothing it signed is signed again).
func TestLeakedKeyRemembered(t *testing.T) {
	ctx := context.Background()
	cfgPath, dataDir, settingsID := leakListFixture(t)
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	setLeakFlag(t, cfgPath, true)
	if _, err := serveStart(t, cfgPath, dataDir); err != nil {
		t.Fatal(err)
	}
	if got, _ := settingsRow(t, dataDir, leakedKeysSetting); got != leakedListOf(rotOldKey) {
		t.Fatalf("list %s; want the leaked key", got)
	}
	setLeakFlag(t, cfgPath, false)
	if _, err := startWith(t, cfgPath, dataDir, rotNewKey, nil); err != nil {
		t.Fatal(err)
	}
	log, err := startWith(t, cfgPath, dataDir, rotOtherKey, rotNewKey)
	if err != nil || !strings.Contains(log.String(), rekeyDoneMsg) {
		t.Fatalf("routine change K2 to K3: %v\n%s", err, log.String())
	}
	wantRecordIs(t, dataDir, newKeyChange(rotNewKey, rotOtherKey, false, true))

	// The record no longer names K1: only the list does.
	setKeys(t, cfgPath, rotOtherKey, rotOldKey)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dataDir, "mooring.db")
	if sig, err := signaturePreviousFile(ctx, cfg, dbPath); err != nil || sig != nil {
		t.Errorf("signaturePreviousFile: %x, %v; want no key", sig, err)
	}
	db := openTestDB(t, dataDir)
	sig, err := serveSignaturePrevious(cfg, db)
	db.Close()
	if err != nil || sig != nil {
		t.Errorf("serveSignaturePrevious: %x, %v; want no key", sig, err)
	}

	log, err = serveStart(t, cfgPath, dataDir)
	if err != nil || !strings.Contains(log.String(), leakDoneMsg) || strings.Contains(log.String(), rekeyDoneMsg) {
		t.Fatalf("K3 with K1 as previous: %v\n%s", err, log.String())
	}
	db = openTestDB(t, dataDir)
	defer db.Close()
	st, err := settingsstore.New(db, rotOtherKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := st.Get(ctx, settingsID); err != nil || v.Valid {
		t.Errorf("the settings version K1 signed under K3 alone: %+v, %v; want it not valid", v, err)
	}
}

// A start whose encryption_key is listed as leaked is refused, also without encryption_key_previous (a
// database put back from before the change, with the live list copied in), and writes nothing. verify-key
// and the CLIs that write encrypted values refuse it too.
func TestLeakedKeyAsEncryptionKeyRefused(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	putLeakedList(t, dataDir, rotOldKey)
	setKeys(t, cfgPath, rotOldKey, nil)
	before := keyGapDump(t, dataDir)
	log, err := serveStart(t, cfgPath, dataDir)
	wantLeakRefusal(t, err, log, "encryption_key is a key declared leaked on this database", leakedKeyHint)
	if keyGapDump(t, dataDir) != before {
		t.Error("the refused start wrote to the database")
	}
	if out, verr := verifyKey(t, cfgPath); !errors.Is(verr, errLeakedKeyCurrent) || !strings.Contains(verr.Error(), leakedKeyHint) || out != "" {
		t.Errorf("verify-key %q, %v; want the refusal", out, verr)
	}
	if werr := secretWriteCheck(t, cfgPath, dataDir); !errors.Is(werr, errLeakedKeyCurrent) || !strings.Contains(werr.Error(), leakedKeyHint) {
		t.Errorf("secret write: %v; want the refusal", werr)
	}

	// The hint works: a new key, the leaked one as previous.
	log, err = startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey)
	if err != nil || !strings.Contains(log.String(), leakDoneMsg) {
		t.Fatalf("the new key: %v\n%s", err, log.String())
	}
	if err := secretWriteCheck(t, cfgPath, dataDir); err != nil {
		t.Errorf("secret write after the change: %v", err)
	}
}

// The hint of a refusal while a change after a leak is unfinished never says to go back to the old key
// (that start is refused too); a routine change keeps its hint.
func TestUnfinishedLeakChangeHint(t *testing.T) {
	for _, tc := range []struct {
		name   string
		leaked bool
		hint   string
	}{
		{"after a leak", true, keyChangeLeakHint},
		{"routine", false, keyChangeHint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, rotOldKey)
			db := openTestDB(t, dataDir)
			if err := writeKeyChangeLeaked(db, newKeyChange(rotOldKey, rotNewKey, tc.leaked, false), keyState{leaked: leakedKeys{}}); err != nil {
				t.Fatal(err)
			}
			db.Close()
			log, err := startWith(t, cfgPath, dataDir, rotOtherKey, rotOldKey)
			if !errors.Is(err, errKeyChangePair) || !strings.Contains(log.String(), `hint="`+tc.hint+`"`) {
				t.Errorf("err %v; want the pair refusal with %q:\n%s", err, tc.hint, log.String())
			}
			if werr := secretWriteCheck(t, cfgPath, dataDir); !errors.Is(werr, errKeyChangePair) || !strings.HasSuffix(werr.Error(), "; "+tc.hint) {
				t.Errorf("secret write: %v; want the hint %q", werr, tc.hint)
			}
		})
	}
	if strings.Contains(keyChangeLeakHint, "other way round") || strings.Contains(keyChangeLeakHint, "go back") {
		t.Errorf("the hint after a leak says to go back: %s", keyChangeLeakHint)
	}

	// The leaked key alone while its change is unfinished: the unfinished change is the refusal (its hint
	// leads to the change's two keys; a new key, as leakedKeyHint says, would be refused next).
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	db := openTestDB(t, dataDir)
	if err := writeKeyChangeLeaked(db, newKeyChange(rotOldKey, rotNewKey, true, false), keyState{leaked: leakedKeys{}}); err != nil {
		t.Fatal(err)
	}
	db.Close()
	log, err := startWith(t, cfgPath, dataDir, rotOldKey, nil)
	if !errors.Is(err, errKeyChangeUnfinished) || !strings.Contains(log.String(), `hint="`+keyChangeLeakHint+`"`) {
		t.Errorf("the leaked key alone: %v; want the unfinished change with %q:\n%s", err, keyChangeLeakHint, log.String())
	}
	if _, verr := verifyKey(t, cfgPath); !errors.Is(verr, errKeyChangeUnfinished) {
		t.Errorf("verify-key: %v; want the unfinished change", verr)
	}
	if werr := secretWriteCheck(t, cfgPath, dataDir); !errors.Is(werr, errKeyChangeUnfinished) || !strings.HasSuffix(werr.Error(), "; "+keyChangeLeakHint) {
		t.Errorf("secret write: %v", werr)
	}
}

// A pass that can't start logs one ERROR line, with the after-a-leak prefix for a change after a leak.
func TestRekeyNotStartedLine(t *testing.T) {
	for _, tc := range []struct {
		flag bool
		msg  string
	}{
		{true, leakNotStartedMsg},
		{false, rekeyNotStartedMsg},
	} {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		setLeakFlag(t, cfgPath, tc.flag)
		t.Cleanup(func() { serveRekeySteps = realRekeySteps })
		serveRekeySteps = func(*config.Config, *store.DB, *secret.Cipher, *slog.Logger) (rekeySteps, error) {
			return rekeySteps{}, errors.New("database is locked")
		}
		log, err := serveStart(t, cfgPath, dataDir)
		serveRekeySteps = realRekeySteps
		if err != nil {
			t.Fatal(err)
		}
		if errs := logLines(log.String(), "ERROR"); len(errs) != 1 || !strings.Contains(errs[0], `msg="`+tc.msg+`" err="database is locked"`) {
			t.Errorf("flag %v: want one ERROR line %q:\n%s", tc.flag, tc.msg, log.String())
		}
	}
}

// After a leak the next steps (the start log and verify-key once the change is done) say to install a
// fresh Caddy build when Mooring runs its own.
func TestLeakNextStepsNameSetup(t *testing.T) {
	if !strings.Contains(leakNextMsg, "sudo mooring setup --yes") {
		t.Errorf("leakNextMsg: %s", leakNextMsg)
	}
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotNewKey)
	putLeakedRecord(t, dataDir, newKeyChange(rotOldKey, rotNewKey, true, true))
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	if out, err := verifyKey(t, cfgPath); err != nil || !strings.Contains(out, "sudo mooring setup --yes") {
		t.Errorf("verify-key %q, %v", out, err)
	}
}

// The probe of review round 1: a flag left set after a change after a leak declares the next change's old
// key leaked. The load warning says so, and verify-key says it before the restart.
func TestStaleLeakFlagIsShownBeforeTheNextChange(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	setLeakFlag(t, cfgPath, true)
	if _, err := serveStart(t, cfgPath, dataDir); err != nil {
		t.Fatal(err)
	}
	setKeys(t, cfgPath, rotNewKey, nil)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(cfg.LoadWarnings, config.LeakedWithoutPreviousWarning) {
		t.Errorf("warnings %q", cfg.LoadWarnings)
	}
	if _, err := serveStart(t, cfgPath, dataDir); err != nil {
		t.Fatal(err)
	}
	// The next, routine, change: K2 is not listed, the flag would declare it.
	setKeys(t, cfgPath, rotOtherKey, rotNewKey)
	out, err := verifyKey(t, cfgPath)
	if err != nil || !strings.Contains(out, verifyKeyWillDeclare+"\n") {
		t.Errorf("verify-key %q, %v; want the line that the next start declares encryption_key_previous leaked", out, err)
	}
	// With K1, already listed, as previous: nothing to declare.
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	if out, err := verifyKey(t, cfgPath); err != nil || strings.Contains(out, verifyKeyWillDeclare) {
		t.Errorf("K1 listed: verify-key %q, %v", out, err)
	}
}
