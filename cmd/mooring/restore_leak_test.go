package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/appbackup"
	"github.com/daboss2003/mooring/internal/backup"
	"github.com/daboss2003/mooring/internal/backupstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
)

// restoreLeakFlag adds encryption_key_previous_leaked: true to cliHost's config.yaml.
func restoreLeakFlag(t *testing.T, cfgPath string) {
	t.Helper()
	f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("encryption_key_previous_leaked: true\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// restoreLeakRecord stores v as the key-change record of the live database in dataDir (created when
// missing).
func restoreLeakRecord(t *testing.T, dataDir string, rec *keyChange, raw string) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if rec != nil {
		if err := writeKeyChange(db, *rec); err != nil {
			t.Fatal(err)
		}
		return
	}
	if _, err := db.Exec(upsertSetting, keyChangeSetting, raw); err != nil {
		t.Fatal(err)
	}
}

// mentionsLeak reports whether out has any of the lines about a key declared leaked (temp paths carry the
// test's name, so a plain "leaked" is no test).
func mentionsLeak(out string) bool {
	for _, s := range []string{leakedBackupWarning, leakedNotCopiedWarning, leakedCheckFailedNote, "encryption_key_previous_leaked", "declared leaked"} {
		if strings.Contains(out, s) {
			return true
		}
	}
	return false
}

// withoutKeptLine is out without the line saying the restored database got the live keys declared leaked.
func withoutKeptLine(out string) string {
	var keep []string
	for _, l := range strings.SplitAfter(out, "\n") {
		if !strings.HasPrefix(l, leakedKeptLine) {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "")
}

// A change from rotOldKey to rotNewKey, after a leak of rotOldKey or not, as the live database records it.
func leakedChange() *keyChange  { r := newKeyChange(rotOldKey, rotNewKey, true, true); return &r }
func routineChange() *keyChange { r := newKeyChange(rotOldKey, rotNewKey, false, true); return &r }

// restoreLeakOutput runs `restore --from archive --force` on cfgPath and returns its output.
func restoreLeakOutput(t *testing.T, cfgPath, archive string) string {
	t.Helper()
	var out bytes.Buffer
	if err := restoreRun(context.Background(), []string{"--config", cfgPath, "--from", archive, "--force"}, &out); err != nil {
		t.Fatalf("restore: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "restored ") {
		t.Fatalf("not restored:\n%s", out.String())
	}
	return out.String()
}

// `restore` of a backup made with encryption_key_previous while that key is declared leaked (config.yaml,
// or the live database, read before it is replaced) warns that the backup may be forged and goes on. The
// restored database gets the live database's keys declared leaked, so the flag is not asked for.
func TestRestoreWarnsForABackupMadeWithALeakedKey(t *testing.T) {
	archive := stateBackupUnder(t, rotOldKey, 2)

	t.Run("flag set: warned, no flag sentence", func(t *testing.T) {
		cfgPath, _ := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		restoreLeakFlag(t, cfgPath)
		out := restoreLeakOutput(t, cfgPath, archive)
		if !strings.Contains(out, madeWithPreviousNote+"\n"+leakedBackupWarning+"\n") {
			t.Errorf("want the note, then the warning:\n%s", out)
		}
		if strings.Contains(out, "set encryption_key_previous_leaked") {
			t.Errorf("the flag is set: no sentence asking for it:\n%s", out)
		}
	})
	t.Run("only the live key-change record: warned, and the restored database lists the key", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		restoreLeakRecord(t, dataDir, leakedChange(), "")
		out := restoreLeakOutput(t, cfgPath, archive)
		if !strings.Contains(out, leakedBackupWarning+"\n") || strings.Contains(out, "set encryption_key_previous_leaked") {
			t.Errorf("want the warning and no flag sentence:\n%s", out)
		}
		if !strings.Contains(out, "start Mooring again: systemctl start mooring") {
			t.Errorf("output:\n%s", out)
		}
		// The restored database is the backup's, with the key declared leaked on the live one.
		ks, err := readKeyStateFile(context.Background(), filepath.Join(dataDir, "mooring.db"))
		if err != nil || ks.rec != nil || !ks.leaked[keyFingerprint(rotOldKey)] || len(ks.leaked) != 1 {
			t.Errorf("restored database: record %+v, leaked %v, %v; want no record and encryption_key_previous listed", ks.rec, ks.leaked, err)
		}
	})
	t.Run("backup made with encryption_key: no warning", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		restoreLeakFlag(t, cfgPath)
		restoreLeakRecord(t, dataDir, leakedChange(), "")
		out := restoreLeakOutput(t, cfgPath, stateBackupUnder(t, rotNewKey, 1))
		if mentionsLeak(withoutKeptLine(out)) || strings.Contains(out, madeWithPreviousNote) {
			t.Errorf("output:\n%s", out)
		}
	})
	t.Run("previous key not declared leaked: no warning", func(t *testing.T) {
		for name, rec := range map[string]*keyChange{"routine change recorded": routineChange(), "no record": nil} {
			cfgPath, dataDir := cliHost(t)
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			if rec != nil {
				restoreLeakRecord(t, dataDir, rec, "")
			}
			out := restoreLeakOutput(t, cfgPath, archive)
			if !strings.Contains(out, madeWithPreviousNote) || mentionsLeak(out) {
				t.Errorf("%s: output:\n%s", name, out)
			}
		}
	})
	t.Run("no live database: no warning", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		if _, err := os.Stat(filepath.Join(dataDir, "mooring.db")); !os.IsNotExist(err) {
			t.Fatalf("fixture: a live database exists (err=%v)", err)
		}
		if out := restoreLeakOutput(t, cfgPath, archive); mentionsLeak(out) {
			t.Errorf("output:\n%s", out)
		}
	})
	t.Run("live key-change record can't be read: said, and restored", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		restoreLeakRecord(t, dataDir, nil, "{}")
		out := restoreLeakOutput(t, cfgPath, archive)
		if !strings.Contains(out, leakedCheckFailedNote) || strings.Contains(out, leakedBackupWarning) {
			t.Errorf("want the could-not-check line:\n%s", out)
		}
		if !strings.Contains(out, leakedNotCopiedWarning+": its "+leakedRecordPart+" can't be read; "+leakedFlagAdvice+"\n") {
			t.Errorf("want the not-copied warning with the flag advice:\n%s", out)
		}
	})
	t.Run("flag set and the record can't be read: warned", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		restoreLeakFlag(t, cfgPath)
		restoreLeakRecord(t, dataDir, nil, "{}")
		out := restoreLeakOutput(t, cfgPath, archive)
		if !strings.Contains(out, leakedBackupWarning) || strings.Contains(out, leakedCheckFailedNote) {
			t.Errorf("the flag alone declares the leak:\n%s", out)
		}
		if !strings.Contains(out, leakedNotCopiedWarning+": its "+leakedRecordPart+" can't be read\n") || strings.Contains(out, leakedFlagAdvice) {
			t.Errorf("want the not-copied warning without the flag advice (the flag is set):\n%s", out)
		}
	})
	t.Run("without --force: warned before the confirmation", func(t *testing.T) {
		cfgPath, _ := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		restoreLeakFlag(t, cfgPath)
		var out bytes.Buffer
		err := restoreRun(context.Background(), []string{"--config", cfgPath, "--from", archive}, &out)
		if err == nil || !strings.Contains(err.Error(), "re-run with --force") || !strings.Contains(out.String(), leakedBackupWarning) {
			t.Errorf("err %v; output:\n%s", err, out.String())
		}
	})
}

// --from-s3 goes through the same check.
func TestRestoreFromS3WarnsForALeakedKey(t *testing.T) {
	cfgPath, dataDir, _, _ := restoreS3Host(t) // backups made with cliHost's key, rotOldKey
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	restoreLeakRecord(t, dataDir, leakedChange(), "")
	var out bytes.Buffer
	if err := restoreRun(context.Background(), []string{"--config", cfgPath, "--from-s3", "latest", "--force"}, &out); err != nil {
		t.Fatalf("restore: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), leakedBackupWarning) || strings.Contains(out.String(), "set encryption_key_previous_leaked") {
		t.Errorf("output:\n%s", out.String())
	}
	if ks, err := readKeyStateFile(context.Background(), filepath.Join(dataDir, "mooring.db")); err != nil || !ks.leaked[keyFingerprint(rotOldKey)] {
		t.Errorf("restored database lists %v (%v); want encryption_key_previous", ks.leaked, err)
	}
	noLeftovers(t, dataDir)
}

// restoreVolumeHost is cliHost with encryption_key rotNewKey, encryption_key_previous rotOldKey, and a
// catalogued volume snapshot made with key. RestoreVolume is replaced: it records the key and the
// target, and writes nothing.
func restoreVolumeHost(t *testing.T, key []byte) (cfgPath, dataDir, id string, got *[]string) {
	t.Helper()
	cfgPath, dataDir = cliHost(t)
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	db := openTestDB(t, dataDir)
	cat := backupstore.New(db, filepath.Join(dataDir, "backups"), rotNewKey)
	id, err := cat.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cat.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	var enc bytes.Buffer
	if err := backup.Encrypt(&enc, strings.NewReader("volume contents"), key, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cat.Dir(), id+".mbk"), enc.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(enc.Bytes())
	if err := cat.Catalog(context.Background(), backupstore.Record{ID: id, CreatedAt: time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC).Unix(),
		SizeBytes: int64(enc.Len()), File: id + ".mbk", SHA256: hex.EncodeToString(sum[:]), Kind: "volume", Project: "shop", Target: "shop_data"}); err != nil {
		t.Fatal(err)
	}
	db.Close()
	calls := &[]string{}
	orig := restoreVolumeInto
	t.Cleanup(func() { restoreVolumeInto = orig })
	restoreVolumeInto = func(_ context.Context, _ appbackup.StdinRunner, volume, _ string, k []byte, src io.Reader, _ string, _ func(string)) error {
		which := "other"
		switch {
		case bytes.Equal(k, rotOldKey):
			which = "previous"
		case bytes.Equal(k, rotNewKey):
			which = "current"
		}
		*calls = append(*calls, volume+" "+which)
		return nil
	}
	return cfgPath, dataDir, id, calls
}

func restoreVolumeOutput(t *testing.T, cfgPath, id string) string {
	t.Helper()
	var out bytes.Buffer
	if err := restoreVolumeRun(context.Background(), []string{"--config", cfgPath, "--backup", id, "--force"}, &out); err != nil {
		t.Fatalf("restore-volume: %v\n%s", err, out.String())
	}
	return out.String()
}

// `restore-volume` of a snapshot made with encryption_key_previous while that key is declared leaked warns
// and goes on. It never asks for the flag: the live database, which keeps the record, is not replaced.
func TestRestoreVolumeWarnsForASnapshotMadeWithALeakedKey(t *testing.T) {
	t.Run("flag set", func(t *testing.T) {
		cfgPath, _, id, calls := restoreVolumeHost(t, rotOldKey)
		restoreLeakFlag(t, cfgPath)
		out := restoreVolumeOutput(t, cfgPath, id)
		if !strings.Contains(out, madeWithPreviousNote+"\n"+leakedBackupWarning+"\n") || strings.Contains(out, "set encryption_key_previous_leaked") {
			t.Errorf("output:\n%s", out)
		}
		if len(*calls) != 1 || (*calls)[0] != "shop_data previous" {
			t.Errorf("restore calls = %v; want the volume restored with the previous key", *calls)
		}
	})
	t.Run("only the live key-change record", func(t *testing.T) {
		cfgPath, dataDir, id, calls := restoreVolumeHost(t, rotOldKey)
		restoreLeakRecord(t, dataDir, leakedChange(), "")
		out := restoreVolumeOutput(t, cfgPath, id)
		if !strings.Contains(out, leakedBackupWarning) || strings.Contains(out, "set encryption_key_previous_leaked") {
			t.Errorf("output:\n%s", out)
		}
		if len(*calls) != 1 {
			t.Errorf("restore calls = %v; the restore goes on", *calls)
		}
	})
	t.Run("made with encryption_key: no warning", func(t *testing.T) {
		cfgPath, dataDir, id, calls := restoreVolumeHost(t, rotNewKey)
		restoreLeakFlag(t, cfgPath)
		restoreLeakRecord(t, dataDir, leakedChange(), "")
		out := restoreVolumeOutput(t, cfgPath, id)
		if mentionsLeak(out) || strings.Contains(out, madeWithPreviousNote) || len(*calls) != 1 || (*calls)[0] != "shop_data current" {
			t.Errorf("calls %v, output:\n%s", *calls, out)
		}
	})
	t.Run("previous key not declared leaked: no warning", func(t *testing.T) {
		for name, rec := range map[string]*keyChange{"routine change recorded": routineChange(), "no record": nil} {
			cfgPath, dataDir, id, _ := restoreVolumeHost(t, rotOldKey)
			if rec != nil {
				restoreLeakRecord(t, dataDir, rec, "")
			}
			if out := restoreVolumeOutput(t, cfgPath, id); !strings.Contains(out, madeWithPreviousNote) || mentionsLeak(out) {
				t.Errorf("%s: output:\n%s", name, out)
			}
		}
	})
	t.Run("live key-change record can't be read: said, and restored", func(t *testing.T) {
		cfgPath, dataDir, id, calls := restoreVolumeHost(t, rotOldKey)
		restoreLeakRecord(t, dataDir, nil, "{}")
		out := restoreVolumeOutput(t, cfgPath, id)
		if !strings.Contains(out, leakedCheckFailedNote) || strings.Contains(out, leakedBackupWarning) || len(*calls) != 1 {
			t.Errorf("calls %v, output:\n%s", *calls, out)
		}
	})
}

// Keys declared leaked in the tests below, besides rotOldKey: fingerprints only, as the database keeps them.
var (
	restoreFpA = keyFingerprint(bytes.Repeat([]byte{0x31}, 32))
	restoreFpB = keyFingerprint(bytes.Repeat([]byte{0x32}, 32))
)

// restoreBackupWith is a state backup made with key of a database prep has prepared.
func restoreBackupWith(t *testing.T, key []byte, prep func(db *store.DB)) string {
	t.Helper()
	db := openTestDB(t, t.TempDir())
	defer db.Close()
	prep(db)
	cat := backupstore.New(db, t.TempDir(), key)
	rec, err := cat.Create(context.Background(), time.Date(2026, 12, 2, 3, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return cat.FilePath(rec)
}

// restorePutLeaked stores l as db's list of keys declared leaked ("" stores raw as it is).
func restorePutLeaked(t *testing.T, db *store.DB, l leakedKeys, raw string) {
	t.Helper()
	v := raw
	if l != nil {
		v = l.encode()
	}
	if _, err := db.Exec(upsertSetting, leakedKeysSetting, v); err != nil {
		t.Fatal(err)
	}
}

// restoreLiveLeaked gives the live database in dataDir the list l and, when rec isn't nil, the key-change record rec.
func restoreLiveLeaked(t *testing.T, dataDir string, l leakedKeys, rec *keyChange) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	restorePutLeaked(t, db, l, "")
	if rec != nil {
		if err := writeKeyChange(db, *rec); err != nil {
			t.Fatal(err)
		}
	}
}

// restoreListOf is the list of keys declared leaked of the database now at dataDir (read-only).
func restoreListOf(t *testing.T, dataDir string) leakedKeys {
	t.Helper()
	ks, err := readKeyStateFile(context.Background(), filepath.Join(dataDir, "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	return ks.leaked
}

// restoreUntouched fails unless the live database in dataDir is still the file it was (before) and nothing was
// set aside or left behind.
func restoreUntouched(t *testing.T, dataDir string, before []byte) {
	t.Helper()
	if now, err := os.ReadFile(filepath.Join(dataDir, "mooring.db")); err != nil || !bytes.Equal(now, before) {
		t.Errorf("the live database changed (err=%v)", err)
	}
	if m, _ := filepath.Glob(filepath.Join(dataDir, "mooring.db.pre-restore-*")); len(m) > 0 {
		t.Errorf("the live database was set aside: %v", m)
	}
	noLeftovers(t, dataDir)
}

// `restore` gives the restored database every key declared leaked on the live one (its list, and the old
// key of a change after a leak in its record) on top of the backup's own list, before the swap.
func TestRestoreKeepsTheLiveLeakedKeys(t *testing.T) {
	old := keyFingerprint(rotOldKey)
	backupList := func(db *store.DB) { restorePutLeaked(t, db, leakedKeys{restoreFpB: true}, "") }
	t.Run("union of both lists and the live record's leaked key", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		restoreLiveLeaked(t, dataDir, leakedKeys{restoreFpA: true}, leakedChange())
		out := restoreLeakOutput(t, cfgPath, restoreBackupWith(t, rotNewKey, backupList))
		got := restoreListOf(t, dataDir)
		if len(got) != 3 || !got[restoreFpA] || !got[restoreFpB] || !got[old] {
			t.Errorf("restored list = %v; want the live list, the live record's leaked key and the backup's own", got)
		}
		if !strings.Contains(out, leakedKeptLine+" (2 not in the backup's list)\n") {
			t.Errorf("output:\n%s", out)
		}
		if rec, err := readKeyChangeFile(context.Background(), filepath.Join(dataDir, "mooring.db")); err != nil || rec != nil {
			t.Errorf("restored record = %+v, %v; want the backup's (none)", rec, err)
		}
	})
	t.Run("the backup lists them already: nothing written, nothing said", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		restoreLiveLeaked(t, dataDir, leakedKeys{restoreFpB: true}, nil)
		out := restoreLeakOutput(t, cfgPath, restoreBackupWith(t, rotNewKey, backupList))
		if got := restoreListOf(t, dataDir); len(got) != 1 || !got[restoreFpB] {
			t.Errorf("restored list = %v", got)
		}
		if strings.Contains(out, leakedKeptLine) {
			t.Errorf("output:\n%s", out)
		}
	})
	t.Run("no live database: the backup's own list", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, nil)
		restoreLeakOutput(t, cfgPath, restoreBackupWith(t, rotNewKey, backupList))
		if got := restoreListOf(t, dataDir); len(got) != 1 || !got[restoreFpB] {
			t.Errorf("restored list = %v", got)
		}
	})
}

// `restore` refuses an encryption_key declared leaked (on the live database, by the flag with the same key
// as encryption_key_previous, or in the backup itself) before anything is replaced; a backup whose list
// can't be read or written is refused too.
func TestRestoreRefusesALeakedEncryptionKey(t *testing.T) {
	plain := func(*store.DB) {}
	refused := func(t *testing.T, cfgPath, dataDir, archive, want string) {
		t.Helper()
		before, err := os.ReadFile(filepath.Join(dataDir, "mooring.db"))
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = restoreRun(context.Background(), []string{"--config", cfgPath, "--from", archive, "--force"}, &out)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("err = %v; want %q\n%s", err, want, out.String())
		}
		restoreUntouched(t, dataDir, before)
	}
	t.Run("listed on the live database", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		restoreLiveLeaked(t, dataDir, leakedKeys{keyFingerprint(rotNewKey): true}, nil)
		refused(t, cfgPath, dataDir, restoreBackupWith(t, rotNewKey, plain), "encryption_key is a key declared leaked (nothing was restored); "+restoreLeakedKeyHint)
	})
	t.Run("the flag with encryption_key as encryption_key_previous", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotNewKey)
		restoreLeakFlag(t, cfgPath)
		restoreLiveLeaked(t, dataDir, leakedKeys{}, nil)
		refused(t, cfgPath, dataDir, restoreBackupWith(t, rotNewKey, plain), "(nothing was restored); "+restoreLeakedKeyHint)
	})
	t.Run("listed in the backup", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		restoreLiveLeaked(t, dataDir, leakedKeys{restoreFpA: true}, nil)
		archive := restoreBackupWith(t, rotNewKey, func(db *store.DB) { restorePutLeaked(t, db, leakedKeys{keyFingerprint(rotNewKey): true}, "") })
		refused(t, cfgPath, dataDir, archive, "in the backup: encryption_key is a key declared leaked (nothing was replaced); "+restoreLeakedKeyHint)
	})
	t.Run("the backup's list is corrupt", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		restoreLiveLeaked(t, dataDir, leakedKeys{restoreFpA: true}, nil)
		archive := restoreBackupWith(t, rotNewKey, func(db *store.DB) { restorePutLeaked(t, db, nil, `["not a fingerprint"]`) })
		refused(t, cfgPath, dataDir, archive, "in the backup: "+errLeakedKeysCorrupt.Error()+"; nothing was replaced")
	})
	t.Run("the list can't be written into the restored database", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		restoreLiveLeaked(t, dataDir, leakedKeys{restoreFpA: true}, nil)
		archive := restoreBackupWith(t, rotNewKey, func(db *store.DB) {
			if _, err := db.Exec(`CREATE TRIGGER no_leaked_keys BEFORE INSERT ON settings WHEN NEW.key = 'leaked_keys' BEGIN SELECT RAISE(ABORT, 'refused by the test'); END`); err != nil {
				t.Fatal(err)
			}
		})
		refused(t, cfgPath, dataDir, archive, "the list of keys declared leaked can't be written into the restored database")
	})
	t.Run("--from-s3: refused before the download", func(t *testing.T) {
		cfgPath, dataDir, b, _ := restoreS3Host(t) // cliHost's key, rotOldKey
		restoreLiveLeaked(t, dataDir, leakedKeys{keyFingerprint(rotOldKey): true}, nil)
		var out bytes.Buffer
		err := restoreRun(context.Background(), []string{"--config", cfgPath, "--from-s3", "latest", "--force"}, &out)
		if !errors.Is(err, errLeakedKeyCurrent) || len(b.gets) != 0 {
			t.Errorf("err = %v, downloads %v; want refused before any download", err, b.gets)
		}
		noLeftovers(t, dataDir)
	})
}

// `restore-volume` refuses an encryption_key declared leaked before it reads the snapshot or writes the
// volume.
func TestRestoreVolumeRefusesALeakedEncryptionKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		prep func(t *testing.T, cfgPath, dataDir string)
	}{
		{"listed on the live database", func(t *testing.T, _, dataDir string) {
			restoreLiveLeaked(t, dataDir, leakedKeys{keyFingerprint(rotNewKey): true}, nil)
		}},
		{"the flag with encryption_key as encryption_key_previous", func(t *testing.T, cfgPath, _ string) {
			setKeys(t, cfgPath, rotNewKey, rotNewKey)
			restoreLeakFlag(t, cfgPath)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir, id, calls := restoreVolumeHost(t, rotNewKey)
			tc.prep(t, cfgPath, dataDir)
			var out bytes.Buffer
			err := restoreVolumeRun(context.Background(), []string{"--config", cfgPath, "--backup", id, "--force"}, &out)
			if !errors.Is(err, errLeakedKeyCurrent) || !strings.Contains(err.Error(), "(the volume was NOT touched); "+restoreLeakedKeyHint) || len(*calls) != 0 {
				t.Errorf("err = %v, calls %v; want refused, the volume restoreUntouched\n%s", err, *calls, out.String())
			}
		})
	}
	t.Run("another key listed: restored", func(t *testing.T) {
		cfgPath, dataDir, id, calls := restoreVolumeHost(t, rotNewKey)
		restoreLiveLeaked(t, dataDir, leakedKeys{restoreFpA: true}, nil)
		restoreVolumeOutput(t, cfgPath, id)
		if len(*calls) != 1 {
			t.Errorf("calls %v", *calls)
		}
	})
}

// restore-volume's helper-image note names a stored settings version signed with a key declared leaked,
// and how to accept it, instead of the generic integrity failure.
func TestRestoreVolumeHelperImageNoteAfterALeak(t *testing.T) {
	cfgPath, dataDir := cliHost(t) // rotOldKey
	srvAppend(t, dataDir, rotOldKey, "backups:\n  helper_image: \"registry.example/tools/tar:1.2\"\n")
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	restoreLeakFlag(t, cfgPath)
	db := openTestDB(t, dataDir)
	var id int64
	if err := db.QueryRow(`SELECT MAX(id) FROM settings_versions`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	db.Close()
	file, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if got, def := restoreHelperImage(context.Background(), cfgPath, file, &out), file.BackupHelperImage(); got != def {
		t.Errorf("helper image %q; want config.yaml's %q", got, def)
	}
	want := "note: " + settingsLeakedText(id) + " (" + settingsLeakedAccept(id) + "); using backups.helper_image from config.yaml alone: "
	if !strings.HasPrefix(out.String(), want) || strings.Count(out.String(), "\n") != 1 || strings.Contains(out.String(), "integrity check") {
		t.Errorf("note:\n%s\nwant it to start %q", out.String(), want)
	}
	// While the key change is unfinished, restore is refused, so the note says so first.
	leakRecord(t, dataDir, true, false)
	out.Reset()
	restoreHelperImage(context.Background(), cfgPath, file, &out)
	want = "note: " + settingsLeakedText(id) + " (" + settingsLeakedAcceptWhen(id, true) + "); "
	if !strings.HasPrefix(out.String(), want) {
		t.Errorf("unfinished change, note:\n%s\nwant it to start %q", out.String(), want)
	}
}

// config check's note and the settings CLI's advice about a version signed with a key declared leaked
// say that restore is refused while the key change is unfinished.
func TestLeakedSettingsAdviceUnfinished(t *testing.T) {
	for _, unfinished := range []bool{false, true} {
		st := settingsState{Version: &settingsstore.Version{ID: 3}, Tampered: true, Leaked: true, Unfinished: unfinished}
		want := settingsLeakedAcceptWhen(3, unfinished)
		if got := tamperedCheckNote(st, false, nil); !strings.Contains(got, "(to fix: "+want+")") {
			t.Errorf("unfinished %v: config check note %q", unfinished, got)
		}
		if got := (&cliSettingsView{st: st}).tamperedAdvice(); got != want {
			t.Errorf("unfinished %v: settings advice %q; want %q", unfinished, got, want)
		}
	}
}
