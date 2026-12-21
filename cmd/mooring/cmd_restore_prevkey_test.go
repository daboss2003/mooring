package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/backup"
	"github.com/daboss2003/mooring/internal/backupstore"
)

// stateBackupUnder is a Mooring-state backup of a database with rows backup rows, made with key, and
// the path of its file.
func stateBackupUnder(t *testing.T, key []byte, rows int) string {
	t.Helper()
	dataDir := t.TempDir()
	db := openTestDB(t, dataDir)
	defer db.Close()
	cat := backupstore.New(db, t.TempDir(), key)
	var rec backupstore.Record
	for i := 0; i < rows; i++ {
		var err error
		if rec, err = cat.Create(context.Background(), time.Date(2026, 12, 1+i, 3, 0, 0, 0, time.UTC)); err != nil {
			t.Fatal(err)
		}
	}
	return cat.FilePath(rec)
}

// restore tries encryption_key, then encryption_key_previous: a backup made before a key change
// restores with the new key set and the old one as encryption_key_previous, and says so.
func TestRestoreBackupMadeWithThePreviousKey(t *testing.T) {
	archive := stateBackupUnder(t, rotOldKey, 2) // the restored database holds 1 backup row

	t.Run("previous set: restored", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		var out bytes.Buffer
		if err := restoreRun(context.Background(), []string{"--config", cfgPath, "--from", archive, "--force"}, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), madeWithPreviousNote+"\n") || !strings.Contains(out.String(), "restored ") {
			t.Errorf("output:\n%s", out.String())
		}
		if n := backupRows(t, dataDir); n != 1 {
			t.Errorf("restored database has %d backup rows; want the backup's 1", n)
		}
		noLeftovers(t, dataDir)
	})

	t.Run("no previous: refused, nothing replaced", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, nil)
		live := filepath.Join(dataDir, "mooring.db")
		db := openTestDB(t, dataDir)
		db.Close()
		before := mustReadFile(t, live)
		err := restoreRun(context.Background(), []string{"--config", cfgPath, "--from", archive, "--force"}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "decrypt archive (wrong master key, or corrupt/tampered backup)") || !errors.Is(err, backup.ErrCorrupt) {
			t.Errorf("err %v; want the decrypt refusal", err)
		}
		if mustReadFile(t, live) != before {
			t.Error("the live database was replaced")
		}
		noLeftovers(t, dataDir)
	})

	t.Run("made with neither key", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOtherKey)
		err := restoreRun(context.Background(), []string{"--config", cfgPath, "--from", archive, "--force"}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "made with neither encryption_key nor encryption_key_previous") {
			t.Errorf("err %v; want the refusal naming both keys", err)
		}
		noLeftovers(t, dataDir)
	})

	t.Run("made with encryption_key: no note", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		var out bytes.Buffer
		if err := restoreRun(context.Background(), []string{"--config", cfgPath, "--from", stateBackupUnder(t, rotNewKey, 3), "--force"}, &out); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "encryption_key_previous") || backupRows(t, dataDir) != 2 {
			t.Errorf("output:\n%s", out.String())
		}
	})
}

// A backup whose first chunk opens with the previous key but whose end is cut off: the decrypt fails,
// the temp file is removed and the live database stays. The key is picked from the first chunk only,
// and a probe writes nothing.
func TestRestorePreviousKeyDamagedBackup(t *testing.T) {
	plain := make([]byte, 200<<10) // several 64 KiB chunks
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	var enc bytes.Buffer
	if err := backup.Encrypt(&enc, bytes.NewReader(plain), rotOldKey, 0); err != nil {
		t.Fatal(err)
	}
	cut := filepath.Join(t.TempDir(), "cut.mbk")
	if err := os.WriteFile(cut, enc.Bytes()[:enc.Len()-100], 0o600); err != nil {
		t.Fatal(err)
	}
	keys := archiveKeys{cur: rotNewKey, prev: rotOldKey}
	if k, usedPrev, err := keys.pick(cut); err != nil || !usedPrev || !bytes.Equal(k, rotOldKey) {
		t.Fatalf("pick: prev=%v err=%v; want the previous key", usedPrev, err)
	}
	if _, _, err := (archiveKeys{cur: rotNewKey}).pick(cut); !errors.Is(err, backup.ErrCorrupt) {
		t.Errorf("pick without the previous key: %v; want ErrCorrupt", err)
	}

	cfgPath, dataDir := cliHost(t)
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	db := openTestDB(t, dataDir)
	db.Close()
	before := mustReadFile(t, filepath.Join(dataDir, "mooring.db"))
	err := restoreRun(context.Background(), []string{"--config", cfgPath, "--from", cut, "--force"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "decrypt archive") {
		t.Errorf("err %v; want the decrypt failure", err)
	}
	if mustReadFile(t, filepath.Join(dataDir, "mooring.db")) != before {
		t.Error("the live database was replaced")
	}
	noLeftovers(t, dataDir)
}
