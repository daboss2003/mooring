package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
)

// fix2NotCopied is restore's line when part of what the live database records about keys declared leaked
// can't be read; advice: it ends with leakedFlagAdvice.
func fix2NotCopied(part string, advice bool) string {
	line := leakedNotCopiedWarning + ": its " + part + " can't be read"
	if advice {
		line += "; " + leakedFlagAdvice
	}
	return line + "\n"
}

// The reviewer's probe P3b (finding 2): the live record is corrupt and the live list intact. restore reads
// the two separately: the list still declares encryption_key_previous leaked (the backup made with it is
// warned about), it is copied into the restored database, and only the record is named as not copied. The
// next start runs the pass of a change after a leak: the version the leaked key signed is not signed again.
func TestProbeRestoreDropsIntactListOnCorruptRecord(t *testing.T) {
	var forgedID int64
	archive := restoreBackupWith(t, rotOldKey, func(db *store.DB) {
		if err := initSentinel(cipherOf(t, rotOldKey, nil), db); err != nil {
			t.Fatal(err)
		}
		st, err := settingsstore.New(db, rotOldKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		v, err := st.Append(context.Background(), []byte("monitor:\n  poll_interval: 45s\n"), "attacker", settingsstore.SourceDashboard, "", 0)
		if err != nil {
			t.Fatal(err)
		}
		forgedID = v.ID
	})
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotNewKey)
	fix2PutRawList(t, dataDir, leakedListOf(rotOldKey))
	restoreLeakRecord(t, dataDir, nil, `{"from":"x"}`)
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	out := restoreLeakOutput(t, cfgPath, archive)
	if !strings.Contains(out, madeWithPreviousNote+"\n"+leakedBackupWarning+"\n") || strings.Contains(out, leakedCheckFailedNote) {
		t.Errorf("want the warning (the list declares the key), not the could-not-check note:\n%s", out)
	}
	if !strings.Contains(out, fix2NotCopied(leakedRecordPart, false)) || strings.Contains(out, leakedListPart+" can't be read") {
		t.Errorf("want the record named as not copied, without the flag advice (the list declares the key):\n%s", out)
	}
	if got := restoreListOf(t, dataDir); len(got) != 1 || !got[keyFingerprint(rotOldKey)] {
		t.Errorf("restored list %v; want encryption_key_previous", got)
	}
	log, err := serveStart(t, cfgPath, dataDir)
	if err != nil || !strings.Contains(log.String(), leakDoneMsg) || strings.Contains(log.String(), rekeyDoneMsg) {
		t.Fatalf("start: %v\n%s", err, log.String())
	}
	db := openTestDB(t, dataDir)
	defer db.Close()
	st, err := settingsstore.New(db, rotNewKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := st.Get(context.Background(), forgedID); err != nil || v == nil || v.Valid {
		t.Errorf("the version the leaked key signed: %+v, %v; want it not valid under encryption_key", v, err)
	}
}

// The reviewer's probe P3: the live record can't be read and the live list declares encryption_key
// leaked: restore refuses (the leaked key would be the database's key again), before anything is replaced.
func TestProbeRestoreUnreadableLiveLaundersLeakedCur(t *testing.T) {
	archive := restoreBackupWith(t, rotOldKey, func(db *store.DB) {
		if err := initSentinel(cipherOf(t, rotOldKey, nil), db); err != nil {
			t.Fatal(err)
		}
	})
	cfgPath, dataDir := cliHost(t) // encryption_key K1
	sealKeyCheck(t, dataDir, rotNewKey)
	fix2PutRawList(t, dataDir, leakedListOf(rotOldKey))
	restoreLeakRecord(t, dataDir, nil, `{"from":"x"}`)
	fix2WantRestoreRefused(t, cfgPath, dataDir, archive, "encryption_key is a key declared leaked (nothing was restored); "+restoreLeakedKeyHint)
}

// fix2WantRestoreRefused fails unless `restore --from archive --force` is refused with want at the end of
// its error and the live database is untouched.
func fix2WantRestoreRefused(t *testing.T, cfgPath, dataDir, archive, want string) {
	t.Helper()
	before, err := os.ReadFile(filepath.Join(dataDir, "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = restoreRun(context.Background(), []string{"--config", cfgPath, "--from", archive, "--force"}, &out)
	if err == nil || !strings.HasSuffix(err.Error(), want) || strings.Contains(err.Error(), restartCommand) {
		t.Fatalf("err = %v; want it to end with %q\n%s", err, want, out.String())
	}
	restoreUntouched(t, dataDir, before)
}

// The reverse of P3b: the live list is corrupt and the live record intact. The record's leaked key is
// copied, it still declares encryption_key_previous leaked, and only the list is named as not copied.
func TestRestoreCorruptListIntactRecord(t *testing.T) {
	t.Run("the record's leaked key is kept", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotNewKey)
		restoreLeakRecord(t, dataDir, leakedChange(), "")
		fix2PutRawList(t, dataDir, `["x"]`)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		out := restoreLeakOutput(t, cfgPath, stateBackupUnder(t, rotOldKey, 1))
		if !strings.Contains(out, leakedBackupWarning+"\n") || strings.Contains(out, leakedCheckFailedNote) {
			t.Errorf("want the warning (the record declares the key):\n%s", out)
		}
		if !strings.Contains(out, fix2NotCopied(leakedListPart, false)) || strings.Contains(out, leakedRecordPart+" can't be read") {
			t.Errorf("want the list named as not copied, without the flag advice:\n%s", out)
		}
		if got := restoreListOf(t, dataDir); len(got) != 1 || !got[keyFingerprint(rotOldKey)] {
			t.Errorf("restored list %v; want the record's leaked key", got)
		}
	})
	t.Run("the record declares encryption_key leaked: refused", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t) // encryption_key K1
		sealKeyCheck(t, dataDir, rotNewKey)
		restoreLeakRecord(t, dataDir, leakedChange(), "")
		fix2PutRawList(t, dataDir, `null`)
		// encryption_key is the key the completed change moved away from: the hint names the live key.
		fix2WantRestoreRefused(t, cfgPath, dataDir, stateBackupUnder(t, rotOldKey, 1), "encryption_key is a key declared leaked (nothing was restored); "+restoreLeakedKeyFromHint)
	})
	t.Run("both unreadable: both named, with the flag advice", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotNewKey)
		restoreLeakRecord(t, dataDir, nil, `{}`)
		fix2PutRawList(t, dataDir, `null`)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		out := restoreLeakOutput(t, cfgPath, stateBackupUnder(t, rotOldKey, 1))
		if !strings.Contains(out, fix2NotCopied(leakedRecordPart+" and its "+leakedListPart, true)) || !strings.Contains(out, leakedCheckFailedNote) {
			t.Errorf("output:\n%s", out)
		}
	})
}

// restore-volume reads the live record and list separately too: an intact list declares the snapshot's
// key leaked although the record is corrupt, and refuses an encryption_key it lists.
func TestRestoreVolumeReadsTheListAndRecordSeparately(t *testing.T) {
	t.Run("warned by the list", func(t *testing.T) {
		cfgPath, dataDir, id, calls := restoreVolumeHost(t, rotOldKey)
		restoreLiveLeaked(t, dataDir, leakedKeys{keyFingerprint(rotOldKey): true}, nil)
		restoreLeakRecord(t, dataDir, nil, `{"from":"x"}`)
		out := restoreVolumeOutput(t, cfgPath, id)
		if !strings.Contains(out, leakedBackupWarning) || strings.Contains(out, leakedCheckFailedNote) || len(*calls) != 1 {
			t.Errorf("calls %v, output:\n%s", *calls, out)
		}
	})
	t.Run("warned by the record", func(t *testing.T) {
		cfgPath, dataDir, id, calls := restoreVolumeHost(t, rotOldKey)
		restoreLeakRecord(t, dataDir, leakedChange(), "")
		fix2PutRawList(t, dataDir, `null`)
		out := restoreVolumeOutput(t, cfgPath, id)
		if !strings.Contains(out, leakedBackupWarning) || strings.Contains(out, leakedCheckFailedNote) || len(*calls) != 1 {
			t.Errorf("calls %v, output:\n%s", *calls, out)
		}
	})
	t.Run("encryption_key listed, the record corrupt: refused", func(t *testing.T) {
		cfgPath, dataDir, id, calls := restoreVolumeHost(t, rotNewKey)
		restoreLiveLeaked(t, dataDir, leakedKeys{keyFingerprint(rotNewKey): true}, nil)
		restoreLeakRecord(t, dataDir, nil, `{"from":"x"}`)
		var out bytes.Buffer
		err := restoreVolumeRun(context.Background(), []string{"--config", cfgPath, "--backup", id, "--force"}, &out)
		if !errors.Is(err, errLeakedKeyCurrent) || !strings.HasSuffix(err.Error(), "(the volume was NOT touched); "+restoreLeakedKeyHint) || len(*calls) != 0 {
			t.Errorf("err = %v, calls %v\n%s", err, *calls, out.String())
		}
	})
	t.Run("both unreadable: the could-not-check note names both", func(t *testing.T) {
		cfgPath, dataDir, id, calls := restoreVolumeHost(t, rotOldKey)
		restoreLeakRecord(t, dataDir, nil, `{}`)
		fix2PutRawList(t, dataDir, `null`)
		out := restoreVolumeOutput(t, cfgPath, id)
		if !strings.Contains(out, leakedCheckFailedNote+" (the live database's "+leakedRecordPart+" and its "+leakedListPart+" can't be read: ") || len(*calls) != 1 {
			t.Errorf("calls %v, output:\n%s", *calls, out)
		}
	})
}

// The way out of a corrupt list (owner decision 4, round 2): restore a state backup made before it, then
// start. The restore says the list was not copied, with the flag advice; with the flag set when
// encryption_key_previous is a leaked key, the start runs the pass of a change after a leak.
func TestCorruptListWayOut(t *testing.T) {
	t.Run("encryption_key alone", func(t *testing.T) {
		archive := restoreBackupWith(t, rotOldKey, func(db *store.DB) {
			if err := initSentinel(cipherOf(t, rotOldKey, nil), db); err != nil {
				t.Fatal(err)
			}
		})
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		fix2PutRawList(t, dataDir, `null`)
		if _, err := serveStart(t, cfgPath, dataDir); !errors.Is(err, errLeakedKeysCorrupt) {
			t.Fatalf("start: %v", err)
		}
		out := restoreLeakOutput(t, cfgPath, archive)
		// Round 3: no flag advice without encryption_key_previous (there is no key for it to declare).
		if !strings.Contains(out, fix2NotCopied(leakedListPart, false)) || strings.Contains(out, leakedFlagAdvice) {
			t.Errorf("output:\n%s", out)
		}
		if log, err := serveStart(t, cfgPath, dataDir); err != nil {
			t.Errorf("start after the restore: %v\n%s", err, log.String())
		}
	})
	t.Run("encryption_key_previous a leaked key, the flag set", func(t *testing.T) {
		archive := restoreBackupWith(t, rotOldKey, func(db *store.DB) {
			if err := initSentinel(cipherOf(t, rotOldKey, nil), db); err != nil {
				t.Fatal(err)
			}
		})
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		fix2PutRawList(t, dataDir, `["x"]`)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		setLeakFlag(t, cfgPath, true)
		if _, err := serveStart(t, cfgPath, dataDir); !errors.Is(err, errLeakedKeysCorrupt) {
			t.Fatalf("start: %v", err)
		}
		out := restoreLeakOutput(t, cfgPath, archive)
		if !strings.Contains(out, leakedBackupWarning) || !strings.Contains(out, fix2NotCopied(leakedListPart, false)) {
			t.Errorf("output:\n%s", out)
		}
		log, err := serveStart(t, cfgPath, dataDir)
		if err != nil || !strings.Contains(log.String(), leakDoneMsg) {
			t.Errorf("start after the restore: %v\n%s", err, log.String())
		}
		if got := restoreListOf(t, dataDir); !got[keyFingerprint(rotOldKey)] {
			t.Errorf("list %v; want the leaked key", got)
		}
	})
}

// restore's and restore-volume's refusals of a leaked encryption_key end with running the command again,
// never with a restart (item 7, round 2).
func TestRestoreRefusalHintEndsWithRunningItAgain(t *testing.T) {
	if !strings.HasSuffix(restoreLeakedKeyHint, "run this command again") || strings.Contains(restoreLeakedKeyHint, restartCommand) {
		t.Errorf("hint %q", restoreLeakedKeyHint)
	}
	cfgPath, dataDir := cliHost(t)
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	restoreLiveLeaked(t, dataDir, leakedKeys{restoreFpA: true}, nil)
	archive := restoreBackupWith(t, rotNewKey, func(db *store.DB) { restorePutLeaked(t, db, leakedKeys{keyFingerprint(rotNewKey): true}, "") })
	fix2WantRestoreRefused(t, cfgPath, dataDir, archive, "in the backup: encryption_key is a key declared leaked (nothing was replaced); "+restoreLeakedKeyHint)
}
