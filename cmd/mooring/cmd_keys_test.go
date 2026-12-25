package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
)

// A memory cost past what argon2id takes (KiB in 32 bits) is refused, never wrapped around to a
// smaller one: 4194304 MiB would be 0 and 4194305 MiB would be 1 MiB.
func TestHashOwnerPasswordMemoryBounds(t *testing.T) {
	const pw = "correct horse battery"
	for _, mib := range []uint{0, maxArgon2MemMiB + 1, maxArgon2MemMiB + 2} {
		if h, err := hashOwnerPassword(pw, mib); err == nil || !strings.Contains(err.Error(), "--memory-mib must be from 1 to 4194303") {
			t.Errorf("%d MiB: hash %q, err %v; want the bound refused", mib, h, err)
		}
	}
	h, err := hashOwnerPassword(pw, defaultArgon2MemMiB)
	if err != nil || !strings.Contains(h, "$m=19456,") {
		t.Errorf("default: hash %q, err %v; want m=19456", h, err)
	}
}

// verify-key on a change after a leak: it says so while the change runs and once it is complete, and
// a change declared leaked after a routine change of the same keys completed is not complete yet. It
// writes nothing and exits 0. (settingsLeakCheck: no settings versions here, so no note.)
func TestVerifyKeyLeakLines(t *testing.T) {
	const (
		movingLeaked = "verify-key: the key change after a leak has not finished: start the service with encryption_key set to the new key and encryption_key_previous to the old key (the configured keys are the change's two keys).\n"
		doneLeaked   = "verify-key: OK, the key change after a leak is complete; encryption_key_previous is no longer needed by the database.\n" +
			"Before you remove it and encryption_key_previous_leaked from config.yaml: change the values the start log lists at their source and enter them again, review the dashboard settings, and deploy the apps it lists. " +
			"If Mooring runs its own Caddy build and you did not run sudo mooring setup --yes before the restart, run it now. " +
			"Keep a copy of the old key offline while backups or security-log archives made with it are kept.\n"
		notRecordedLeaked = "verify-key: the key change after a leak is not recorded as finished: start the service once with encryption_key_previous set; the start log says when it is complete.\n"
		complete          = "verify-key: OK — the key change is complete; encryption_key_previous is no longer needed.\nRemove it from config.yaml, and keep a copy offline while backups or security-log archives made with it are kept.\n"
	)
	routineDone := keyChange{From: keyFingerprint(rotOldKey), To: keyFingerprint(rotNewKey), State: keyChangeDone}
	cases := []struct {
		name      string
		checkKey  []byte
		rec       keyChange
		cur, prev []byte
		flag      bool
		want      string
	}{
		{"moving-leaked, finishing", rotOldKey, newKeyChange(rotOldKey, rotNewKey, true, false), rotNewKey, rotOldKey, false, movingLeaked},
		{"moving-leaked, flag set", rotOldKey, newKeyChange(rotOldKey, rotNewKey, true, false), rotNewKey, rotOldKey, true, movingLeaked},
		{"done-leaked", rotNewKey, newKeyChange(rotOldKey, rotNewKey, true, true), rotNewKey, rotOldKey, false, doneLeaked},
		{"done-leaked, flag set", rotNewKey, newKeyChange(rotOldKey, rotNewKey, true, true), rotNewKey, rotOldKey, true, doneLeaked},
		{"routine change done, then declared leaked", rotNewKey, routineDone, rotNewKey, rotOldKey, true, notRecordedLeaked + verifyKeyWillDeclare + "\n"},
		{"routine change done", rotNewKey, routineDone, rotNewKey, rotOldKey, false, complete},
		{"done-leaked, previous removed", rotNewKey, newKeyChange(rotOldKey, rotNewKey, true, true), rotNewKey, nil, false, "verify-key: OK — key matches the DB\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, tc.checkKey)
			putLeakedRecord(t, dataDir, tc.rec)
			setKeys(t, cfgPath, tc.cur, tc.prev)
			if tc.flag {
				setLeakFlag(t, cfgPath, true)
			}
			before := settingsSnapshot(t, dataDir)
			var err error
			out := captureStdout(t, func() { err = cmdVerifyKey([]string{"--config", cfgPath}) })
			if err != nil || out != tc.want {
				t.Errorf("err %v, output %q\nwant %q", err, out, tc.want)
			}
			if settingsSnapshot(t, dataDir) != before {
				t.Error("verify-key wrote settings")
			}
		})
	}
}

// Without encryption_key_previous, verify-key prints the start's gap line for values that don't open with
// encryption_key (older environment versions on a line of their own) and still exits 0: the service
// starts. With encryption_key_previous set there is no such line.
func TestVerifyKeyGapLine(t *testing.T) {
	const ok = "verify-key: OK — key matches the DB\n"
	t.Run("a value under another key", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		envUnder(t, dataDir, "shop", "under-k2", cipherOf(t, rotNewKey, nil))
		var err error
		out := captureStdout(t, func() { err = cmdVerifyKey([]string{"--config", cfgPath}) })
		want := ok + "verify-key: warning: " + gapOneEnvSummary + "\n"
		if err != nil || out != want {
			t.Errorf("err %v, output %q\nwant %q", err, out, want)
		}
	})
	t.Run("an older environment version", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		envUnder(t, dataDir, "shop", "v1", cipherOf(t, rotNewKey, nil))
		envUnder(t, dataDir, "shop", "v2", cipherOf(t, rotOldKey, nil))
		var err error
		out := captureStdout(t, func() { err = cmdVerifyKey([]string{"--config", cfgPath}) })
		want := ok + "verify-key: note: 1 older environment version doesn't open with encryption_key: a rollback to one of them fails. If you changed encryption_key, set encryption_key_previous to the old key and restart.\n"
		if err != nil || out != want {
			t.Errorf("err %v, output %q\nwant %q", err, out, want)
		}
	})
	t.Run("clean", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		envUnder(t, dataDir, "shop", "v1", cipherOf(t, rotOldKey, nil))
		var err error
		if out := captureStdout(t, func() { err = cmdVerifyKey([]string{"--config", cfgPath}) }); err != nil || out != ok {
			t.Errorf("err %v, output %q", err, out)
		}
	})
	t.Run("previous set", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		envUnder(t, dataDir, "shop", "v1", cipherOf(t, rotOtherKey, nil))
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		var err error
		out := captureStdout(t, func() { err = cmdVerifyKey([]string{"--config", cfgPath}) })
		if err != nil || strings.Contains(out, "doesn't open") {
			t.Errorf("err %v, output %q", err, out)
		}
	})
}

// verify-key prints the check of the Mooring-owned Caddy build before a restart (caddyRestartNote): here
// a record of installed builds signed with encryption_key_previous, which is declared leaked.
func TestVerifyKeyCaddyRestartNote(t *testing.T) {
	f := newLeakFixture(t)
	if f.caddySums == "" {
		t.Skip("no Caddy build record as root")
	}
	setKeys(t, f.cfgPath, rotNewKey, rotOldKey)
	setLeakFlag(t, f.cfgPath, true)
	cfg, err := config.Load(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	note := caddyRestartNote(context.Background(), cfg, filepath.Join(f.dataDir, "mooring.db"))
	if note == "" {
		t.Fatal("caddyRestartNote gives no note for a record signed with a key declared leaked")
	}
	if out, err := verifyKey(t, f.cfgPath); err != nil || !strings.Contains(out, "\nverify-key: "+note+"\n") {
		t.Errorf("verify-key %q, %v; want the note %q", out, err, note)
	}
}
