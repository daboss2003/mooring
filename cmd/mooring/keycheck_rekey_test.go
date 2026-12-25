package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
)

// The keys of a key change in these tests: cliHost's key is the old one.
var (
	rotOldKey   = make([]byte, 32)               // K1: cliHost's encryption_key
	rotNewKey   = bytes.Repeat([]byte{9}, 32)    // K2: encryption_key after the change
	rotOtherKey = bytes.Repeat([]byte{0xA5}, 32) // K3: a key this database never had
)

func b64(k []byte) string { return base64.StdEncoding.EncodeToString(k) }

// setKeys gives cliHost's config.yaml cur as encryption_key and, when prev isn't nil, prev as
// encryption_key_previous.
func setKeys(t *testing.T, cfgPath string, cur, prev []byte) {
	t.Helper()
	raw := mustReadFile(t, cfgPath)
	var keep []string
	found := false
	for _, l := range strings.SplitAfter(raw, "\n") {
		switch {
		case strings.HasPrefix(l, "encryption_key_previous:"):
		case strings.HasPrefix(l, "encryption_key:"):
			found = true
		default:
			keep = append(keep, l)
		}
	}
	if !found {
		t.Fatal("fixture: no encryption_key in config.yaml")
	}
	y := strings.Join(keep, "") + fmt.Sprintf("encryption_key: %q\n", b64(cur))
	if prev != nil {
		y += fmt.Sprintf("encryption_key_previous: %q\n", b64(prev))
	}
	if err := os.WriteFile(cfgPath, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(cfgPath); err != nil {
		t.Fatalf("fixture: %v", err)
	}
}

func cipherOf(t *testing.T, cur, prev []byte) *secret.Cipher {
	t.Helper()
	c, err := secret.NewCipher(cur, prev)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func openTestDB(t *testing.T, dataDir string) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(dataDir, "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// sealKeyCheck stores the key check of dataDir's database (which has none) under key.
func sealKeyCheck(t *testing.T, dataDir string, key []byte) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if err := initSentinel(cipherOf(t, key, nil), db); err != nil {
		t.Fatalf("fixture: key check: %v", err)
	}
}

// settingsRow is the settings row key of dataDir's database, as it is stored.
func settingsRow(t *testing.T, dataDir, key string) (string, bool) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	var v string
	err := db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if err != nil {
		return "", false
	}
	return v, true
}

// keyCheckRow is the stored key check, as it is in the database.
func keyCheckRow(t *testing.T, dataDir string) string {
	t.Helper()
	v, ok := settingsRow(t, dataDir, keyCheckSetting)
	if !ok {
		t.Fatal("no key check")
	}
	return v
}

// keyCheckUnder reports whether the stored key check opens under key alone.
func keyCheckUnder(t *testing.T, dataDir string, key []byte) bool {
	t.Helper()
	blob, err := base64.StdEncoding.DecodeString(keyCheckRow(t, dataDir))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := cipherOf(t, key, nil).Open(blob)
	return err == nil && string(pt) == keyCheckPlaintext
}

// recordOf is dataDir's key-change record (nil: none).
func recordOf(t *testing.T, dataDir string) *keyChange {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	rec, err := readKeyChange(db)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// wantRecord fails unless dataDir's key-change record is from → to in state.
func wantRecord(t *testing.T, dataDir string, from, to []byte, state string) {
	t.Helper()
	got := recordOf(t, dataDir)
	want := keyChange{From: keyFingerprint(from), To: keyFingerprint(to), State: state}
	if got == nil || *got != want {
		t.Errorf("key-change record %+v; want %+v", got, want)
	}
}

func putRecord(t *testing.T, dataDir string, from, to []byte, state string) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if err := writeKeyChange(db, keyChange{From: keyFingerprint(from), To: keyFingerprint(to), State: state}); err != nil {
		t.Fatal(err)
	}
}

// settingsSnapshot is every settings row, for "wrote nothing" checks.
func settingsSnapshot(t *testing.T, dataDir string) string {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	rows, err := db.Query(`SELECT key, value FROM settings ORDER BY key`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s=%s\n", k, v)
	}
	return b.String()
}

// The fingerprint is pinned: records written by one version are read by the next.
func TestKeyFingerprint(t *testing.T) {
	if got := keyFingerprint(rotOldKey); got != "eb5d9ad7a40403a1c0434a42cb881db9936cb1964fc228184ff41bbc1f084689" {
		t.Errorf("fingerprint of the zero key %s", got)
	}
	if got := keyFingerprint(rotNewKey); got != "66093c4d52cbed935491cbaf3d7ae1fb293ae3ca2ff424c9ae5032d6e7b0e3e8" {
		t.Errorf("fingerprint of K2 %s", got)
	}
}

// A record this version does not write is an error, never "no record".
func TestReadKeyChangeRefusesACorruptRecord(t *testing.T) {
	fp := keyFingerprint(rotOldKey)
	for _, v := range []string{
		`not json`,
		`{"from":"` + fp + `","to":"` + fp + `","state":"half"}`,
		`{"from":"` + strings.ToUpper(fp) + `","to":"` + fp + `","state":"done"}`,
		`{"from":"abc","to":"` + fp + `","state":"moving"}`,
		`{"to":"` + fp + `","state":"moving"}`,
	} {
		dataDir := t.TempDir()
		db := openTestDB(t, dataDir)
		if _, err := db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?)`, keyChangeSetting, v); err != nil {
			t.Fatal(err)
		}
		rec, err := readKeyChange(db)
		db.Close()
		if err == nil {
			t.Errorf("%s: read as %+v; want an error", v, rec)
		}
	}
}

// The key check reads the stored check and says which key opened it; it never writes, not even into a
// database that has none.
func TestKeyCheckNeverWrites(t *testing.T) {
	cases := []struct {
		name      string
		stored    []byte // the key the check is under; nil: none
		cur, prev []byte
		want      sentinelResult
		mismatch  bool
	}{
		{"under encryption_key", rotNewKey, rotNewKey, nil, sentinelOK, false},
		{"under encryption_key, previous set", rotNewKey, rotNewKey, rotOldKey, sentinelOK, false},
		{"under encryption_key_previous", rotOldKey, rotNewKey, rotOldKey, sentinelPrevious, false},
		{"under the old key, no previous", rotOldKey, rotNewKey, nil, 0, true},
		{"under neither", rotOtherKey, rotNewKey, rotOldKey, 0, true},
		{"none", nil, rotNewKey, rotOldKey, sentinelAbsent, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			if tc.stored != nil {
				sealKeyCheck(t, dataDir, tc.stored)
			}
			before := settingsSnapshot(t, dataDir)
			db := openTestDB(t, dataDir)
			res, err := checkSentinel(cipherOf(t, tc.cur, tc.prev), db)
			db.Close()
			switch {
			case tc.mismatch && !errors.Is(err, errKeyMismatch):
				t.Errorf("got %v, %v; want the key mismatch", res, err)
			case !tc.mismatch && (err != nil || res != tc.want):
				t.Errorf("got %v, %v; want %v", res, err, tc.want)
			}
			if settingsSnapshot(t, dataDir) != before {
				t.Error("the key check wrote to the database")
			}
		})
	}
}

// finishKeyChange stores the key check under encryption_key and the record "done" in one transaction:
// when it fails between the two writes, both stay as they were.
func TestFinishKeyChangeIsOneTransaction(t *testing.T) {
	dataDir := t.TempDir()
	sealKeyCheck(t, dataDir, rotOldKey)
	putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
	before := keyCheckRow(t, dataDir)
	move := keyChange{From: keyFingerprint(rotOldKey), To: keyFingerprint(rotNewKey), State: keyChangeMoving}
	c := cipherOf(t, rotNewKey, rotOldKey)

	finishKeyChangeHook = func() error { return errors.New("disk I/O error") }
	t.Cleanup(func() { finishKeyChangeHook = nil })
	db := openTestDB(t, dataDir)
	err := finishKeyChange(c, db, move)
	db.Close()
	if err == nil {
		t.Fatal("the failed finish returned no error")
	}
	if keyCheckRow(t, dataDir) != before {
		t.Error("the key check was stored by a finish that failed")
	}
	wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)

	finishKeyChangeHook = nil
	db = openTestDB(t, dataDir)
	err = finishKeyChange(c, db, move)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !keyCheckUnder(t, dataDir, rotNewKey) {
		t.Error("the key check is not under encryption_key")
	}
	wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
}

// The CLIs that open the database read the key check and leave the settings as they are: verify-key,
// token and secret import write neither the key check (also into a database that has none) nor the
// key-change record.
func TestCLIsLeaveTheKeyCheckAlone(t *testing.T) {
	envPath := filepath.Join(t.TempDir(), "app.env")
	if err := os.WriteFile(envPath, []byte("LOG_LEVEL=info\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runs := []struct {
		name string
		run  func(cfgPath string) error
	}{
		{"verify-key", func(p string) error { return cmdVerifyKey([]string{"--config", p}) }},
		{"token list", func(p string) error { return cmdTokenList([]string{"--config", p}) }},
		{"secret import", func(p string) error {
			return cmdSecretImport([]string{"--config", p, "--slug", "shop", "--from", envPath})
		}},
	}
	for _, r := range runs {
		for _, setup := range []string{"current", "previous", "none"} {
			t.Run(r.name+", key check "+setup, func(t *testing.T) {
				cfgPath, dataDir := cliHost(t)
				switch setup {
				case "current":
					sealKeyCheck(t, dataDir, rotOldKey) // cliHost's encryption_key
				case "previous":
					sealKeyCheck(t, dataDir, rotOldKey)
					setKeys(t, cfgPath, rotNewKey, rotOldKey)
				default:
					db := openTestDB(t, dataDir)
					db.Close()
				}
				before := settingsSnapshot(t, dataDir)
				var err error
				captureStdout(t, func() { err = r.run(cfgPath) })
				// secret import refuses while encryption_key_previous is set and no completed change is
				// recorded (TestSecretImportFollowsTheKeyChangeRecord); it must still write nothing.
				if refused := r.name == "secret import" && setup == "previous"; refused != (err != nil) {
					t.Fatalf("%s: err = %v, want refused=%v", r.name, err, refused)
				}
				if after := settingsSnapshot(t, dataDir); after != before {
					t.Errorf("%s wrote settings:\nbefore %s\nafter  %s", r.name, before, after)
				}
			})
		}
	}
}

// verify-key says where the key change is, from the key check and the key-change record, writes
// nothing, and exits 0 exactly when serve would start.
func TestVerifyKeyStates(t *testing.T) {
	const (
		complete    = "verify-key: OK — the key change is complete; encryption_key_previous is no longer needed.\nRemove it from config.yaml, and keep a copy offline while backups or security-log archives made with it are kept.\n"
		notRecorded = "verify-key: the key change is not recorded as finished: start the service once with encryption_key_previous set; the start log says when it is complete.\n"
		moving      = "verify-key: the key change has not finished: start the service with encryption_key set to the new key and encryption_key_previous to the old key (the configured keys are the change's two keys).\n"
	)
	type rec struct {
		from, to []byte
		state    string
	}
	cases := []struct {
		name      string
		stored    []byte // the key check's key; nil: none
		record    *rec
		cur, prev []byte
		want      string // the whole output
		wantErr   string
	}{
		{"no key check", nil, nil, rotOldKey, nil, "verify-key: this database has no key check yet; the service stores one at its next start\n", ""},
		{"under encryption_key", rotOldKey, nil, rotOldKey, nil, "verify-key: OK — key matches the DB\n", ""},
		{"after a completed change, previous removed", rotNewKey, &rec{rotOldKey, rotNewKey, keyChangeDone}, rotNewKey, nil, "verify-key: OK — key matches the DB\n", ""},
		{"key change complete", rotNewKey, &rec{rotOldKey, rotNewKey, keyChangeDone}, rotNewKey, rotOldKey, complete, ""},
		// The review's case 1: an older version stored the key check under the new key and moved nothing.
		{"key check under the new key, no record", rotNewKey, nil, rotNewKey, rotOldKey, notRecorded, ""},
		{"key check under the old key, no record", rotOldKey, nil, rotNewKey, rotOldKey, notRecorded, ""},
		{"done record of other keys", rotNewKey, &rec{rotOtherKey, rotNewKey, keyChangeDone}, rotNewKey, rotOldKey, notRecorded, ""},
		// A done record is only believed with the key check under encryption_key: a finish that wrote the
		// record but not the key check (or a hand-edited row) must not say the old key can go.
		{"done record, key check still under the old key", rotOldKey, &rec{rotOldKey, rotNewKey, keyChangeDone}, rotNewKey, rotOldKey, notRecorded, ""},
		{"moving, finishing", rotOldKey, &rec{rotOldKey, rotNewKey, keyChangeMoving}, rotNewKey, rotOldKey, moving, ""},
		// Going back turns the change round: the start goes back to the old key (fix round 4, item 5).
		{"moving, going back", rotOldKey, &rec{rotOldKey, rotNewKey, keyChangeMoving}, rotOldKey, rotNewKey,
			"verify-key: " + verifyKeyBackOut + " (the configured keys are the change's two keys).\n", ""},
		{"moving, previous removed", rotOldKey, &rec{rotOldKey, rotNewKey, keyChangeMoving}, rotOldKey, nil, "",
			"a change of encryption_key has not finished: start the service with encryption_key set to the new key and encryption_key_previous to the old key; the configured keys are not the change's two keys: encryption_key is the old key of the unfinished change, and encryption_key_previous is not set"},
		{"moving, another pair", rotOldKey, &rec{rotOldKey, rotNewKey, keyChangeMoving}, rotOtherKey, rotOldKey, "",
			"a change of encryption_key has not finished: start the service with encryption_key set to the new key and encryption_key_previous to the old key; the configured keys are not the change's two keys: encryption_key is neither key of the unfinished change, and encryption_key_previous is the old key of the unfinished change"},
		{"key changed without previous", rotOldKey, nil, rotNewKey, nil, "",
			"KEY MISMATCH: the configured encryption_key does not match this DB — do NOT start the server; restore the correct key or DB. If you changed encryption_key, set encryption_key_previous to the old key and start the service: it moves the data to the new key"},
		{"neither key", rotOtherKey, nil, rotNewKey, rotOldKey, "",
			"KEY MISMATCH: the configured encryption_key does not match this DB — do NOT start the server; restore the correct key or DB. encryption_key_previous does not match it either"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			db := openTestDB(t, dataDir)
			db.Close()
			if tc.stored != nil {
				sealKeyCheck(t, dataDir, tc.stored)
			}
			if tc.record != nil {
				putRecord(t, dataDir, tc.record.from, tc.record.to, tc.record.state)
			}
			setKeys(t, cfgPath, tc.cur, tc.prev)
			before := settingsSnapshot(t, dataDir)
			var err error
			out := captureStdout(t, func() { err = cmdVerifyKey([]string{"--config", cfgPath}) })
			if settingsSnapshot(t, dataDir) != before {
				t.Error("verify-key wrote settings")
			}
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Errorf("err %v\nwant %s", err, tc.wantErr)
				}
				return
			}
			if err != nil || out != tc.want {
				t.Errorf("err %v, output %q\nwant %q", err, out, tc.want)
			}
		})
	}
}
