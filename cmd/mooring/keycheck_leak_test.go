package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
)

// The record of a change after a leak: the four states parse, the two leaked states only with leaked
// set; any other state is a corrupt record, never "no record".
func TestParseKeyChangeStates(t *testing.T) {
	from, to := keyFingerprint(rotOldKey), keyFingerprint(rotNewKey)
	rec := func(state string, leaked bool) string {
		b, err := json.Marshal(keyChange{From: from, To: to, State: state, Leaked: leaked})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, ok := range []struct {
		raw   string
		state string
		leak  bool
	}{
		{rec(keyChangeMoving, false), keyChangeMoving, false},
		{rec(keyChangeDone, false), keyChangeDone, false},
		{rec(keyChangeMovingLeaked, true), keyChangeMovingLeaked, true},
		{rec(keyChangeDoneLeaked, true), keyChangeDoneLeaked, true},
		// "done" with leaked kept: a change after a leak once the leaked key is no longer configured.
		{rec(keyChangeDone, true), keyChangeDone, true},
		{`{"from":"` + from + `","to":"` + to + `","state":"moving-leaked","leaked":true}`, keyChangeMovingLeaked, true},
	} {
		got, err := parseKeyChange(ok.raw)
		if err != nil || got == nil || *got != (keyChange{From: from, To: to, State: ok.state, Leaked: ok.leak}) {
			t.Errorf("%s: %+v, %v", ok.raw, got, err)
		}
	}
	for _, bad := range []string{
		rec(keyChangeMovingLeaked, false),
		rec(keyChangeDoneLeaked, false),
		`{"from":"` + from + `","to":"` + to + `","state":"moving-leaked"}`,
		`{"from":"` + from + `","to":"` + to + `","state":"done-leaked","leaked":false}`,
		rec("leaked", true),
		rec("Moving", false),
		rec("done-Leaked", true),
		rec("", true),
		rec("half", false),
	} {
		if got, err := parseKeyChange(bad); !errors.Is(err, errKeyChangeCorrupt) {
			t.Errorf("%s: %+v, %v; want the corrupt record", bad, got, err)
		}
	}
}

// newKeyChange's states, and the predicates over them.
func TestNewKeyChangeStates(t *testing.T) {
	for _, tc := range []struct {
		leaked, done bool
		state        string
	}{
		{false, false, keyChangeMoving},
		{false, true, keyChangeDone},
		{true, false, keyChangeMovingLeaked},
		{true, true, keyChangeDoneLeaked},
	} {
		rec := newKeyChange(rotOldKey, rotNewKey, tc.leaked, tc.done)
		want := keyChange{From: keyFingerprint(rotOldKey), To: keyFingerprint(rotNewKey), State: tc.state, Leaked: tc.leaked}
		if rec != want {
			t.Errorf("leaked %v done %v: %+v, want %+v", tc.leaked, tc.done, rec, want)
		}
		if rec.moving() == tc.done || rec.done() != tc.done {
			t.Errorf("%s: moving %v done %v", rec.State, rec.moving(), rec.done())
		}
	}
	var none *keyChange
	if none.moving() || none.done() {
		t.Error("no record is neither moving nor done")
	}
}

// previousLeaked: the flag, or a record of a change from that same key declared leaked; never without a
// previous key. signaturePrevious is the previous key exactly when it is not declared leaked.
func TestPreviousLeakedAndSignaturePrevious(t *testing.T) {
	leakedFrom := func(from []byte) *keyChange {
		r := newKeyChange(from, rotNewKey, true, true)
		return &r
	}
	routine := newKeyChange(rotOldKey, rotNewKey, false, true)
	cases := []struct {
		name   string
		flag   bool
		rec    *keyChange
		prev   []byte
		leaked bool
	}{
		{"flag", true, nil, rotOldKey, true},
		{"flag, routine record", true, &routine, rotOldKey, true},
		{"record leaked from prev", false, leakedFrom(rotOldKey), rotOldKey, true},
		{"record leaked from another key", false, leakedFrom(rotOtherKey), rotOldKey, false},
		{"routine record", false, &routine, rotOldKey, false},
		{"no flag, no record", false, nil, rotOldKey, false},
		{"flag without prev", true, leakedFrom(rotOldKey), nil, false},
		{"record without prev", false, leakedFrom(rotOldKey), nil, false},
	}
	for _, tc := range cases {
		cfg := &config.Config{EncryptionKeyPreviousLeaked: tc.flag}
		if got := previousLeaked(cfg, keyState{rec: tc.rec}, tc.prev); got != tc.leaked {
			t.Errorf("%s: previousLeaked %v", tc.name, got)
		}
		sig := signaturePrevious(cfg, keyState{rec: tc.rec}, tc.prev)
		switch {
		case tc.leaked && sig != nil:
			t.Errorf("%s: signaturePrevious gives the leaked key", tc.name)
		case !tc.leaked && string(sig) != string(tc.prev):
			t.Errorf("%s: signaturePrevious %x, want the previous key", tc.name, sig)
		}
	}
}

// readKeyChangeFile reads the record read-only: none for a missing database or row, the record for a
// row, an error for a corrupt one.
func TestReadKeyChangeFile(t *testing.T) {
	ctx := context.Background()
	if rec, err := readKeyChangeFile(ctx, filepath.Join(t.TempDir(), "mooring.db")); rec != nil || err != nil {
		t.Errorf("no database: %+v, %v", rec, err)
	}
	dataDir := t.TempDir()
	openTestDB(t, dataDir).Close()
	path := filepath.Join(dataDir, "mooring.db")
	if rec, err := readKeyChangeFile(ctx, path); rec != nil || err != nil {
		t.Errorf("no record: %+v, %v", rec, err)
	}
	db := openTestDB(t, dataDir)
	want := newKeyChange(rotOldKey, rotNewKey, true, false)
	if err := writeKeyChange(db, want); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if rec, err := readKeyChangeFile(ctx, path); err != nil || rec == nil || *rec != want {
		t.Errorf("record: %+v, %v", rec, err)
	}
	db = openTestDB(t, dataDir)
	if _, err := db.Exec(`UPDATE settings SET value = ? WHERE key = ?`, `{"from":"x"}`, keyChangeSetting); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if rec, err := readKeyChangeFile(ctx, path); !errors.Is(err, errKeyChangeCorrupt) {
		t.Errorf("corrupt record: %+v, %v", rec, err)
	}
}

// olderVersionRecord is the record check of Mooring v0.36.0 to v0.40.0: unknown fields ignored, the
// state "moving" or "done", anything else corrupt (they refuse to start).
func olderVersionRecord(raw string) (state string, ok bool) {
	var r struct{ From, To, State string }
	if err := json.Unmarshal([]byte(raw), &r); err != nil || (r.State != "moving" && r.State != "done") {
		return "", false
	}
	return r.State, true
}

// The downgrade guard: while a change after a leak is in progress, or done with the leaked key still
// configured, older versions refuse the record; once a start without encryption_key_previous has
// recorded it as plain "done", they read it again.
func TestOlderVersionsRefuseALeakedRecord(t *testing.T) {
	for _, tc := range []struct {
		rec keyChange
		ok  bool
	}{
		{newKeyChange(rotOldKey, rotNewKey, true, false), false},
		{newKeyChange(rotOldKey, rotNewKey, true, true), false},
		{keyChange{From: keyFingerprint(rotOldKey), To: keyFingerprint(rotNewKey), State: keyChangeDone, Leaked: true}, true},
		{newKeyChange(rotOldKey, rotNewKey, false, false), true},
		{newKeyChange(rotOldKey, rotNewKey, false, true), true},
	} {
		b, err := json.Marshal(tc.rec)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := olderVersionRecord(string(b)); ok != tc.ok {
			t.Errorf("%s: an older version reads it %v, want %v", b, ok, tc.ok)
		}
	}
}

// signaturePreviousFile reads the record and the list of keys declared leaked also with
// encryption_key_previous_leaked set: a corrupt one is an error, never "trust no previous key" (serve would
// refuse that database). Without encryption_key_previous nothing is read.
func TestSignaturePreviousFileCorrupt(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		key, value string
		want       error
	}{
		{keyChangeSetting, `{"from":"x"}`, errKeyChangeCorrupt},
		{leakedKeysSetting, `["x"]`, errLeakedKeysCorrupt},
		{leakedKeysSetting, `{`, errLeakedKeysCorrupt},
	} {
		dataDir := t.TempDir()
		db := openTestDB(t, dataDir)
		if _, err := db.Exec(upsertSetting, tc.key, tc.value); err != nil {
			t.Fatal(err)
		}
		db.Close()
		path := filepath.Join(dataDir, "mooring.db")
		for _, flag := range []bool{true, false} {
			cfg := &config.Config{EncryptionKey: b64(rotNewKey), EncryptionKeyPrevious: b64(rotOldKey), EncryptionKeyPreviousLeaked: flag}
			if sig, err := signaturePreviousFile(ctx, cfg, path); !errors.Is(err, tc.want) || sig != nil {
				t.Errorf("%s %s, flag %v: %x, %v; want %v", tc.key, tc.value, flag, sig, err, tc.want)
			}
		}
		cfg := &config.Config{EncryptionKey: b64(rotNewKey), EncryptionKeyPreviousLeaked: true}
		if sig, err := signaturePreviousFile(ctx, cfg, path); err != nil || sig != nil {
			t.Errorf("%s without a previous key: %x, %v", tc.key, sig, err)
		}
	}
}
