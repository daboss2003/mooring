package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
)

// The stored dashboard settings during a key change after a leak (owner decision 2026-12-25): a
// version that verifies only under encryption_key_previous, declared leaked, is not used (it may have
// been forged with that key) until the operator reviews it (`settings show`) and accepts it
// (`settings restore ID --unverified --yes`), which stores it again signed with encryption_key.

// settingsLeakedText says that version id of the stored settings is signed with a key declared leaked.
func settingsLeakedText(id int64) string {
	return fmt.Sprintf("the stored dashboard settings (version %d) are signed with encryption_key_previous, which is declared leaked", id)
}

// settingsLeakedAccept is how version id is reviewed and accepted.
func settingsLeakedAccept(id int64) string {
	return fmt.Sprintf("review them with sudo mooring settings show %d, then accept them with sudo mooring settings restore %d --unverified --yes", id, id)
}

// settingsLeakNote is settingsLeakCheck's note about version id.
func settingsLeakNote(id int64) string {
	return settingsLeakedText(id) + fmt.Sprintf(": after the restart the service does not use them, and runs on config.yaml and the defaults alone, "+
		"until they are reviewed and accepted (sudo mooring settings show %d, then sudo mooring settings restore %d --unverified --yes)", id, id)
}

// settingsSignedByLeaked reports whether version id on st (a store given sigPrev, signaturePrevious)
// verifies under prev, encryption_key_previous, which signaturePrevious dropped because it is declared
// leaked. false when there is no such key or it was not dropped.
func settingsSignedByLeaked(ctx context.Context, st *settingsstore.Store, id int64, prev, sigPrev []byte) (bool, error) {
	if id == 0 || prev == nil || sigPrev != nil {
		return false, nil
	}
	_, who, err := st.GetUnverified(ctx, id, prev)
	if err != nil {
		return false, err
	}
	return who == settingsstore.SignedByOther, nil
}

// leakedSettingsVersion is the id of the newest stored settings version on db when, for the keys of
// file and db's key-change record, it verifies only under encryption_key_previous and that key is
// declared leaked; 0 otherwise. It only reads.
func leakedSettingsVersion(ctx context.Context, file *config.Config, db *store.DB) (int64, error) {
	cur, prev, err := configKeys(file)
	if err != nil || prev == nil {
		return 0, err
	}
	ks, err := readKeyState(db)
	if err != nil {
		return 0, err
	}
	sigPrev := signaturePrevious(file, ks, prev)
	if sigPrev != nil {
		return 0, nil
	}
	var one int
	switch err := db.QueryRowContext(ctx, `SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings_versions'`).Scan(&one); {
	case errors.Is(err, sql.ErrNoRows):
		return 0, nil // a database from before the settings table: nothing stored
	case err != nil:
		return 0, err
	}
	st, err := settingsstore.New(db, cur, sigPrev)
	if err != nil {
		return 0, err
	}
	v, err := st.Latest(ctx)
	if !errors.Is(err, settingsstore.ErrTampered) {
		return 0, err
	}
	leaked, err := settingsSignedByLeaked(ctx, st, v.ID, prev, sigPrev)
	if err != nil || !leaked {
		return 0, err
	}
	return v.ID, nil
}

// settingsLeakCheck is `mooring verify-key`'s check before a restart into a key change after a leak:
// what a start with config.yaml at configPath would do with the stored dashboard settings on db,
// read-only. `mooring config edit` (readSettingsReadOnly, which judges an edited copy without a database
// handle; settingsState.checkLeaked) and the dashboard's Restart (serveRestart.check, on the store it
// builds; settingsSignedByLeaked) make the same judgement on their own reads.
//
// note is non-empty when the newest stored settings version would not be used after the restart: it
// verifies only under encryption_key_previous, which is declared leaked (signaturePrevious). err is
// non-nil when the service would then not start, because config.yaml and the defaults alone are
// refused; it names the keys config.yaml must set. Both are empty when no key is declared leaked.
func settingsLeakCheck(ctx context.Context, configPath string, db *store.DB) (note string, err error) {
	file, raw, err := loadFileAndRaw(configPath)
	if err != nil {
		return "", fmt.Errorf("the service would not start: %s", errorLine(err))
	}
	id, err := leakedSettingsVersion(ctx, file, db)
	if err != nil || id == 0 {
		return "", err
	}
	note = settingsLeakNote(id)
	// The check serve's settings step makes (startServeSettings) when the newest version is not used.
	_, src, _, ferr := config.EffectiveAtStart(raw, nil, configPath)
	if ferr == nil {
		return note, nil
	}
	fix := "fix config.yaml before the restart (" + checkCommand + " says why)"
	if missing := settingsMissingKeys(ferr, src); len(missing) > 0 {
		fix = "set " + andList(missing) + " in config.yaml before the restart"
	}
	return note, fmt.Errorf("the service would not start after the restart: %s, so they are not used, and config.yaml with the defaults alone is refused: %s; %s",
		settingsLeakedText(id), strings.Join(problemLines(ferr), "; "), fix)
}
