package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/rekey"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
)

// The key-check sentinel: a known plaintext sealed under the master key so a
// key/DB mismatch is caught before it silently corrupts the next encrypted write
// (plan §5.1). Shared by `serve` (boot guard, review #21), `verify-key`, `token` and
// `secret import`. None of them writes a stored one: serve stores it again only when a
// key change completes (finishKeyChange), together with the key-change record.
const (
	keyCheckPlaintext = "mooring-key-check-v1"
	keyCheckSetting   = "key_check_enc"
)

// configKeys decodes encryption_key and encryption_key_previous (prev nil when it is not set).
func configKeys(cfg *config.Config) (cur, prev []byte, err error) {
	if cur, err = config.DecodeKey(cfg.EncryptionKey); err != nil {
		return nil, nil, err
	}
	if cfg.EncryptionKeyPrevious != "" {
		if prev, err = config.DecodeKey(cfg.EncryptionKeyPrevious); err != nil {
			return nil, nil, err
		}
	}
	return cur, prev, nil
}

func openCipher(cfg *config.Config) (*secret.Cipher, error) {
	cur, prev, err := configKeys(cfg)
	if err != nil {
		return nil, err
	}
	return secret.NewCipher(cur, prev)
}

// errKeyMismatch: the configured key doesn't open the database's key-check sentinel. serve stops
// without being restarted on it (a restart can't change the key).
var errKeyMismatch = errors.New("KEY MISMATCH: the configured encryption_key does not match this DB — do NOT start the server; restore the correct key or DB")

type sentinelResult int

const (
	sentinelOK       sentinelResult = iota // opens under encryption_key
	sentinelPrevious                       // opens only under encryption_key_previous
	sentinelAbsent                         // the database has none
)

// checkSentinel opens the sentinel under the configured keys and says which one opened it. It never
// writes. A genuinely-absent row (sql.ErrNoRows) is sentinelAbsent; any other read error is returned,
// never treated as first-run (review #22).
func checkSentinel(c *secret.Cipher, db *store.DB) (sentinelResult, error) {
	var stored string
	err := db.QueryRow(`SELECT value FROM settings WHERE key = ?`, keyCheckSetting).Scan(&stored)
	switch {
	case err == nil:
		blob, derr := base64.StdEncoding.DecodeString(stored)
		if derr != nil {
			return 0, fmt.Errorf("key-check sentinel is corrupt: %w", derr)
		}
		pt, oerr := c.Open(blob)
		if oerr != nil || string(pt) != keyCheckPlaintext {
			return 0, errKeyMismatch
		}
		// Which key opened it: Rekey reports a blob that opens only under the previous key as changed.
		// What it sealed again is dropped; this check never writes.
		if _, changed, rerr := c.Rekey(blob); rerr != nil {
			return 0, errKeyMismatch
		} else if changed {
			return sentinelPrevious, nil
		}
		return sentinelOK, nil
	case errors.Is(err, sql.ErrNoRows):
		return sentinelAbsent, nil
	default:
		return 0, fmt.Errorf("reading key-check sentinel: %w", err)
	}
}

// initSentinel stores the sentinel of a database that has none, under encryption_key. Only serve calls
// it (a new database's first start).
func initSentinel(c *secret.Cipher, db *store.DB) error {
	blob, err := c.Seal([]byte(keyCheckPlaintext))
	if err != nil {
		return err
	}
	_, err = db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?)`, keyCheckSetting, base64.StdEncoding.EncodeToString(blob))
	return err
}

// checkKeySentinel is the key check of the CLIs that open the database (`token`, `secret import`):
// either configured key must open the sentinel. It writes nothing: neither the sentinel, also of a
// database that has none, nor the key-change record.
func checkKeySentinel(cfg *config.Config, db *store.DB) error {
	c, err := openCipher(cfg)
	if err != nil {
		return err
	}
	_, err = checkSentinel(c, db)
	return err
}

// checkKeyForSecretWrite is checkKeySentinel for a CLI that writes encrypted values (`secret import`):
// what it seals under encryption_key must not be left behind by a key change. It refuses the keys serve
// would refuse for an unfinished change or as a key declared leaked, and, with encryption_key_previous
// set, any state but a change from that key to encryption_key recorded as done: the service's next start
// finishes it first.
func checkKeyForSecretWrite(cfg *config.Config, db *store.DB) error {
	if err := checkKeySentinel(cfg, db); err != nil {
		return err
	}
	cur, prev, err := configKeys(cfg)
	if err != nil {
		return err
	}
	ks, err := readKeyState(db)
	if err != nil {
		return err
	}
	rec := ks.rec
	if why := keyChangeRefusal(rec, cur, prev); why != nil {
		return fmt.Errorf("%w; %s", why, keyChangeHintFor(ks))
	}
	if hint, why := leakedKeyRefusalFor(cfg, ks, cur, prev); why != nil {
		return fmt.Errorf("%w; %s", why, hint)
	}
	if prev != nil && (!rec.done() || rec.From != keyFingerprint(prev) || rec.To != keyFingerprint(cur)) {
		return errors.New("encryption_key_previous is set and the change to encryption_key is not recorded as complete: start the service (" + restartCommand + ") and wait for its log to say the move is complete, then run this again")
	}
	return nil
}

// The key-change record: the settings row keyChangeSetting holds which change of encryption_key the
// database is in or last completed, as fingerprints of the two keys, never a key. serve writes it
// "moving" before the first step of a key-change pass and "done", in the same transaction as the key
// check, after the last. While it is "moving", serve starts only with the change's two keys
// (keyChangeRefusal).
//
// A change from a key declared leaked (encryption_key_previous_leaked) is recorded with Leaked set, in
// the states "moving-leaked" and "done-leaked" while encryption_key_previous is configured, and "done"
// with Leaked kept once the service starts without it.
const (
	keyChangeSetting = "key_change"
	keyChangeMoving  = "moving"
	keyChangeDone    = "done"
	// Intentional: own states for a change after a leak, not "moving"/"done" with the flag alone.
	// v0.36.0-v0.40.0 refuse a state they don't know ("the key-change record in the database is
	// corrupt") but ignore an unknown field, and their pass signs again everything the previous key
	// signed. While the leaked key is still configured they must not start.
	keyChangeMovingLeaked = "moving-leaked"
	keyChangeDoneLeaked   = "done-leaked"
)

type keyChange struct {
	From  string `json:"from"`  // keyFingerprint of encryption_key_previous
	To    string `json:"to"`    // keyFingerprint of encryption_key
	State string `json:"state"` // one of the keyChange* states
	// Leaked: From is a key declared leaked. Signed rows (mooring.yaml versions, dashboard settings
	// versions, the Caddy build record) that verify only under it are not signed again and not accepted.
	Leaked bool `json:"leaked,omitempty"`
}

// moving reports whether r is an unfinished change (nil: no).
func (r *keyChange) moving() bool {
	return r != nil && (r.State == keyChangeMoving || r.State == keyChangeMovingLeaked)
}

// done reports whether r is a completed change (nil: no).
func (r *keyChange) done() bool {
	return r != nil && (r.State == keyChangeDone || r.State == keyChangeDoneLeaked)
}

// newKeyChange is the record of a change from prev to cur, unfinished or (done) completed, in the states
// of a change after a leak when leaked.
func newKeyChange(prev, cur []byte, leaked, done bool) keyChange {
	rec := keyChange{From: keyFingerprint(prev), To: keyFingerprint(cur), State: keyChangeMoving, Leaked: leaked}
	switch {
	case leaked && done:
		rec.State = keyChangeDoneLeaked
	case leaked:
		rec.State = keyChangeMovingLeaked
	case done:
		rec.State = keyChangeDone
	}
	return rec
}

// The keys declared leaked (owner decision 2026-12-25, review round 1): the settings row
// leakedKeysSetting holds the fingerprints (keyFingerprint) of every key ever declared leaked on this
// database, as a JSON array. serve adds encryption_key_previous to it at a start that declares it leaked;
// nothing removes one; restore copies it into the restored database. A listed key is never trusted for a
// signature again, and a start whose encryption_key is listed is refused (leakedKeyRefusal).
const leakedKeysSetting = "leaked_keys"

// leakedKeys is the set of fingerprints of the keys declared leaked.
type leakedKeys map[string]bool

var errLeakedKeysCorrupt = errors.New("the list of keys declared leaked in the database is corrupt")

// leakedListCorruptHint is the hint of serve's refusal of a database whose list of keys declared leaked
// is corrupt. restore keeps what the live database records that it can read, and says what it could not.
const leakedListCorruptHint = "restore the database from a state backup (sudo mooring restore --from FILE --force, or --from-s3 latest --force); " +
	"if encryption_key_previous is a key that has leaked, set encryption_key_previous_leaked: true in config.yaml, then: " + restartCommand

// parseLeakedKeys parses a stored list of keys declared leaked: a JSON array of fingerprints. Anything
// else, null included, is errLeakedKeysCorrupt.
func parseLeakedKeys(v string) (leakedKeys, error) {
	var fps []string
	// Intentional: a nil slice after a clean decode is a JSON null (an empty array decodes to an empty,
	// non-nil slice). This version never writes null, so it is not "no key".
	if err := json.Unmarshal([]byte(v), &fps); err != nil || fps == nil {
		return nil, errLeakedKeysCorrupt
	}
	l := leakedKeys{}
	for _, fp := range fps {
		if !isFingerprint(fp) {
			return nil, errLeakedKeysCorrupt
		}
		l[fp] = true
	}
	return l, nil
}

// encode is l as stored: a JSON array of fingerprints, sorted.
func (l leakedKeys) encode() string {
	fps := make([]string, 0, len(l))
	for fp := range l {
		fps = append(fps, fp)
	}
	slices.Sort(fps)
	b, _ := json.Marshal(fps) // a []string always marshals
	return string(b)
}

// keyState is what the database records about the master keys: the key-change record and the keys
// declared leaked.
type keyState struct {
	rec    *keyChange // the key-change record; nil when there is none
	leaked leakedKeys // never nil after a read
}

// keyLeaked reports whether key is declared leaked on the database: listed, or the leaked old key of the
// key-change record. nil: no.
func (ks keyState) keyLeaked(key []byte) bool {
	if key == nil {
		return false
	}
	fp := keyFingerprint(key)
	return ks.leaked[fp] || (ks.rec != nil && ks.rec.Leaked && ks.rec.From == fp)
}

// readKeyState reads the key-change record and the keys declared leaked from db. A row that is not one
// this version writes is an error, never "none".
func readKeyState(db *store.DB) (keyState, error) {
	rec, err := readKeyChange(db)
	if err != nil {
		return keyState{}, err
	}
	l, err := readLeakedKeys(db)
	if err != nil {
		return keyState{}, err
	}
	return keyState{rec: rec, leaked: l}, nil
}

// readLeakedKeys reads db's list of keys declared leaked: empty when it has none, an error when it can't
// be read or is corrupt (errLeakedKeysCorrupt).
func readLeakedKeys(db *store.DB) (leakedKeys, error) {
	var v string
	switch err := db.QueryRow(`SELECT value FROM settings WHERE key = ?`, leakedKeysSetting).Scan(&v); {
	case errors.Is(err, sql.ErrNoRows):
		return leakedKeys{}, nil
	case err != nil:
		return nil, fmt.Errorf("reading the list of keys declared leaked: %w", err)
	}
	return parseLeakedKeys(v)
}

// readKeyStateFile is readKeyState on the database file at dbPath, opened read-only (never created,
// migrated or written). A database that doesn't exist records nothing.
func readKeyStateFile(ctx context.Context, dbPath string) (keyState, error) {
	rec, err := readKeyChangeFile(ctx, dbPath)
	if err != nil {
		return keyState{}, err
	}
	l, err := readLeakedKeysFile(ctx, dbPath)
	if err != nil {
		return keyState{}, err
	}
	return keyState{rec: rec, leaked: l}, nil
}

// readLeakedKeysFile is readLeakedKeys on the database file at dbPath, opened read-only. A database that
// doesn't exist lists nothing.
func readLeakedKeysFile(ctx context.Context, dbPath string) (leakedKeys, error) {
	v, ok, err := settingsstore.ReadSetting(ctx, dbPath, leakedKeysSetting)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, settingsstore.ErrNoSettings):
		return leakedKeys{}, nil // nothing recorded, as for the key-change record
	case err != nil:
		return nil, fmt.Errorf("reading the list of keys declared leaked: %w", err)
	case !ok:
		return leakedKeys{}, nil
	}
	return parseLeakedKeys(v)
}

// writeKeyChangeLeaked stores rec as the database's key-change record and, when rec.Leaked, adds its old
// key (rec.From) to the keys declared leaked (ks.leaked, as read), in one transaction.
func writeKeyChangeLeaked(db *store.DB, rec keyChange, ks keyState) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(upsertSetting, keyChangeSetting, string(b)); err != nil {
		return err
	}
	if rec.Leaked && !ks.leaked[rec.From] {
		l := leakedKeys{rec.From: true}
		for fp := range ks.leaked {
			l[fp] = true
		}
		if _, err := tx.Exec(upsertSetting, leakedKeysSetting, l.encode()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// errLeakedKeyCurrent: encryption_key is a key declared leaked. serve, the restart checks and the CLIs that
// write encrypted values refuse it (exit 78 for serve).
var errLeakedKeyCurrent = errors.New("encryption_key is a key declared leaked")

// leakedKeyHint is the hint of a refusal for errLeakedKeyCurrent.
const leakedKeyHint = "put a new key in encryption_key (sudo mooring gen-key) and the leaked key in encryption_key_previous, then: " + restartCommand

// leakedKeyRefusal is errLeakedKeyCurrent when encryption_key (cur) is declared leaked: listed on the
// database, or encryption_key_previous_leaked is set and encryption_key is encryption_key_previous. nil
// otherwise.
func leakedKeyRefusal(cfg *config.Config, ks keyState, cur, prev []byte) error {
	if ks.keyLeaked(cur) || (cfg.EncryptionKeyPreviousLeaked && prev != nil && hmac.Equal(cur, prev)) {
		return errLeakedKeyCurrent
	}
	return nil
}

// leakedKeyBackHint is the hint of a refusal for errLeakedKeyCurrent when the database's last change, now
// complete, went to encryption_key_previous: the database is under that key, so a new key in encryption_key
// with the leaked key as encryption_key_previous would open nothing.
const leakedKeyBackHint = "encryption_key_previous is the key this database uses now: set encryption_key to it and remove encryption_key_previous, then: " + restartCommand

// leakedKeyRefusalFor is leakedKeyRefusal with why it applies, and the hint of the refusal. Going back
// from an unfinished change (encryption_key its old key, encryption_key_previous its new one) gets the
// hint to finish the change instead: a new key would not be one of the change's two keys. Going back
// after a completed change to encryption_key_previous gets the hint to set encryption_key to that key
// (leakedKeyBackHint). "" and nil when there is no refusal.
func leakedKeyRefusalFor(cfg *config.Config, ks keyState, cur, prev []byte) (hint string, why error) {
	if leakedKeyRefusal(cfg, ks, cur, prev) == nil {
		return "", nil
	}
	switch {
	case ks.rec.moving() && keyChangePair(ks.rec, cur, prev) && keyFingerprint(cur) == ks.rec.From:
		return keyChangeLeakHint, fmt.Errorf("%w: it is the old key of the unfinished key change", errLeakedKeyCurrent)
	case ks.keyLeaked(cur) && prev != nil && ks.rec.done() && ks.rec.To == keyFingerprint(prev):
		return leakedKeyBackHint, fmt.Errorf("%w on this database", errLeakedKeyCurrent)
	case ks.keyLeaked(cur):
		return leakedKeyHint, fmt.Errorf("%w on this database", errLeakedKeyCurrent)
	}
	return leakedKeyHint, fmt.Errorf("%w: encryption_key_previous_leaked is set and encryption_key is the same key as encryption_key_previous", errLeakedKeyCurrent)
}

// errKeysSwapped: encryption_key_previous_leaked would declare encryption_key_previous leaked, but the key
// check already opens with encryption_key and no recorded change goes from encryption_key_previous to
// it, so encryption_key is the key the database uses now, not a new one (the keys are swapped, or the
// leaked key was left in encryption_key). The start would list the unused key as leaked and keep every
// secret under the leaked one.
var errKeysSwapped = errors.New("encryption_key_previous_leaked is set, but encryption_key already opens this database, so it is not the new key")

// keysSwappedHint is the hint of a refusal for errKeysSwapped. The database can't tell its two causes apart:
// the leaked key left in encryption_key, or an older key that nothing is stored under any more in
// encryption_key_previous.
const keysSwappedHint = "if encryption_key is the key that leaked, move it to encryption_key_previous, put a new key in encryption_key (sudo mooring gen-key) and keep encryption_key_previous_leaked: true; " +
	"if encryption_key_previous is an older key that nothing in this database is stored under any more, remove encryption_key_previous and encryption_key_previous_leaked from config.yaml; then: " + restartCommand

// errKeysBackOutLeaked: encryption_key_previous_leaked would declare encryption_key_previous leaked while
// the keys go back from an unfinished key change (keysBackOut). The database can't tell the two causes
// apart: the change's old key leaked and was left in encryption_key (the keys swapped by mistake), or its
// new key leaked. The start would keep the old key in use and list the new one.
var errKeysBackOutLeaked = errors.New("encryption_key_previous_leaked is set, but encryption_key is the old key of the unfinished key change and encryption_key_previous is its new key: which of them leaked is not known")

// keysBackOutHint is the hint of a refusal for errKeysBackOutLeaked, for each of its two causes. The first
// is a change after a leak of the old key, declared late; the second finishes the change first, then
// changes from its new key after a leak.
const keysBackOutHint = "if encryption_key, the old key of the change, is the key that leaked: swap encryption_key and encryption_key_previous and keep encryption_key_previous_leaked: true, then: " + restartCommand +
	". If encryption_key_previous, the new key of the change, is the key that leaked: swap them and remove encryption_key_previous_leaked, then: " + restartCommand +
	", and wait for the start log to say the move is complete; then change from that key after a leak: move it to encryption_key_previous, put a new key in encryption_key (sudo mooring gen-key), set encryption_key_previous_leaked: true, then: " + restartCommand

// errKeysDoneBackLeaked: encryption_key_previous_leaked would declare encryption_key_previous leaked while
// the keys go back from the last key change, which completed (keysDoneBack). The database can't tell the
// two causes apart: the change's old key leaked and was left in encryption_key (the keys swapped by
// mistake), or its new key, the one the database uses now, leaked. The start would move the database back
// to the old key and list the new one.
var errKeysDoneBackLeaked = errors.New("encryption_key_previous_leaked is set, but encryption_key is the old key of the last key change and encryption_key_previous is its new key, the key this database uses now: which of them leaked is not known")

// keysDoneBackHint is the hint of a refusal for errKeysDoneBackLeaked, for each of its two causes. The
// first is a change after a leak of the old key, declared late; the second a change after a leak from the
// new key to a new one.
const keysDoneBackHint = "if encryption_key, the old key of the last change, is the key that leaked: swap encryption_key and encryption_key_previous and keep encryption_key_previous_leaked: true, then: " + restartCommand +
	". If encryption_key_previous, the key this database uses now, is the key that leaked: put a new key in encryption_key (sudo mooring gen-key), keep encryption_key_previous and encryption_key_previous_leaked: true, then: " + restartCommand

// keysBackOut reports whether cur and prev go back from ks's unfinished key change: encryption_key is its
// old key and encryption_key_previous its new one. A start with them turns the change round.
func keysBackOut(ks keyState, cur, prev []byte) bool {
	return ks.rec.moving() && prev != nil && keyFingerprint(cur) == ks.rec.From && keyFingerprint(prev) == ks.rec.To
}

// keysBackOutFlagged reports whether encryption_key_previous_leaked would newly declare
// encryption_key_previous leaked (it is not declared on the database yet) while cur and prev go back from
// ks's unfinished key change (keysBackOut).
func keysBackOutFlagged(cfg *config.Config, ks keyState, cur, prev []byte) bool {
	return cfg.EncryptionKeyPreviousLeaked && keysBackOut(ks, cur, prev) && !ks.keyLeaked(prev)
}

// keysDoneBack reports whether cur and prev go back from ks's last key change, which completed:
// encryption_key is its old key and encryption_key_previous its new one. A start with them is a change
// back to the old key.
func keysDoneBack(ks keyState, cur, prev []byte) bool {
	return ks.rec.done() && prev != nil && keyFingerprint(cur) == ks.rec.From && keyFingerprint(prev) == ks.rec.To
}

// keysDoneBackFlagged reports whether encryption_key_previous_leaked would newly declare
// encryption_key_previous leaked (it is not declared on the database yet) while cur and prev go back from
// ks's last, completed key change (keysDoneBack).
func keysDoneBackFlagged(cfg *config.Config, ks keyState, cur, prev []byte) bool {
	return cfg.EncryptionKeyPreviousLeaked && keysDoneBack(ks, cur, prev) && !ks.keyLeaked(prev)
}

// keysSwappedHintFor is the hint of a refusal by keysSwappedRefusal of cur and prev on a database that
// records ks: keysBackOutHint when they go back from its unfinished change, keysDoneBackHint when they go
// back from its last, completed one, keysSwappedHint otherwise.
func keysSwappedHintFor(ks keyState, cur, prev []byte) string {
	switch {
	case keysBackOut(ks, cur, prev):
		return keysBackOutHint
	case keysDoneBack(ks, cur, prev):
		return keysDoneBackHint
	}
	return keysSwappedHint
}

// keysSwappedSuspect reports whether file's keys cur and prev look swapped under
// encryption_key_previous_leaked on a database that records ks and whose key check gave res
// (checkSentinel; sentinelAbsent when there is no database or key check, which never looks swapped).
// false: no flag, no previous key, a previous key already declared leaked (the start declares nothing
// new), a key check under encryption_key_previous (a change that has not moved it yet), or a recorded
// change from encryption_key_previous to encryption_key (a change that moved it: a completed routine
// change declared leaked late, or a change after a leak already under way).
func keysSwappedSuspect(cfg *config.Config, ks keyState, cur, prev []byte, res sentinelResult) bool {
	if !cfg.EncryptionKeyPreviousLeaked || prev == nil || res != sentinelOK || ks.keyLeaked(prev) {
		return false
	}
	if r := ks.rec; r != nil && r.From == keyFingerprint(prev) && r.To == keyFingerprint(cur) {
		return false
	}
	return true
}

// keysSwappedRefusal is why encryption_key_previous_leaked may not declare encryption_key_previous leaked
// with these keys: errKeysBackOutLeaked when they go back from an unfinished key change
// (keysBackOutFlagged), errKeysDoneBackLeaked when they go back from the last, completed one
// (keysDoneBackFlagged), whatever values exist; else errKeysSwapped when they look swapped
// (keysSwappedSuspect) and no stored encrypted value opens only with encryption_key_previous (prevHolds
// false; previousHolds reads it). A value that does makes encryption_key_previous the database's old key:
// a change made outside the key-change record, then declared leaked (owner decision 2026-12-25, round 3).
// nil otherwise.
//
// Intentional: a key from two changes back can't be declared leaked at a start: nothing is left under
// it, and restore with the flag set still warns about backups made with it (owner decision 2026-12-25).
func keysSwappedRefusal(cfg *config.Config, ks keyState, cur, prev []byte, res sentinelResult, prevHolds bool) error {
	switch {
	case keysBackOutFlagged(cfg, ks, cur, prev):
		// Intentional: refused whatever values the change has moved, and before the values rule (owner
		// decision 2026-12-25, round 4). Values under both keys are what both causes leave behind.
		return errKeysBackOutLeaked
	case keysDoneBackFlagged(cfg, ks, cur, prev):
		// Intentional: refused whatever the key check and the values are under, and before the values rule
		// (owner decision 2026-12-25, round 5): the completed change left them under encryption_key_previous
		// whichever key leaked. Lost on purpose: going back to that old key as the new key after a leak.
		return errKeysDoneBackLeaked
	case keysSwappedSuspect(cfg, ks, cur, prev, res) && !prevHolds:
		return errKeysSwapped
	}
	return nil
}

// previousHolds is the read keysSwappedRefusal decides on: whether a stored encrypted value on db opens
// only with encryption_key_previous (rekey.AnyUnderPrevious; read-only). It reads only when the keys look
// swapped (keysSwappedSuspect), they don't go back from an unfinished or the last completed change
// (keysBackOutFlagged, keysDoneBackFlagged: refused without the values) and serve has no refusal for them
// before that one (keyChangeRefusal, leakedKeyRefusal), so every check that calls it gives serve's answer;
// false without reading otherwise.
func previousHolds(ctx context.Context, cfg *config.Config, db *store.DB, ks keyState, cur, prev []byte, res sentinelResult) (bool, error) {
	if !keysSwappedSuspect(cfg, ks, cur, prev, res) || keysBackOutFlagged(cfg, ks, cur, prev) || keysDoneBackFlagged(cfg, ks, cur, prev) ||
		keyChangeRefusal(ks.rec, cur, prev) != nil || leakedKeyRefusal(cfg, ks, cur, prev) != nil {
		return false, nil
	}
	c, err := secret.NewCipher(cur, prev)
	if err != nil {
		return false, err
	}
	holds, err := rekey.AnyUnderPrevious(ctx, db, c)
	if err != nil {
		return false, fmt.Errorf("checking whether stored values open with encryption_key_previous: %w", err)
	}
	return holds, nil
}

// previousLeaked reports whether encryption_key_previous (prev, nil when it is not set) is declared
// leaked: by encryption_key_previous_leaked in config.yaml, or on the database (ks.keyLeaked). The
// database keeps it after the flag is removed.
func previousLeaked(cfg *config.Config, ks keyState, prev []byte) bool {
	if prev == nil {
		return false
	}
	return cfg.EncryptionKeyPreviousLeaked || ks.keyLeaked(prev)
}

// signaturePrevious is the key besides encryption_key that signed rows (dashboard settings versions, the
// Caddy build record) may verify under: encryption_key_previous, or nil when it is not set or is declared
// leaked (previousLeaked). Encrypted values still open with it (openCipher): they are moved to
// encryption_key, never trusted because of the key they were sealed with.
func signaturePrevious(cfg *config.Config, ks keyState, prev []byte) []byte {
	if previousLeaked(cfg, ks, prev) {
		return nil
	}
	return prev
}

// serveSignaturePrevious is signaturePrevious for the service, on the database it has open; after
// serveKeyStart, which records a key declared leaked. An error when the database can't say.
func serveSignaturePrevious(cfg *config.Config, db *store.DB) ([]byte, error) {
	_, prev, err := configKeys(cfg)
	if err != nil || prev == nil {
		return nil, err
	}
	ks, err := readKeyState(db)
	if err != nil {
		return nil, err
	}
	return signaturePrevious(cfg, ks, prev), nil
}

// signaturePreviousFile is signaturePrevious for a process that has not opened the database: the record
// and the keys declared leaked are read from the database file at dbPath read-only. A database that
// doesn't exist records nothing. An error when they can't be read or are corrupt, also with the flag set
// (serve would refuse such a database): the caller must not guess which key to trust.
func signaturePreviousFile(ctx context.Context, cfg *config.Config, dbPath string) ([]byte, error) {
	_, prev, err := configKeys(cfg)
	if err != nil || prev == nil {
		return nil, err
	}
	ks, err := readKeyStateFile(ctx, dbPath)
	if err != nil {
		return nil, err
	}
	return signaturePrevious(cfg, ks, prev), nil
}

// keyFingerprint names a key in the key-change record: HMAC-SHA256 keyed with it over a fixed label, so
// the record tells two keys apart without holding anything a key can be got back from.
func keyFingerprint(key []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("mooring/key-fingerprint/v1"))
	return hex.EncodeToString(m.Sum(nil))
}

func isFingerprint(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s
}

// readKeyChange returns the database's key-change record; nil when it has none. A record that is not
// one this version writes is an error, never "none".
func readKeyChange(db *store.DB) (*keyChange, error) {
	var v string
	err := db.QueryRow(`SELECT value FROM settings WHERE key = ?`, keyChangeSetting).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the key-change record: %w", err)
	}
	return parseKeyChange(v)
}

// readKeyChangeFile is readKeyChange on the database file at dbPath, opened read-only (never created,
// migrated or written). nil when the database or the record doesn't exist.
func readKeyChangeFile(ctx context.Context, dbPath string) (*keyChange, error) {
	v, ok, err := settingsstore.ReadSetting(ctx, dbPath, keyChangeSetting)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, settingsstore.ErrNoSettings):
		return nil, nil // nothing recorded: serve's store.Open migrates a database never set up from the start
	case err != nil:
		return nil, fmt.Errorf("reading the key-change record: %w", err)
	case !ok:
		return nil, nil
	}
	return parseKeyChange(v)
}

// parseKeyChange parses a stored key-change record. The leaked states need Leaked.
func parseKeyChange(v string) (*keyChange, error) {
	var rec keyChange
	if err := json.Unmarshal([]byte(v), &rec); err != nil || !isFingerprint(rec.From) || !isFingerprint(rec.To) {
		return nil, errKeyChangeCorrupt
	}
	switch rec.State {
	case keyChangeMoving, keyChangeDone:
	case keyChangeMovingLeaked, keyChangeDoneLeaked:
		if !rec.Leaked {
			return nil, errKeyChangeCorrupt
		}
	default:
		return nil, errKeyChangeCorrupt
	}
	return &rec, nil
}

var errKeyChangeCorrupt = errors.New("the key-change record in the database is corrupt")

const upsertSetting = `INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`

// writeKeyChange stores rec as the database's key-change record.
func writeKeyChange(db *store.DB, rec keyChange) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = db.Exec(upsertSetting, keyChangeSetting, string(b))
	return err
}

// finishKeyChangeHook, when set (tests only), runs inside finishKeyChange's transaction between its two
// writes; an error it returns fails the transaction.
var finishKeyChangeHook func() error

// finishKeyChange completes a key change: in one transaction it seals the sentinel again under
// encryption_key and marks rec done. A failure leaves both as they were.
func finishKeyChange(c *secret.Cipher, db *store.DB, rec keyChange) error {
	blob, err := c.Seal([]byte(keyCheckPlaintext))
	if err != nil {
		return err
	}
	rec.State = keyChangeDone
	if rec.Leaked {
		rec.State = keyChangeDoneLeaked
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(upsertSetting, keyCheckSetting, base64.StdEncoding.EncodeToString(blob)); err != nil {
		return err
	}
	if finishKeyChangeHook != nil {
		if err := finishKeyChangeHook(); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(upsertSetting, keyChangeSetting, string(b)); err != nil {
		return err
	}
	return tx.Commit()
}

// keyChangePair reports whether cur and prev are the two keys of rec, either way round (finishing the
// change, or going back from it).
func keyChangePair(rec *keyChange, cur, prev []byte) bool {
	if prev == nil {
		return false
	}
	fc, fp := keyFingerprint(cur), keyFingerprint(prev)
	return (fc == rec.To && fp == rec.From) || (fc == rec.From && fp == rec.To)
}

// keyChangeSides says which of the configured keys are keys of rec, for a refusal. It names a side, never
// a fingerprint.
func keyChangeSides(rec *keyChange, cur, prev []byte) string {
	side := func(name string, key []byte) string {
		switch keyFingerprint(key) {
		case rec.To:
			return name + " is the new key of the unfinished change"
		case rec.From:
			return name + " is the old key of the unfinished change"
		}
		return name + " is neither key of the unfinished change"
	}
	s := side("encryption_key", cur)
	if prev == nil {
		return s + ", and encryption_key_previous is not set"
	}
	return s + ", and " + side("encryption_key_previous", prev)
}

var (
	errKeyChangeUnfinished = errors.New("a change of encryption_key has not finished")
	errKeyChangePair       = errors.New("encryption_key and encryption_key_previous are not the two keys of the unfinished key change")
)

// keyChangeHint is the hint of serve's refusal while a key change is unfinished.
const keyChangeHint = "set encryption_key to the new key and encryption_key_previous to the old key, or the other way round to go back to the old key, then: " + restartCommand

// keyChangeLeakHint is keyChangeHint for an unfinished change from a key declared leaked: the change can
// only be finished, since a start with the leaked key as encryption_key is refused.
const keyChangeLeakHint = "a change from a leaked key can only be finished: set encryption_key to the new key and encryption_key_previous to the leaked key, then: " + restartCommand

// keyChangeHintFor is the hint of a refusal while ks's key-change record is unfinished: keyChangeLeakHint
// when the change's old key is declared leaked, keyChangeHint otherwise.
func keyChangeHintFor(ks keyState) string {
	if ks.rec != nil && (ks.rec.Leaked || ks.leaked[ks.rec.From]) {
		return keyChangeLeakHint
	}
	return keyChangeHint
}

// keyChangeRefusal is why the configured keys may not start the service while rec is an unfinished key
// change: errKeyChangeUnfinished without encryption_key_previous, errKeyChangePair with a pair that is not
// the change's. nil when they may.
func keyChangeRefusal(rec *keyChange, cur, prev []byte) error {
	if !rec.moving() || keyChangePair(rec, cur, prev) {
		return nil
	}
	if prev == nil {
		return fmt.Errorf("%w: %s", errKeyChangeUnfinished, keyChangeSides(rec, cur, prev))
	}
	return fmt.Errorf("%w: %s", errKeyChangePair, keyChangeSides(rec, cur, prev))
}
