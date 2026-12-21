package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/secret"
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
// would refuse for an unfinished change, and, with encryption_key_previous set, any state but a change
// from that key to encryption_key recorded as done: the service's next start finishes it first.
func checkKeyForSecretWrite(cfg *config.Config, db *store.DB) error {
	if err := checkKeySentinel(cfg, db); err != nil {
		return err
	}
	cur, prev, err := configKeys(cfg)
	if err != nil {
		return err
	}
	rec, err := readKeyChange(db)
	if err != nil {
		return err
	}
	if why := keyChangeRefusal(rec, cur, prev); why != nil {
		return fmt.Errorf("%w; %s", why, keyChangeHint)
	}
	if prev != nil && (rec == nil || rec.State != keyChangeDone || rec.From != keyFingerprint(prev) || rec.To != keyFingerprint(cur)) {
		return errors.New("encryption_key_previous is set and the change to encryption_key is not recorded as complete: start the service (" + restartCommand + ") and wait for its log to say the move is complete, then run this again")
	}
	return nil
}

// The key-change record: the settings row keyChangeSetting holds which change of encryption_key the
// database is in or last completed, as fingerprints of the two keys, never a key. serve writes it
// "moving" before the first step of a key-change pass and "done", in the same transaction as the key
// check, after the last. While it is "moving", serve starts only with the change's two keys
// (keyChangeRefusal).
const (
	keyChangeSetting = "key_change"
	keyChangeMoving  = "moving"
	keyChangeDone    = "done"
)

type keyChange struct {
	From  string `json:"from"`  // keyFingerprint of encryption_key_previous
	To    string `json:"to"`    // keyFingerprint of encryption_key
	State string `json:"state"` // keyChangeMoving or keyChangeDone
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
	var rec keyChange
	if err := json.Unmarshal([]byte(v), &rec); err != nil || !isFingerprint(rec.From) || !isFingerprint(rec.To) ||
		(rec.State != keyChangeMoving && rec.State != keyChangeDone) {
		return nil, errors.New("the key-change record in the database is corrupt")
	}
	return &rec, nil
}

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

// keyChangeRefusal is why the configured keys may not start the service while rec is an unfinished key
// change: errKeyChangeUnfinished without encryption_key_previous, errKeyChangePair with a pair that is not
// the change's. nil when they may.
func keyChangeRefusal(rec *keyChange, cur, prev []byte) error {
	if rec == nil || rec.State != keyChangeMoving || keyChangePair(rec, cur, prev) {
		return nil
	}
	if prev == nil {
		return fmt.Errorf("%w: %s", errKeyChangeUnfinished, keyChangeSides(rec, cur, prev))
	}
	return fmt.Errorf("%w: %s", errKeyChangePair, keyChangeSides(rec, cur, prev))
}
