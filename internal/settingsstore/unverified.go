package settingsstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/daboss2003/mooring/internal/store"
)

// Signer is the key a stored version's mac verifies under (GetUnverified).
type Signer int

const (
	SignedByNeither Signer = iota // neither key: changed after it was signed, or signed with another key
	SignedByCurrent               // the store's current key (encryption_key)
	SignedByOther                 // the other key given to GetUnverified
)

// GetUnverified returns the version with id whatever its check says, and which key its mac verifies
// under: the store's current key, or otherMasterKey (a decoded key; nil: none). otherMasterKey need
// not be a key the store trusts (encryption_key_previous declared leaked): the answer names the key
// that signed the row and never makes it valid, so Valid stays the store's verdict. ErrNotFound when
// there is no such version. For showing a version to review (`mooring settings show`) and telling a
// version signed with a leaked key from one a database writer changed.
func (s *Store) GetUnverified(ctx context.Context, id int64, otherMasterKey []byte) (*Version, Signer, error) {
	var other []byte
	if otherMasterKey != nil {
		if len(otherMasterKey) != 32 {
			return nil, SignedByNeither, fmt.Errorf("settings: the other key is %d bytes, want 32", len(otherMasterKey))
		}
		other = deriveKey(otherMasterKey)
	}
	var r storedRow
	err := s.db.QueryRowContext(ctx, `SELECT `+versionColumns+` FROM settings_versions WHERE id=?`, id).Scan(r.fields()...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, SignedByNeither, ErrNotFound
	}
	if err != nil {
		return nil, SignedByNeither, fmt.Errorf("settings: read version %d: %w", id, err)
	}
	who := SignedByNeither
	switch {
	case r.signedBy(s.key):
		who = SignedByCurrent
	case other != nil && r.signedBy(other):
		who = SignedByOther
	}
	return s.version(&r), who, nil
}

// ReadUnverified is GetUnverified on the database file at dbPath, opened read-only the way ReadLatest
// opens it (never created, migrated or written). Valid is the verdict under masterKey alone.
// ErrNoTable for a database from before migration 0046.
func ReadUnverified(ctx context.Context, dbPath string, id int64, masterKey, otherMasterKey []byte) (*Version, Signer, error) {
	key, _, err := deriveKeys(masterKey, nil)
	if err != nil {
		return nil, SignedByNeither, err
	}
	var (
		v   *Version
		who Signer
	)
	done, err := readOnly(ctx, dbPath, func(mode string) error {
		sqldb, err := sql.Open("sqlite", "file:"+dbPath+"?"+mode+"&_pragma=busy_timeout(2000)&_pragma=query_only(ON)")
		if err != nil {
			return fmt.Errorf("settings: open %s: %w", dbPath, err)
		}
		defer sqldb.Close()
		sqldb.SetMaxOpenConns(1)
		var one int
		err = sqldb.QueryRowContext(ctx, `SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings_versions'`).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoTable
		}
		if err != nil {
			return fmt.Errorf("settings: read %s: %w", dbPath, err)
		}
		s := &Store{db: &store.DB{DB: sqldb, Path: dbPath}, key: key}
		v, who, err = s.GetUnverified(ctx, id, otherMasterKey)
		return err
	})
	if !done || err != nil {
		return nil, SignedByNeither, err
	}
	return v, who, nil
}
