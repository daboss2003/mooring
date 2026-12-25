// Package settingsstore keeps the dashboard settings (v0.37.0): signed, append-only versions of one
// settings document, the newest in force.
//
// CONTRACT (frozen by the main thread; implement against it, never change a signature or the MAC
// layout):
//
//   - Table settings_versions (migration 0046). A version is never updated except by ResignFrom (its
//     mac only); a save, a restore and a reset each Append a new version.
//   - MAC key = HMAC-SHA256(encryption_key, "mooring settings v1") (the form of edge's caddy.sums and
//     LB-cookie keys). MAC = HMAC-SHA256(key, msg) with
//     msg = "mooring/settings/v1" 0x00 ‖ be64(id) ‖ be64(created_at, unix seconds) ‖ lp(doc) ‖
//     lp(actor) ‖ lp(source) ‖ lp(note), where lp(x) = be64(len(x)) ‖ x.
//   - A version is Valid when its mac verifies under encryption_key or encryption_key_previous.
//   - Latest NEVER falls back to an older version when the newest fails its check: it returns the
//     newest with Valid=false and ErrTampered (rolling back to an older signed version is the attack
//     the check exists to stop). Deleting the newest rows is not detectable (documented limit).
//   - Never run a statement while rows are open (SetMaxOpenConns(1)); writes in one transaction.
package settingsstore

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/daboss2003/mooring/internal/store"
)

// Sources of a version.
const (
	SourceDashboard = "dashboard" // a save on the dashboard's Settings page
	SourceCLI       = "cli"       // `mooring settings set|unset|import|adopt`
	SourceRestore   = "restore"   // a restore of an older version (dashboard or CLI); Note names it
	SourceReset     = "reset"     // `mooring settings reset`: an empty document
)

// KeepVersions is how many versions Append keeps; older ones are deleted in the same transaction.
const KeepVersions = 200

// MaxDocBytes caps a stored document (config.MaxDocumentBytes is the same value).
const MaxDocBytes = 256 << 10

var (
	// ErrTampered: the newest version's mac verifies under neither key. Latest returns that version
	// too (Valid=false); its Doc must not be applied.
	ErrTampered = errors.New("settings: the stored settings fail their integrity check")
	// ErrConflict: Append's expectID is not the newest version's id (someone saved meanwhile).
	ErrConflict = errors.New("settings: the settings changed since they were read")
	// ErrNotFound: no version with that id.
	ErrNotFound = errors.New("settings: no such version")
	// ErrNoTable: ReadLatest found a database from before migration 0046.
	ErrNoTable = errors.New("settings: this database has no settings table yet")
	// ErrNoSettings: ReadSetting or ReadLatest found a database that was never migrated (store.Migrated: no
	// schema version in schema_meta and none of Mooring's tables; 0 bytes, say). It has no settings and
	// records nothing; serve's store.Open migrates it from the start before it reads a setting. It is also
	// ErrNoTable. To ReadSetting, a database with Mooring's tables but no settings table is a read failure.
	ErrNoSettings = fmt.Errorf("%w (the database was never migrated)", ErrNoTable)
)

// Version is one stored settings document.
type Version struct {
	ID        int64
	Doc       []byte // YAML; config.ParseDocument accepted it when it was written
	Actor     string // dashboard username, "root" for the CLI, "system"
	Source    string // one of the Source constants
	Note      string // free text without values ("restored from version 12")
	CreatedAt time.Time
	Valid     bool // mac verifies under encryption_key or encryption_key_previous
}

// ResignCounts is what ResignFrom did.
type ResignCounts struct {
	Resigned int // verified under the previous key only; signed again
	Current  int // already verify under the current key
	Invalid  int // verify under neither; left as they are
}

// Store reads and writes settings_versions.
type Store struct {
	db   *store.DB
	key  []byte // derived from encryption_key
	prev []byte // derived from encryption_key_previous; nil when unset
}

const (
	// keyLabel separates the settings mac key from every other use of the master key.
	keyLabel = "mooring settings v1"
	// macDomain starts every mac message.
	macDomain = "mooring/settings/v1"
)

// now is the clock Append stores (a var: tests fix it).
var now = time.Now

// deriveKey is the mac key for master: HMAC-SHA256(master, keyLabel).
func deriveKey(master []byte) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte(keyLabel))
	return m.Sum(nil)
}

// versionMAC is the mac of a version under key (a derived key), in the package comment's layout.
func versionMAC(key []byte, id, createdAt int64, doc, actor, source, note []byte) []byte {
	m := hmac.New(sha256.New, key)
	var b [8]byte
	be64 := func(x uint64) {
		binary.BigEndian.PutUint64(b[:], x)
		m.Write(b[:])
	}
	m.Write([]byte(macDomain))
	m.Write([]byte{0})
	be64(uint64(id))        // #nosec G115 -- the layout is the integer's two's-complement bits
	be64(uint64(createdAt)) // #nosec G115 -- the layout is the integer's two's-complement bits
	for _, f := range [][]byte{doc, actor, source, note} {
		be64(uint64(len(f)))
		m.Write(f)
	}
	return m.Sum(nil)
}

// versionColumns are the columns storedRow.fields scans, in its order.
const versionColumns = `id, doc, actor, source, note, created_at, mac`

// storedRow is a row as read. The text and blob columns are read as their bytes, whatever SQLite
// type holds them. created is what created_at holds: Append writes an integer, and a row holding
// anything else is invalid, not an error.
type storedRow struct {
	id                       int64
	doc, actor, source, note []byte
	created                  any
	mac                      []byte
}

func (r *storedRow) fields() []any {
	return []any{&r.id, &r.doc, &r.actor, &r.source, &r.note, &r.created, &r.mac}
}

// signedBy reports whether r's mac is the mac of its columns under key.
func (r *storedRow) signedBy(key []byte) bool {
	created, ok := r.created.(int64)
	return ok && hmac.Equal(r.mac, versionMAC(key, r.id, created, r.doc, r.actor, r.source, r.note))
}

// valid reports whether r verifies under the current key or the previous one. An unset previous key
// is never tried: an HMAC under an empty key is one anyone can make.
func (s *Store) valid(r *storedRow) bool {
	return r.signedBy(s.key) || (s.prev != nil && r.signedBy(s.prev))
}

func (s *Store) version(r *storedRow) *Version {
	v := &Version{ID: r.id, Doc: r.doc, Actor: string(r.actor), Source: string(r.source), Note: string(r.note), Valid: s.valid(r)}
	if v.Doc == nil {
		v.Doc = []byte{}
	}
	if c, ok := r.created.(int64); ok {
		v.CreatedAt = time.Unix(c, 0).UTC()
	}
	return v
}

// deriveKeys checks the decoded keys and derives their mac keys. prev is nil when prevKey is.
func deriveKeys(masterKey, prevKey []byte) (key, prev []byte, err error) {
	if len(masterKey) != 32 {
		return nil, nil, fmt.Errorf("settings: encryption_key is %d bytes, want 32", len(masterKey))
	}
	if prevKey != nil {
		if len(prevKey) != 32 {
			return nil, nil, fmt.Errorf("settings: encryption_key_previous is %d bytes, want 32", len(prevKey))
		}
		prev = deriveKey(prevKey)
	}
	return deriveKey(masterKey), prev, nil
}

// New returns a Store. masterKey is the decoded encryption_key (32 bytes); prevKey the decoded
// encryption_key_previous, or nil.
func New(db *store.DB, masterKey, prevKey []byte) (*Store, error) {
	if db == nil || db.DB == nil {
		return nil, errors.New("settings: no database")
	}
	key, prev, err := deriveKeys(masterKey, prevKey)
	if err != nil {
		return nil, err
	}
	return &Store{db: db, key: key, prev: prev}, nil
}

// Latest returns the newest version, or (nil, nil) when there is none. When the newest version's
// mac verifies under neither key it returns that version (Valid=false) and ErrTampered.
func (s *Store) Latest(ctx context.Context) (*Version, error) {
	var r storedRow
	err := s.db.QueryRowContext(ctx, `SELECT `+versionColumns+` FROM settings_versions ORDER BY id DESC LIMIT 1`).Scan(r.fields()...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("settings: read the newest version: %w", err)
	}
	v := s.version(&r)
	if !v.Valid {
		// Intentional: no older version is looked at. Falling back to the newest one that verifies is
		// the rollback a DB writer would make.
		return v, ErrTampered
	}
	return v, nil
}

// LatestValid returns the newest version whose mac verifies, or ErrNotFound when none does. It is
// a baseline to compare a change with while the newest version fails (what the operator last
// stored with the key); it is never what Mooring runs on: Latest is.
func (s *Store) LatestValid(ctx context.Context) (*Version, error) {
	vs, err := s.History(ctx, KeepVersions)
	if err != nil {
		return nil, err
	}
	for i := range vs {
		if vs[i].Valid {
			return &vs[i], nil
		}
	}
	return nil, ErrNotFound
}

// knownSource reports whether source is one of the Source constants.
func knownSource(source string) bool {
	switch source {
	case SourceDashboard, SourceCLI, SourceRestore, SourceReset:
		return true
	}
	return false
}

// Append stores doc as a new version, signed under the current key, if the newest version's id is
// still expectID (0: there is none); otherwise ErrConflict and nothing is written. It prunes to
// KeepVersions in the same transaction. doc longer than MaxDocBytes is refused.
func (s *Store) Append(ctx context.Context, doc []byte, actor, source, note string, expectID int64) (*Version, error) {
	if len(doc) > MaxDocBytes {
		return nil, fmt.Errorf("settings: the document is %d bytes, at most %d are stored", len(doc), MaxDocBytes)
	}
	if !knownSource(source) {
		return nil, fmt.Errorf("settings: %q is not a source of a version", source)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("settings: save: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // after Commit it does nothing
	var newest int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM settings_versions`).Scan(&newest); err != nil {
		return nil, fmt.Errorf("settings: save: %w", err)
	}
	if newest != expectID {
		return nil, ErrConflict
	}
	created := now().Unix()
	// Intentional: doc is bound as text and cast: the driver binds an empty []byte as NULL, which the
	// column refuses, and a reset stores an empty document. The mac covers the id, which only the
	// insert assigns: the row goes in with an empty mac and gets its mac in this same transaction, so
	// no reader ever sees it unsigned.
	res, err := tx.ExecContext(ctx, `INSERT INTO settings_versions(doc, actor, source, note, created_at, mac)
		VALUES(CAST(? AS BLOB), ?, ?, ?, ?, X'')`, string(doc), actor, source, note, created)
	if err != nil {
		return nil, fmt.Errorf("settings: save: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("settings: save: %w", err)
	}
	mac := versionMAC(s.key, id, created, doc, []byte(actor), []byte(source), []byte(note))
	if _, err := tx.ExecContext(ctx, `UPDATE settings_versions SET mac=? WHERE id=?`, mac, id); err != nil {
		return nil, fmt.Errorf("settings: save: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM settings_versions WHERE id NOT IN
		(SELECT id FROM settings_versions ORDER BY id DESC LIMIT ?)`, KeepVersions); err != nil {
		return nil, fmt.Errorf("settings: prune old versions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("settings: save: %w", err)
	}
	return &Version{ID: id, Doc: append([]byte{}, doc...), Actor: actor, Source: source, Note: note,
		CreatedAt: time.Unix(created, 0).UTC(), Valid: true}, nil
}

// History returns up to limit versions, newest first, each with Valid set.
func (s *Store) History(ctx context.Context, limit int) ([]Version, error) {
	limit = min(max(limit, 1), KeepVersions)
	rows, err := s.db.QueryContext(ctx, `SELECT `+versionColumns+` FROM settings_versions ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("settings: read the history: %w", err)
	}
	defer rows.Close()
	out := []Version{}
	for rows.Next() {
		var r storedRow
		if err := rows.Scan(r.fields()...); err != nil {
			return nil, fmt.Errorf("settings: read the history: %w", err)
		}
		out = append(out, *s.version(&r))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("settings: read the history: %w", err)
	}
	return out, nil
}

// Get returns the version with id, or ErrNotFound.
func (s *Store) Get(ctx context.Context, id int64) (*Version, error) {
	var r storedRow
	err := s.db.QueryRowContext(ctx, `SELECT `+versionColumns+` FROM settings_versions WHERE id=?`, id).Scan(r.fields()...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("settings: read version %d: %w", id, err)
	}
	return s.version(&r), nil
}

// resignBatchSize is how many versions one ResignFrom transaction handles: while it holds the one
// connection every other statement waits, and a stop undoes at most this many.
var resignBatchSize = 64

// Test hooks, nil outside tests. resignReadHook runs in a batch's transaction between the read of a
// version that verified under the previous key and the write of its new mac; resignRowHook runs after
// each version is handled.
var (
	resignReadHook func(tx *sql.Tx, id int64)
	resignRowHook  func(id int64)
)

// ResignFrom signs again, under the current key, every version whose mac verifies under the key
// derived from prevMasterKey (the decoded encryption_key_previous) and not under the current key.
// Like definition.ResignFrom: batches, an UPDATE only if the row is unchanged since it was read, and
// it can be stopped and run again at any point.
//
// Intentional: every version that verifies under the previous key is signed again, including one
// written by whoever else held that key. Owner decision (2026-12-21, "re-sign what verifies"), the
// same as for the stored mooring.yaml versions: a key change is routine, and the settings history
// and its restores must survive it.
func (s *Store) ResignFrom(ctx context.Context, prevMasterKey []byte) (ResignCounts, error) {
	var n ResignCounts
	// encryption_key_previous decodes to a 32-byte key (config refuses any other length): another
	// length is not a key these versions were signed under.
	if len(prevMasterKey) != 32 {
		return n, fmt.Errorf("settings: the previous encryption key is %d bytes, want 32", len(prevMasterKey))
	}
	prev := deriveKey(prevMasterKey)
	ids, err := s.versionIDs(ctx)
	if err != nil {
		return n, fmt.Errorf("settings: list the stored versions: %w", err)
	}
	for len(ids) > 0 {
		if err := ctx.Err(); err != nil {
			return n, fmt.Errorf("settings: sign the stored versions again: %w", err)
		}
		batch := ids[:min(resignBatchSize, len(ids))]
		ids = ids[len(batch):]
		got, err := s.resignVersions(ctx, prev, batch)
		if err != nil {
			// A stop during a batch fails one of its statements or its commit: report the stop.
			if cerr := ctx.Err(); cerr != nil {
				err = cerr
			}
			return n, fmt.Errorf("settings: sign the stored versions again: %w", err)
		}
		n.Resigned += got.Resigned
		n.Current += got.Current
		n.Invalid += got.Invalid
	}
	return n, nil
}

// versionIDs lists the id of every stored version, oldest first, and closes its rows before returning.
func (s *Store) versionIDs(ctx context.Context) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM settings_versions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// resignVersions handles ids in one transaction, so an error or a stop leaves the whole batch as it was.
func (s *Store) resignVersions(ctx context.Context, prev []byte, ids []int64) (ResignCounts, error) {
	var n ResignCounts
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ResignCounts{}, err
	}
	defer func() { _ = tx.Rollback() }() // after Commit it does nothing
	for _, id := range ids {
		if err := s.resignVersion(ctx, tx, prev, id, &n); err != nil {
			return ResignCounts{}, err
		}
		if resignRowHook != nil {
			resignRowHook(id)
		}
	}
	if err := tx.Commit(); err != nil {
		return ResignCounts{}, err
	}
	return n, nil
}

// resignVersion counts one version and, if it verifies only under prev, writes its mac under s.key. A
// version deleted since the ids were listed, or changed between this read and the write, is not
// counted: the next run handles what it holds then.
func (s *Store) resignVersion(ctx context.Context, tx *sql.Tx, prev []byte, id int64, n *ResignCounts) error {
	var r storedRow
	err := tx.QueryRowContext(ctx, `SELECT `+versionColumns+` FROM settings_versions WHERE id=?`, id).Scan(r.fields()...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if r.signedBy(s.key) {
		n.Current++
		return nil
	}
	if !r.signedBy(prev) {
		n.Invalid++
		return nil
	}
	created := r.created.(int64) // signedBy accepts only an integer created_at
	mac := versionMAC(s.key, r.id, created, r.doc, r.actor, r.source, r.note)
	if resignReadHook != nil {
		resignReadHook(tx, id)
	}
	// Intentional: the columns are compared as bytes, the way signedBy saw them. A plain = never
	// matches a value stored as TEXT against one bound as a BLOB (or the reverse), and such a version
	// would be skipped on every run while every read accepts it. Values are bound as text: the driver
	// binds an empty []byte as NULL, which equals nothing.
	res, err := tx.ExecContext(ctx, `UPDATE settings_versions SET mac=? WHERE id=?
		AND typeof(created_at)='integer' AND created_at=?
		AND CAST(mac AS BLOB)=CAST(? AS BLOB) AND CAST(doc AS BLOB)=CAST(? AS BLOB)
		AND CAST(actor AS BLOB)=CAST(? AS BLOB) AND CAST(source AS BLOB)=CAST(? AS BLOB)
		AND CAST(note AS BLOB)=CAST(? AS BLOB)`,
		mac, id, created, string(r.mac), string(r.doc), string(r.actor), string(r.source), string(r.note))
	if err != nil {
		return err
	}
	k, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if k == 1 {
		n.Resigned++
	}
	return nil
}

// ReadLatest opens the database at dbPath read-only (never creates, migrates or writes; like
// store.Inspect) and returns Latest. ErrNoTable for a database from before migration 0046. For
// doctor, `config check`, ExecReload and other readers that must not write.
func ReadLatest(ctx context.Context, dbPath string, masterKey, prevKey []byte) (*Version, error) {
	key, prev, err := deriveKeys(masterKey, prevKey)
	if err != nil {
		return nil, err
	}
	var v *Version
	done, err := readOnly(ctx, dbPath, func(mode string) error {
		var rerr error
		v, rerr = readLatestFile(ctx, dbPath, mode, key, prev)
		return rerr
	})
	if !done {
		return nil, err
	}
	// Intentional: v is returned with the error. Latest returns the newest version with ErrTampered,
	// and callers show it.
	return v, err
}

// ReadSetting reads the value of the row key of the settings table of the database at dbPath, read-only
// the way ReadLatest reads (never creates, migrates or writes, and leaves no -wal or -shm file behind).
// ok is false when the row doesn't exist. A database file that doesn't exist is an error wrapping
// fs.ErrNotExist; one that was never migrated is ErrNoSettings.
func ReadSetting(ctx context.Context, dbPath, key string) (value string, ok bool, err error) {
	done, err := readOnly(ctx, dbPath, func(mode string) error {
		sqldb, err := sql.Open("sqlite", "file:"+dbPath+"?"+mode+"&_pragma=busy_timeout(2000)&_pragma=query_only(ON)")
		if err != nil {
			return fmt.Errorf("settings: open %s: %w", dbPath, err)
		}
		defer sqldb.Close()
		sqldb.SetMaxOpenConns(1)
		value, ok = "", false
		var one int
		switch err := sqldb.QueryRowContext(ctx, `SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings'`).Scan(&one); {
		case errors.Is(err, sql.ErrNoRows):
			if err := notMigrated(ctx, dbPath, sqldb); err != nil {
				return err
			}
			// Intentional: a migrated database without the table (dropped by a database writer) goes on to
			// the read below, which fails on it: it is not one that records nothing.
		case err != nil:
			return fmt.Errorf("settings: read %s: %w", dbPath, err)
		}
		switch err := sqldb.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&value); {
		case errors.Is(err, sql.ErrNoRows):
			return nil
		case err != nil:
			return fmt.Errorf("settings: read %s: %w", dbPath, err)
		}
		ok = true
		return nil
	})
	if !done || err != nil {
		return "", false, err
	}
	return value, ok, nil
}

// readOnly runs read on dbPath opened read-only. read gets the URI parameters to open it with. A read
// of a file that changed meanwhile is made again, at most readLatestTries times. done is true when err
// is the error of the read readOnly kept (nil included); false when err is readOnly's own (the file
// can't be stat'ed, ctx is done, the file kept changing) and what the reads produced must be dropped.
func readOnly(ctx context.Context, dbPath string, read func(mode string) error) (done bool, err error) {
	for range readLatestTries {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		before, err := os.Stat(dbPath)
		if err != nil {
			return false, fmt.Errorf("settings: %w", err)
		}
		if inUse(dbPath) {
			// A process has the database open, or stopped without closing it: read through its log.
			return true, read("mode=ro")
		}
		// Intentional: immutable=1, not mode=ro alone. A read-only open of a database in WAL mode
		// creates the -wal and -shm files when they are missing, and cannot remove them. With no -wal
		// file every committed change is in the database file, and an immutable open reads it without
		// creating a file or taking a lock. A writer that opened the file meanwhile shows as a -wal
		// file or a changed file afterwards, and the read is made again.
		err = read("mode=ro&immutable=1")
		if readLatestHook != nil {
			readLatestHook()
		}
		if after, serr := os.Stat(dbPath); serr == nil && !inUse(dbPath) && unchanged(before, after) {
			return true, err
		}
	}
	return false, errors.New("settings: the database kept changing while it was read")
}

// readLatestTries bounds the reads ReadLatest makes of a database file that writers keep changing.
const readLatestTries = 3

// readLatestHook runs after an immutable read, before the file is checked again (tests).
var readLatestHook func()

// inUse reports whether dbPath has a write-ahead log or a rollback journal beside it: a process has it
// open, or stopped without closing it. Anything but "does not exist" counts as there.
func inUse(dbPath string) bool {
	for _, side := range []string{"-wal", "-journal"} {
		if _, err := os.Lstat(dbPath + side); !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
}

// unchanged reports whether b is the file a was, with the same size and modification time.
func unchanged(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// notMigrated is ErrNoSettings when the database dbPath, open read-only as sqldb, was never migrated
// (store.Migrated), a read error when that can't be read, and nil for a migrated database.
func notMigrated(ctx context.Context, dbPath string, sqldb *sql.DB) error {
	migrated, err := store.Migrated(ctx, sqldb)
	switch {
	case err != nil:
		return fmt.Errorf("settings: read %s: %w", dbPath, err)
	case !migrated:
		return ErrNoSettings
	}
	return nil
}

// readLatestFile is Latest on a read-only connection to dbPath opened with the URI parameters mode.
func readLatestFile(ctx context.Context, dbPath, mode string, key, prev []byte) (*Version, error) {
	sqldb, err := sql.Open("sqlite", "file:"+dbPath+"?"+mode+"&_pragma=busy_timeout(2000)&_pragma=query_only(ON)")
	if err != nil {
		return nil, fmt.Errorf("settings: open %s: %w", dbPath, err)
	}
	defer sqldb.Close()
	sqldb.SetMaxOpenConns(1)
	var one int
	err = sqldb.QueryRowContext(ctx, `SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings_versions'`).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		if err := notMigrated(ctx, dbPath, sqldb); err != nil {
			return nil, err
		}
		return nil, ErrNoTable
	}
	if err != nil {
		return nil, fmt.Errorf("settings: read %s: %w", dbPath, err)
	}
	s := &Store{db: &store.DB{DB: sqldb, Path: dbPath}, key: key, prev: prev}
	return s.Latest(ctx)
}
