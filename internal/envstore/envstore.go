// Package envstore is the per-app encrypted environment store (plan §5.5, M5).
// The whole env blob is AES-256-GCM at rest under the master key; every save is
// a new immutable version, and the last KeepVersions of them stay for rollback. Secret-flagged values
// are write-only in the UI and only ever leave via the audited reveal endpoint.
// Mooring owns the live env: at deploy it renders a fresh 0600 --env-file from
// this store (plan: env-import "own vs import").
package envstore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
)

// keyRe bounds env var names so a key can never carry `=`, whitespace, newlines,
// or NUL (which would break or inject lines in the rendered --env-file).
var keyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Entry is one environment variable. Value is wrapped so it never logs in clear.
type Entry struct {
	Key    string
	Value  secret.Redacted
	Secret bool
	// Enc marks how Value is encoded for storage. "" means a plain value; "b64"
	// means Value is std-base64 and must be decoded before use (this is how
	// multi-line secrets — generated PEM keypairs — survive the no-newline rule).
	Enc string
}

// Version describes one saved blob version.
type Version struct {
	Version   int
	CreatedAt int64
	Actor     string
}

// entryJSON is the on-disk (pre-encryption) shape.
type entryJSON struct {
	Key    string `json:"k"`
	Value  string `json:"v"`
	Secret bool   `json:"s"`
	Enc    string `json:"e,omitempty"`
}

// Store persists encrypted, versioned env blobs.
type Store struct {
	db       *store.DB
	cipher   *secret.Cipher
	decrypts atomic.Int64
	keepFor  func(ctx context.Context, project string) int
}

// New builds a Store.
func New(db *store.DB, cipher *secret.Cipher) *Store { return &Store{db: db, cipher: cipher} }

// SetKeepVersions makes the store keep keep(ctx, project) versions of project's environment, the current one
// included, instead of KeepVersions; a number below 1 or above KeepVersions means KeepVersions. keep is asked
// once per save (Save, Update, Rollback), before the save's transaction begins, so it may read the database; ctx
// is the save's own, so a read it makes ends when the save's context does. Set it before the store is used.
func (s *Store) SetKeepVersions(keep func(ctx context.Context, project string) int) { s.keepFor = keep }

// keep is how many versions of project's environment a save on ctx keeps.
func (s *Store) keep(ctx context.Context, project string) int {
	if s.keepFor == nil {
		return KeepVersions
	}
	if n := s.keepFor(ctx, project); n >= 1 && n <= KeepVersions {
		return n
	}
	return KeepVersions
}

var (
	// ErrBadKey means an env key failed the name grammar.
	ErrBadKey = errors.New("envstore: invalid key (use letters, digits, underscore; not starting with a digit)")
	// ErrBadValue means a value contained NUL or a bare CR/LF.
	ErrBadValue = errors.New("envstore: value must not contain NUL or newlines")
	// ErrTooLarge means an app's environment is, or would become, larger than Mooring stores (MaxBytes)
	// or reads (a version saved over MaxBytes by an earlier Mooring). The error's text says which and what
	// to do; it never names a key or a value.
	ErrTooLarge = errors.New("envstore: the app's environment is too large")
	// ErrVersionNotKept means a rollback asked for a version of the app's environment the store doesn't
	// keep: one deleted with the app's older history, or one that never existed. The error's text says which.
	ErrVersionNotKept = errors.New("envstore: that version of the app's environment is not kept")
)

// notKept is an ErrVersionNotKept refusal with its own text.
type notKept struct{ msg string }

func (e *notKept) Error() string        { return e.msg }
func (e *notKept) Is(target error) bool { return target == ErrVersionNotKept }

// MaxBytes is the most an app's environment may take in the store: every entry — names, values and
// flags — in its stored form, before encryption (what Size reports). A save that would make it larger is
// refused, unless the environment is already larger (saved by an earlier Mooring) and the save doesn't
// grow it.
const MaxBytes = 16 << 20

// maxReadBytes is the largest stored environment a read decrypts. Reading one costs about four times its
// stored size in memory (the encrypted value, the decrypted one and the decoded entries, while they are
// built), all inside the 1 GiB the service shares with the edge; a larger version (only an earlier
// Mooring could write one) is refused before its value is loaded. Twice MaxBytes, so a store saved over
// the limit before the limit existed stays readable up to that size, and can be made smaller.
// A variable so a test can lower it.
var maxReadBytes = 2 * MaxBytes

// sealOverhead is what secret.Cipher.Seal adds to a plaintext: the 12-byte nonce and the 16-byte GCM tag
// (TestSealOverheadIsWhatTheCipherAdds pins it). A version's stored size is its blob's length less this,
// which the database works out without loading the blob.
const sealOverhead = 12 + 16

// KeepVersions is how many versions of an app's environment the store keeps, the current one included,
// unless SetKeepVersions says fewer for the app. Each version is a full copy of the environment (up to
// MaxBytes), so every save deletes the app's versions older than these, in the save's own transaction; a
// store kept more by an earlier Mooring is cut down at its next save. A rollback to a deleted version is
// refused.
const KeepVersions = 20

// ReadError is Update's failure to read the app's current environment (Err says why: a version too large
// to read is ErrTooLarge), as opposed to a refusal of what it would save. Nothing was saved.
type ReadError struct{ Err error }

func (e *ReadError) Error() string { return e.Err.Error() }
func (e *ReadError) Unwrap() error { return e.Err }

// queryer is what both the database and a transaction run a one-row query with.
type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// tooLarge is an ErrTooLarge refusal with its own text.
type tooLarge struct{ msg string }

func (e *tooLarge) Error() string        { return e.msg }
func (e *tooLarge) Is(target error) bool { return target == ErrTooLarge }

// MiB is n bytes in MiB to one decimal, rounded up, so a size just over a limit never reads as the limit.
func MiB(n int) string {
	return fmt.Sprintf("%.1f MiB", math.Ceil(float64(n)*10/(1<<20))/10)
}

// readRefusal is the refusal of a read of a version whose stored size is size, or nil when it may be read.
// version is 0 for the current version.
func readRefusal(size, version int) error {
	if size <= maxReadBytes {
		return nil
	}
	if version > 0 {
		return &tooLarge{fmt.Sprintf("version %d of the app's environment takes %s in Mooring's store, more than the %d MiB Mooring reads; roll back to a smaller version", version, MiB(size), maxReadBytes>>20)}
	}
	return &tooLarge{fmt.Sprintf("the app's environment takes %s in Mooring's store, more than the %d MiB Mooring reads (it was saved before the %d MiB limit existed); roll the environment back to an earlier, smaller version on the app's Env page, or delete the app", MiB(size), maxReadBytes>>20, MaxBytes>>20)}
}

// Current returns the latest version's entries (sorted by key) and its version
// number (0 if none yet).
func (s *Store) Current(project string) ([]Entry, int, error) {
	entries, version, _, err := s.current(context.Background(), s.db, project)
	return entries, version, err
}

// current is Current read through q (the database, or a transaction), with the version's stored size
// (0 when there is none).
func (s *Store) current(ctx context.Context, q queryer, project string) ([]Entry, int, int, error) {
	var (
		version, size int
		blob          []byte
	)
	// Intentional: the blob is loaded only when its size is within maxReadBytes (CASE), so a version too
	// large to read is refused without loading it; length() doesn't load it either.
	err := q.QueryRowContext(ctx,
		`SELECT version, length(blob_enc), CASE WHEN length(blob_enc) <= ? THEN blob_enc END FROM env_blobs WHERE project = ? ORDER BY version DESC LIMIT 1`,
		maxReadBytes+sealOverhead, project,
	).Scan(&version, &size, &blob)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, 0, nil
	}
	if err != nil {
		return nil, 0, 0, err
	}
	if err := readRefusal(size-sealOverhead, 0); err != nil {
		return nil, 0, 0, err
	}
	entries, err := s.decode(blob)
	return entries, version, size - sealOverhead, err
}

// Size is the stored size of the app's current environment (what MaxBytes limits), 0 when it has none.
// It neither loads nor decrypts the environment.
func (s *Store) Size(project string) (int, error) {
	var size int
	err := s.db.QueryRow(`SELECT length(blob_enc) FROM env_blobs WHERE project = ? ORDER BY version DESC LIMIT 1`, project).Scan(&size)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return size - sealOverhead, nil
}

// Decrypts is how many versions this Store has decrypted since it was made (every read of an
// environment decrypts all of it; tests count reads with it).
func (s *Store) Decrypts() int64 { return s.decrypts.Load() }

// Growth works out, before the values exist, the stored size an environment comes to once entries are
// added whose names, values and Enc need no escaping in the stored form: letters, digits and + / = _ -,
// which is what secret names and generate: values are. It is exact for such entries.
type Growth struct{ size, count int }

// GrowthFrom starts from an environment's stored size (Size) and its number of entries.
func GrowthFrom(size, count int) Growth {
	if count == 0 {
		size = len("[]")
	}
	return Growth{size: size, count: count}
}

// Add counts one more entry: its name, the length of its value, its Enc and whether it is a secret.
func (g *Growth) Add(key string, valueLen int, enc string, secret bool) {
	if g.count > 0 {
		g.size++ // the comma before it
	}
	g.count++
	g.size += len(`{"k":"`) + len(key) + len(`","v":"`) + valueLen + len(`","s":`) + len("false") + len(`}`)
	if secret {
		g.size -= len("false") - len("true")
	}
	if enc != "" {
		g.size += len(`,"e":"`) + len(enc) + len(`"`)
	}
}

// Size is the stored size so far.
func (g Growth) Size() int { return g.size }

func (s *Store) decode(blob []byte) ([]Entry, error) {
	s.decrypts.Add(1)
	pt, err := s.cipher.Open(blob)
	if err != nil {
		return nil, err
	}
	var js []entryJSON
	if err := json.Unmarshal(pt, &js); err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(js))
	for _, e := range js {
		entries = append(entries, Entry{Key: e.Key, Value: secret.New(e.Value), Secret: e.Secret, Enc: e.Enc})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Key < entries[j].Key })
	return entries, nil
}

// Save validates and writes a new version. Duplicate keys are rejected.
func (s *Store) Save(ctx context.Context, project string, entries []Entry, actor string) (int, error) {
	size, blob, err := s.seal(entries)
	if err != nil {
		return 0, err
	}
	keep := s.keep(ctx, project)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	next, err := s.insert(ctx, tx, project, size, blob, actor, -1, keep)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return next, nil
}

// Update saves change's result over the app's current environment, reading and writing in one
// transaction: no save made in between can be lost, or overwrite this one. change gets the current
// entries (sorted by key; none when the app has no environment yet) and returns the entries to save, or
// false to save nothing (Update then returns version 0). A current version that can't be read is a
// *ReadError and change isn't called.
// change runs while the transaction holds the database's only connection: it must be quick (no minting,
// no I/O) and must not use the database.
func (s *Store) Update(ctx context.Context, project, actor string, change func(cur []Entry) ([]Entry, bool)) (int, error) {
	keep := s.keep(ctx, project)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	cur, _, curSize, err := s.current(ctx, tx, project)
	if err != nil {
		return 0, &ReadError{err}
	}
	entries, ok := change(cur)
	if !ok {
		return 0, nil
	}
	size, blob, err := s.seal(entries)
	if err != nil {
		return 0, err
	}
	next, err := s.insert(ctx, tx, project, size, blob, actor, curSize, keep)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return next, nil
}

// seal validates entries and returns their stored size and their encrypted form.
func (s *Store) seal(entries []Entry) (int, []byte, error) {
	seen := map[string]bool{}
	js := make([]entryJSON, 0, len(entries))
	for _, e := range entries {
		if !keyRe.MatchString(e.Key) {
			return 0, nil, fmt.Errorf("%w: %q", ErrBadKey, e.Key)
		}
		v := e.Value.Reveal()
		if strings.ContainsAny(v, "\x00\n\r") {
			return 0, nil, fmt.Errorf("%w: %q", ErrBadValue, e.Key)
		}
		if seen[e.Key] {
			return 0, nil, fmt.Errorf("envstore: duplicate key %q", e.Key)
		}
		seen[e.Key] = true
		js = append(js, entryJSON{Key: e.Key, Value: v, Secret: e.Secret, Enc: e.Enc})
	}
	sort.Slice(js, func(i, j int) bool { return js[i].Key < js[j].Key })
	pt, err := json.Marshal(js)
	if err != nil {
		return 0, nil, err
	}
	blob, err := s.cipher.Seal(pt)
	if err != nil {
		return 0, nil, err
	}
	return len(pt), blob, nil
}

// insert writes blob (whose stored size is size) as the app's next version inside tx, refusing it when it
// is over MaxBytes and larger than the current version, and deletes the versions older than the last keep.
// curSize is the current version's stored size when the caller read it in tx (0 for none), or -1 to have it
// read here when it is needed.
func (s *Store) insert(ctx context.Context, tx *sql.Tx, project string, size int, blob []byte, actor string, curSize, keep int) (int, error) {
	if size > MaxBytes {
		if curSize < 0 {
			// The current version's size, read in the same transaction as the insert. Neither loaded nor
			// decrypted: it may be a version too large to read.
			var curLen int
			err := tx.QueryRowContext(ctx, `SELECT length(blob_enc) FROM env_blobs WHERE project = ? ORDER BY version DESC LIMIT 1`, project).Scan(&curLen)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return 0, err
			}
			curSize = 0
			if err == nil {
				curSize = curLen - sealOverhead
			}
		}
		// Intentional: a store already over the limit (saved by an earlier Mooring) takes any save that
		// doesn't make it larger, so it can be made smaller one change at a time.
		if size > curSize {
			if curSize > MaxBytes {
				return 0, &tooLarge{fmt.Sprintf("the app's environment takes %s in Mooring's store, more than the %d MiB it keeps per app (it was saved before that limit existed), and this change would make it larger; only changes that make it smaller are saved: remove variables or secrets the app no longer uses", MiB(curSize), MaxBytes>>20)}
			}
			return 0, &tooLarge{fmt.Sprintf("the app's environment would take %s in Mooring's store, more than the %d MiB it keeps per app (env values and secrets together); remove variables or secrets the app no longer uses", MiB(size), MaxBytes>>20)}
		}
	}
	var cur int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM env_blobs WHERE project = ?`, project).Scan(&cur); err != nil {
		return 0, err
	}
	next := cur + 1
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO env_blobs(project, version, created_at, actor, blob_enc) VALUES(?, ?, ?, ?, ?)`,
		project, next, time.Now().Unix(), actor, blob); err != nil {
		return 0, err
	}
	// Intentional: history is deleted on purpose (owner's decisions, 2026-11-26: 20 versions; 2026-12-21: 3 for
	// a pull request preview). Every version is a full copy of up to MaxBytes, so an app's history would
	// otherwise grow by that much on each save. The new version is always among those kept (keep ≥ 1), so
	// version numbers keep counting up from it.
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM env_blobs WHERE project = ? AND version NOT IN (SELECT version FROM env_blobs WHERE project = ? ORDER BY version DESC LIMIT ?)`,
		project, project, keep); err != nil {
		return 0, err
	}
	return next, nil
}

// Versions lists the versions kept (newest first; at most the app's keep count once the app has been saved by
// this Mooring).
func (s *Store) Versions(project string) ([]Version, error) {
	rows, err := s.db.Query(`SELECT version, created_at, actor FROM env_blobs WHERE project = ? ORDER BY version DESC`, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var vs []Version
	for rows.Next() {
		var v Version
		if err := rows.Scan(&v.Version, &v.CreatedAt, &v.Actor); err != nil {
			return nil, err
		}
		vs = append(vs, v)
	}
	return vs, rows.Err()
}

// RollbackChange works out what a rollback saves from the old version's entries (sorted by key). current reads
// the app's current entries in the rollback's transaction, once, however often it is called: call it only when
// they are needed (it decrypts the whole environment; its error says the current version can't be read, which
// doesn't stop the rollback). It returns the entries to save and a note for the new version's actor text (""
// for none). It runs while the transaction holds the database's only connection: no other database access, no
// I/O.
type RollbackChange func(old []Entry, current func() ([]Entry, error)) (next []Entry, note string)

// Rollback saves version's entries as the app's next version: a NEW version, never a pointer flip, so the
// history stays linear and auditable (plan philosophy). The old version is read, and the new one saved, in one
// transaction. With change nil the old entries are saved as they are and the current version isn't read (it
// may be the one too large to read: a rollback is the way out of that); otherwise change's result is saved, and
// its note ends the new version's actor text. A version the store doesn't keep is ErrVersionNotKept.
func (s *Store) Rollback(ctx context.Context, project string, version int, actor string, change RollbackChange) (int, error) {
	keep := s.keep(ctx, project)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var (
		size int
		blob []byte
	)
	// The version rolled back to is read, and its blob only when it is within maxReadBytes, as in Current.
	err = tx.QueryRowContext(ctx, `SELECT length(blob_enc), CASE WHEN length(blob_enc) <= ? THEN blob_enc END FROM env_blobs WHERE project = ? AND version = ?`,
		maxReadBytes+sealOverhead, project, version).Scan(&size, &blob)
	if errors.Is(err, sql.ErrNoRows) {
		var oldest int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MIN(version),0) FROM env_blobs WHERE project = ?`, project).Scan(&oldest); err != nil {
			return 0, err
		}
		if version > 0 && version < oldest {
			return 0, &notKept{fmt.Sprintf("version %d of the app's environment is no longer kept: Mooring keeps the last %d versions; roll back to one listed under History", version, keep)}
		}
		return 0, &notKept{fmt.Sprintf("the app's environment has no version %d", version)}
	}
	if err != nil {
		return 0, err
	}
	if err := readRefusal(size-sealOverhead, version); err != nil {
		return 0, err
	}
	entries, err := s.decode(blob)
	if err != nil {
		return 0, err
	}
	text := actor + " (rollback to v" + itoa(version)
	curSize := -1 // not read: insert reads its size when it needs it
	if change != nil {
		var (
			read   bool
			cur    []Entry
			curErr error
		)
		current := func() ([]Entry, error) {
			if !read {
				read = true
				var n int
				cur, _, n, curErr = s.current(ctx, tx, project)
				if curErr == nil {
					curSize = n
				}
			}
			return cur, curErr
		}
		var note string
		if entries, note = change(entries, current); note != "" {
			text += "; " + note
		}
	}
	text += ")"
	size, blob, err = s.seal(entries)
	if err != nil {
		return 0, err
	}
	next, err := s.insert(ctx, tx, project, size, blob, text, curSize, keep)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return next, nil
}

// Render returns the current env as a key→value map for deploy and validation.
func (s *Store) Render(project string) (map[string]string, error) {
	entries, _, err := s.Current(project)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		out[e.Key] = e.Value.Reveal()
	}
	return out, nil
}

// Reveal returns one key's plaintext value (for the audited reveal endpoint).
func (s *Store) Reveal(project, key string) (string, bool, error) {
	entries, _, err := s.Current(project)
	if err != nil {
		return "", false, err
	}
	for _, e := range entries {
		if e.Key == key {
			return e.Value.Reveal(), true, nil
		}
	}
	return "", false, nil
}

// DeleteApp removes ALL env versions (literals + encrypted secrets) for an app —
// the entire history, so no secret material survives. Used by the app-delete teardown.
func (s *Store) DeleteApp(ctx context.Context, project string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM env_blobs WHERE project=?`, project)
	return err
}

// Get returns one key's full entry, including its Enc marker (so a caller that
// writes the value to a file can decode it). Prefer this over Reveal for
// secret_files materialization.
func (s *Store) Get(project, key string) (Entry, bool, error) {
	entries, _, err := s.Current(project)
	if err != nil {
		return Entry{}, false, err
	}
	for _, e := range entries {
		if e.Key == key {
			return e, true, nil
		}
	}
	return Entry{}, false, nil
}

// DecodedValue returns the entry's value with any storage encoding undone: a
// "b64" entry (a generated PEM keypair) decodes back to the raw PEM bytes.
func (e Entry) DecodedValue() ([]byte, error) {
	v := e.Value.Reveal()
	if e.Enc == "b64" {
		return base64.StdEncoding.DecodeString(v)
	}
	return []byte(v), nil
}

func itoa(n int) string {
	return fmt.Sprintf("%d", n)
}
