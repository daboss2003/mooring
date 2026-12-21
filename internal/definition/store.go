package definition

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/daboss2003/mooring/internal/store"
)

// ErrTampered means a stored definition's HMAC did not verify (changed outside
// Mooring). It is never loaded — fail-closed.
var ErrTampered = errors.New("definition HMAC mismatch (tampered)")

// ErrNotDeletable means a version delete targeted a non-existent id, the current live version (the latest
// row) or the deployed release's version (the newest a git deploy or rollback saved). It maps to a 400 (a raw DB error maps to a 500).
var ErrNotDeletable = errors.New("version not found, or it is the live version or the deployed release's version (which cannot be deleted)")

// Store persists applied canonical definitions (the history; the latest per slug is
// the live canonical). Every read RE-PARSES + RE-VALIDATES the stored YAML through
// the full pipeline (re-derive, never a verbatim replay), and the per-row HMAC is
// defence-in-depth so a DB tamper that still parses is caught.
type Store struct {
	db       *store.DB
	key      []byte // rowMAC: rows written before redirect_http took effect
	meantKey []byte // rowMACMeant: every row SaveCanonical writes
}

// NewStore derives two domain-separated HMAC keys from the encryption key, one per tag form.
func NewStore(db *store.DB, encKey []byte) *Store {
	derive := func(label string) []byte {
		h := sha256.New()
		h.Write([]byte(label + "\x00"))
		h.Write(encKey)
		return h.Sum(nil)
	}
	return &Store{db: db, key: derive("mooring/definition-hmac/v1"), meantKey: derive("mooring/definition-hmac/v2")}
}

func mac(key, b []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return m.Sum(nil)
}

// validCommit reports whether commit is a value a row may carry: "" (a dashboard edit) or a full
// SHA-1 commit id as git prints it, 40 lower-case hex characters. Every deploy checks its commit
// against the same rule before anything is saved (web.deployRepoApp), so no stored row has another.
func validCommit(commit string) bool {
	if commit == "" {
		return true
	}
	if len(commit) != 40 {
		return false
	}
	for i := 0; i < len(commit); i++ {
		if c := commit[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// rowMAC is the tag of a row written before redirect_http took effect (no release writes it any
// more; rows carrying it are never rewritten). It binds the canonical YAML and the deploy-control
// commit_sha, so a DB tamper cannot repoint a version's rollback target to an unreviewed commit (the
// rollback path skips the git-ref staged cross-check, so the tag is what keeps it fail-closed). Under
// key: the YAML alone for a row with no commit, else YAML, 0x00, commit. verifyRow accepts it only
// for a YAML without NUL and a validCommit, which is what keeps the 0x00 separator unambiguous.
func (s *Store) rowMAC(canon []byte, commit string) []byte {
	if commit == "" {
		return mac(s.key, canon)
	}
	buf := make([]byte, 0, len(canon)+1+len(commit))
	buf = append(buf, canon...)
	buf = append(buf, 0)
	buf = append(buf, commit...)
	return mac(s.key, buf)
}

// rowMACMeant is the tag SaveCanonical writes. It binds what rowMAC binds, and by its form also
// says the row's redirect_http values are the operator's. Under meantKey: the YAML's length as 8
// bytes big-endian, the YAML, the commit.
//
// Intentional: a second key, not a longer message under the first. The two forms then cannot be
// confused whatever the YAML and commit columns hold: no input under one key gives the tag of any
// input under the other. (A label appended after a second 0x00 under the same key could: the row
// (yaml, commit "") in that form had the tag of (yaml, commit 0x00+label) in the old one, so editing
// only commit_sha made a row read as written before redirect_http took effect.) The length prefix
// makes (YAML, commit) → message one-to-one without relying on what either may contain.
func (s *Store) rowMACMeant(canon []byte, commit string) []byte {
	buf := make([]byte, 0, 8+len(canon)+len(commit))
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(canon)))
	buf = append(buf, canon...)
	buf = append(buf, commit...)
	return mac(s.meantKey, buf)
}

// verifyRow checks a row's tag. legacy reports a row tagged with rowMAC: one written before
// redirect_http took effect. A commit that is not validCommit, or a YAML with a NUL byte, is a row
// Mooring never wrote: it verifies under neither form, whatever its tag.
func (s *Store) verifyRow(canon, tag []byte, commit string) (legacy, ok bool) {
	if !validCommit(commit) || bytes.IndexByte(canon, 0) >= 0 {
		return false, false
	}
	if hmac.Equal(tag, s.rowMACMeant(canon, commit)) {
		return false, true
	}
	if hmac.Equal(tag, s.rowMAC(canon, commit)) {
		return true, true
	}
	return false, false
}

// dropUnmeantPlainHTTP forgets redirect_http: false on every route of a definition read from a
// legacy row. Before the edge redirected, the canonical wrote redirect_http: false for every route
// whose file did not say true, and nothing acted on it, so that false is not a request for plain
// HTTP. Forgotten, the route takes the default (redirect), and the next version saved from this
// definition no longer carries the key.
func dropUnmeantPlainHTTP(d *Definition) {
	for i := range d.Spec.Edge.Routes {
		if r := &d.Spec.Edge.Routes[i]; !r.RedirectsHTTP() {
			r.RedirectHTTP = nil
		}
	}
}

// VersionMeta is one history row (no content). Commit is the git sha this version was
// deployed from ("" for dashboard-originated versions, which are not rollback targets).
type VersionMeta struct {
	ID        int64
	Note      string
	CreatedAt int64
	Commit    string
}

// SaveCanonical re-marshals an already-validated definition to canonical YAML and
// records it as a new version (which becomes the live canonical). Returns its id.
// commit is the git sha this version was deployed from ("" for dashboard edits).
func (s *Store) SaveCanonical(ctx context.Context, d *Definition, note, commit string) (int64, error) {
	canon, err := Canonical(d)
	if err != nil {
		return 0, err
	}
	// A row verifyRow would refuse is never written.
	if !validCommit(commit) {
		return 0, errors.New("definition: the commit of a version must be a full 40-character lower-case sha, or empty")
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO definition_versions(slug, yaml, hmac, note, commit_sha, created_at) VALUES(?,?,?,?,?, unixepoch())`,
		d.Metadata.Slug, string(canon), s.rowMACMeant(canon, commit), note, commit)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Notes of the versions git deploys and rollbacks save. The newest such version is the deployed release.
const (
	NoteGitDeploy = "git deploy: "
	NoteRollback  = "rollback to "
)

// ReleaseVersionID returns the id of the newest version a git deploy or rollback saved (0 when none).
func (s *Store) ReleaseVersionID(slug string) (int64, error) {
	var id sql.NullInt64
	err := s.db.QueryRow(`SELECT MAX(id) FROM definition_versions WHERE slug=? AND (note LIKE ? OR note LIKE ?)`,
		slug, NoteGitDeploy+"%", NoteRollback+"%").Scan(&id)
	return id.Int64, err
}

// LatestNote returns the note of the newest version whose note starts with one of prefixes ("" when none).
func (s *Store) LatestNote(slug string, prefixes ...string) (string, error) {
	rows, err := s.db.Query(`SELECT note FROM definition_versions WHERE slug=? ORDER BY id DESC`, slug)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var note string
		if err := rows.Scan(&note); err != nil {
			return "", err
		}
		for _, p := range prefixes {
			if strings.HasPrefix(note, p) {
				return note, nil
			}
		}
	}
	return "", rows.Err()
}

// DeleteApp removes ALL canonical-definition versions for a slug (the whole history).
// Used by the app-delete teardown.
func (s *Store) DeleteApp(ctx context.Context, slug string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM definition_versions WHERE slug=?`, slug)
	return err
}

// DeleteVersion removes ONE past version from the history (trimming the rollback list). It
// REFUSES to delete the latest version — that row is the live canonical, and losing it would
// orphan the app's current shape. Returns an error if the id is the latest or unknown. Note:
// this only frees the (tiny) history row; disk from superseded build images is reclaimed by
// the image-prune path, not here.
func (s *Store) DeleteVersion(ctx context.Context, slug string, id int64) error {
	// Neither the live version nor the deployed release's version: the release's note says whether it came
	// from a rollback (API deploys pause on it) and a failed release job regenerates its compose from it.
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM definition_versions WHERE slug=? AND id=? AND id <> (SELECT MAX(id) FROM definition_versions WHERE slug=?)
		 AND id <> COALESCE((SELECT MAX(id) FROM definition_versions WHERE slug=? AND (note LIKE ? OR note LIKE ?)), 0)`,
		slug, id, slug, slug, NoteGitDeploy+"%", NoteRollback+"%")
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotDeletable
	}
	return nil
}

// Current returns the live canonical definition for a slug (the latest version),
// HMAC-verified and RE-PARSED. No version yet → (nil, nil).
func (s *Store) Current(slug string) (*Definition, error) {
	var yamlText, commit string
	var mac []byte
	err := s.db.QueryRow(`SELECT yaml, hmac, commit_sha FROM definition_versions WHERE slug=? ORDER BY id DESC LIMIT 1`, slug).Scan(&yamlText, &mac, &commit)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.verifyAndParse([]byte(yamlText), mac, commit)
}

// CurrentAll returns every app's live canonical definition (its latest version), keyed by slug,
// HMAC-verified and re-parsed. All rows are read before any is verified (single DB connection); a row
// that fails verification or parsing fails the whole read, naming its app.
func (s *Store) CurrentAll(ctx context.Context) (map[string]*Definition, error) {
	all, err := s.latestRows(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*Definition, len(all))
	for _, r := range all {
		d, err := s.verifyAndParse([]byte(r.yaml), r.mac, r.commit)
		if err != nil {
			return nil, fmt.Errorf("definition of app %q: %w", r.slug, err)
		}
		out[r.slug] = d
	}
	return out, nil
}

// CurrentEach is CurrentAll for readers that can go on without one app: a row that fails verification
// or parsing is left out of defs and its error is in bad, keyed by slug; every other app is in defs.
// err is a failed read of the table.
func (s *Store) CurrentEach(ctx context.Context) (defs map[string]*Definition, bad map[string]error, err error) {
	all, err := s.latestRows(ctx)
	if err != nil {
		return nil, nil, err
	}
	defs, bad = make(map[string]*Definition, len(all)), map[string]error{}
	for _, r := range all {
		d, err := s.verifyAndParse([]byte(r.yaml), r.mac, r.commit)
		if err != nil {
			bad[r.slug] = err
			continue
		}
		defs[r.slug] = d
	}
	return defs, bad, nil
}

type latestRow struct {
	slug, yaml, commit string
	mac                []byte
}

// latestRows reads every app's newest row. All rows are read and the result set closed before any is
// verified (single DB connection).
func (s *Store) latestRows(ctx context.Context) ([]latestRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT slug, yaml, hmac, commit_sha FROM definition_versions
		WHERE id IN (SELECT MAX(id) FROM definition_versions GROUP BY slug)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []latestRow
	for rows.Next() {
		var r latestRow
		if err := rows.Scan(&r.slug, &r.yaml, &r.mac, &r.commit); err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, rows.Err()
}

// Version returns a specific past version for ROLLBACK — HMAC-verified and re-derived
// (re-parsed + re-validated through the full pipeline, never a verbatim replay).
func (s *Store) Version(slug string, id int64) (*Definition, error) {
	var yamlText, commit string
	var mac []byte
	err := s.db.QueryRow(`SELECT yaml, hmac, commit_sha FROM definition_versions WHERE slug=? AND id=?`, slug, id).Scan(&yamlText, &mac, &commit)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sql.ErrNoRows
	}
	if err != nil {
		return nil, err
	}
	return s.verifyAndParse([]byte(yamlText), mac, commit)
}

func (s *Store) verifyAndParse(yamlText, mac []byte, commit string) (*Definition, error) {
	legacy, ok := s.verifyRow(yamlText, mac, commit)
	if !ok {
		return nil, ErrTampered
	}
	d, err := ParseStored(yamlText) // re-derive: a stored def is re-validated, never trusted blindly
	if err != nil {
		return nil, err
	}
	if legacy {
		dropUnmeantPlainHTTP(d)
	}
	return d, nil
}

// List returns a slug's version history, newest first.
func (s *Store) List(slug string) ([]VersionMeta, error) {
	rows, err := s.db.Query(`SELECT id, note, created_at, commit_sha FROM definition_versions WHERE slug=? ORDER BY id DESC`, slug)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VersionMeta
	for rows.Next() {
		var m VersionMeta
		if err := rows.Scan(&m.ID, &m.Note, &m.CreatedAt, &m.Commit); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListPage returns ONE page of history rows (newest first). It fetches limit+1 in a single query so
// the caller can tell whether an older page exists without a separate COUNT (and without a nested
// query — the single-conn DB forbids that); it returns at most limit rows plus hasMore.
func (s *Store) ListPage(slug string, limit, offset int) (out []VersionMeta, hasMore bool, err error) {
	if limit <= 0 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.db.Query(`SELECT id, note, created_at, commit_sha FROM definition_versions WHERE slug=? ORDER BY id DESC LIMIT ? OFFSET ?`, slug, limit+1, offset)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var m VersionMeta
		if err := rows.Scan(&m.ID, &m.Note, &m.CreatedAt, &m.Commit); err != nil {
			return nil, false, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		hasMore = true
		out = out[:limit]
	}
	return out, hasMore, nil
}

// CommitForVersion returns the git sha a specific version was deployed from, scoped to the
// slug (so a cross-app id can never resolve). The commit is HMAC-VERIFIED against the row (a
// DB tamper that repoints it surfaces ErrTampered — the rollback path must not deploy an
// unverified sha, since it skips the git-ref staged cross-check). Empty string means the
// version has no recorded commit (a dashboard edit) and is not a rollback target. sql.ErrNoRows
// if the (slug, id) pair does not exist.
func (s *Store) CommitForVersion(slug string, id int64) (string, error) {
	var yamlText, commit string
	var mac []byte
	err := s.db.QueryRow(`SELECT yaml, hmac, commit_sha FROM definition_versions WHERE slug=? AND id=?`, slug, id).Scan(&yamlText, &mac, &commit)
	if errors.Is(err, sql.ErrNoRows) {
		return "", sql.ErrNoRows
	}
	if err != nil {
		return "", err
	}
	if _, ok := s.verifyRow([]byte(yamlText), mac, commit); !ok {
		return "", ErrTampered
	}
	return commit, nil
}
