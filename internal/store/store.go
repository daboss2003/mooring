// Package store opens the SQLite database (pure-Go modernc driver, CGO-free) and
// runs embedded migrations transactionally (plan §2, §9). It sets a 0077 umask
// before open so the -wal/-shm side files are never group/world readable.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// DB wraps *sql.DB with the helpers the rest of the binary uses.
type DB struct {
	*sql.DB
	Path string
}

// Open opens (creating if needed) the SQLite DB at path with the plan-mandated
// pragmas and runs all pending migrations.
func Open(path string) (*DB, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("store: mkdir %s: %w", dir, err)
		}
	}
	// Tighten umask so -wal/-shm aren't group-readable (plan §2). Restore after.
	old := umask(0o077)
	defer umask(old)

	// _txlock=immediate: every transaction takes the write lock when it begins. Another process (a CLI command
	// such as `mooring secret import` next to the service) that writes meanwhile then waits up to busy_timeout,
	// instead of a read-then-write transaction failing with SQLITE_BUSY_SNAPSHOT when the other commits between
	// its read and its write. Every transaction here writes, so taking the lock first costs nothing.
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)&_txlock=immediate"
	sqldb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	// modernc/sqlite is happiest with a single writer connection; WAL allows
	// concurrent readers via separate read connections, but the control plane is
	// low-traffic and serializing writes avoids busy errors on a tiny box.
	sqldb.SetMaxOpenConns(1)
	if err := sqldb.Ping(); err != nil {
		_ = sqldb.Close() // best effort: the Ping error is the one returned
		return nil, fmt.Errorf("store: ping: %w", err)
	}
	db := &DB{DB: sqldb, Path: path}
	if err := db.migrate(); err != nil {
		_ = sqldb.Close() // best effort: the migration error is the one returned
		return nil, err
	}
	return db, nil
}

// Inspect opens path READ-ONLY and returns the highest recorded schema version,
// erroring if the file is not a Mooring database (missing/empty schema_meta). Unlike
// Open it never creates or migrates — restore uses it to reject a blank or foreign
// archive before it would otherwise be installed as the live DB.
func Inspect(path string) (int, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(2000)&mode=ro&_pragma=query_only(ON)")
	if err != nil {
		return 0, err
	}
	defer db.Close()
	var v int
	if err := db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_meta`).Scan(&v); err != nil {
		return 0, fmt.Errorf("not a Mooring database (no schema_meta): %w", err)
	}
	if v == 0 {
		return 0, errors.New("not a Mooring database (empty schema)")
	}
	return v, nil
}

// Migrated reports whether Mooring has set the database db up: its schema_meta (a table or a view, in any
// letter case, as Open's migrations find it) records a version, or a table, index, view or trigger exists
// with the name of one the migrations create (a database writer may have emptied or dropped schema_meta;
// Open then fails on that name). false only for a database with neither (an empty file, a SQLite file
// with only other objects), which Open migrates from the start. An error when either can't be read (a
// schema_meta without a version column, say). It only reads.
func Migrated(ctx context.Context, db *sql.DB) (bool, error) {
	var one int
	switch err := db.QueryRowContext(ctx, `SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') AND name = 'schema_meta' COLLATE NOCASE`).Scan(&one); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return false, err
	default:
		var v int
		if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_meta`).Scan(&v); err != nil {
			return false, err
		}
		if v > 0 {
			return true, nil
		}
	}
	names, err := migrationNames()
	if err != nil {
		return false, err
	}
	args := make([]any, len(names))
	for i, n := range names {
		args[i] = n
	}
	// Intentional: any type and COLLATE NOCASE, and an object a migration creates IF NOT EXISTS (Open would
	// not fail on it) counts too. Tables, indexes and views share SQLite's names, which ignore letter case,
	// so a view settings or an index SETTINGS fails Open's CREATE TABLE settings as well; and a database
	// that holds any of Mooring's names is read as set up, so a table missing from it is a read failure,
	// never a database that records nothing (fail closed).
	q := `SELECT 1 FROM sqlite_master WHERE name COLLATE NOCASE IN (?` + strings.Repeat(`, ?`, len(names)-1) + `) LIMIT 1`
	switch err := db.QueryRowContext(ctx, q, args...).Scan(&one); {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, err
	}
	return true, nil
}

// createObject finds the table, index, view or trigger each CREATE statement of a migration creates.
var createObject = regexp.MustCompile(`(?im)^\s*CREATE\s+(?:UNIQUE\s+)?(?:TABLE|INDEX|VIEW|TRIGGER)\s+(?:IF\s+NOT\s+EXISTS\s+)?["` + "`" + `\[]?([A-Za-z_][A-Za-z0-9_]*)`)

// migrationNames is the names of the tables, indexes, views and triggers the migrations create, read from
// the migration files.
var migrationNames = sync.OnceValues(func() ([]string, error) {
	ms, err := loadMigrations()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, m := range ms {
		for _, sub := range createObject.FindAllStringSubmatch(m.sql, -1) {
			if !slices.Contains(names, sub[1]) {
				names = append(names, sub[1])
			}
		}
	}
	if len(names) == 0 {
		return nil, errors.New("store: the migrations create nothing")
	}
	return names, nil
})

type migration struct {
	version int
	name    string
	sql     string
}

func loadMigrations() ([]migration, error) {
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return nil, err
	}
	var ms []migration
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		var ver int
		// filenames look like 0001_init.sql
		if _, err := fmt.Sscanf(e.Name(), "%04d_", &ver); err != nil {
			return nil, fmt.Errorf("store: bad migration filename %q: %w", e.Name(), err)
		}
		b, err := migrationFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			return nil, err
		}
		ms = append(ms, migration{version: ver, name: e.Name(), sql: string(b)})
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].version < ms[j].version })
	return ms, nil
}

func (db *DB) migrate() error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_meta (
		version INTEGER PRIMARY KEY,
		name    TEXT NOT NULL,
		applied_at INTEGER NOT NULL DEFAULT (unixepoch())
	)`); err != nil {
		return fmt.Errorf("store: create schema_meta: %w", err)
	}
	var current int
	if err := db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_meta`).Scan(&current); err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	ms, err := loadMigrations()
	if err != nil {
		return err
	}
	// Enforce the invariant the comment used to only claim (review #23):
	// on-disk migrations must be contiguous 1..N (no gaps, no duplicates)...
	for i, m := range ms {
		if m.version != i+1 {
			return fmt.Errorf("store: migrations not contiguous: expected version %d, got %d (%s)", i+1, m.version, m.name)
		}
	}
	// ...and the DB must not know a higher version than this binary (downgrade).
	highest := 0
	if len(ms) > 0 {
		highest = ms[len(ms)-1].version
	}
	if current > highest {
		return fmt.Errorf("store: database schema version %d is newer than this binary's highest migration %d (downgrade refused)", current, highest)
	}
	for _, m := range ms {
		if m.version <= current {
			continue
		}
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(m.sql); err != nil {
			_ = tx.Rollback() // best effort: nothing was committed, and the Exec error is the one returned
			return fmt.Errorf("store: migration %s: %w", m.name, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_meta(version, name) VALUES(?, ?)`, m.version, m.name); err != nil {
			_ = tx.Rollback() // best effort: nothing was committed, and the Exec error is the one returned
			return fmt.Errorf("store: record migration %s: %w", m.name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit migration %s: %w", m.name, err)
		}
	}
	return nil
}
