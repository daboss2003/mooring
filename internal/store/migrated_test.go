package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Migrated tells a database Mooring has set up (a schema version, or a table one of its migrations
// creates) from one it never set up: an empty file, or a SQLite file with only other tables, which Open
// migrates from the start. A schema_meta that can't be read is an error. It reads only.
func TestMigrated(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	raw := func(name, ddl string) string {
		path := filepath.Join(dir, name)
		db, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ddl); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// opened is a database Open has migrated, then changed by a database writer with stmt.
	opened := func(name, stmt string) string {
		path := filepath.Join(dir, name)
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct {
		path     string
		migrated bool
		err      bool
	}{
		{empty, false, false},
		{raw("other.db", `CREATE TABLE notes (body TEXT)`), false, false},
		{raw("norows.db", `CREATE TABLE schema_meta (version INTEGER PRIMARY KEY, name TEXT NOT NULL)`), false, false},
		{raw("norows-other.db", `CREATE TABLE schema_meta (version INTEGER PRIMARY KEY, name TEXT); CREATE TABLE notes (x)`), false, false},
		{raw("version.db", `CREATE TABLE schema_meta (version INTEGER PRIMARY KEY, name TEXT); INSERT INTO schema_meta VALUES (45, 'x')`), true, false},
		{opened("dropped-settings.db", `DROP TABLE settings`), true, false},
		{opened("emptied-schema.db", `DELETE FROM schema_meta`), true, false},
		{opened("dropped-schema.db", `DROP TABLE schema_meta`), true, false},
		{opened("dropped-both.db", `DROP TABLE settings; DROP TABLE schema_meta`), true, false},
		// One table of Mooring's is enough, whichever migration creates it, in any letter case (SQLite's
		// table names ignore it: Open's CREATE TABLE fails on it all the same).
		{raw("one-table.db", `CREATE TABLE settings_versions (id INTEGER)`), true, false},
		{raw("if-not-exists.db", `CREATE TABLE host_scans (id INTEGER)`), true, false},
		{raw("upper-case.db", `CREATE TABLE SETTINGS (key TEXT)`), true, false},
		// A view or an index with the name of one of Mooring's tables or indexes, and a schema_meta in
		// another letter case or as a view: Open's migrations see them too (round 6).
		{raw("view-settings.db", `CREATE TABLE x (key TEXT, value TEXT); CREATE VIEW settings AS SELECT * FROM x`), true, false},
		{raw("index-mooring.db", `CREATE TABLE notes (a TEXT); CREATE INDEX sessions_absolute_exp ON notes(a)`), true, false},
		{raw("index-settings.db", `CREATE TABLE notes (a TEXT); CREATE INDEX settings ON notes(a)`), true, false},
		{raw("index-other.db", `CREATE TABLE notes (a TEXT); CREATE INDEX notes_a ON notes(a)`), false, false},
		{raw("upper-schema.db", `CREATE TABLE SCHEMA_META (version INTEGER PRIMARY KEY, name TEXT); INSERT INTO SCHEMA_META VALUES (47, 'x')`), true, false},
		{raw("view-schema.db", `CREATE TABLE t (v INTEGER); INSERT INTO t VALUES (47); CREATE VIEW schema_meta AS SELECT v AS version FROM t`), true, false},
		// A schema_meta without a version column can't be read: an error, never "not set up".
		{raw("no-version.db", `CREATE TABLE schema_meta (name TEXT); INSERT INTO schema_meta VALUES ('x')`), false, true},
		{raw("no-version-tables.db", `CREATE TABLE schema_meta (name TEXT); CREATE TABLE sessions (id_hash BLOB)`), false, true},
		{opened("broken-schema.db", `DROP TABLE schema_meta; CREATE TABLE schema_meta (name TEXT); INSERT INTO schema_meta VALUES ('x')`), false, true},
	} {
		path := tc.path
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=query_only(ON)")
		if err != nil {
			t.Fatal(err)
		}
		got, err := Migrated(context.Background(), db)
		db.Close()
		if (err != nil) != tc.err || (err == nil && got != tc.migrated) {
			t.Errorf("%s: %v, %v; want %v (error %v)", filepath.Base(path), got, err, tc.migrated, tc.err)
		}
		if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
			t.Errorf("%s: the file changed (%v)", filepath.Base(path), err)
		}
	}
}

// The names Migrated looks for are every table, index, view and trigger Open creates, schema_meta aside:
// taken from the migration files, so a new migration is covered without a list to keep.
func TestMigrationNames(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' AND name <> 'schema_meta' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var created []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		created = append(created, n)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	names, err := migrationNames()
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Clone(names)
	slices.Sort(got)
	if len(created) < 40 || !slices.Equal(got, created) {
		t.Errorf("migration names %v\nOpen creates    %v", got, created)
	}
}
