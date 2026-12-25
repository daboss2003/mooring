package settingsstore

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/daboss2003/mooring/internal/store"
)

// writtenDB is a database file written by Store and closed (as when the service is stopped).
func writtenDB(t *testing.T, docs ...string) (path string, newest *Version) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "mooring.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s := newStore(t, db, keyNew, nil)
	var last int64
	for _, d := range docs {
		newest = mustAppend(t, s, d, "admin", SourceDashboard, "", last)
		last = newest.ID
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return path, newest
}

type fileState struct {
	exists bool
	data   []byte
	mode   fs.FileMode
	mtime  int64
}

func stateOf(t *testing.T, path string) fileState {
	t.Helper()
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return fileState{}
	}
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return fileState{true, b, fi.Mode(), fi.ModTime().UnixNano()}
}

func (a fileState) same(b fileState) bool {
	return a.exists == b.exists && bytes.Equal(a.data, b.data) && a.mode == b.mode && a.mtime == b.mtime
}

func TestReadLatest(t *testing.T) {
	path, newest := writtenDB(t, "a: 1\n", "a: 2\n")
	v, err := ReadLatest(within(t), path, keyNew, nil)
	if err != nil || v == nil || v.ID != newest.ID || string(v.Doc) != "a: 2\n" || !v.Valid {
		t.Fatalf("ReadLatest = %+v, %v", v, err)
	}
	if v, err := ReadLatest(within(t), path, keyOther, keyNew); err != nil || !v.Valid {
		t.Errorf("under the previous key: %+v, %v", v, err)
	}
	if v, err := ReadLatest(within(t), path, keyOther, nil); !errors.Is(err, ErrTampered) || v == nil || v.Valid {
		t.Errorf("under another key: %+v, %v; want ErrTampered", v, err)
	}
	for _, k := range [][]byte{nil, keyNew[:31]} {
		if _, err := ReadLatest(within(t), path, k, nil); err == nil {
			t.Errorf("a %d-byte key was accepted", len(k))
		}
	}
	if _, err := ReadLatest(within(t), path, keyNew, keyOld[:8]); err == nil {
		t.Error("an 8-byte previous key was accepted")
	}

	empty, _ := writtenDB(t)
	if v, err := ReadLatest(within(t), empty, keyNew, nil); v != nil || err != nil {
		t.Errorf("no versions: %+v, %v; want nil, nil", v, err)
	}
}

// ReadLatest sees what the running service committed: with the service's connection open the newest
// version is still in the write-ahead log, not in the database file.
func TestReadLatestWhileTheServiceRuns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mooring.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := newStore(t, db, keyNew, nil)
	v1 := mustAppend(t, s, "a: 1\n", "admin", SourceDashboard, "", 0)
	v2 := mustAppend(t, s, "a: 2\n", "admin", SourceDashboard, "", v1.ID)
	if _, err := os.Stat(path + "-wal"); err != nil {
		t.Fatalf("fixture: no write-ahead log: %v", err)
	}
	got, err := ReadLatest(within(t), path, keyNew, nil)
	if err != nil || got.ID != v2.ID || !got.Valid {
		t.Fatalf("ReadLatest = %+v, %v; want version %d", got, err, v2.ID)
	}
	if _, err := db.Exec(`UPDATE settings_versions SET note='x' WHERE id=?`, v2.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadLatest(within(t), path, keyNew, nil); !errors.Is(err, ErrTampered) || got.ID != v2.ID {
		t.Errorf("after a tamper: %+v, %v", got, err)
	}
	// The service goes on writing after the read: ReadLatest held no lock and left nothing behind.
	if _, err := s.Append(within(t), []byte("a: 3\n"), "admin", SourceDashboard, "", v2.ID); err != nil {
		t.Errorf("the service can't write after ReadLatest: %v", err)
	}
}

// ReadLatest never creates, migrates or writes: the database file keeps its bytes, mode and mtime,
// and no -wal, -shm or -journal file is left beside it.
func TestReadLatestDoesNotWrite(t *testing.T) {
	path, newest := writtenDB(t, "a: 1\n")
	sides := []string{path + "-wal", path + "-shm", path + "-journal"}
	for _, p := range sides {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("fixture: %s is there after the service closed the database", p)
		}
	}
	before := stateOf(t, path)
	dir, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		v, err := ReadLatest(within(t), path, keyNew, nil)
		if err != nil || v.ID != newest.ID {
			t.Fatalf("ReadLatest = %+v, %v", v, err)
		}
	}
	if after := stateOf(t, path); !after.same(before) {
		t.Error("ReadLatest changed the database file")
	}
	for _, p := range sides {
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("ReadLatest left %s (%v)", filepath.Base(p), err)
		}
	}
	after, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(after) != len(dir) {
		t.Errorf("the directory had %d entries, now %d (%v)", len(dir), len(after), err)
	}
}

// A writer that opens the database while ReadLatest reads the file directly is seen afterwards, and the
// read is made again: through the writer's log while it has the database open, from the file once it
// has closed it. A file that keeps changing is an error after readLatestTries reads, never a guess.
func TestReadLatestRereadsAfterAWriter(t *testing.T) {
	setHook := func(t *testing.T, f func()) {
		t.Helper()
		old := readLatestHook
		t.Cleanup(func() { readLatestHook = old })
		readLatestHook = f
	}
	appendTo := func(t *testing.T, path, doc string) (*store.DB, *Version) {
		t.Helper()
		db, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		s := newStore(t, db, keyNew, nil)
		v, err := s.Latest(within(t))
		if err != nil {
			t.Fatal(err)
		}
		return db, mustAppend(t, s, doc, "root", SourceCLI, "", v.ID)
	}

	t.Run("writer closed", func(t *testing.T) {
		path, _ := writtenDB(t, "a: 1\n")
		var newest *Version
		reads := 0
		setHook(t, func() {
			if reads++; reads == 1 {
				var db *store.DB
				db, newest = appendTo(t, path, "a: 2\n")
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
		v, err := ReadLatest(within(t), path, keyNew, nil)
		if err != nil || v.ID != newest.ID || reads != 2 {
			t.Fatalf("ReadLatest = %+v, %v after %d reads; want version %d after 2", v, err, reads, newest.ID)
		}
	})

	t.Run("writer open", func(t *testing.T) {
		path, _ := writtenDB(t, "a: 1\n")
		var newest *Version
		reads := 0
		setHook(t, func() {
			if reads++; reads == 1 {
				var db *store.DB
				db, newest = appendTo(t, path, "a: 2\n")
				t.Cleanup(func() { _ = db.Close() })
			}
		})
		v, err := ReadLatest(within(t), path, keyNew, nil)
		if err != nil || v.ID != newest.ID || reads != 1 {
			t.Fatalf("ReadLatest = %+v, %v after %d direct reads; want version %d through the log", v, err, reads, newest.ID)
		}
	})

	t.Run("file keeps changing", func(t *testing.T) {
		path, _ := writtenDB(t, "a: 1\n")
		reads := 0
		setHook(t, func() {
			reads++
			db, _ := appendTo(t, path, fmt.Sprintf("a: %d\n", reads+1))
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
		})
		if v, err := ReadLatest(within(t), path, keyNew, nil); err == nil || v != nil || reads != readLatestTries {
			t.Fatalf("ReadLatest = %+v, %v after %d reads; want an error after %d", v, err, reads, readLatestTries)
		}
	})
}

func TestReadLatestDoesNotCreate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mooring.db")
	v, err := ReadLatest(within(t), path, keyNew, nil)
	if err == nil || v != nil || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing database: %+v, %v; want an error that is fs.ErrNotExist", v, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Errorf("ReadLatest created %d files (%v)", len(entries), err)
	}
	if _, err := ReadLatest(within(t), filepath.Join(dir, "missing", "mooring.db"), keyNew, nil); err == nil {
		t.Error("a missing directory: no error")
	}
	if _, err := os.Stat(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadLatest created the directory (%v)", err)
	}
}

// A database from before migration 0046 has no settings table: ErrNoTable, and it is not migrated.
func TestReadLatestNoTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mooring.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_meta (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL DEFAULT (unixepoch()));
		INSERT INTO schema_meta(version, name) VALUES (45, '0045_app_routes_http_plain.sql')`); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	before := stateOf(t, path)
	if v, err := ReadLatest(within(t), path, keyNew, nil); !errors.Is(err, ErrNoTable) || errors.Is(err, ErrNoSettings) || v != nil {
		t.Fatalf("ReadLatest = %+v, %v; want ErrNoTable alone", v, err)
	}
	if after := stateOf(t, path); !after.same(before) {
		t.Error("ReadLatest changed a database from before migration 0046")
	}

	// A database that was never migrated (0 bytes, a SQLite file of something else) is ErrNoSettings, which
	// is also ErrNoTable: it has no settings yet, and the service sets it up at its next start.
	empty := filepath.Join(t.TempDir(), "mooring.db")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "mooring.db")
	if raw, err = sql.Open("sqlite", "file:"+other); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE notes (body TEXT)`); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{empty, other} {
		before := stateOf(t, p)
		if v, err := ReadLatest(within(t), p, keyNew, nil); !errors.Is(err, ErrNoSettings) || !errors.Is(err, ErrNoTable) || v != nil {
			t.Errorf("never migrated: %+v, %v; want ErrNoSettings", v, err)
		}
		if after := stateOf(t, p); !after.same(before) {
			t.Error("ReadLatest changed a database that was never migrated")
		}
	}

	// A file that is not a database is an error, not ErrNoTable, and is left as it is.
	junk := filepath.Join(t.TempDir(), "mooring.db")
	if err := os.WriteFile(junk, bytes.Repeat([]byte("not a database "), 64), 0o600); err != nil {
		t.Fatal(err)
	}
	before = stateOf(t, junk)
	if _, err := ReadLatest(within(t), junk, keyNew, nil); err == nil || errors.Is(err, ErrNoTable) {
		t.Errorf("a file that is not a database: %v", err)
	}
	if after := stateOf(t, junk); !after.same(before) {
		t.Error("ReadLatest changed a file that is not a database")
	}
}

// ReadSetting reads a row of the settings table the way ReadLatest reads: from a closed database file
// without writing to it or leaving a -wal or -shm file, and through the log while the service has the
// database open. A row that doesn't exist is ok=false, never an error.
func TestReadSetting(t *testing.T) {
	path, _ := writtenDB(t, "a: 1\n")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO settings(key, value) VALUES('k', 'v1')`); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := ReadSetting(within(t), path, "k"); err != nil || !ok || v != "v1" {
		t.Errorf("while the service runs: %q, %v, %v; want v1", v, ok, err)
	}
	if _, err := db.Exec(`UPDATE settings SET value = 'v2' WHERE key = 'k'`); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := ReadSetting(within(t), path, "k"); err != nil || !ok || v != "v2" {
		t.Errorf("after an update: %q, %v, %v; want v2", v, ok, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	before := stateOf(t, path)
	if v, ok, err := ReadSetting(within(t), path, "k"); err != nil || !ok || v != "v2" {
		t.Errorf("closed: %q, %v, %v; want v2", v, ok, err)
	}
	if v, ok, err := ReadSetting(within(t), path, "missing"); err != nil || ok || v != "" {
		t.Errorf("a missing row: %q, %v, %v; want not ok and no error", v, ok, err)
	}
	if after := stateOf(t, path); !after.same(before) {
		t.Error("ReadSetting changed the database file")
	}
	for _, side := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Stat(path + side); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("ReadSetting left %s (%v)", side, err)
		}
	}

	dir := t.TempDir()
	if _, _, err := ReadSetting(within(t), filepath.Join(dir, "mooring.db"), "k"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing database: %v; want fs.ErrNotExist", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("ReadSetting created %d files", len(entries))
	}
}

// A read that fails is ReadSetting's error, never "no row": a database without a settings table, or a
// file that is not a database. The caller must not take a missing key-change record or list for granted.
// Only a database that was never migrated (no schema version) is ErrNoSettings: a migrated one whose
// settings table is gone (dropped by a database writer) is a read failure.
func TestReadSettingReadError(t *testing.T) {
	sqliteFile := func(ddl string) string {
		path := filepath.Join(t.TempDir(), "mooring.db")
		raw, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(ddl); err != nil {
			t.Fatal(err)
		}
		if err := raw.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	noTable := sqliteFile(`CREATE TABLE schema_meta (version INTEGER PRIMARY KEY, name TEXT NOT NULL)`)
	dropped := sqliteFile(`CREATE TABLE schema_meta (version INTEGER PRIMARY KEY, name TEXT NOT NULL);
		INSERT INTO schema_meta(version, name) VALUES (1, '0001_init.sql')`)
	junk := filepath.Join(t.TempDir(), "mooring.db")
	if err := os.WriteFile(junk, bytes.Repeat([]byte("not a database "), 64), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"no settings table": noTable, "migrated, the settings table dropped": dropped, "not a database": junk} {
		before := stateOf(t, path)
		v, ok, err := ReadSetting(within(t), path, "key_change")
		if err == nil || ok || v != "" || errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %q, %v, %v; want a read error", name, v, ok, err)
		}
		// A database without the settings table records nothing; a file that is not a database is a failure.
		if want := name == "no settings table"; errors.Is(err, ErrNoSettings) != want {
			t.Errorf("%s: %v; ErrNoSettings %v", name, err, want)
		}
		if after := stateOf(t, path); !after.same(before) {
			t.Errorf("%s: ReadSetting changed the file", name)
		}
	}
}

// A database with Mooring's tables is set up even when its schema_meta records nothing or is gone (a
// database writer's doing; the service fails on it): a missing settings table is a read failure, a
// missing settings_versions table ErrNoTable alone, never ErrNoSettings. A schema_meta that can't be read
// is a read failure for both.
func TestReadNotSetUpNeedsNoTables(t *testing.T) {
	opened := func(stmts string) string {
		path := filepath.Join(t.TempDir(), "mooring.db")
		db, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(stmts); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const broken = `; DROP TABLE schema_meta; CREATE TABLE schema_meta (name TEXT); INSERT INTO schema_meta VALUES ('x')`
	for _, tc := range []struct {
		name    string
		stmts   string
		noTable bool // ReadLatest: ErrNoTable alone; else a read failure
	}{
		{"schema_meta emptied", `DROP TABLE settings; DROP TABLE settings_versions; DELETE FROM schema_meta`, true},
		{"schema_meta dropped", `DROP TABLE settings; DROP TABLE settings_versions; DROP TABLE schema_meta`, true},
		{"schema_meta without a version column", `DROP TABLE settings; DROP TABLE settings_versions` + broken, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := opened(tc.stmts)
			before := stateOf(t, path)
			if v, ok, err := ReadSetting(within(t), path, "key_change"); err == nil || ok || v != "" || errors.Is(err, ErrNoTable) {
				t.Errorf("ReadSetting: %q, %v, %v; want a read failure", v, ok, err)
			}
			v, err := ReadLatest(within(t), path, keyNew, nil)
			if v != nil || err == nil || errors.Is(err, ErrNoSettings) || errors.Is(err, ErrNoTable) != tc.noTable {
				t.Errorf("ReadLatest: %+v, %v; want ErrNoTable alone %v, else a read failure", v, err, tc.noTable)
			}
			if after := stateOf(t, path); !after.same(before) {
				t.Error("the file changed")
			}
		})
	}
}
