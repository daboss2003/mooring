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
	if v, err := ReadLatest(within(t), path, keyNew, nil); !errors.Is(err, ErrNoTable) || v != nil {
		t.Fatalf("ReadLatest = %+v, %v; want ErrNoTable", v, err)
	}
	if after := stateOf(t, path); !after.same(before) {
		t.Error("ReadLatest changed a database from before migration 0046")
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
