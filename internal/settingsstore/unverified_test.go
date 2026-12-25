package settingsstore

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/daboss2003/mooring/internal/store"
)

// signedVersions stores three versions in db: id 1 signed under keyOld, id 2 under keyNew, id 3 under
// keyOld and then changed behind its mac.
func signedVersions(t *testing.T, db *store.DB) {
	t.Helper()
	mustAppend(t, newStore(t, db, keyOld, nil), "monitor:\n  poll_interval: 45s\n", "root", SourceCLI, "", 0)
	mustAppend(t, newStore(t, db, keyNew, nil), "monitor:\n  poll_interval: 50s\n", "root", SourceCLI, "", 1)
	mustAppend(t, newStore(t, db, keyOld, nil), "monitor:\n  poll_interval: 55s\n", "root", SourceCLI, "", 2)
	if _, err := db.Exec(`UPDATE settings_versions SET note = 'edited' WHERE id = 3`); err != nil {
		t.Fatal(err)
	}
}

// GetUnverified returns a version whatever its check says and names the key that signed it; the
// store's own verdict (Valid) is not changed by the other key.
func TestGetUnverified(t *testing.T) {
	db := openDB(t)
	signedVersions(t, db)
	s := newStore(t, db, keyNew, nil) // keyOld is not trusted by this store
	for _, tc := range []struct {
		id    int64
		other []byte
		want  Signer
		valid bool
		doc   string
	}{
		{1, keyOld, SignedByOther, false, "monitor:\n  poll_interval: 45s\n"},
		{1, nil, SignedByNeither, false, "monitor:\n  poll_interval: 45s\n"},
		{1, keyOther, SignedByNeither, false, "monitor:\n  poll_interval: 45s\n"},
		{2, keyOld, SignedByCurrent, true, "monitor:\n  poll_interval: 50s\n"},
		{3, keyOld, SignedByNeither, false, "monitor:\n  poll_interval: 55s\n"},
	} {
		v, who, err := s.GetUnverified(within(t), tc.id, tc.other)
		if err != nil {
			t.Fatalf("version %d: %v", tc.id, err)
		}
		if who != tc.want || v.Valid != tc.valid || v.ID != tc.id || string(v.Doc) != tc.doc {
			t.Errorf("version %d with other key %x: signer %v valid %v doc %q; want %v %v %q", tc.id, tc.other[:min(len(tc.other), 2)], who, v.Valid, v.Doc, tc.want, tc.valid, tc.doc)
		}
	}
	if _, _, err := s.GetUnverified(within(t), 9, keyOld); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown id: %v", err)
	}
	if _, _, err := s.GetUnverified(within(t), 1, []byte("short")); err == nil {
		t.Error("an other key that is not 32 bytes was taken")
	}
}

// ReadUnverified is GetUnverified on a database file, read-only: it writes nothing beside it.
func TestReadUnverified(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mooring.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	signedVersions(t, db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before := stateOf(t, path)
	v, who, err := ReadUnverified(within(t), path, 1, keyNew, keyOld)
	if err != nil || who != SignedByOther || v.Valid || v.ID != 1 {
		t.Fatalf("version 1: %+v %v %v", v, who, err)
	}
	if _, who, err := ReadUnverified(within(t), path, 2, keyNew, keyOld); err != nil || who != SignedByCurrent {
		t.Errorf("version 2: %v %v", who, err)
	}
	if _, _, err := ReadUnverified(within(t), path, 9, keyNew, keyOld); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown id: %v", err)
	}
	if after := stateOf(t, path); !after.same(before) {
		t.Error("the read changed the database file")
	}
	for _, side := range []string{"-wal", "-shm", "-journal"} {
		if stateOf(t, path+side).exists {
			t.Errorf("the read left %s behind", side)
		}
	}
}
