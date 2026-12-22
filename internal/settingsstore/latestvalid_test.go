package settingsstore

import (
	"context"
	"errors"
	"testing"
)

// LatestValid is the newest version that verifies: the newest when it does, an older one when the
// newest was tampered with, ErrNotFound when none verifies or none is stored.
func TestLatestValid(t *testing.T) {
	ctx := context.Background()
	if _, err := newStore(t, openDB(t), keyNew, nil).LatestValid(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty store: err = %v, want ErrNotFound", err)
	}

	f := newTamperFixture(t)
	if v, err := f.s.LatestValid(ctx); err != nil || v.ID != f.newer.ID || !v.Valid {
		t.Fatalf("nothing tampered: got %+v, %v; want version %d", v, err, f.newer.ID)
	}
	f.exec(t, `UPDATE settings_versions SET note='x' WHERE id=?`, f.newer.ID)
	v, err := f.s.LatestValid(ctx)
	if err != nil || v.ID != f.older.ID || !v.Valid || string(v.Doc) != string(f.older.Doc) {
		t.Fatalf("newest tampered: got %+v, %v; want version %d", v, err, f.older.ID)
	}
	f.exec(t, `UPDATE settings_versions SET note='y' WHERE id=?`, f.older.ID)
	if v, err := f.s.LatestValid(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("all tampered: got %+v, %v; want ErrNotFound", v, err)
	}
}
