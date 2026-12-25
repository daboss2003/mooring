package rekey

import (
	"context"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
)

// underPrevious runs AnyUnderPrevious under a deadline (a statement run while rows are open waits for it).
func underPrevious(t *testing.T, db *store.DB, c *secret.Cipher) (bool, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return AnyUnderPrevious(ctx, db, c)
}

// seedAllNew writes values to every column, all under the new key.
func seedAllNew(t *testing.T, db *store.DB, k keys) {
	t.Helper()
	seedAll(t, db, keys{before: k.onlyNew, after: k.onlyNew, onlyNew: k.onlyNew, stranger: k.onlyNew})
}

// firstKey is the key of col's first row that holds a value.
func firstKey(t *testing.T, db *store.DB, col Column) any {
	t.Helper()
	var key any
	if err := db.QueryRow(col.statements().list + " LIMIT 1").Scan(&key); err != nil {
		t.Fatalf("%s.%s: %v", col.Table, col.Value, err)
	}
	return key
}

func valueOf(t *testing.T, db *store.DB, col Column, key any) []byte {
	t.Helper()
	var v []byte
	if err := db.QueryRow(col.statements().read, key).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func setValue(t *testing.T, db *store.DB, col Column, key any, v []byte) {
	t.Helper()
	if _, err := db.Exec("UPDATE "+col.Table+" SET "+col.Value+" = ? WHERE "+col.Key+" = ?", v, key); err != nil {
		t.Fatal(err)
	}
}

// AnyUnderPrevious reports whether a stored value opens only under the cipher's previous key, in every
// encrypted column; values under the current key or under neither key don't count, nor does anything
// without a previous key. It writes nothing.
func TestAnyUnderPrevious(t *testing.T) {
	k := newKeys(t)
	db := openDB(t)
	seedAllNew(t, db, k)
	want := func(t *testing.T, c *secret.Cipher, want bool) {
		t.Helper()
		if got, err := underPrevious(t, db, c); err != nil || got != want {
			t.Fatalf("AnyUnderPrevious (previous key set %v) = %v, %v; want %v", c.HasPrevious(), got, err, want)
		}
	}
	before := dump(t, db)
	want(t, k.after, false)
	if got, err := underPrevious(t, openDB(t), k.after); err != nil || got {
		t.Errorf("an empty database: %v, %v", got, err)
	}

	underOld, err := k.before.Seal([]byte("under the old key"))
	if err != nil {
		t.Fatal(err)
	}
	underOther, err := k.stranger.Seal([]byte("under neither key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range columns {
		t.Run(c.Table+"."+c.Value, func(t *testing.T) {
			key := firstKey(t, db, c)
			orig := valueOf(t, db, c, key)
			setValue(t, db, c, key, underOther)
			want(t, k.after, false)
			setValue(t, db, c, key, underOld)
			snapshot := dump(t, db)
			want(t, k.after, true)
			want(t, k.onlyNew, false)
			if dump(t, db) != snapshot {
				t.Fatal("AnyUnderPrevious wrote to the database")
			}
			setValue(t, db, c, key, orig)
		})
	}
	if dump(t, db) != before {
		t.Fatal("the fixture was not put back")
	}
}

// AnyUnderPrevious stops at the first value under the previous key: a table after it is never read. A
// table it can't read before one is found is an error, never "none".
func TestAnyUnderPreviousStopsAtTheFirst(t *testing.T) {
	k := newKeys(t)
	db := openDB(t)
	seedAllNew(t, db, k)
	if _, err := db.Exec(`DROP TABLE ` + columns[len(columns)-1].Table); err != nil {
		t.Fatal(err)
	}
	if got, err := underPrevious(t, db, k.after); err == nil || got {
		t.Errorf("a table that can't be read: %v, %v; want an error", got, err)
	}
	underOld, err := k.before.Seal([]byte("under the old key"))
	if err != nil {
		t.Fatal(err)
	}
	c := columns[0]
	setValue(t, db, c, firstKey(t, db, c), underOld)
	if got, err := underPrevious(t, db, k.after); err != nil || !got {
		t.Errorf("a value under the previous key in the first column: %v, %v; want true, read no further", got, err)
	}
}
