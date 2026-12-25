package settingsstore

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/store"
)

// CountFrom sorts the versions the way ResignFrom does and writes nothing. NewestID is the newest
// version's id only when that version is one only the previous key signed.
func TestCountFrom(t *testing.T) {
	db := openDB(t)
	ids := seedOld(t, db, 5) // under keyOld
	cur := newStore(t, db, keyNew, nil)
	other := newStore(t, db, keyOther, nil)
	defer func(n int) { countPage = n }(countPage)

	type want struct {
		prev, cur, invalid int
		newest             int64
	}
	check := func(name string, w want) {
		t.Helper()
		before := countMACs(t, db)
		for _, size := range []int{1, 2, 3, 64} {
			countPage = size
			n, err := cur.CountFrom(within(t), keyOld)
			if err != nil || n != (FromCounts{Previous: w.prev, Current: w.cur, Invalid: w.invalid, NewestID: w.newest}) {
				t.Errorf("%s, page %d: %+v, %v; want %+v", name, size, n, err, w)
			}
		}
		if after := countMACs(t, db); fmt.Sprint(after) != fmt.Sprint(before) || len(after) == 0 {
			t.Errorf("%s: CountFrom changed a mac", name)
		}
	}
	check("all under the previous key", want{prev: 5, newest: ids[4]})

	last := mustAppend(t, cur, "b: 1\n", "admin", SourceDashboard, "", ids[4]).ID
	check("newest under the current key", want{prev: 5, cur: 1})

	forged := mustAppend(t, other, "c: 1\n", "admin", SourceDashboard, "", last).ID
	check("newest under neither", want{prev: 5, cur: 1, invalid: 1})

	mustAppend(t, newStore(t, db, keyOld, nil), "d: 1\n", "admin", SourceDashboard, "", forged)
	check("newest under the previous key again", want{prev: 6, cur: 1, invalid: 1, newest: forged + 1})

	if n, err := cur.CountFrom(within(t), keyNew); err != nil || n.Previous != 0 || n.Current != 1 || n.NewestID != 0 {
		t.Errorf("the current key as the previous one: %+v, %v", n, err)
	}
	if _, err := cur.CountFrom(within(t), keyOld[:16]); err == nil {
		t.Error("a 16-byte previous key was taken")
	}
	if n, err := newStore(t, openDB(t), keyNew, nil).CountFrom(within(t), keyOld); err != nil || n != (FromCounts{}) {
		t.Errorf("no versions: %+v, %v", n, err)
	}
}

// CountFrom gives the database's one connection back.
func TestCountFromOneConnection(t *testing.T) {
	db := openDB(t)
	seedOld(t, db, 7)
	defer func(n int) { countPage = n }(countPage)
	countPage = 3
	cur := newStore(t, db, keyNew, nil)
	ctx := within(t)
	done := make(chan error, 1)
	go func() {
		_, err := cur.CountFrom(ctx, keyOld)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("CountFrom did not return: a statement waited for the connection")
	}
	short, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var k int
	if err := db.QueryRowContext(short, `SELECT COUNT(*) FROM settings_versions`).Scan(&k); err != nil {
		t.Fatalf("the connection is still held: %v", err)
	}
}

// countMACs is every version's mac as stored, by id.
func countMACs(t *testing.T, db *store.DB) map[int64]string {
	t.Helper()
	rows, err := db.Query(`SELECT id, mac FROM settings_versions`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var m []byte
		if err := rows.Scan(&id, &m); err != nil {
			t.Fatal(err)
		}
		out[id] = string(m)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
