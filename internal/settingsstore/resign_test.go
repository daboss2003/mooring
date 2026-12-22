package settingsstore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/store"
)

// setResignHooks sets the batch size and the test hooks for one test and puts them back after it.
func setResignHooks(t *testing.T, batch int, afterRead func(*sql.Tx, int64), afterRow func(int64)) {
	t.Helper()
	b, r, w := resignBatchSize, resignReadHook, resignRowHook
	t.Cleanup(func() { resignBatchSize, resignReadHook, resignRowHook = b, r, w })
	if batch > 0 {
		resignBatchSize = batch
	}
	resignReadHook, resignRowHook = afterRead, afterRow
}

type rawRow struct {
	doc, actor, source, note, mac []byte
	created                       int64
}

func readRaw(t *testing.T, db *store.DB, id int64) rawRow {
	t.Helper()
	var r rawRow
	if err := db.QueryRow(`SELECT doc, actor, source, note, created_at, mac FROM settings_versions WHERE id=?`, id).
		Scan(&r.doc, &r.actor, &r.source, &r.note, &r.created, &r.mac); err != nil {
		t.Fatalf("version %d: %v", id, err)
	}
	return r
}

func (a rawRow) sameContent(b rawRow) bool {
	return bytes.Equal(a.doc, b.doc) && bytes.Equal(a.actor, b.actor) && bytes.Equal(a.source, b.source) &&
		bytes.Equal(a.note, b.note) && a.created == b.created
}

// seedOld appends n versions under keyOld and returns their ids, oldest first.
func seedOld(t *testing.T, db *store.DB, n int) []int64 {
	t.Helper()
	old := newStore(t, db, keyOld, nil)
	var ids []int64
	var last int64
	for i := 0; i < n; i++ {
		note := ""
		if i%2 == 1 {
			note = fmt.Sprintf("restored from version %d", last)
		}
		last = mustAppend(t, old, fmt.Sprintf("a: %d\n", i), "admin", SourceDashboard, note, last).ID
		ids = append(ids, last)
	}
	return ids
}

// validUnder is how many of ids are Valid for a store holding master alone.
func validUnder(t *testing.T, db *store.DB, master []byte, ids []int64) int {
	t.Helper()
	s := newStore(t, db, master, nil)
	n := 0
	for _, id := range ids {
		v, err := s.Get(within(t), id)
		if err != nil {
			t.Fatal(err)
		}
		if v.Valid {
			n++
		}
	}
	return n
}

// After a key change every version signed under the previous key is signed again under the current
// one: only its mac changes, it verifies under encryption_key alone, and no longer under the previous
// key. Versions already under the current key are left byte for byte; forged ones stay as they are,
// counted Invalid, and keep being refused. A second run has nothing to do.
func TestResignFrom(t *testing.T) {
	db := openDB(t)
	ctx := within(t)
	oldIDs := seedOld(t, db, 5)
	cur := newStore(t, db, keyNew, keyOld)
	curIDs := []int64{mustAppend(t, cur, "b: 1\n", "root", SourceCLI, "", oldIDs[4]).ID}
	other := newStore(t, db, keyOther, nil)
	forgedIDs := []int64{mustAppend(t, other, "c: 1\n", "root", SourceCLI, "", curIDs[0]).ID}
	edited := mustAppend(t, newStore(t, db, keyOld, nil), "d: 1\n", "root", SourceCLI, "", forgedIDs[0]).ID
	if _, err := db.Exec(`UPDATE settings_versions SET note='edited' WHERE id=?`, edited); err != nil {
		t.Fatal(err)
	}
	forgedIDs = append(forgedIDs, edited)
	before := map[int64]rawRow{}
	for _, id := range append(append(append([]int64{}, oldIDs...), curIDs...), forgedIDs...) {
		before[id] = readRaw(t, db, id)
	}
	if n := validUnder(t, db, keyNew, oldIDs); n != 0 {
		t.Fatalf("fixture: %d old-key versions valid under keyNew alone", n)
	}

	n, err := cur.ResignFrom(ctx, keyOld)
	if err != nil || n != (ResignCounts{Resigned: len(oldIDs), Current: len(curIDs), Invalid: len(forgedIDs)}) {
		t.Fatalf("ResignFrom = %+v, %v; want %d resigned, %d current, %d invalid", n, err, len(oldIDs), len(curIDs), len(forgedIDs))
	}
	for _, id := range oldIDs {
		r, b := readRaw(t, db, id), before[id]
		if !r.sameContent(b) || bytes.Equal(r.mac, b.mac) {
			t.Errorf("version %d: only its mac may change, and it must", id)
		}
	}
	for _, id := range append(append([]int64{}, curIDs...), forgedIDs...) {
		if r, b := readRaw(t, db, id), before[id]; !r.sameContent(b) || !bytes.Equal(r.mac, b.mac) {
			t.Errorf("version %d was changed", id)
		}
	}
	if got := validUnder(t, db, keyNew, oldIDs); got != len(oldIDs) {
		t.Errorf("%d of %d resigned versions verify under encryption_key alone", got, len(oldIDs))
	}
	if got := validUnder(t, db, keyOld, oldIDs); got != 0 {
		t.Errorf("%d resigned versions still verify under the previous key", got)
	}
	if got := validUnder(t, db, keyNew, forgedIDs) + validUnder(t, db, keyOld, forgedIDs); got != 0 {
		t.Errorf("%d forged versions came out valid", got)
	}
	if v, err := newStore(t, db, keyNew, nil).Latest(ctx); !errors.Is(err, ErrTampered) || v.ID != edited {
		t.Errorf("Latest after the pass = %+v, %v; the edited newest version must stay refused", v, err)
	}

	macs := map[int64][]byte{}
	for id := range before {
		macs[id] = readRaw(t, db, id).mac
	}
	n, err = cur.ResignFrom(ctx, keyOld)
	if err != nil || n != (ResignCounts{Current: len(oldIDs) + len(curIDs), Invalid: len(forgedIDs)}) {
		t.Fatalf("second run = %+v, %v; want nothing resigned", n, err)
	}
	for id, m := range macs {
		if !bytes.Equal(readRaw(t, db, id).mac, m) {
			t.Errorf("version %d: a run with nothing to do rewrote its mac", id)
		}
	}
}

// More versions than one batch, at the real batch size and a small one: every version is handled once.
func TestResignFromAcrossBatches(t *testing.T) {
	for _, c := range []struct{ batch, total int }{{0, 150}, {3, 10}, {5, 5}, {1, 3}} {
		t.Run(fmt.Sprintf("batch %d of %d", c.batch, c.total), func(t *testing.T) {
			db := openDB(t)
			ids := seedOld(t, db, c.total)
			seen := map[int64]int{}
			setResignHooks(t, c.batch, nil, func(id int64) { seen[id]++ })
			cur := newStore(t, db, keyNew, keyOld)
			n, err := cur.ResignFrom(within(t), keyOld)
			if err != nil || n != (ResignCounts{Resigned: c.total}) {
				t.Fatalf("ResignFrom = %+v, %v", n, err)
			}
			for _, id := range ids {
				if seen[id] != 1 {
					t.Errorf("version %d handled %d times", id, seen[id])
				}
			}
			if got := validUnder(t, db, keyNew, ids); got != c.total {
				t.Errorf("%d of %d verify under encryption_key", got, c.total)
			}
		})
	}
	if resignBatchSize != 64 {
		t.Errorf("resignBatchSize = %d, want 64 (definition.ResignFrom's size)", resignBatchSize)
	}
}

// ResignFrom stopped after any number of versions leaves every version valid under one of the two
// keys (a batch is signed again whole or not at all), and the next run finishes.
func TestResignFromStopAndRunAgain(t *testing.T) {
	const total, batch = 7, 2
	for k := 1; k <= total; k++ {
		t.Run(fmt.Sprintf("stop after %d", k), func(t *testing.T) {
			db := openDB(t)
			ids := seedOld(t, db, total)
			cur := newStore(t, db, keyNew, keyOld)
			stopCtx, stop := context.WithCancel(within(t))
			handled := 0
			setResignHooks(t, batch, nil, func(int64) {
				if handled++; handled == k {
					stop()
				}
			})
			n, err := cur.ResignFrom(stopCtx, keyOld)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("a stopped run must say so: %v", err)
			}
			done := batch * ((k - 1) / batch)
			if n != (ResignCounts{Resigned: done}) {
				t.Errorf("stopped run = %+v, want %d resigned", n, done)
			}
			if got := validUnder(t, db, keyNew, ids); got != done {
				t.Errorf("%d versions under encryption_key after the stop, want %d", got, done)
			}
			if got := validUnder(t, db, keyOld, ids); got != total-done {
				t.Errorf("%d versions under the previous key after the stop, want %d", got, total-done)
			}
			setResignHooks(t, batch, nil, nil)
			n, err = cur.ResignFrom(within(t), keyOld)
			if err != nil || n != (ResignCounts{Resigned: total - done, Current: done}) {
				t.Fatalf("second run = %+v, %v", n, err)
			}
			if got := validUnder(t, db, keyNew, ids); got != total {
				t.Errorf("%d of %d valid after the second run", got, total)
			}
		})
	}
}

// A version that changes between its read and the write of its new mac keeps what it changed to: the
// mac is written only over the row that was verified. Without that, a column edited at that moment
// would come out signed.
func TestResignFromSkipsAVersionChangedSinceRead(t *testing.T) {
	for _, c := range []struct {
		name, change string
		deleted      bool
	}{
		{"doc edited", `UPDATE settings_versions SET doc=CAST(doc || 'x' AS BLOB) WHERE id=?`, false},
		{"actor edited", `UPDATE settings_versions SET actor='mallory' WHERE id=?`, false},
		{"source edited", `UPDATE settings_versions SET source='reset' WHERE id=?`, false},
		{"note edited", `UPDATE settings_versions SET note='x' WHERE id=?`, false},
		{"created_at edited", `UPDATE settings_versions SET created_at=created_at+1 WHERE id=?`, false},
		{"created_at as text", `UPDATE settings_versions SET created_at='x' WHERE id=?`, false},
		{"mac replaced", `UPDATE settings_versions SET mac=X'00' WHERE id=?`, false},
		{"version deleted", `DELETE FROM settings_versions WHERE id=?`, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := openDB(t)
			ids := seedOld(t, db, 2)
			target := ids[1]
			setResignHooks(t, 0, func(tx *sql.Tx, id int64) {
				if id != target {
					return
				}
				if _, err := tx.Exec(c.change, id); err != nil {
					t.Error(err)
				}
			}, nil)
			cur := newStore(t, db, keyNew, keyOld)
			n, err := cur.ResignFrom(within(t), keyOld)
			if err != nil || n != (ResignCounts{Resigned: 1}) {
				t.Errorf("ResignFrom = %+v, %v; want only the unchanged version resigned", n, err)
			}
			if got := validUnder(t, db, keyNew, ids[:1]); got != 1 {
				t.Error("the unchanged version was not signed again")
			}
			var k int
			if err := db.QueryRow(`SELECT COUNT(*) FROM settings_versions WHERE id=?`, target).Scan(&k); err != nil {
				t.Fatal(err)
			}
			if c.deleted {
				if k != 0 {
					t.Fatal("the deleted version came back")
				}
				return
			}
			v, err := cur.Get(within(t), target)
			if err != nil || v.Valid {
				t.Errorf("the changed version: %+v, %v; want Valid=false under both keys", v, err)
			}
		})
	}
	// The same hook with no change: both versions are signed again.
	db := openDB(t)
	seedOld(t, db, 2)
	read := 0
	setResignHooks(t, 0, func(*sql.Tx, int64) { read++ }, nil)
	if n, err := newStore(t, db, keyNew, nil).ResignFrom(within(t), keyOld); err != nil || n != (ResignCounts{Resigned: 2}) || read != 2 {
		t.Errorf("no change: %+v, %v, hook ran %d times", n, err, read)
	}
}

// The database has one connection: ResignFrom must never run a statement while rows or its own
// transaction hold it, and must give the connection back when it returns, after a stop as well.
func TestResignFromOneConnection(t *testing.T) {
	db := openDB(t)
	seedOld(t, db, 7)
	if _, err := db.Exec(`INSERT INTO settings_versions(doc, actor, source, note, created_at, mac) VALUES(X'61', 'x', 'cli', '', 0, X'00')`); err != nil {
		t.Fatal(err)
	}
	cur := newStore(t, db, keyNew, keyOld)
	free := func(when string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings_versions`).Scan(&n); err != nil {
			t.Fatalf("%s: the connection is still held: %v", when, err)
		}
	}
	run := func(ctx context.Context) (ResignCounts, error) {
		type result struct {
			n   ResignCounts
			err error
		}
		ch := make(chan result, 1)
		go func() {
			n, err := cur.ResignFrom(ctx, keyOld)
			ch <- result{n, err}
		}()
		select {
		case r := <-ch:
			return r.n, r.err
		case <-time.After(15 * time.Second):
			t.Fatal("ResignFrom did not return: a statement waited for the connection")
			return ResignCounts{}, nil
		}
	}
	stopCtx, stop := context.WithCancel(context.Background())
	handled := 0
	setResignHooks(t, 3, nil, func(int64) {
		if handled++; handled == 4 {
			stop()
		}
	})
	if _, err := run(stopCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped run: %v", err)
	}
	free("after a stopped run")
	setResignHooks(t, 3, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	n, err := run(ctx)
	if err != nil || n != (ResignCounts{Resigned: 4, Current: 3, Invalid: 1}) {
		t.Fatalf("ResignFrom = %+v, %v", n, err)
	}
	free("after a full run")
}

// A version whose columns hold another SQLite type than Append binds (doc and mac as TEXT, actor,
// source and note as BLOB) reads as the same bytes, so it is valid: it is signed again like any other.
func TestResignFromAnyStorageClass(t *testing.T) {
	db := openDB(t)
	ids := seedOld(t, db, 1)
	if _, err := db.Exec(`UPDATE settings_versions SET doc=CAST(doc AS TEXT), mac=CAST(mac AS TEXT),
		actor=CAST(actor AS BLOB), source=CAST(source AS BLOB), note=CAST(note AS BLOB) WHERE id=?`, ids[0]); err != nil {
		t.Fatal(err)
	}
	var types string
	if err := db.QueryRow(`SELECT typeof(doc) || typeof(mac) || typeof(actor) FROM settings_versions WHERE id=?`, ids[0]).Scan(&types); err != nil || types != "texttextblob" {
		t.Fatalf("fixture: types %q (%v)", types, err)
	}
	if n, err := newStore(t, db, keyNew, keyOld).ResignFrom(within(t), keyOld); err != nil || n != (ResignCounts{Resigned: 1}) {
		t.Fatalf("ResignFrom = %+v, %v", n, err)
	}
	if got := validUnder(t, db, keyNew, ids); got != 1 {
		t.Error("the version does not verify under encryption_key after the pass")
	}
}

// encryption_key_previous is a 32-byte key once decoded. ResignFrom refuses any other length and
// touches nothing. The current key given as the previous one finds nothing to do.
func TestResignFromRefusesABadPreviousKey(t *testing.T) {
	db := openDB(t)
	ids := seedOld(t, db, 3)
	macs := map[int64][]byte{}
	for _, id := range ids {
		macs[id] = readRaw(t, db, id).mac
	}
	cur := newStore(t, db, keyNew, nil)
	for _, k := range [][]byte{nil, {}, keyOld[:16], keyOld[:31], append(append([]byte{}, keyOld...), 'x')} {
		if n, err := cur.ResignFrom(within(t), k); err == nil || n != (ResignCounts{}) {
			t.Errorf("a %d-byte previous key: %+v, %v; want an error", len(k), n, err)
		}
	}
	if n, err := newStore(t, db, keyOld, nil).ResignFrom(within(t), keyOld); err != nil || n != (ResignCounts{Current: 3}) {
		t.Errorf("the current key as the previous one: %+v, %v", n, err)
	}
	for _, id := range ids {
		if !bytes.Equal(readRaw(t, db, id).mac, macs[id]) {
			t.Errorf("version %d changed", id)
		}
	}
}
