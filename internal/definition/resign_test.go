package definition

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/store"
)

var (
	resignOldKey   = []byte("0123456789abcdef0123456789abcdef") // testStore's key: encryption_key_previous
	resignNewKey   = []byte("fedcba9876543210fedcba9876543210") // encryption_key after the change
	resignOtherKey = []byte("ffffffffffffffffffffffffffffffff") // a key Mooring never had
)

// rotatedStores is a database written under resignOldKey, with a store on it under resignNewKey.
func rotatedStores(t *testing.T) (old, cur *Store, db *store.DB) {
	t.Helper()
	old, db = testStore(t)
	return old, NewStore(db, resignNewKey), db
}

// within is a context that ends the test's wait on a database call: the database has one connection,
// so a statement run while another holds it waits until this deadline instead of for ever.
func within(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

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

type versionRow struct {
	slug, yaml, commit string
	tag                []byte
}

func readVersion(t *testing.T, db *store.DB, id int64) versionRow {
	t.Helper()
	var r versionRow
	if err := db.QueryRow(`SELECT slug, yaml, hmac, commit_sha FROM definition_versions WHERE id=?`, id).Scan(&r.slug, &r.yaml, &r.tag, &r.commit); err != nil {
		t.Fatalf("version %d: %v", id, err)
	}
	return r
}

func insertVersion(t *testing.T, db *store.DB, slug, yaml, commit string, tag []byte) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO definition_versions(slug, yaml, hmac, note, commit_sha, created_at) VALUES(?,?,?,?,?, unixepoch())`,
		slug, yaml, tag, "git deploy: x", commit)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

// verifiesUnder is how many of ids verify under s, and how many of those as the released form.
func verifiesUnder(t *testing.T, s *Store, db *store.DB, ids []int64) (ok, legacy int) {
	t.Helper()
	for _, id := range ids {
		r := readVersion(t, db, id)
		if l, v := s.verifyRow([]byte(r.yaml), r.tag, r.commit); v {
			ok++
			if l {
				legacy++
			}
		}
	}
	return ok, legacy
}

// seedOld stores n versions of "shop" under the previous key, the two forms in turn, some with a commit.
func seedOld(t *testing.T, old *Store, n int) []int64 {
	t.Helper()
	var ids []int64
	for i := 0; i < n; i++ {
		commit := ""
		if i%3 == 1 {
			commit = tagShaA
		}
		if i%2 == 0 {
			ids = append(ids, legacyRow(t, old, "shop", legacyCanonical(t), commit))
			continue
		}
		d := base()
		d.Spec.Scaling = []Scaling{{Service: "web", Max: i + 1}}
		id, err := old.SaveCanonical(context.Background(), d, "git deploy: x", commit)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

// After a key change every stored version verifies again, each in the form it was written in: a
// version from before redirect_http took effect still reads with its redirect_http: false forgotten,
// a later one keeps it. Only the tag changes, and the previous key no longer verifies it.
func TestResignFromKeepsEachForm(t *testing.T) {
	old, cur, db := rotatedStores(t)
	ctx := within(t)
	legacyID := legacyRow(t, old, "shop", legacyCanonical(t), tagShaA)
	d, err := Parse([]byte(routeDef("redirect_http: false")))
	if err != nil {
		t.Fatal(err)
	}
	meantID, err := old.SaveCanonical(ctx, d, "git deploy: new", tagShaB)
	if err != nil {
		t.Fatal(err)
	}
	blogID := legacyRow(t, old, "blog", strings.Replace(legacyCanonical(t), "slug: shop", "slug: blog", 1), "")
	ids := []int64{legacyID, meantID, blogID}
	before := map[int64]versionRow{}
	for _, id := range ids {
		before[id] = readVersion(t, db, id)
	}
	listBefore, err := cur.List("shop")
	if err != nil {
		t.Fatal(err)
	}
	for reader, err := range tagReaders(cur, "shop", legacyID) {
		if err != ErrTampered {
			t.Fatalf("before: %s under the new key = %v, want ErrTampered", reader, err)
		}
	}

	n, err := cur.ResignFrom(ctx, resignOldKey)
	if err != nil || n != (ResignCounts{Resigned: 3}) {
		t.Fatalf("ResignFrom = %+v, %v; want 3 resigned", n, err)
	}
	for _, id := range ids {
		r, b := readVersion(t, db, id), before[id]
		if r.slug != b.slug || r.yaml != b.yaml || r.commit != b.commit || bytes.Equal(r.tag, b.tag) {
			t.Errorf("version %d: only its tag may change, and it must", id)
		}
		wantLegacy := id != meantID
		if legacy, ok := cur.verifyRow([]byte(r.yaml), r.tag, r.commit); !ok || legacy != wantLegacy {
			t.Errorf("version %d under the new key: legacy %v ok %v, want legacy %v", id, legacy, ok, wantLegacy)
		}
		if _, ok := old.verifyRow([]byte(r.yaml), r.tag, r.commit); ok {
			t.Errorf("version %d still verifies under the previous key", id)
		}
	}
	for slug, id := range map[string]int64{"shop": legacyID, "blog": blogID} {
		for reader, err := range tagReaders(cur, slug, id) {
			if err != nil {
				t.Errorf("after: %s for %s = %v", reader, slug, err)
			}
		}
	}

	forgotten := func(how string, d *Definition, err error) {
		t.Helper()
		if err != nil || d == nil {
			t.Fatalf("%s: %v", how, err)
		}
		if rs := d.Spec.Edge.Routes; rs[0].RedirectHTTP != nil || !rs[0].RedirectsHTTP() || !rs[1].RedirectsHTTP() {
			t.Errorf("%s: a version from before redirect_http took effect must redirect", how)
		}
	}
	got, err := cur.Version("shop", legacyID)
	forgotten("Version (released form)", got, err)
	got, err = cur.Current("blog")
	forgotten("Current (released form)", got, err)
	all, err := cur.CurrentAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	forgotten("CurrentAll (released form)", all["blog"], nil)
	if all["shop"].Spec.Edge.Routes[0].RedirectsHTTP() {
		t.Error("CurrentAll: redirect_http: false saved by this release must stay false")
	}
	if got, err := cur.Version("shop", meantID); err != nil || got.Spec.Edge.Routes[0].RedirectsHTTP() {
		t.Errorf("Version (new form): redirect_http: false must stay false (err %v)", err)
	}
	for id, want := range map[int64]string{legacyID: tagShaA, meantID: tagShaB} {
		if c, err := cur.CommitForVersion("shop", id); err != nil || c != want {
			t.Errorf("CommitForVersion(%d) = %q, %v; want %q", id, c, err, want)
		}
	}
	if c, err := cur.CommitForVersion("blog", blogID); err != nil || c != "" {
		t.Errorf("CommitForVersion(blog) = %q, %v", c, err)
	}
	if listAfter, err := cur.List("shop"); err != nil || fmt.Sprint(listAfter) != fmt.Sprint(listBefore) {
		t.Errorf("List changed: %v → %v (%v)", listBefore, listAfter, err)
	}
	if _, err := old.Version("shop", legacyID); err != ErrTampered {
		t.Errorf("the previous key's store must refuse a version signed again: %v", err)
	}
}

// Abuse test: a version the previous key did not sign as it stands stays as it is, and every reader
// keeps refusing it. Here: tags made with a key Mooring never had; a YAML or commit edited after
// signing; a YAML with a NUL byte or a commit Mooring never writes, under a true tag of either form;
// one form's message under the other form's key; a cut-down tag.
func TestResignFromLeavesInvalidVersionsAsTheyAre(t *testing.T) {
	old, cur, db := rotatedStores(t)
	ctx := within(t)
	canon := legacyCanonical(t)
	c := []byte(canon)
	edited := strings.Replace(canon, "hsts: true", "hsts: false", 1)
	spliced := canon + "\x00" + tagShaA
	upper := strings.ToUpper(tagShaA)
	unrelated := NewStore(db, resignOtherKey)
	if !bytes.Equal(old.rowMAC([]byte(spliced), ""), old.rowMAC(c, tagShaA)) {
		t.Fatal("the released form no longer has the property the NUL case is about")
	}
	cases := []struct {
		name, yaml, commit string
		tag                []byte
	}{
		{"unrelated key, new form", canon, "", unrelated.rowMACMeant(c, "")},
		{"unrelated key, released form", canon, tagShaA, unrelated.rowMAC(c, tagShaA)},
		{"YAML edited after signing, new form", edited, "", old.rowMACMeant(c, "")},
		{"YAML edited after signing, released form", edited, tagShaA, old.rowMAC(c, tagShaA)},
		{"commit edited after signing, new form", canon, tagShaB, old.rowMACMeant(c, tagShaA)},
		{"commit edited after signing, released form", canon, tagShaB, old.rowMAC(c, tagShaA)},
		{"commit removed after signing, new form", canon, "", old.rowMACMeant(c, tagShaA)},
		{"commit removed after signing, released form", canon, "", old.rowMAC(c, tagShaA)},
		{"commit added after signing, released form", canon, tagShaA, old.rowMAC(c, "")},
		{"YAML with NUL carrying the commit, released form", spliced, "", old.rowMAC(c, tagShaA)},
		{"YAML with NUL, true released-form tag", spliced, "", old.rowMAC([]byte(spliced), "")},
		{"YAML with NUL, true new-form tag", spliced, "", old.rowMACMeant([]byte(spliced), "")},
		{"upper-case commit, true released-form tag", canon, upper, old.rowMAC(c, upper)},
		{"upper-case commit, true new-form tag", canon, upper, old.rowMACMeant(c, upper)},
		{"39-character commit, true released-form tag", canon, tagShaA[:39], old.rowMAC(c, tagShaA[:39])},
		{"39-character commit, true new-form tag", canon, tagShaA[:39], old.rowMACMeant(c, tagShaA[:39])},
		{"released-form message under the new-form key", canon, "", mac(old.meantKey, c)},
		{"new-form message under the released-form key", canon, "", mac(old.key, append(binary.BigEndian.AppendUint64(nil, uint64(len(c))), c...))},
		{"new-form message (commit) under the released-form key", canon, tagShaA,
			mac(old.key, append(append(binary.BigEndian.AppendUint64(nil, uint64(len(c))), c...), tagShaA...))},
		{"truncated tag", canon, "", old.rowMACMeant(c, "")[:31]},
		{"empty tag", canon, "", []byte{}},
	}
	var ids []int64
	for i, k := range cases {
		ids = append(ids, insertVersion(t, db, fmt.Sprintf("bad%d", i), k.yaml, k.commit, k.tag))
		if r := readVersion(t, db, ids[i]); r.yaml != k.yaml {
			t.Fatalf("%s: the YAML column did not keep its bytes", k.name)
		}
	}
	goodOld := legacyRow(t, old, "good", strings.Replace(canon, "slug: shop", "slug: good", 1), "")
	gd := base()
	gd.Metadata.Slug = "fresh"
	if _, err := cur.SaveCanonical(ctx, gd, "git deploy: x", ""); err != nil {
		t.Fatal(err)
	}

	n, err := cur.ResignFrom(ctx, resignOldKey)
	if err != nil || n != (ResignCounts{Resigned: 1, Current: 1, Invalid: len(cases)}) {
		t.Fatalf("ResignFrom = %+v, %v; want 1 resigned, 1 current, %d invalid", n, err, len(cases))
	}
	for i, k := range cases {
		if r := readVersion(t, db, ids[i]); r.yaml != k.yaml || r.commit != k.commit || !bytes.Equal(r.tag, k.tag) {
			t.Errorf("%s: the version was changed", k.name)
		}
		for reader, err := range tagReaders(cur, fmt.Sprintf("bad%d", i), ids[i]) {
			if err != ErrTampered {
				t.Errorf("%s: %s = %v, want ErrTampered", k.name, reader, err)
			}
		}
	}
	if _, err := cur.Version("good", goodOld); err != nil {
		t.Errorf("the honest version must read: %v", err)
	}
}

// Abuse test, the stored-row form of TestStoreRowTagFormsCannotBeConfused: every tag the previous key
// made, of either form, is stored with every presentation a DB writer can make from honest material.
// After ResignFrom a stored version verifies under the new key exactly when it is the (yaml, commit)
// its tag was made for, and only as the form it was made in; every other version keeps its tag.
func TestResignFromCannotConfuseForms(t *testing.T) {
	old, cur, db := rotatedStores(t)
	ctx := within(t)
	yamls := [][]byte{[]byte("a: 1\n"), []byte("a: 1\nb: 2\n")}
	commits := []string{"", tagShaA, tagShaB}
	type row struct {
		yaml   []byte
		commit string
		legacy bool
		tag    []byte
	}
	type presented struct {
		yaml   string
		commit string
	}
	var rows []row
	seen := map[presented]bool{}
	var ps []presented
	add := func(y []byte, c string) {
		if p := (presented{string(y), c}); !seen[p] {
			seen[p] = true
			ps = append(ps, p)
		}
	}
	cut := func(msg []byte) {
		for i := 0; i <= len(msg); i++ {
			add(msg[:i], string(msg[i:]))
			if i < len(msg) && msg[i] == 0 {
				add(msg[:i], string(msg[i+1:]))
			}
		}
	}
	for _, y := range yamls {
		for _, c := range commits {
			rows = append(rows, row{y, c, true, old.rowMAC(y, c)}, row{y, c, false, old.rowMACMeant(y, c)})
			add(y, c)
			cut([]byte(string(y) + c))
			cut([]byte(string(y) + "\x00" + c))
			cut(append(binary.BigEndian.AppendUint64(nil, uint64(len(y))), string(y)+c...))
			for _, forged := range []string{"\x00" + c, c + "\x00", strings.ToUpper(tagShaA), tagShaA[:39], tagShaA + "0", " " + tagShaA} {
				add(y, forged)
			}
		}
	}
	type stored struct {
		id     int64
		r      row
		p      presented
		honest bool
	}
	var all []stored
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		for _, p := range ps {
			res, err := tx.ExecContext(ctx, `INSERT INTO definition_versions(slug, yaml, hmac, note, commit_sha, created_at) VALUES('x',?,?,'',?, 0)`, p.yaml, r.tag, p.commit)
			if err != nil {
				t.Fatal(err)
			}
			id, _ := res.LastInsertId()
			all = append(all, stored{id, r, p, p.yaml == string(r.yaml) && p.commit == r.commit})
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	n, err := cur.ResignFrom(ctx, resignOldKey)
	if err != nil || n.Resigned != len(rows) || n.Current != 0 || n.Invalid != len(all)-len(rows) {
		t.Fatalf("ResignFrom = %+v, %v; want %d resigned and %d invalid", n, err, len(rows), len(all)-len(rows))
	}
	for _, s := range all {
		got := readVersion(t, db, s.id)
		if got.yaml != s.p.yaml || got.commit != s.p.commit {
			t.Fatalf("version %d: the YAML or commit column changed", s.id)
		}
		legacy, ok := cur.verifyRow([]byte(got.yaml), got.tag, got.commit)
		if ok != s.honest || (ok && legacy != s.r.legacy) {
			t.Fatalf("tag of (yaml %q, commit %q, legacy %v) stored with (yaml %q, commit %q): ok %v, legacy %v under the new key",
				s.r.yaml, s.r.commit, s.r.legacy, s.p.yaml, s.p.commit, ok, legacy)
		}
		if !s.honest && !bytes.Equal(got.tag, s.r.tag) {
			t.Fatalf("(yaml %q, commit %q): a version that did not verify got a new tag", s.p.yaml, s.p.commit)
		}
	}
}

// ResignFrom stopped after any number of versions leaves every version readable under one of the two
// keys (a batch is signed again whole or not at all), and the next run finishes the job. A run with
// nothing left to do changes nothing.
func TestResignFromStopAndRunAgain(t *testing.T) {
	const total, batch = 7, 2
	for k := 1; k <= total; k++ {
		t.Run(fmt.Sprintf("stop after %d", k), func(t *testing.T) {
			old, cur, db := rotatedStores(t)
			ids := seedOld(t, old, total)
			stopCtx, stop := context.WithCancel(within(t))
			handled := 0
			setResignHooks(t, batch, nil, func(int64) {
				if handled++; handled == k {
					stop()
				}
			})
			n, err := cur.ResignFrom(stopCtx, resignOldKey)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("a stopped run must say so: %v", err)
			}
			done := batch * ((k - 1) / batch) // the batches before the one that was stopped
			if n != (ResignCounts{Resigned: done}) {
				t.Errorf("stopped run = %+v, want %d resigned", n, done)
			}
			if got, _ := verifiesUnder(t, cur, db, ids); got != done {
				t.Errorf("%d versions under the new key after the stop, want %d", got, done)
			}
			if got, _ := verifiesUnder(t, old, db, ids); got != total-done {
				t.Errorf("%d versions under the previous key after the stop, want %d", got, total-done)
			}

			setResignHooks(t, batch, nil, nil)
			n, err = cur.ResignFrom(within(t), resignOldKey)
			if err != nil || n != (ResignCounts{Resigned: total - done, Current: done}) {
				t.Fatalf("second run = %+v, %v; want %d resigned, %d current", n, err, total-done, done)
			}
			if got, legacy := verifiesUnder(t, cur, db, ids); got != total || legacy != (total+1)/2 {
				t.Errorf("after the second run: %d verify (%d released form), want %d (%d)", got, legacy, total, (total+1)/2)
			}
			for _, id := range ids {
				if _, err := cur.Version("shop", id); err != nil {
					t.Errorf("version %d: %v", id, err)
				}
			}

			tags := map[int64]string{}
			for _, id := range ids {
				tags[id] = string(readVersion(t, db, id).tag)
			}
			n, err = cur.ResignFrom(within(t), resignOldKey)
			if err != nil || n != (ResignCounts{Current: total}) {
				t.Fatalf("third run = %+v, %v; want all current", n, err)
			}
			for _, id := range ids {
				if string(readVersion(t, db, id).tag) != tags[id] {
					t.Errorf("version %d: a run with nothing to do rewrote its tag", id)
				}
			}
		})
	}
}

// A version that changes between its read and the write of its new tag keeps what it changed to: the
// tag is written only over the row that was verified. Without that, a tag cleared or a YAML or commit
// edited at that moment would come out signed.
func TestResignFromSkipsAVersionChangedSinceRead(t *testing.T) {
	for _, c := range []struct {
		name, change string
		tag          func(before []byte) []byte // the tag the version must hold afterwards
	}{
		{"YAML edited", `UPDATE definition_versions SET yaml = yaml || '# x' || char(10) WHERE id=?`, func(b []byte) []byte { return b }},
		{"commit edited", `UPDATE definition_versions SET commit_sha = '` + tagShaB + `' WHERE id=?`, func(b []byte) []byte { return b }},
		{"tag replaced", `UPDATE definition_versions SET hmac = X'00' WHERE id=?`, func([]byte) []byte { return []byte{0} }},
		{"tag replaced by text", `UPDATE definition_versions SET hmac = 'not a tag' WHERE id=?`, func([]byte) []byte { return []byte("not a tag") }},
		{"version deleted", `DELETE FROM definition_versions WHERE id=?`, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			old, cur, db := rotatedStores(t)
			ids := seedOld(t, old, 2)
			target := ids[1]
			before := readVersion(t, db, target).tag
			setResignHooks(t, 0, func(tx *sql.Tx, id int64) {
				if id != target {
					return
				}
				if _, err := tx.Exec(c.change, id); err != nil {
					t.Error(err)
				}
			}, nil)
			n, err := cur.ResignFrom(within(t), resignOldKey)
			if err != nil || n != (ResignCounts{Resigned: 1}) {
				t.Errorf("ResignFrom = %+v, %v; want only the unchanged version resigned", n, err)
			}
			if _, err := cur.Version("shop", ids[0]); err != nil {
				t.Errorf("the unchanged version: %v", err)
			}
			var yamlText, commit string
			var tag []byte
			err = db.QueryRow(`SELECT yaml, hmac, commit_sha FROM definition_versions WHERE id=?`, target).Scan(&yamlText, &tag, &commit)
			if c.tag == nil {
				if !errors.Is(err, sql.ErrNoRows) {
					t.Fatalf("the deleted version came back: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(tag, c.tag(before)) {
				t.Errorf("tag = %x, want what the change left", tag)
			}
			if _, err := cur.Version("shop", target); err != ErrTampered {
				t.Errorf("the changed version: %v, want ErrTampered", err)
			}
		})
	}
	// The same hook with no change: both versions are signed again.
	old, cur, _ := rotatedStores(t)
	seedOld(t, old, 2)
	read := 0
	setResignHooks(t, 0, func(*sql.Tx, int64) { read++ }, nil)
	if n, err := cur.ResignFrom(within(t), resignOldKey); err != nil || n != (ResignCounts{Resigned: 2}) || read != 2 {
		t.Errorf("no change: %+v, %v, hook ran %d times", n, err, read)
	}
}

// The database has one connection: ResignFrom must never run a statement while rows or its own
// transaction hold it (that waits until the deadline), and must give the connection back when it
// returns, after a stop as well as after a full run.
func TestResignFromOneConnection(t *testing.T) {
	old, cur, db := rotatedStores(t)
	seedOld(t, old, 7)
	insertVersion(t, db, "bad", "a: 1\n", "", []byte("forged"))
	setResignHooks(t, 3, nil, nil)
	free := func(when string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM definition_versions`).Scan(&n); err != nil {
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
			n, err := cur.ResignFrom(ctx, resignOldKey)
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

// A version whose columns hold another SQLite type than Mooring binds (the tag as TEXT, the YAML and
// commit as BLOB) reads as the same bytes, so every reader accepts it: it is signed again like any other.
func TestResignFromAnyStorageClass(t *testing.T) {
	old, cur, db := rotatedStores(t)
	canon := legacyCanonical(t)
	res, err := db.Exec(`INSERT INTO definition_versions(slug, yaml, hmac, note, commit_sha, created_at) VALUES('shop',?,?,'',?, 0)`,
		[]byte(canon), string(old.rowMAC([]byte(canon), tagShaA)), []byte(tagShaA))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	var types string
	if err := db.QueryRow(`SELECT typeof(yaml) || typeof(hmac) || typeof(commit_sha) FROM definition_versions WHERE id=?`, id).Scan(&types); err != nil || types != "blobtextblob" {
		t.Fatalf("fixture: types %q (%v)", types, err)
	}
	if _, err := old.Version("shop", id); err != nil {
		t.Fatalf("readers accept the version before the change: %v", err)
	}
	if n, err := cur.ResignFrom(within(t), resignOldKey); err != nil || n != (ResignCounts{Resigned: 1}) {
		t.Fatalf("ResignFrom = %+v, %v", n, err)
	}
	if got, err := cur.Version("shop", id); err != nil || !got.Spec.Edge.Routes[0].RedirectsHTTP() {
		t.Errorf("after: %v (must read in the released form)", err)
	}
}

// encryption_key_previous is a 32-byte key once decoded (config refuses another length). ResignFrom
// refuses any other length and touches nothing: a short or empty key is not a key the versions were
// signed under. The current key given as the previous one finds nothing to do.
func TestResignFromRefusesABadPreviousKey(t *testing.T) {
	old, cur, db := rotatedStores(t)
	ids := seedOld(t, old, 3)
	tags := map[int64]string{}
	for _, id := range ids {
		tags[id] = string(readVersion(t, db, id).tag)
	}
	for _, k := range [][]byte{nil, {}, resignOldKey[:16], resignOldKey[:31], append(append([]byte{}, resignOldKey...), 'x'), bytes.Repeat(resignOldKey, 2)} {
		if n, err := cur.ResignFrom(within(t), k); err == nil || n != (ResignCounts{}) {
			t.Errorf("a %d-byte previous key: %+v, %v; want an error", len(k), n, err)
		}
	}
	if n, err := old.ResignFrom(within(t), resignOldKey); err != nil || n != (ResignCounts{Current: 3}) {
		t.Errorf("the current key as the previous one: %+v, %v", n, err)
	}
	for _, id := range ids {
		if string(readVersion(t, db, id).tag) != tags[id] {
			t.Errorf("version %d changed", id)
		}
	}
}
