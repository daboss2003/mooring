package settingsstore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/store"
)

var (
	keyOld   = []byte("0123456789abcdef0123456789abcdef") // encryption_key_previous after a change
	keyNew   = []byte("fedcba9876543210fedcba9876543210") // encryption_key
	keyOther = []byte("ffffffffffffffffffffffffffffffff") // a key Mooring never had
)

// within bounds a test's wait on the database: it has one connection, so a statement run while
// another holds it waits until this deadline instead of for ever.
func within(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func newStore(t *testing.T, db *store.DB, master, prev []byte) *Store {
	t.Helper()
	s, err := New(db, master, prev)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// setClock fixes the time Append stores for one test.
func setClock(t *testing.T, at time.Time) {
	t.Helper()
	old := now
	t.Cleanup(func() { now = old })
	now = func() time.Time { return at }
}

func mustAppend(t *testing.T, s *Store, doc, actor, source, note string, expect int64) *Version {
	t.Helper()
	v, err := s.Append(within(t), []byte(doc), actor, source, note, expect)
	if err != nil {
		t.Fatalf("Append(%q): %v", doc, err)
	}
	return v
}

func count(t *testing.T, db *store.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM settings_versions`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func storedMAC(t *testing.T, db *store.DB, id int64) []byte {
	t.Helper()
	var m []byte
	if err := db.QueryRow(`SELECT mac FROM settings_versions WHERE id=?`, id).Scan(&m); err != nil {
		t.Fatalf("version %d: %v", id, err)
	}
	return m
}

// referenceMAC is the documented layout, written out here independently of the package:
// key = HMAC-SHA256(master, "mooring settings v1"); msg = "mooring/settings/v1" 0x00 ‖ be64(id) ‖
// be64(created_at) ‖ lp(doc) ‖ lp(actor) ‖ lp(source) ‖ lp(note), lp(x) = be64(len(x)) ‖ x.
func referenceMAC(master []byte, id, created int64, doc, actor, source, note string) []byte {
	k := hmac.New(sha256.New, master)
	k.Write([]byte("mooring settings v1"))
	msg := append([]byte("mooring/settings/v1"), 0)
	msg = binary.BigEndian.AppendUint64(msg, uint64(id))
	msg = binary.BigEndian.AppendUint64(msg, uint64(created))
	for _, f := range []string{doc, actor, source, note} {
		msg = binary.BigEndian.AppendUint64(msg, uint64(len(f)))
		msg = append(msg, f...)
	}
	m := hmac.New(sha256.New, k.Sum(nil))
	m.Write(msg)
	return m.Sum(nil)
}

// rawMAC is HMAC-SHA256 under key itself over the documented message: for forgeries made with a
// key other than the derived one.
func rawMAC(key []byte, id, created int64, doc, actor, source, note string) []byte {
	msg := append([]byte("mooring/settings/v1"), 0)
	msg = binary.BigEndian.AppendUint64(msg, uint64(id))
	msg = binary.BigEndian.AppendUint64(msg, uint64(created))
	for _, f := range []string{doc, actor, source, note} {
		msg = binary.BigEndian.AppendUint64(msg, uint64(len(f)))
		msg = append(msg, f...)
	}
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// The MAC layout is frozen: these vectors were computed outside Go (Python's hmac and struct.pack
// from the package comment's layout). A change to the key label, the domain string, the field order
// or the length prefixes fails here, and every stored version would stop verifying.
func TestMACGoldenVector(t *testing.T) {
	vectors := []struct {
		id, created              int64
		doc, actor, source, note string
		want                     string
	}{
		{42, 1767225600, "edge:\n  hsts: true\n", "admin", SourceDashboard, "restored from version 12",
			"3178b5b5e0d9342f6049f350deed1a9f54f49c45950677ce576fefe940580674"},
		{1, 0, "", "", "", "", "ea55ca333fb34171307d997911a39ceecd8f36b38b08312104857951edf7f3ef"},
	}
	if got := hex.EncodeToString(deriveKey(keyOld)); got != "6ac7c2793a7a640a52c9230cfe2afa706c3dba1a82513d748624b28221e405ea" {
		t.Errorf("derived key = %s", got)
	}
	for _, v := range vectors {
		if got := hex.EncodeToString(referenceMAC(keyOld, v.id, v.created, v.doc, v.actor, v.source, v.note)); got != v.want {
			t.Fatalf("the test's own reference drifted: %s, want %s", got, v.want)
		}
		got := hex.EncodeToString(versionMAC(deriveKey(keyOld), v.id, v.created, []byte(v.doc), []byte(v.actor), []byte(v.source), []byte(v.note)))
		if got != v.want {
			t.Errorf("versionMAC(id %d) = %s, want %s", v.id, got, v.want)
		}
	}

	// The mac Append stores covers the id the insert assigned and the time it stored.
	db := openDB(t)
	s := newStore(t, db, keyOld, nil)
	setClock(t, time.Unix(1767225600, 0))
	mustAppend(t, s, "a: 1\n", "root", SourceCLI, "", 0)
	v := mustAppend(t, s, "edge:\n  hsts: true\n", "admin", SourceDashboard, "restored from version 12", 1)
	if v.ID != 2 || !v.CreatedAt.Equal(time.Unix(1767225600, 0)) || v.CreatedAt.Location() != time.UTC {
		t.Fatalf("Append = id %d at %v", v.ID, v.CreatedAt)
	}
	want := referenceMAC(keyOld, 2, 1767225600, "edge:\n  hsts: true\n", "admin", SourceDashboard, "restored from version 12")
	if got := storedMAC(t, db, 2); !bytes.Equal(got, want) {
		t.Errorf("stored mac = %x, want %x", got, want)
	}
	var created int64
	var typ string
	if err := db.QueryRow(`SELECT created_at, typeof(created_at) FROM settings_versions WHERE id=2`).Scan(&created, &typ); err != nil || created != 1767225600 || typ != "integer" {
		t.Errorf("created_at = %d (%s), %v; want unix seconds as an integer", created, typ, err)
	}
}

func TestNewRefusesBadKeys(t *testing.T) {
	db := openDB(t)
	for _, c := range []struct {
		name         string
		db           *store.DB
		master, prev []byte
	}{
		{"no database", nil, keyNew, nil},
		{"no key", db, nil, nil},
		{"short key", db, keyNew[:31], nil},
		{"long key", db, append(append([]byte{}, keyNew...), 'x'), nil},
		{"empty previous key", db, keyNew, []byte{}},
		{"short previous key", db, keyNew, keyOld[:16]},
	} {
		if s, err := New(c.db, c.master, c.prev); err == nil || s != nil {
			t.Errorf("%s: New = %v, %v; want an error", c.name, s, err)
		}
	}
	if _, err := New(db, keyNew, keyOld); err != nil {
		t.Errorf("both keys: %v", err)
	}
}

func TestAppendLatestHistoryGet(t *testing.T) {
	db := openDB(t)
	s := newStore(t, db, keyNew, nil)
	ctx := within(t)
	if v, err := s.Latest(ctx); v != nil || err != nil {
		t.Fatalf("empty: Latest = %v, %v; want nil, nil", v, err)
	}
	if h, err := s.History(ctx, 10); err != nil || len(h) != 0 {
		t.Fatalf("empty: History = %v, %v", h, err)
	}
	setClock(t, time.Date(2026, 12, 21, 10, 0, 0, 0, time.FixedZone("x", 3600)))
	v1 := mustAppend(t, s, "a: 1\n", "admin", SourceDashboard, "", 0)
	v2 := mustAppend(t, s, "a: 2\n", "root", SourceCLI, "set a", v1.ID)
	v3 := mustAppend(t, s, "a: 1\n", "admin", SourceRestore, fmt.Sprintf("restored from version %d", v1.ID), v2.ID)
	if v1.ID >= v2.ID || v2.ID >= v3.ID || !v3.Valid {
		t.Fatalf("ids %d %d %d valid %v", v1.ID, v2.ID, v3.ID, v3.Valid)
	}

	got, err := s.Latest(ctx)
	if err != nil || got == nil {
		t.Fatalf("Latest = %v, %v", got, err)
	}
	want := Version{ID: v3.ID, Doc: []byte("a: 1\n"), Actor: "admin", Source: SourceRestore, Note: "restored from version 1",
		CreatedAt: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC), Valid: true}
	if !equalVersion(*got, want) || got.CreatedAt.Location() != time.UTC {
		t.Errorf("Latest = %+v, want %+v", *got, want)
	}
	if !equalVersion(*v3, want) {
		t.Errorf("Append returned %+v, want %+v", *v3, want)
	}

	h, err := s.History(ctx, 2)
	if err != nil || len(h) != 2 || h[0].ID != v3.ID || h[1].ID != v2.ID || !h[0].Valid || !h[1].Valid {
		t.Fatalf("History(2) = %+v, %v", h, err)
	}
	if string(h[1].Doc) != "a: 2\n" || h[1].Actor != "root" || h[1].Source != SourceCLI || h[1].Note != "set a" {
		t.Errorf("History(2)[1] = %+v", h[1])
	}
	for _, limit := range []int{0, -1, -1 << 40} {
		if h, err := s.History(ctx, limit); err != nil || len(h) != 1 || h[0].ID != v3.ID {
			t.Errorf("History(%d) = %d versions, %v; want the newest only", limit, len(h), err)
		}
	}
	if h, err := s.History(ctx, 1<<40); err != nil || len(h) != 3 {
		t.Errorf("History(huge) = %d versions, %v", len(h), err)
	}

	g, err := s.Get(ctx, v2.ID)
	if err != nil || g.ID != v2.ID || string(g.Doc) != "a: 2\n" || !g.Valid {
		t.Errorf("Get(%d) = %+v, %v", v2.ID, g, err)
	}
	for _, id := range []int64{0, -1, v3.ID + 1} {
		if g, err := s.Get(ctx, id); !errors.Is(err, ErrNotFound) || g != nil {
			t.Errorf("Get(%d) = %v, %v; want ErrNotFound", id, g, err)
		}
	}
}

func equalVersion(a, b Version) bool {
	return a.ID == b.ID && bytes.Equal(a.Doc, b.Doc) && a.Actor == b.Actor && a.Source == b.Source &&
		a.Note == b.Note && a.CreatedAt.Equal(b.CreatedAt) && a.Valid == b.Valid
}

// A reset stores an empty document: it must be stored (the column is NOT NULL) and read back as an
// empty, valid document. A document at the cap is stored; one byte more is refused and nothing is written.
func TestAppendDocumentSize(t *testing.T) {
	db := openDB(t)
	s := newStore(t, db, keyNew, nil)
	ctx := within(t)
	v1, err := s.Append(ctx, nil, "root", SourceReset, "", 0)
	if err != nil {
		t.Fatalf("nil document: %v", err)
	}
	v2, err := s.Append(ctx, []byte{}, "root", SourceReset, "", v1.ID)
	if err != nil {
		t.Fatalf("empty document: %v", err)
	}
	for _, id := range []int64{v1.ID, v2.ID} {
		g, err := s.Get(ctx, id)
		if err != nil || len(g.Doc) != 0 || !g.Valid {
			t.Errorf("empty document %d: %+v, %v", id, g, err)
		}
	}
	var typ string
	if err := db.QueryRow(`SELECT typeof(doc) FROM settings_versions WHERE id=?`, v2.ID).Scan(&typ); err != nil || typ != "blob" {
		t.Errorf("an empty document is stored as %q (%v), want a blob", typ, err)
	}

	big := bytes.Repeat([]byte("#"), MaxDocBytes)
	v3, err := s.Append(ctx, big, "root", SourceCLI, "", v2.ID)
	if err != nil {
		t.Fatalf("a document of MaxDocBytes: %v", err)
	}
	if g, err := s.Latest(ctx); err != nil || !bytes.Equal(g.Doc, big) || !g.Valid {
		t.Errorf("a document of MaxDocBytes does not read back: %v", err)
	}
	if _, err := s.Append(ctx, append(big, '#'), "root", SourceCLI, "", v3.ID); err == nil {
		t.Error("a document over MaxDocBytes was stored")
	}
	if n := count(t, db); n != 3 {
		t.Errorf("%d versions, want 3", n)
	}
}

func TestAppendRefusesAnUnknownSource(t *testing.T) {
	db := openDB(t)
	s := newStore(t, db, keyNew, nil)
	for _, src := range []string{"", "Dashboard", "api", "dashboard "} {
		if _, err := s.Append(within(t), []byte("a: 1\n"), "admin", src, "", 0); err == nil {
			t.Errorf("source %q was stored", src)
		}
	}
	for _, src := range []string{SourceDashboard, SourceCLI, SourceRestore, SourceReset} {
		v, _ := s.Latest(within(t))
		var expect int64
		if v != nil {
			expect = v.ID
		}
		mustAppend(t, s, "a: 1\n", "admin", src, "", expect)
	}
}

// Append writes only when expectID is still the newest version's id: a save made from what someone
// read before another save is refused and nothing is written.
func TestAppendConflict(t *testing.T) {
	db := openDB(t)
	s := newStore(t, db, keyNew, nil)
	ctx := within(t)
	if _, err := s.Append(ctx, []byte("a: 1\n"), "admin", SourceDashboard, "", 7); !errors.Is(err, ErrConflict) {
		t.Fatalf("expectID 7 on an empty table: %v, want ErrConflict", err)
	}
	if n := count(t, db); n != 0 {
		t.Fatalf("%d versions after a conflict", n)
	}
	v1 := mustAppend(t, s, "a: 1\n", "admin", SourceDashboard, "", 0)
	v2 := mustAppend(t, s, "a: 2\n", "admin", SourceDashboard, "", v1.ID)
	for _, stale := range []int64{0, v1.ID, v2.ID + 1, -v2.ID} {
		if v, err := s.Append(ctx, []byte("a: 3\n"), "admin", SourceDashboard, "", stale); !errors.Is(err, ErrConflict) || v != nil {
			t.Errorf("expectID %d: %v, %v; want ErrConflict", stale, v, err)
		}
	}
	if n := count(t, db); n != 2 {
		t.Errorf("%d versions after the conflicts, want 2", n)
	}
	if v, err := s.Latest(ctx); err != nil || v.ID != v2.ID {
		t.Errorf("Latest after the conflicts = %v, %v", v, err)
	}
}

// Append keeps the newest KeepVersions versions, and an id is never used twice: not after the newest
// version is deleted, not after versions are pruned.
func TestAppendPrunesAndNeverReusesIDs(t *testing.T) {
	db := openDB(t)
	s := newStore(t, db, keyNew, nil)
	ctx := within(t)
	var last int64
	for i := 0; i < KeepVersions+5; i++ {
		last = mustAppend(t, s, fmt.Sprintf("a: %d\n", i), "root", SourceCLI, "", last).ID
	}
	if n := count(t, db); n != KeepVersions {
		t.Fatalf("%d versions, want %d", n, KeepVersions)
	}
	var lo, hi int64
	if err := db.QueryRow(`SELECT MIN(id), MAX(id) FROM settings_versions`).Scan(&lo, &hi); err != nil {
		t.Fatal(err)
	}
	if hi != last || lo != last-KeepVersions+1 {
		t.Errorf("ids %d..%d kept, want %d..%d", lo, hi, last-KeepVersions+1, last)
	}
	h, err := s.History(ctx, KeepVersions)
	if err != nil || len(h) != KeepVersions || h[0].ID != last || h[KeepVersions-1].ID != lo {
		t.Fatalf("History(KeepVersions) = %d versions, %v", len(h), err)
	}
	for _, v := range h {
		if !v.Valid {
			t.Fatalf("version %d does not verify", v.ID)
		}
	}

	if _, err := db.Exec(`DELETE FROM settings_versions WHERE id=?`, last); err != nil {
		t.Fatal(err)
	}
	v := mustAppend(t, s, "b: 1\n", "root", SourceCLI, "", last-1)
	if v.ID != last+1 {
		t.Errorf("after the newest version was deleted the next id is %d, want %d (never %d again)", v.ID, last+1, last)
	}
}

// tamperFixture is a database with two versions signed under keyNew; the newest is the one tampered with.
type tamperFixture struct {
	db           *store.DB
	s            *Store
	older, newer *Version
}

func newTamperFixture(t *testing.T) tamperFixture {
	t.Helper()
	db := openDB(t)
	s := newStore(t, db, keyNew, nil)
	older := mustAppend(t, s, "edge:\n  hsts: false\n", "admin", SourceDashboard, "", 0)
	newer := mustAppend(t, s, "edge:\n  hsts: true\n", "alice", SourceCLI, "set edge.hsts", older.ID)
	return tamperFixture{db, s, older, newer}
}

func (f tamperFixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := f.db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// Abuse test: a DB writer without the key changes any column of the newest version, swaps ids, or
// replays an older signed version under a newer id. Latest returns that newest version, Valid=false,
// with ErrTampered — never the older version, which still verifies. Storing the same bytes under
// another SQLite type is not a change.
func TestLatestRefusesATamperedNewestVersion(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(t *testing.T, f tamperFixture)
		valid  bool // a change that keeps every byte the mac covers
	}{
		{"doc edited", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET doc=CAST(? AS BLOB) WHERE id=?`, "edge:\n  hsts: false\n", f.newer.ID)
		}, false},
		{"doc extended", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET doc=CAST(doc || 'x' AS BLOB) WHERE id=?`, f.newer.ID)
		}, false},
		{"doc emptied", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET doc=X'' WHERE id=?`, f.newer.ID)
		}, false},
		{"actor", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET actor='admin' WHERE id=?`, f.newer.ID)
		}, false},
		{"source", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET source='dashboard' WHERE id=?`, f.newer.ID)
		}, false},
		{"note", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET note='' WHERE id=?`, f.newer.ID)
		}, false},
		{"actor's last byte moved into source", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET actor='alic', source='ecli' WHERE id=?`, f.newer.ID)
		}, false},
		{"created_at", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET created_at=created_at+1 WHERE id=?`, f.newer.ID)
		}, false},
		{"created_at as text", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET created_at='x' WHERE id=?`, f.newer.ID)
		}, false},
		{"created_at as a real", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET created_at=created_at+0.5 WHERE id=?`, f.newer.ID)
		}, false},
		{"mac flipped", func(t *testing.T, f tamperFixture) {
			m := storedMAC(t, f.db, f.newer.ID)
			m[0] ^= 1
			f.exec(t, `UPDATE settings_versions SET mac=? WHERE id=?`, m, f.newer.ID)
		}, false},
		{"mac truncated", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET mac=substr(mac, 1, 31) WHERE id=?`, f.newer.ID)
		}, false},
		{"mac extended", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET mac=mac || X'00' WHERE id=?`, f.newer.ID)
		}, false},
		{"mac empty", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET mac=X'' WHERE id=?`, f.newer.ID)
		}, false},
		{"mac of the older version", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET mac=(SELECT mac FROM settings_versions WHERE id=?) WHERE id=?`, f.older.ID, f.newer.ID)
		}, false},
		{"mac under a key Mooring never had", func(t *testing.T, f tamperFixture) {
			v := f.newer
			f.exec(t, `UPDATE settings_versions SET mac=? WHERE id=?`,
				referenceMAC(keyOther, v.ID, v.CreatedAt.Unix(), string(v.Doc), v.Actor, v.Source, v.Note), v.ID)
		}, false},
		{"mac under an empty key", func(t *testing.T, f tamperFixture) {
			v := f.newer
			f.exec(t, `UPDATE settings_versions SET mac=? WHERE id=?`,
				rawMAC(nil, v.ID, v.CreatedAt.Unix(), string(v.Doc), v.Actor, v.Source, v.Note), v.ID)
		}, false},
		{"mac under the master key itself, not the derived one", func(t *testing.T, f tamperFixture) {
			v := f.newer
			f.exec(t, `UPDATE settings_versions SET mac=? WHERE id=?`,
				rawMAC(keyNew, v.ID, v.CreatedAt.Unix(), string(v.Doc), v.Actor, v.Source, v.Note), v.ID)
		}, false},
		{"mac as text", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET mac='not a mac' WHERE id=?`, f.newer.ID)
		}, false},
		{"ids swapped", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET id=-1 WHERE id=?`, f.older.ID)
			f.exec(t, `UPDATE settings_versions SET id=? WHERE id=?`, f.older.ID, f.newer.ID)
			f.exec(t, `UPDATE settings_versions SET id=? WHERE id=-1`, f.newer.ID)
		}, false},
		{"older version replayed as the newest", func(t *testing.T, f tamperFixture) {
			f.exec(t, `DELETE FROM settings_versions WHERE id=?`, f.newer.ID)
			f.exec(t, `INSERT INTO settings_versions(id, doc, actor, source, note, created_at, mac)
				SELECT ?, doc, actor, source, note, created_at, mac FROM settings_versions WHERE id=?`, f.newer.ID, f.older.ID)
		}, false},
		{"doc stored as text", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET doc=CAST(doc AS TEXT), mac=CAST(mac AS TEXT) WHERE id=?`, f.newer.ID)
		}, true},
		{"actor and note stored as blobs", func(t *testing.T, f tamperFixture) {
			f.exec(t, `UPDATE settings_versions SET actor=CAST(actor AS BLOB), note=CAST(note AS BLOB), source=CAST(source AS BLOB) WHERE id=?`, f.newer.ID)
		}, true},
		{"nothing changed", func(*testing.T, tamperFixture) {}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newTamperFixture(t)
			c.tamper(t, f)
			ctx := within(t)
			v, err := f.s.Latest(ctx)
			if v == nil || v.ID != f.newer.ID {
				t.Fatalf("Latest = %+v, %v; want the newest version (id %d), never an older one", v, err, f.newer.ID)
			}
			if c.valid {
				if err != nil || !v.Valid {
					t.Fatalf("Latest = valid %v, %v; want valid", v.Valid, err)
				}
				return
			}
			if !errors.Is(err, ErrTampered) || v.Valid {
				t.Fatalf("Latest = valid %v, %v; want Valid=false and ErrTampered", v.Valid, err)
			}
			if g, err := f.s.Get(ctx, f.newer.ID); err != nil || g.Valid {
				t.Errorf("Get(newest) = %+v, %v; want Valid=false", g, err)
			}
			h, err := f.s.History(ctx, 10)
			if err != nil || len(h) != 2 || h[0].ID != f.newer.ID || h[0].Valid {
				t.Fatalf("History = %+v, %v", h, err)
			}
			olderValid := c.name != "ids swapped"
			if h[1].ID != f.older.ID || h[1].Valid != olderValid {
				t.Errorf("History[1] = id %d valid %v; want id %d valid %v", h[1].ID, h[1].Valid, f.older.ID, olderValid)
			}
		})
	}
}

// Latest never falls back: with older versions that verify and a newest one that does not, it is the
// newest that comes back, refused. A new version (a save, a restore, a reset) made against the refused
// one's id puts a valid version in force again.
func TestLatestNeverFallsBack(t *testing.T) {
	db := openDB(t)
	s := newStore(t, db, keyNew, keyOld)
	ctx := within(t)
	v1 := mustAppend(t, s, "a: 1\n", "admin", SourceDashboard, "", 0)
	v2 := mustAppend(t, s, "a: 2\n", "admin", SourceDashboard, "", v1.ID)
	v3 := mustAppend(t, s, "a: 3\n", "admin", SourceDashboard, "", v2.ID)
	if _, err := db.Exec(`UPDATE settings_versions SET doc=CAST(? AS BLOB) WHERE id=?`, "a: 4\n", v3.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		v, err := s.Latest(ctx)
		if !errors.Is(err, ErrTampered) || v == nil || v.ID != v3.ID || v.Valid {
			t.Fatalf("Latest = %+v, %v; want version %d, Valid=false, ErrTampered", v, err, v3.ID)
		}
		if string(v.Doc) != "a: 4\n" {
			t.Errorf("Latest returned doc %q, want the stored (refused) one", v.Doc)
		}
	}
	if _, err := s.Append(ctx, []byte("a: 2\n"), "admin", SourceRestore, "restored from version 2", v2.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("an Append against the older valid version: %v, want ErrConflict", err)
	}
	v4 := mustAppend(t, s, "a: 2\n", "admin", SourceRestore, "restored from version 2", v3.ID)
	if v, err := s.Latest(ctx); err != nil || v.ID != v4.ID || !v.Valid {
		t.Errorf("after a restore: %+v, %v", v, err)
	}
}

// After a change of encryption_key the versions signed under the previous key stay valid while
// encryption_key_previous is set, and only then.
func TestPreviousKey(t *testing.T) {
	db := openDB(t)
	old := newStore(t, db, keyOld, nil)
	v1 := mustAppend(t, old, "a: 1\n", "admin", SourceDashboard, "", 0)
	v2 := mustAppend(t, old, "a: 2\n", "admin", SourceDashboard, "", v1.ID)
	ctx := within(t)

	both := newStore(t, db, keyNew, keyOld)
	if v, err := both.Latest(ctx); err != nil || !v.Valid || v.ID != v2.ID {
		t.Fatalf("with encryption_key_previous: %+v, %v", v, err)
	}
	if h, err := both.History(ctx, 10); err != nil || len(h) != 2 || !h[0].Valid || !h[1].Valid {
		t.Fatalf("History with encryption_key_previous: %+v, %v", h, err)
	}
	if g, err := both.Get(ctx, v1.ID); err != nil || !g.Valid {
		t.Fatalf("Get with encryption_key_previous: %+v, %v", g, err)
	}
	// What a store with both keys writes is signed under the current key alone.
	v3 := mustAppend(t, both, "a: 3\n", "admin", SourceDashboard, "", v2.ID)
	if got, want := storedMAC(t, db, v3.ID), referenceMAC(keyNew, v3.ID, v3.CreatedAt.Unix(), "a: 3\n", "admin", SourceDashboard, ""); !bytes.Equal(got, want) {
		t.Error("Append with both keys did not sign under encryption_key")
	}

	for name, s := range map[string]*Store{
		"no previous key":      newStore(t, db, keyNew, nil),
		"another previous key": newStore(t, db, keyNew, keyOther),
	} {
		for _, id := range []int64{v1.ID, v2.ID} {
			if g, err := s.Get(ctx, id); err != nil || g.Valid {
				t.Errorf("%s: the old-key version %d is valid (%v)", name, id, err)
			}
		}
		if v, err := s.Latest(ctx); err != nil || v.ID != v3.ID || !v.Valid {
			t.Errorf("%s: the current-key version: %+v, %v", name, v, err)
		}
	}
	// A version is valid under its key given as encryption_key_previous.
	if g, err := newStore(t, db, keyOther, keyNew).Get(ctx, v3.ID); err != nil || !g.Valid {
		t.Errorf("keyNew as the previous key: %+v, %v", g, err)
	}
	if v, err := newStore(t, db, keyOther, nil).Latest(ctx); !errors.Is(err, ErrTampered) || v.Valid {
		t.Errorf("an unrelated key: %+v, %v; want ErrTampered", v, err)
	}
}

// The stored strings keep their bytes: a note or actor with any byte (also NUL and invalid UTF-8)
// verifies as written.
func TestAppendKeepsBytes(t *testing.T) {
	db := openDB(t)
	s := newStore(t, db, keyNew, nil)
	odd := "a\x00b\xff\xfe" + strings.Repeat("é", 3)
	v := mustAppend(t, s, "x: \"\x00\"\n\xff", odd, SourceCLI, odd, 0)
	g, err := s.Latest(within(t))
	if err != nil || !g.Valid || g.Actor != odd || g.Note != odd || string(g.Doc) != "x: \"\x00\"\n\xff" || g.ID != v.ID {
		t.Errorf("Latest = %+v, %v", g, err)
	}
}
