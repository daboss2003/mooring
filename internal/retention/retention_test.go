package retention

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/store"
)

func newDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func insertEvent(t *testing.T, db *store.DB, ts int64, action, level string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO events(ts, actor, ip, action, target, outcome, level, detail) VALUES(?, 'op', '', ?, 't', 'ok', ?, 'd')`,
		ts, action, level); err != nil {
		t.Fatal(err)
	}
}

func countEvents(t *testing.T, db *store.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func defaultCfg() Config {
	return Config{Interval: time.Hour, EventsMaxAge: 365 * 24 * time.Hour, EventsMaxRows: 1_000_000, ArchiveMaxBytes: 64 << 20}
}

// Old INFO rows are pruned; recent rows are kept.
func TestAgePruneKeepsRecentDropsOld(t *testing.T) {
	db := newDB(t)
	now := time.Now()
	old := now.Add(-400 * 24 * time.Hour).Unix()
	recent := now.Add(-1 * time.Hour).Unix()
	insertEvent(t, db, old, "old1", "info")
	insertEvent(t, db, old, "old2", "info")
	insertEvent(t, db, recent, "recent", "info")

	r := New(db, quietLog(), t.TempDir(), defaultCfg())
	n, err := r.Pass(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("pruned %d, want 2", n)
	}
	if got := countEvents(t, db); got != 1 {
		t.Errorf("remaining %d, want 1 (the recent row)", got)
	}
}

// A security row that ages out is ARCHIVED to NDJSON before being deleted.
func TestSecurityRowArchivedBeforeDelete(t *testing.T) {
	db := newDB(t)
	dir := t.TempDir()
	old := time.Now().Add(-400 * 24 * time.Hour).Unix()
	insertEvent(t, db, old, "old-info", "info")
	insertEvent(t, db, old, "intrusion", "security")

	r := New(db, quietLog(), dir, defaultCfg())
	if _, err := r.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := countEvents(t, db); got != 0 {
		t.Errorf("remaining %d, want 0", got)
	}
	// The security row must be in the archive; the info row must NOT be.
	f, err := os.Open(filepath.Join(dir, "events-archive.ndjson"))
	if err != nil {
		t.Fatalf("archive missing: %v", err)
	}
	defer f.Close()
	var archived []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e eventRow
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("bad archive line: %v", err)
		}
		archived = append(archived, e.Action+"/"+e.Level)
	}
	if len(archived) != 1 || archived[0] != "intrusion/security" {
		t.Errorf("archive = %v, want [intrusion/security]", archived)
	}
}

// The archived row keeps the request's User-Agent (events.user_agent, migration 0039).
func TestSecurityRowArchiveKeepsUserAgent(t *testing.T) {
	db := newDB(t)
	dir := t.TempDir()
	old := time.Now().Add(-400 * 24 * time.Hour).Unix()
	if _, err := db.Exec(`INSERT INTO events(ts, actor, ip, action, target, outcome, level, detail, user_agent)
		VALUES(?, 'op', '203.0.113.7', 'login', '', 'deny', 'security', 'invalid password', 'curl/8.5.0')`, old); err != nil {
		t.Fatal(err)
	}
	if _, err := New(db, quietLog(), dir, defaultCfg()).Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "events-archive.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	var e eventRow
	if err := json.Unmarshal(bytes.TrimSpace(b), &e); err != nil {
		t.Fatalf("archive line %q: %v", b, err)
	}
	if e.UA != "curl/8.5.0" {
		t.Errorf("archived UA = %q, want curl/8.5.0", e.UA)
	}
}

// FAIL-CLOSED: if the security row cannot be archived, NOTHING is deleted — the
// audit evidence is preserved in the DB.
func TestArchiveFailureAbortsWithoutDeleting(t *testing.T) {
	db := newDB(t)
	dir := t.TempDir()
	// Make the archive path un-openable by planting a directory where the file
	// would go, so OpenFile(O_WRONLY) fails.
	if err := os.Mkdir(filepath.Join(dir, "events-archive.ndjson"), 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-400 * 24 * time.Hour).Unix()
	insertEvent(t, db, old, "old-info", "info")
	insertEvent(t, db, old, "intrusion", "security")

	r := New(db, quietLog(), dir, defaultCfg())
	if _, err := r.Pass(context.Background()); err == nil {
		t.Fatal("expected the pass to fail closed when the archive cannot be written")
	}
	// Both rows must remain — the security row was never dropped.
	if got := countEvents(t, db); got != 2 {
		t.Errorf("remaining %d, want 2 (fail-closed: nothing deleted)", got)
	}
}

// SetConfig is reloaded (SIGHUP) concurrently with config()/Pass; run under
// -race this proves the atomic.Pointer[Config] reload is data-race-free and that
// storing &cfg (a parameter) is safe in Go (escape analysis heap-promotes it —
// there is no use-after-free). Belt-and-suspenders against a mistaken review.
func TestConfigReloadConcurrentRaceFree(t *testing.T) {
	db := newDB(t)
	r := New(db, quietLog(), t.TempDir(), defaultCfg())
	done := make(chan struct{})
	go func() {
		for i := 0; i < 2000; i++ {
			r.SetConfig(Config{
				Interval: time.Duration(i+1) * time.Second, EventsMaxAge: 24 * time.Hour,
				EventsMaxRows: 1000 + i, ArchiveMaxBytes: 1 << 20,
			})
		}
		close(done)
	}()
	for i := 0; i < 2000; i++ {
		c := r.config()
		if c.EventsMaxRows < 1000 { // dereferenced value is always a valid, sane Config
			t.Fatalf("config() returned a corrupt value: %+v", c)
		}
	}
	<-done
}

// The hard row cap trims the oldest rows (security ones archived first).
func TestMaxRowsCapTrimsOldest(t *testing.T) {
	db := newDB(t)
	dir := t.TempDir()
	base := time.Now().Add(-2 * time.Hour).Unix()
	for i := 0; i < 10; i++ {
		lvl := "info"
		if i == 0 {
			lvl = "security" // the oldest row is a security row
		}
		insertEvent(t, db, base+int64(i), "e", lvl)
	}
	cfg := defaultCfg()
	cfg.EventsMaxRows = 4 // keep only the 4 newest
	r := New(db, quietLog(), dir, cfg)
	n, err := r.Pass(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n != 6 {
		t.Errorf("pruned %d, want 6", n)
	}
	if got := countEvents(t, db); got != 4 {
		t.Errorf("remaining %d, want 4", got)
	}
	// The oldest (security) row must have been archived before its deletion.
	b, err := os.ReadFile(filepath.Join(dir, "events-archive.ndjson"))
	if err != nil || len(b) == 0 {
		t.Errorf("expected the oldest security row archived: %v", err)
	}
}

// A paused runner deletes nothing, by age or by the row cap, and writes no archive; SetConfig does
// not end the pause (serve pauses it for the rest of the process while the stored dashboard settings
// fail their integrity check).
func TestPausedPassDeletesNothing(t *testing.T) {
	db := newDB(t)
	dir := t.TempDir()
	old := time.Now().Add(-400 * 24 * time.Hour).Unix()
	for i := 0; i < 5; i++ {
		insertEvent(t, db, old+int64(i), "old", "security")
	}
	cfg := defaultCfg()
	cfg.EventsMaxRows = 1
	r := New(db, quietLog(), dir, cfg)
	r.Pause()
	r.SetConfig(cfg)
	n, err := r.Pass(context.Background())
	if err != nil || n != 0 {
		t.Fatalf("paused pass: %d pruned, %v", n, err)
	}
	if got := countEvents(t, db); got != 5 {
		t.Errorf("remaining %d, want all 5", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "events-archive.ndjson")); !os.IsNotExist(err) {
		t.Errorf("a paused pass wrote the archive: %v", err)
	}
}

// insertLockout adds a sign-in lockout record (Unix seconds; lockedUntil 0: never armed).
func insertLockout(t *testing.T, db *store.DB, scope, key string, failures int, first, lockedUntil int64) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO login_attempts(scope, key, failures, first_failure, locked_until) VALUES(?, ?, ?, ?, ?)`,
		scope, key, failures, first, lockedUntil); err != nil {
		t.Fatal(err)
	}
}

func lockoutKeys(t *testing.T, db *store.DB) map[string]bool {
	t.Helper()
	rows, err := db.Query(`SELECT scope || ' ' || key FROM login_attempts`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		out[k] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// A pass removes the sign-in lockout records whose window (LockoutRecordAge from their first failure) and lock have
// both ended, and keeps every other: one inside the window, one still locked, one whose lock ended inside the window.
// It does so while the runner is paused too (no setting decides it, and no audit event is removed), and leaves the
// events table alone.
func TestPassRemovesEndedLockoutRecords(t *testing.T) {
	for _, paused := range []bool{false, true} {
		db := newDB(t)
		now := time.Now().Unix()
		hour := int64(LockoutRecordAge / time.Second)
		insertLockout(t, db, "peer_user", "198.51.100.1|operator", 5, now-2*hour, now-hour) // window and lock ended
		insertLockout(t, db, "user", "operator", 3, now-hour+60, 0)                         // inside the window
		insertLockout(t, db, "peer_user", "198.51.100.2|operator", 2, now-hour/3, 0)        // past the 15 min window, inside the longest
		insertLockout(t, db, "user", "locked", 50, now-2*hour, now+600)                     // window ended, still locked
		insertLockout(t, db, "user", "lock-ended-in-window", 50, now-hour/2, now-60)        // lock ended, inside the window
		insertLockout(t, db, "peer_user", "198.51.100.3|operator", 0, 0, 0)                 // taken back to 0
		insertLockout(t, db, "user", "no-such-user", 4, now-3*hour, 0)                      // an unknown username, ended
		insertLockout(t, db, "peer_user", "198.51.100.4|no-such-user", 4, now-hour-60, 0)   // an unknown username, ended
		insertLockout(t, db, "peer_user", "198.51.100.5|no-such-user", 1, now-30, 0)        // an unknown username, inside
		insertEvent(t, db, now-400*24*3600, "old", "info")
		r := New(db, quietLog(), t.TempDir(), Config{Interval: time.Hour, EventsMaxAge: 365 * 24 * time.Hour * 10, EventsMaxRows: 1_000_000, ArchiveMaxBytes: 64 << 20})
		if paused {
			r.Pause()
		}
		r.runPass(context.Background())
		want := map[string]bool{
			"user operator": true, "peer_user 198.51.100.2|operator": true, "user locked": true,
			"user lock-ended-in-window": true, "peer_user 198.51.100.5|no-such-user": true,
		}
		got := lockoutKeys(t, db)
		if len(got) != len(want) {
			t.Errorf("paused %v: records left %v, want %v", paused, got, want)
		}
		for k := range want {
			if !got[k] {
				t.Errorf("paused %v: %q was removed", paused, k)
			}
		}
		if n := countEvents(t, db); n != 1 {
			t.Errorf("paused %v: %d events left, want 1", paused, n)
		}
	}
}

// Records are removed in batches: more than one batch of ended records all go in one pass.
func TestPruneLockoutRecordsInBatches(t *testing.T) {
	db := newDB(t)
	old := time.Now().Unix() - 2*int64(LockoutRecordAge/time.Second)
	for i := range batchSize*2 + 7 {
		insertLockout(t, db, "user", fmt.Sprintf("no-such-user-%d", i), 1, old, 0)
	}
	insertLockout(t, db, "user", "operator", 1, time.Now().Unix(), 0)
	r := New(db, quietLog(), t.TempDir(), defaultCfg())
	n, err := r.PruneLockoutRecords(context.Background())
	if err != nil || n != batchSize*2+7 {
		t.Fatalf("removed %d (%v), want %d", n, err, batchSize*2+7)
	}
	if got := lockoutKeys(t, db); len(got) != 1 || !got["user operator"] {
		t.Fatalf("records left %v, want the one inside the window", got)
	}
}

// A record exactly LockoutRecordAge old is kept: internal/web/lockout.go starts a new window only once more than its
// length has passed, so it still counts. A try whose second changed is run again.
func TestPruneKeepsARecordExactlyLockoutRecordAgeOld(t *testing.T) {
	for try := 0; ; try++ {
		db := newDB(t)
		start := time.Now().Unix()
		insertLockout(t, db, "user", "operator", 3, start-int64(LockoutRecordAge/time.Second), 0)
		n, err := New(db, quietLog(), t.TempDir(), defaultCfg()).PruneLockoutRecords(context.Background())
		if time.Now().Unix() != start {
			if try < 5 {
				continue
			}
			t.Skip("the clock's second changed during every try")
		}
		if err != nil || n != 0 {
			t.Fatalf("prune of a record exactly LockoutRecordAge old = %d, %v; want it kept", n, err)
		}
		return
	}
}
