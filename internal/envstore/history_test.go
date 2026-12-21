package envstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// versionNumbers is the project's kept version numbers, oldest first, read straight from the table.
func versionNumbers(t *testing.T, st *Store, project string) []int {
	t.Helper()
	rows, err := st.db.Query(`SELECT version FROM env_blobs WHERE project = ? ORDER BY version`, project)
	if err != nil {
		t.Fatal(err)
	}
	var vs []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		vs = append(vs, v)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	return vs
}

// span is lo..hi.
func span(lo, hi int) []int {
	var out []int
	for v := lo; v <= hi; v++ {
		out = append(out, v)
	}
	return out
}

func sameInts(a, b []int) bool {
	return fmt.Sprint(a) == fmt.Sprint(b)
}

// Every save keeps the last 20 versions, the new one included, and deletes the older ones; version
// numbers keep counting up.
func TestSaveKeepsTheLastVersions(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	if KeepVersions != 20 {
		t.Fatalf("KeepVersions = %d, the owner's number is 20", KeepVersions)
	}
	for i := 1; i <= 25; i++ {
		v, err := st.Save(ctx, "app", []Entry{ent("N", fmt.Sprint(i), false)}, "op")
		if err != nil || v != i {
			t.Fatalf("save %d: v=%d err=%v", i, v, err)
		}
		want := span(max(1, i-KeepVersions+1), i)
		if got := versionNumbers(t, st, "app"); !sameInts(got, want) {
			t.Fatalf("after save %d the store keeps %v, want %v", i, got, want)
		}
	}
	vs, err := st.Versions("app")
	if err != nil || len(vs) != KeepVersions || vs[0].Version != 25 || vs[len(vs)-1].Version != 6 {
		t.Fatalf("Versions = %d (%v), want v25..v6", len(vs), err)
	}
	if r, _ := st.Render("app"); r["N"] != "25" {
		t.Fatalf("current = %q, want the last save", r["N"])
	}
	// A rollback is a save too: v26 holds v6's content, and v6 itself is then deleted.
	if v, err := st.Rollback(ctx, "app", 6, "op", nil); err != nil || v != 26 {
		t.Fatalf("rollback to the oldest kept version: v=%d err=%v", v, err)
	}
	if r, _ := st.Render("app"); r["N"] != "6" {
		t.Fatalf("after the rollback current = %q, want 6", r["N"])
	}
	if got := versionNumbers(t, st, "app"); !sameInts(got, span(7, 26)) {
		t.Fatalf("after the rollback the store keeps %v", got)
	}
}

// A rollback to a version that was deleted is refused with a plain message and saves nothing; so is one
// to a version that never existed.
func TestRollbackToADeletedVersionIsRefused(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	for i := 1; i <= 22; i++ {
		if _, err := st.Save(ctx, "app", []Entry{ent("N", fmt.Sprint(i), false)}, "op"); err != nil {
			t.Fatal(err)
		}
	}
	for v, want := range map[int]string{
		1:  "version 1 of the app's environment is no longer kept: Mooring keeps the last 20 versions; roll back to one listed under History",
		2:  "version 2 of the app's environment is no longer kept: Mooring keeps the last 20 versions; roll back to one listed under History",
		23: "the app's environment has no version 23",
		0:  "the app's environment has no version 0",
	} {
		if _, err := st.Rollback(ctx, "app", v, "op", nil); err == nil || err.Error() != want {
			t.Fatalf("rollback to v%d = %v, want %q", v, err, want)
		}
	}
	if got := versionNumbers(t, st, "app"); !sameInts(got, span(3, 22)) {
		t.Fatalf("a refused rollback changed the store: %v", got)
	}
	if _, err := st.Rollback(ctx, "none", 1, "op", nil); err == nil || err.Error() != "the app's environment has no version 1" {
		t.Fatalf("rollback of an app with no environment = %v", err)
	}
}

// A store an earlier Mooring let grow past 20 versions is cut down at its next save, and only that app's;
// reading it (or its version list) deletes nothing, and a refused save deletes nothing either.
func TestOldHistoryIsCutDownAtTheNextSave(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	for i := 0; i < 30; i++ {
		putRaw(t, st, "app", []Entry{ent("N", fmt.Sprint(i+1), false)})
		putRaw(t, st, "other", []Entry{ent("N", fmt.Sprint(i+1), false)})
	}
	if _, _, err := st.Current("app"); err != nil {
		t.Fatal(err)
	}
	if vs, _ := st.Versions("app"); len(vs) != 30 {
		t.Fatalf("a read deleted versions: %d kept", len(vs))
	}
	// A save the store refuses (too large) deletes nothing.
	if _, err := st.Save(ctx, "app", fillTo(t, MaxBytes+1), "op"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("an oversized save = %v", err)
	}
	if got := versionNumbers(t, st, "app"); !sameInts(got, span(1, 30)) {
		t.Fatalf("a refused save deleted versions: %v", got)
	}
	if v, err := st.Save(ctx, "app", []Entry{ent("N", "new", false)}, "op"); err != nil || v != 31 {
		t.Fatalf("save: v=%d err=%v", v, err)
	}
	if got := versionNumbers(t, st, "app"); !sameInts(got, span(12, 31)) {
		t.Fatalf("after the save the store keeps %v, want v12..v31", got)
	}
	if got := versionNumbers(t, st, "other"); !sameInts(got, span(1, 30)) {
		t.Fatalf("a save of another app deleted versions of this one: %v", got)
	}
}

// Update reads and saves in one transaction: an Update started while another one's change runs waits for
// it and builds on its result, so neither change is lost.
func TestUpdateLosesNoConcurrentChange(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	if _, err := st.Save(ctx, "app", []Entry{ent("BASE", "1", false)}, "op"); err != nil {
		t.Fatal(err)
	}
	add := func(key string) func([]Entry) ([]Entry, bool) {
		return func(cur []Entry) ([]Entry, bool) { return append(cur, ent(key, "v", true)), true }
	}
	done := make(chan error, 1)
	_, err := st.Update(ctx, "app", "first", func(cur []Entry) ([]Entry, bool) {
		go func() {
			_, err := st.Update(ctx, "app", "second", add("SECOND"))
			done <- err
		}()
		// The second Update can't run until this one commits; give it the time it would need if it could.
		select {
		case err := <-done:
			done <- err
		case <-time.After(300 * time.Millisecond):
		}
		return add("FIRST")(cur)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r, err := st.Render("app")
	if err != nil || r["BASE"] != "1" || r["FIRST"] != "v" || r["SECOND"] != "v" {
		t.Fatalf("after two concurrent updates = %v (%v), want BASE, FIRST and SECOND", keysOf(r), err)
	}
}

func keysOf(m map[string]string) string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	return strings.Join(ks, ",")
}

// An Update whose change saves nothing writes no version; a store that can't be read is a *ReadError and
// change isn't called; a refused save is not a ReadError.
func TestUpdateNoChangeAndErrors(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	if _, err := st.Save(ctx, "app", []Entry{ent("A", "1", false)}, "op"); err != nil {
		t.Fatal(err)
	}
	var seen []Entry
	v, err := st.Update(ctx, "app", "op", func(cur []Entry) ([]Entry, bool) { seen = cur; return cur, false })
	if err != nil || v != 0 || len(seen) != 1 || seen[0].Key != "A" {
		t.Fatalf("a no-change Update: v=%d err=%v cur=%v", v, err, seen)
	}
	if vs, _ := st.Versions("app"); len(vs) != 1 {
		t.Fatalf("a no-change Update wrote a version (%d)", len(vs))
	}
	// A new app: change gets no entries.
	called := false
	if v, err := st.Update(ctx, "new", "op", func(cur []Entry) ([]Entry, bool) {
		called = len(cur) == 0
		return []Entry{ent("B", "2", false)}, true
	}); err != nil || v != 1 || !called {
		t.Fatalf("an Update of a new app: v=%d err=%v called=%v", v, err, called)
	}

	old := maxReadBytes
	maxReadBytes = 1 << 10
	t.Cleanup(func() { maxReadBytes = old })
	putRaw(t, st, "big", fillTo(t, 1<<10+1))
	called = false
	_, err = st.Update(ctx, "big", "op", func(cur []Entry) ([]Entry, bool) { called = true; return nil, true })
	var re *ReadError
	if !errors.As(err, &re) || !errors.Is(err, ErrTooLarge) || called {
		t.Fatalf("an Update of an unreadable store = %v (called %v), want a *ReadError of ErrTooLarge", err, called)
	}
	_, err = st.Update(ctx, "app", "op", func(cur []Entry) ([]Entry, bool) { return []Entry{ent("1BAD", "x", false)}, true })
	if !errors.Is(err, ErrBadKey) || errors.As(err, &re) {
		t.Fatalf("a refused Update = %v, want ErrBadKey, not a ReadError", err)
	}
}
