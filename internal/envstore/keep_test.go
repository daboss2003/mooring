package envstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// keepThreeFor makes st keep 3 versions of project's environment, and asks the database each time it is
// asked, as the web layer's preview check does: a question asked while a save held the database's only
// connection would never be answered.
func keepThreeFor(t *testing.T, st *Store, project string) *int {
	t.Helper()
	asked := 0
	st.SetKeepVersions(func(_ context.Context, p string) int {
		asked++
		var one int
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := st.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
			t.Errorf("the keep count was asked while the database was held: %v", err)
		}
		if p == project {
			return 3
		}
		return KeepVersions
	})
	return &asked
}

// A store told to keep 3 versions of one app keeps 3 of it at every kind of save (Save, Update, Rollback), in
// the save's own transaction, and 20 of every other app; it asks once per save, before the save holds the
// database.
func TestKeepVersionsPerApp(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	asked := keepThreeFor(t, st, "pr")
	for i := 1; i <= 6; i++ {
		if _, err := st.Save(ctx, "pr", []Entry{ent("N", fmt.Sprint(i), false)}, "op"); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(ctx, "app", []Entry{ent("N", fmt.Sprint(i), false)}, "op"); err != nil {
			t.Fatal(err)
		}
	}
	if got := versionNumbers(t, st, "pr"); !sameInts(got, span(4, 6)) {
		t.Fatalf("Save: the preview keeps %v, want v4..v6", got)
	}
	if got := versionNumbers(t, st, "app"); !sameInts(got, span(1, 6)) {
		t.Fatalf("Save: another app keeps %v, want all six", got)
	}
	if *asked != 12 {
		t.Fatalf("asked %d times for 12 saves", *asked)
	}
	if _, err := st.Update(ctx, "pr", "op", func(cur []Entry) ([]Entry, bool) { return append(cur, ent("U", "1", false)), true }); err != nil {
		t.Fatal(err)
	}
	if got := versionNumbers(t, st, "pr"); !sameInts(got, span(5, 7)) {
		t.Fatalf("Update: the preview keeps %v, want v5..v7", got)
	}
	if v, err := st.Rollback(ctx, "pr", 5, "op", nil); err != nil || v != 8 {
		t.Fatalf("rollback: v=%d err=%v", v, err)
	}
	if got := versionNumbers(t, st, "pr"); !sameInts(got, span(6, 8)) {
		t.Fatalf("Rollback: the preview keeps %v, want v6..v8", got)
	}
	if r, _ := st.Render("pr"); r["N"] != "5" || r["U"] != "" {
		t.Fatalf("after the rollback = %v", r)
	}
	// The rollback refusal names the app's own count.
	_, err := st.Rollback(ctx, "pr", 2, "op", nil)
	if want := "version 2 of the app's environment is no longer kept: Mooring keeps the last 3 versions; roll back to one listed under History"; err == nil || err.Error() != want {
		t.Fatalf("rollback to a deleted version = %v, want %q", err, want)
	}
}

// A keep count out of range (below 1, above KeepVersions), or none, is KeepVersions.
func TestKeepVersionsOutOfRangeIsTheDefault(t *testing.T) {
	for _, n := range []int{0, -1, KeepVersions + 1, 1 << 30} {
		st := newStore(t)
		st.SetKeepVersions(func(context.Context, string) int { return n })
		if got := st.keep(context.Background(), "app"); got != KeepVersions {
			t.Errorf("keep %d = %d, want %d", n, got, KeepVersions)
		}
	}
	st := newStore(t)
	if got := st.keep(context.Background(), "app"); got != KeepVersions {
		t.Errorf("no keep function = %d", got)
	}
	st.SetKeepVersions(func(context.Context, string) int { return 1 })
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := st.Save(ctx, "app", []Entry{ent("N", fmt.Sprint(i), false)}, "op"); err != nil {
			t.Fatal(err)
		}
	}
	if got := versionNumbers(t, st, "app"); !sameInts(got, []int{3}) {
		t.Fatalf("keep 1: %v", got)
	}
}

// saveCtxKey marks the context a test's save runs on.
type saveCtxKey struct{}

// The keep count is asked on the save's own context (Save, Update, Rollback): a keep function that reads the
// database while its only connection is held gives up when the save's context ends, and so does the save.
func TestKeepIsAskedOnTheSaveContext(t *testing.T) {
	st := newStore(t)
	if _, err := st.Save(context.Background(), "app", []Entry{ent("N", "1", false)}, "op"); err != nil {
		t.Fatal(err)
	}
	var marked []bool
	st.SetKeepVersions(func(ctx context.Context, _ string) int {
		marked = append(marked, ctx.Value(saveCtxKey{}) == "save")
		var one int
		_ = st.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one) // as the web layer's preview check reads
		return KeepVersions
	})
	saves := map[string]func(context.Context) error{
		"Save": func(ctx context.Context) error {
			_, err := st.Save(ctx, "app", []Entry{ent("N", "2", false)}, "op")
			return err
		},
		"Update": func(ctx context.Context) error {
			_, err := st.Update(ctx, "app", "op", func(cur []Entry) ([]Entry, bool) { return cur, true })
			return err
		},
		"Rollback": func(ctx context.Context) error {
			_, err := st.Rollback(ctx, "app", 1, "op", nil)
			return err
		},
	}
	for name, save := range saves {
		marked = nil
		tx, err := st.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), saveCtxKey{}, "save"), 200*time.Millisecond)
		done := make(chan error, 1)
		go func() { done <- save(ctx) }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s with the database held worked", name)
			}
		case <-time.After(5 * time.Second):
			_ = tx.Rollback()
			<-done
			t.Fatalf("%s still waited for the database 5s after its context ended (the keep count was asked on another context)", name)
		}
		cancel()
		_ = tx.Rollback()
		if len(marked) != 1 || !marked[0] {
			t.Errorf("%s asked the keep count %d time(s), on the save's context: %v", name, len(marked), marked)
		}
	}
}

// A rollback to a version the store doesn't keep is ErrVersionNotKept, whether it was deleted or never
// existed; nothing is saved.
func TestRollbackRefusalIsTyped(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	st.SetKeepVersions(func(context.Context, string) int { return 2 })
	for i := 1; i <= 4; i++ {
		if _, err := st.Save(ctx, "app", []Entry{ent("N", fmt.Sprint(i), false)}, "op"); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []int{0, 1, 2, 5} {
		_, err := st.Rollback(ctx, "app", v, "op", func(old []Entry, _ func() ([]Entry, error)) ([]Entry, string) {
			t.Errorf("change called for v%d", v)
			return old, ""
		})
		if !errors.Is(err, ErrVersionNotKept) || errors.Is(err, ErrTooLarge) {
			t.Errorf("rollback to v%d = %v, want ErrVersionNotKept", v, err)
		}
	}
	if got := versionNumbers(t, st, "app"); !sameInts(got, span(3, 4)) {
		t.Fatalf("a refused rollback changed the store: %v", got)
	}
	// A version too large to read stays ErrTooLarge, not ErrVersionNotKept.
	old := maxReadBytes
	maxReadBytes = 1 << 10
	t.Cleanup(func() { maxReadBytes = old })
	putRaw(t, st, "app", fillTo(t, 1<<10+1))
	if _, err := st.Save(ctx, "app", []Entry{ent("N", "small", false)}, "op"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Rollback(ctx, "app", 5, "op", nil); !errors.Is(err, ErrTooLarge) || errors.Is(err, ErrVersionNotKept) {
		t.Fatalf("rollback to a version too large to read = %v", err)
	}
}

// A rollback with a change reads the old version and saves the change's result in one transaction: the change
// gets the old entries and reads the current ones only when it asks; its note ends the new version's actor text.
// Without a change the current version is never read (it may be the one too large to read).
func TestRollbackChange(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	if _, err := st.Save(ctx, "app", []Entry{ent("A", "1", false)}, "op"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(ctx, "app", []Entry{ent("A", "2", false), ent("MINTED", "m", true)}, "generate"); err != nil {
		t.Fatal(err)
	}
	var gotOld, gotCur []Entry
	v, err := st.Rollback(ctx, "app", 1, "op", func(old []Entry, current func() ([]Entry, error)) ([]Entry, string) {
		gotOld = old
		cur, err := current()
		if err != nil {
			t.Fatal(err)
		}
		if again, _ := current(); len(again) != len(cur) {
			t.Error("a second read of the current entries differs")
		}
		gotCur = cur
		for _, e := range cur {
			if e.Key == "MINTED" {
				return append(old, e), "kept MINTED"
			}
		}
		return old, ""
	})
	if err != nil || v != 3 {
		t.Fatalf("rollback: v=%d err=%v", v, err)
	}
	if len(gotOld) != 1 || gotOld[0].Value.Reveal() != "1" || len(gotCur) != 2 {
		t.Fatalf("change got old %d entries, current %d", len(gotOld), len(gotCur))
	}
	if r, _ := st.Render("app"); r["A"] != "1" || r["MINTED"] != "m" {
		t.Fatalf("after the rollback = %v", keysOf(r))
	}
	vs, _ := st.Versions("app")
	if vs[0].Actor != "op (rollback to v1; kept MINTED)" {
		t.Fatalf("actor = %q", vs[0].Actor)
	}
	// A change that doesn't ask: the current version isn't decrypted; no note, the plain actor text.
	before := st.Decrypts()
	if _, err := st.Rollback(ctx, "app", 2, "op", func(old []Entry, _ func() ([]Entry, error)) ([]Entry, string) { return old, "" }); err != nil {
		t.Fatal(err)
	}
	if n := st.Decrypts() - before; n != 1 {
		t.Fatalf("a rollback that didn't ask for the current entries decrypted %d versions, want only the old one", n)
	}
	if vs, _ := st.Versions("app"); vs[0].Actor != "op (rollback to v2)" {
		t.Fatalf("actor = %q", vs[0].Actor)
	}
}

// A current version too large to read doesn't stop a rollback (the way out of it): current says why, and the
// change's result is saved.
func TestRollbackChangeOverAnUnreadableCurrentVersion(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	if _, err := st.Save(ctx, "app", []Entry{ent("A", "1", false)}, "op"); err != nil {
		t.Fatal(err)
	}
	old := maxReadBytes
	maxReadBytes = 1 << 10
	t.Cleanup(func() { maxReadBytes = old })
	putRaw(t, st, "app", fillTo(t, 1<<10+1)) // v2, too large to read
	var curErr error
	v, err := st.Rollback(ctx, "app", 1, "op", func(old []Entry, current func() ([]Entry, error)) ([]Entry, string) {
		_, curErr = current()
		return old, "the current version can't be read"
	})
	if err != nil || v != 3 || !errors.Is(curErr, ErrTooLarge) {
		t.Fatalf("rollback over an unreadable current version: v=%d err=%v current=%v", v, err, curErr)
	}
	if r, _ := st.Render("app"); r["A"] != "1" || len(r) != 1 {
		t.Fatalf("after the rollback = %v", keysOf(r))
	}
	if vs, _ := st.Versions("app"); !strings.HasSuffix(vs[0].Actor, "; the current version can't be read)") {
		t.Fatalf("actor = %q", vs[0].Actor)
	}
}

// What a change returns is checked as any save is: a bad key or a duplicate is refused and nothing is saved.
func TestRollbackChangeResultIsValidated(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	if _, err := st.Save(ctx, "app", []Entry{ent("A", "1", false)}, "op"); err != nil {
		t.Fatal(err)
	}
	_, err := st.Rollback(ctx, "app", 1, "op", func(old []Entry, _ func() ([]Entry, error)) ([]Entry, string) {
		return append(old, ent("A", "2", true)), ""
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("a duplicate = %v", err)
	}
	if got := versionNumbers(t, st, "app"); !sameInts(got, []int{1}) {
		t.Fatalf("a refused rollback saved: %v", got)
	}
}
