package definition

import (
	"context"
	"errors"
	"testing"
)

func versionCount(t *testing.T, s *Store, slug string) int {
	t.Helper()
	v, err := s.List(slug)
	if err != nil {
		t.Fatal(err)
	}
	return len(v)
}

// A definition Current returns carries the id of the version it was read from, and SaveCanonical stores it
// only while that version is still the app's newest: a dashboard editor that read the definition before
// another save can't put back what that save changed. After a fresh read the save works.
func TestSaveCanonicalRefusesAStaleRead(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	id1, err := s.SaveCanonical(ctx, base(), "git deploy: 1", "")
	if err != nil {
		t.Fatal(err)
	}
	stale, err := s.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	if stale.BaseVersion != id1 {
		t.Fatalf("Current's BaseVersion = %d, want the id it was read from (%d)", stale.BaseVersion, id1)
	}
	fresh, err := s.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	fresh.Spec.Scaling = []Scaling{{Service: "web", Max: 4}}
	id2, err := s.SaveCanonical(ctx, fresh, "dashboard: scaling web", "")
	if err != nil {
		t.Fatalf("a save from the newest version: %v", err)
	}

	stale.Spec.Scaling = []Scaling{{Service: "web", Max: 9}}
	if _, err := s.SaveCanonical(ctx, stale, "dashboard: scaling web", ""); !errors.Is(err, ErrChanged) {
		t.Fatalf("a save from a version no longer the newest = %v, want ErrChanged", err)
	}
	if n := versionCount(t, s, "shop"); n != 2 {
		t.Fatalf("a refused save stored a version: %d versions, want 2", n)
	}
	cur, err := s.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	if cur.BaseVersion != id2 || len(cur.Spec.Scaling) != 1 || cur.Spec.Scaling[0].Max != 4 {
		t.Fatalf("Current = BaseVersion %d scaling %+v, want the other editor's save (%d, max 4)", cur.BaseVersion, cur.Spec.Scaling, id2)
	}

	cur.Spec.Scaling = []Scaling{{Service: "web", Max: 9}}
	id3, err := s.SaveCanonical(ctx, cur, "dashboard: scaling web", "")
	if err != nil || id3 <= id2 {
		t.Fatalf("a save after a fresh read = %d, %v", id3, err)
	}
}

// A definition parsed fresh (a git deploy, a rollback, a preview) has BaseVersion 0 and is stored whatever
// was saved since; so is one built in code.
func TestSaveCanonicalFreshParseNotChecked(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		d := base()
		if d.BaseVersion != 0 {
			t.Fatalf("a parsed definition has BaseVersion %d", d.BaseVersion)
		}
		if _, err := s.SaveCanonical(ctx, d, "git deploy: x", ""); err != nil {
			t.Fatalf("save %d: %v", i, err)
		}
	}
	if n := versionCount(t, s, "shop"); n != 3 {
		t.Fatalf("%d versions, want 3", n)
	}
}

// The check is per app: another app's saves don't refuse it, a version id of another app never passes, and
// an app whose history was deleted since the read (app delete) refuses the save.
func TestSaveCanonicalBaseIsPerApp(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.SaveCanonical(ctx, base(), "git deploy: 1", ""); err != nil {
		t.Fatal(err)
	}
	cur, err := s.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	blog := base()
	blog.Metadata.Slug = "blog"
	blogID, err := s.SaveCanonical(ctx, blog, "git deploy: 1", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveCanonical(ctx, cur, "dashboard: x", ""); err != nil {
		t.Fatalf("another app's save refused this one: %v", err)
	}

	other, err := s.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	other.BaseVersion = blogID
	if _, err := s.SaveCanonical(ctx, other, "dashboard: x", ""); !errors.Is(err, ErrChanged) {
		t.Fatalf("a version id of another app = %v, want ErrChanged", err)
	}

	gone, err := s.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteApp(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveCanonical(ctx, gone, "dashboard: x", ""); !errors.Is(err, ErrChanged) {
		t.Fatalf("a save after the app's history was deleted = %v, want ErrChanged", err)
	}
	if n := versionCount(t, s, "shop"); n != 0 {
		t.Fatalf("%d versions stored for a deleted app", n)
	}
}

// BaseVersion is not part of the file: the canonical (and so the row's tag), DiffPlan and the readers other
// than Current never see or set it, and no key of a mooring.yaml sets it.
func TestBaseVersionIsNotInTheFile(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	d := base()
	want, err := Canonical(d)
	if err != nil {
		t.Fatal(err)
	}
	d.BaseVersion = 42
	got, err := Canonical(d)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("Canonical changed with BaseVersion:\n%s\nwant\n%s", got, want)
	}
	if p, err := DiffPlan(d, base()); err != nil || !p.Empty() {
		t.Fatalf("DiffPlan sees BaseVersion: %+v %v", p, err)
	}
	for _, key := range []string{"baseVersion", "BaseVersion", "baseversion", "base_version"} {
		if _, err := Parse([]byte(goodDef + key + ": 7\n")); err == nil {
			t.Errorf("a mooring.yaml with %q parsed", key)
		}
	}

	id, err := s.SaveCanonical(ctx, base(), "git deploy: 1", "")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.Version("shop", id); err != nil || v.BaseVersion != 0 {
		t.Fatalf("Version: BaseVersion %v, %v; want 0 (a rollback target is not an edit of the newest)", v, err)
	}
	all, err := s.CurrentAll(ctx)
	if err != nil || all["shop"] == nil || all["shop"].BaseVersion != 0 {
		t.Fatalf("CurrentAll: %+v %v", all, err)
	}
	cur, err := s.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Canonical(cur)
	if err != nil {
		t.Fatal(err)
	}
	if string(c2) != string(want) {
		t.Fatalf("the canonical of a read definition differs:\n%s\nwant\n%s", c2, want)
	}
}
