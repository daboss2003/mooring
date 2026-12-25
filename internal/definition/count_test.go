package definition

import (
	"context"
	"testing"
	"time"
)

// CountFrom sorts the versions the way ResignFrom does, per app for the ones only the previous key
// signed, and writes nothing: every tag stays as it was.
func TestCountFrom(t *testing.T) {
	old, cur, db := rotatedStores(t)
	shop := seedOld(t, old, 5) // both forms, under the previous key
	d := base()
	d.Metadata.Slug = "blog"
	if _, err := old.SaveCanonical(context.Background(), d, "git deploy: x", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := cur.SaveCanonical(context.Background(), d, "git deploy: y", tagShaA); err != nil {
		t.Fatal(err)
	}
	other := NewStore(db, resignOtherKey)
	if _, err := other.SaveCanonical(context.Background(), d, "forged", ""); err != nil {
		t.Fatal(err)
	}
	insertVersion(t, db, "bad", "a: 1\n", "", []byte("forged"))
	before := map[int64]versionRow{}
	for id := int64(1); id <= int64(len(shop))+4; id++ {
		before[id] = readVersion(t, db, id)
	}
	defer func(n int) { countPage = n }(countPage)
	countPage = 3 // pages end inside the history and on its last row

	n, err := cur.CountFrom(within(t), resignOldKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Previous) != 2 || n.Previous["shop"] != 5 || n.Previous["blog"] != 1 || n.Current != 1 || n.Invalid != 2 {
		t.Errorf("CountFrom = %+v", n)
	}
	for id, was := range before {
		if now := readVersion(t, db, id); string(now.tag) != string(was.tag) || now.yaml != was.yaml {
			t.Errorf("version %d changed", id)
		}
	}
	if ok, _ := verifiesUnder(t, cur, db, shop); ok != 0 {
		t.Errorf("%d versions verify under the current key after CountFrom", ok)
	}

	for _, size := range []int{1, 4, 64} {
		countPage = size
		if got, err := cur.CountFrom(within(t), resignOldKey); err != nil || got.Current != n.Current || got.Invalid != n.Invalid || got.Previous["shop"] != 5 {
			t.Errorf("page %d: %+v, %v", size, got, err)
		}
	}
	if got, err := cur.CountFrom(within(t), resignNewKey); err != nil || len(got.Previous) != 0 || got.Current != 1 {
		t.Errorf("the current key as the previous one: %+v, %v", got, err)
	}
	if _, err := cur.CountFrom(within(t), resignOldKey[:16]); err == nil {
		t.Error("a 16-byte previous key was taken")
	}
	empty, _ := testStore(t)
	if got, err := empty.CountFrom(within(t), resignOldKey); err != nil || len(got.Previous)+got.Current+got.Invalid != 0 {
		t.Errorf("no versions: %+v, %v", got, err)
	}
}

// CountFrom gives the database's one connection back: a statement right after it does not wait.
func TestCountFromOneConnection(t *testing.T) {
	old, cur, db := rotatedStores(t)
	seedOld(t, old, 7)
	defer func(n int) { countPage = n }(countPage)
	countPage = 3
	done := make(chan error, 1)
	ctx := within(t)
	go func() {
		_, err := cur.CountFrom(ctx, resignOldKey)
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
	if err := db.QueryRowContext(short, `SELECT COUNT(*) FROM definition_versions`).Scan(&k); err != nil {
		t.Fatalf("the connection is still held: %v", err)
	}
}
