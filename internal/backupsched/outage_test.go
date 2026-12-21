package backupsched

import (
	"context"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/s3"
)

// delUploader stores nothing; its Delete fails with delErr while that is set.
type delUploader struct {
	mu      sync.Mutex
	delErr  error
	deletes []string
	tries   int
	onDel   func() // called by each Delete
}

func (u *delUploader) Put(ctx context.Context, key string, r io.Reader, size int64, ct string) error {
	_, _ = io.Copy(io.Discard, r)
	return nil
}

func (u *delUploader) Delete(ctx context.Context, key string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.tries++
	if u.onDel != nil {
		u.onDel()
	}
	if u.delErr != nil {
		return u.delErr
	}
	u.deletes = append(u.deletes, key)
	return nil
}

// A snapshot past the retention whose S3 copy can't be deleted keeps its catalog row, so the
// delete is retried at the next backup instead of leaving the object in the bucket for good.
func TestRetentionKeepsTheRowWhenTheRemoteDeleteFails(t *testing.T) {
	cat, dir := testCatalog(t)
	run := &fakeRunner{volumes: "v1\n", tar: []byte("x")}
	up := &delUploader{}
	cfg := Config{Interval: time.Hour, Retention: 2, HelperImage: "b", Key: make([]byte, 32), EnvFileDir: dir, S3Prefix: "mooring/"}
	r := New(run, fakeSem{}, cat, func() []string { return []string{"shop"} }, up, cfg, nil, nil)
	ctx := context.Background()
	backup := func(n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			r.BackupAll(ctx)
		}
	}
	rows := func() []string {
		t.Helper()
		recs, err := cat.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var files []string
		for _, rec := range recs {
			files = append(files, rec.File)
		}
		return files
	}
	backup(2)
	up.delErr = &s3.Error{Op: "delete", Status: 503, Code: "SlowDown"}
	backup(1)
	kept := rows()
	if len(kept) != 3 || len(up.deletes) != 0 {
		t.Fatalf("with the bucket's delete failing: %d rows, deleted %v; want the old row kept for a retry", len(kept), up.deletes)
	}
	oldest := kept[2]
	if rec, ok, err := cat.Get(ctx, strings.TrimSuffix(oldest, ".mbk")); err != nil || !ok || !fileExists(cat.FilePath(rec)) {
		t.Fatalf("the kept row's file: ok=%v err=%v", ok, err)
	}

	// The bucket works again: the next backup deletes both overdue copies and their rows.
	up.delErr = nil
	backup(1)
	if got := rows(); len(got) != 2 {
		t.Fatalf("after the bucket recovered: %d rows, want 2", len(got))
	}
	if len(up.deletes) != 2 || !slices.Contains(up.deletes, "mooring/"+oldest) {
		t.Fatalf("deleted %v, want the two overdue copies, the kept one (%s) among them", up.deletes, oldest)
	}

	// Intentional: bounded. A key that may never delete must not fill this server's disk: at most
	// Retention overdue snapshots wait for their remote delete; older ones go as before.
	up.delErr = &s3.Error{Op: "delete", Status: 403, Code: "AccessDenied"}
	backup(10)
	if got := rows(); len(got) != 2*cfg.Retention {
		t.Fatalf("with deletes refused for good: %d rows, want %d (retention + as many waiting)", len(got), 2*cfg.Retention)
	}
}

// Mooring stopping during the prune removes nothing it could not also remove from the bucket.
func TestRetentionShutdownKeepsRows(t *testing.T) {
	cat, dir := testCatalog(t)
	run := &fakeRunner{volumes: "v1\n", tar: []byte("x")}
	up := &delUploader{}
	cfg := Config{Interval: time.Hour, Retention: 1, HelperImage: "b", Key: make([]byte, 32), EnvFileDir: dir, S3Prefix: "mooring/"}
	r := New(run, fakeSem{}, cat, func() []string { return []string{"shop"} }, up, cfg, nil, nil)
	for i := 0; i < 4; i++ {
		r.BackupAll(context.Background())
	}
	up.delErr = context.Canceled
	recs, _ := cat.List(context.Background())
	if len(recs) != 1 {
		t.Fatalf("%d rows, want 1", len(recs))
	}
	// Three more snapshots catalogued by hand, then a prune on a context that has ended.
	for i := 0; i < 3; i++ {
		id, _ := cat.NewID()
		rec := recs[0]
		rec.ID, rec.File, rec.CreatedAt = id, id+".mbk", rec.CreatedAt+int64(i)+1
		if err := cat.Catalog(context.Background(), rec); err != nil {
			t.Fatal(err)
		}
	}
	// The context ends during the first delete request.
	ctx, cancel := context.WithCancel(context.Background())
	up.tries, up.onDel = 0, cancel
	r.pruneRetention(ctx, "shop", "v1")
	if recs, _ = cat.List(context.Background()); len(recs) != 4 {
		t.Fatalf("a prune while stopping left %d rows, want all 4", len(recs))
	}
	if up.tries != 1 {
		t.Errorf("%d delete requests while stopping, want it to stop at the first", up.tries)
	}
}
