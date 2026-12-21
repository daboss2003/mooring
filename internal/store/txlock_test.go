package store

import (
	"path/filepath"
	"testing"
	"time"
)

// Two processes (the service and a CLI command such as `mooring secret import`) each run a transaction that
// reads, then writes. The one that starts second waits for the first instead of failing with "database is
// locked" when the first commits between its read and its write.
func TestReadThenWriteTransactionsOfTwoProcessesBothCommit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mooring.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := a.Exec(`CREATE TABLE t (n INTEGER)`); err != nil {
		t.Fatal(err)
	}

	txA, err := a.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := txA.QueryRow(`SELECT COUNT(*) FROM t`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		txB, err := b.Begin()
		if err != nil {
			done <- err
			return
		}
		var m int
		if err := txB.QueryRow(`SELECT COUNT(*) FROM t`).Scan(&m); err != nil {
			_ = txB.Rollback()
			done <- err
			return
		}
		if _, err := txB.Exec(`INSERT INTO t VALUES (?)`, m+1); err != nil {
			_ = txB.Rollback()
			done <- err
			return
		}
		done <- txB.Commit()
	}()
	time.Sleep(300 * time.Millisecond) // b reads (or waits) while a holds its read
	if _, err := txA.Exec(`INSERT INTO t VALUES (?)`, n+1); err != nil {
		t.Fatalf("the first transaction's write failed: %v", err)
	}
	if err := txA.Commit(); err != nil {
		t.Fatalf("the first transaction's commit failed: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the second transaction failed instead of waiting: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second transaction did not finish")
	}
	if err := a.QueryRow(`SELECT COUNT(*) FROM t`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("rows = %d (%v), want both transactions' rows", n, err)
	}
}
