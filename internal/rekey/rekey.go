// Package rekey moves the encrypted values of the database from encryption_key_previous to
// encryption_key after a key change (`mooring serve` runs it at start while the previous key is set).
package rekey

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
)

// Column is one encrypted column: its table, the column that identifies a row, and the value column.
type Column struct{ Table, Key, Value string }

// Count is what Columns did with one column.
type Count struct {
	Column
	Rekeyed    int // opened only with the previous key, and sealed again under the current key
	Current    int // already under the current key
	Unreadable int // under neither key: left as they are
}

// Result is every column's Count, in the order Columns handled them.
type Result []Count

// Rekeyed is the number of values sealed again, over every column.
func (r Result) Rekeyed() int {
	n := 0
	for _, c := range r {
		n += c.Rekeyed
	}
	return n
}

// Unreadable is the number of values under neither key, over every column.
func (r Result) Unreadable() int {
	n := 0
	for _, c := range r {
		n += c.Unreadable
	}
	return n
}

// columns is every encrypted value the database holds, except the key check, in the order Columns handles
// them. Each value is what secret.Cipher.Seal returned, stored as a BLOB as it is; NULL or empty is no value.
// Key is the table's primary key, or rowid where the primary key has two columns. The SQL is built from
// these names only.
var columns = []Column{
	{"app_ops", "project", "secret_enc"},
	{"env_blobs", "id", "blob_enc"},
	{"app_config_files", "rowid", "template_enc"},
	{"app_git", "project", "cred_enc"},
	{"app_git", "project", "known_hosts_enc"},
	{"app_git", "project", "webhook_secret_enc"},
	{"setup_scripts", "slug", "script_enc"},
	{"alert_channels", "id", "config_enc"},
	{"github_connection", "id", "token_enc"},
}

// A transaction holds the database's only connection, and its write lock, until it ends: a batch ends after
// batchRows values, or once the values it has read come to batchBytes (an environment version can take
// 16 MiB). Variables so a test can lower them.
var (
	batchRows  = 64
	batchBytes = 8 << 20
)

// maxReads is how often one value is read when it keeps changing between its read and its write.
const maxReads = 3

// Test hooks: beforeUpdate runs between the read of a value that is to be sealed again and its write, in
// the same transaction; afterRow runs after each value.
var (
	beforeUpdate func(ctx context.Context, tx *sql.Tx, col Column, key any)
	afterRow     func(col Column, key any)
)

// Columns seals every encrypted value in the database that opens only under c's previous key again
// under its current key. It never runs a statement while rows are open (the database has one
// connection), writes a value only if it is unchanged since it was read, and can be stopped and run
// again at any point. The key check (settings key_check_enc) is not touched: the caller stores it last.
//
// Without a previous key it writes nothing and only counts: a value not under the current key is
// Unreadable. On an error the Result counts only what was committed before it.
func Columns(ctx context.Context, db *store.DB, c *secret.Cipher) (Result, error) {
	res := make(Result, 0, len(columns))
	for _, col := range columns {
		cnt, err := column(ctx, db, c, col)
		res = append(res, cnt)
		if err != nil {
			return res, fmt.Errorf("rekey: %s.%s: %w", col.Table, col.Value, err)
		}
	}
	return res, nil
}

// statements is one column's SQL.
type statements struct{ list, read, write string }

func (col Column) statements() statements {
	return statements{
		list:  "SELECT " + col.Key + " FROM " + col.Table + " WHERE length(" + col.Value + ") > 0 ORDER BY " + col.Key,
		read:  "SELECT " + col.Value + " FROM " + col.Table + " WHERE " + col.Key + " = ?",
		write: "UPDATE " + col.Table + " SET " + col.Value + " = ? WHERE " + col.Key + " = ? AND " + col.Value + " = ?",
	}
}

// column lists the rows of col that hold a value, then handles them in batches, one transaction each.
func column(ctx context.Context, db *store.DB, c *secret.Cipher, col Column) (Count, error) {
	cnt := Count{Column: col}
	st := col.statements()
	keys, err := listKeys(ctx, db, st.list)
	if err != nil {
		return cnt, err
	}
	for len(keys) > 0 {
		if err := ctx.Err(); err != nil {
			return cnt, err
		}
		n, done, err := batch(ctx, db, c, col, st, keys)
		if err != nil {
			return cnt, err
		}
		cnt.Rekeyed += done.Rekeyed
		cnt.Current += done.Current
		cnt.Unreadable += done.Unreadable
		keys = keys[n:]
	}
	return cnt, nil
}

// listKeys reads every key before any value is handled, and closes the rows.
func listKeys(ctx context.Context, db *store.DB, query string) ([]any, error) {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []any
	for rows.Next() {
		var k any
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

// batch handles keys from the first in one transaction until the batch is full, and returns how many it
// handled and what it did with them, once committed.
func batch(ctx context.Context, db *store.DB, c *secret.Cipher, col Column, st statements, keys []any) (int, Count, error) {
	var cnt Count
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, cnt, err
	}
	defer tx.Rollback()
	n, size := 0, 0
	for n < len(keys) && n < batchRows && size < batchBytes {
		read, err := value(ctx, tx, c, col, st, keys[n], &cnt)
		if err != nil {
			return 0, Count{}, err
		}
		size += read
		if afterRow != nil {
			afterRow(col, keys[n])
		}
		n++
	}
	if err := tx.Commit(); err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return 0, Count{}, cerr // the cancelled context rolled the transaction back
		}
		return 0, Count{}, err
	}
	return n, cnt, nil
}

// value seals key's value again if it opens only under the previous key, counts it in cnt, and returns how
// many bytes it read.
func value(ctx context.Context, tx *sql.Tx, c *secret.Cipher, col Column, st statements, key any, cnt *Count) (int, error) {
	size := 0
	for range maxReads {
		var blob []byte
		err := tx.QueryRowContext(ctx, st.read, key).Scan(&blob)
		if errors.Is(err, sql.ErrNoRows) {
			return size, nil // deleted since the keys were listed
		}
		if err != nil {
			return size, err
		}
		size += len(blob)
		if len(blob) == 0 {
			return size, nil // cleared since the keys were listed
		}
		out, changed, err := c.Rekey(blob)
		switch {
		case errors.Is(err, secret.ErrDecrypt):
			cnt.Unreadable++
			return size, nil
		case err != nil:
			return size, err
		case !changed:
			cnt.Current++
			return size, nil
		}
		if beforeUpdate != nil {
			beforeUpdate(ctx, tx, col, key)
		}
		// Intentional: the UPDATE matches the value read as well as the key, although nothing else can
		// write while this transaction runs: a value that changed anyway is read again, never overwritten.
		r, err := tx.ExecContext(ctx, st.write, out, key, blob)
		if err != nil {
			return size, err
		}
		n, err := r.RowsAffected()
		if err != nil {
			return size, err
		}
		if n == 1 {
			cnt.Rekeyed++
			return size, nil
		}
	}
	return size, fmt.Errorf("the value of %s %v changed each time it was read", col.Key, key)
}
