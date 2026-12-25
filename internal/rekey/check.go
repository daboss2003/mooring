package rekey

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
)

// GitHubConnection is whose the value of github_connection is: the table has one row.
const GitHubConnection = "the GitHub connection"

// owner says, for a table of columns, whose its values are and what they are, for the operator: column
// names the app or the alert channel of a row ("" for github_connection), what is what the values are,
// and older (env_blobs only) is true for a row that is not the newest version of its app's environment.
// The SQL is built from these constant names only.
type owner struct{ column, what, older string }

var owners = map[string]owner{
	"app_ops":           {column: "project", what: "ops interface shared secrets"},
	"env_blobs":         {column: "project", what: "environment values", older: "version < (SELECT MAX(newer.version) FROM env_blobs AS newer WHERE newer.project = env_blobs.project)"},
	"app_config_files":  {column: "project", what: "config file templates"},
	"app_git":           {column: "project", what: "git credentials, known_hosts and webhook signing secrets"},
	"setup_scripts":     {column: "slug", what: "setup scripts"},
	"alert_channels":    {column: "name", what: "alert channel settings"},
	"github_connection": {what: "the GitHub connection's token"},
}

func ownerOf(table string) (owner, error) {
	o, ok := owners[table]
	if !ok {
		return owner{}, fmt.Errorf("rekey: %s has no entry in owners", table)
	}
	return o, nil
}

// name is the SQL of the owner's name of a row.
func (o owner) name() string {
	if o.column == "" {
		return "''"
	}
	return o.column
}

// ownerName is the name a row's owner column held.
func (o owner) ownerName(v string) string {
	if o.column == "" {
		return GitHubConnection
	}
	return v
}

// Unopened is a stored value that does not open under the current key.
type Unopened struct {
	Column
	Owner string // the app or alert channel the value belongs to, or GitHubConnection
	Older bool   // an older version of an app's environment: deploys use only the newest
}

// Check reads every encrypted value (columns) and returns those that do not open under c's current key.
// A value that opens only under c's previous key is one of them. It writes nothing, and never runs a
// statement while rows are open.
func Check(ctx context.Context, db *store.DB, c *secret.Cipher) ([]Unopened, error) {
	var out []Unopened
	for _, col := range columns {
		o, err := ownerOf(col.Table)
		if err != nil {
			return out, err
		}
		rows, err := listOwned(ctx, db, col, o)
		if err != nil {
			return out, fmt.Errorf("rekey: %s.%s: %w", col.Table, col.Value, err)
		}
		read := col.statements().read
		for _, r := range rows {
			var blob []byte
			err := db.QueryRowContext(ctx, read, r.key).Scan(&blob)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				continue // deleted since the rows were listed
			case err != nil:
				return out, fmt.Errorf("rekey: %s.%s: %w", col.Table, col.Value, err)
			case len(blob) == 0:
				continue
			}
			// Rekey's result is dropped: it only says which key opens the value.
			_, changed, err := c.Rekey(blob)
			if err != nil && !errors.Is(err, secret.ErrDecrypt) {
				return out, err
			}
			if err != nil || changed {
				out = append(out, Unopened{Column: col, Owner: r.owner, Older: r.older})
			}
		}
	}
	return out, nil
}

// AnyUnderPrevious reports whether a stored encrypted value (columns) opens only under c's previous key,
// and stops at the first one. Values under c's current key or under neither key don't count. It writes
// nothing, and never runs a statement while rows are open.
func AnyUnderPrevious(ctx context.Context, db *store.DB, c *secret.Cipher) (bool, error) {
	for _, col := range columns {
		found, err := anyUnderPrevious(ctx, db, c, col)
		if err != nil {
			return false, fmt.Errorf("rekey: %s.%s: %w", col.Table, col.Value, err)
		}
		if found {
			return true, nil
		}
	}
	return false, nil
}

// anyUnderPrevious is AnyUnderPrevious for one column, in one query: while its rows are open, only c reads
// the values.
func anyUnderPrevious(ctx context.Context, db *store.DB, c *secret.Cipher, col Column) (bool, error) {
	rows, err := db.QueryContext(ctx, "SELECT "+col.Value+" FROM "+col.Table+" WHERE length("+col.Value+") > 0")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var blob []byte
		if err := rows.Scan(&blob); err != nil {
			return false, err
		}
		// Rekey's result is dropped: it only says which key opens the value.
		_, changed, err := c.Rekey(blob)
		switch {
		case errors.Is(err, secret.ErrDecrypt):
		case err != nil:
			return false, err
		case changed:
			return true, nil
		}
	}
	return false, rows.Err()
}

type ownedRow struct {
	key   any
	owner string
	older bool
}

// listOwned lists the rows of col that hold a value, with their owner, and closes the rows.
func listOwned(ctx context.Context, db *store.DB, col Column, o owner) ([]ownedRow, error) {
	older := "0"
	if o.older != "" {
		older = o.older
	}
	rows, err := db.QueryContext(ctx, "SELECT "+col.Key+", "+o.name()+", "+older+" FROM "+col.Table+
		" WHERE length("+col.Value+") > 0 ORDER BY "+col.Key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ownedRow
	for rows.Next() {
		var r ownedRow
		var name sql.NullString
		if err := rows.Scan(&r.key, &name, &r.older); err != nil {
			return nil, err
		}
		r.owner = o.ownerName(name.String)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Holder is a table whose rows hold encrypted values, and whose they are.
type Holder struct {
	Table  string
	What   string   // what its values are ("environment values")
	Owners []string // the apps or alert channels, sorted; GitHubConnection for github_connection
}

// Holders lists, per table in the order of columns, whose rows hold an encrypted value: the names of
// the apps, the alert channels or the GitHub connection, never a value. Tables without one are left
// out. It writes nothing.
func Holders(ctx context.Context, db *store.DB) ([]Holder, error) {
	var out []Holder
	at := map[string]int{}
	for _, col := range columns {
		o, err := ownerOf(col.Table)
		if err != nil {
			return out, err
		}
		names, err := listNames(ctx, db, "SELECT DISTINCT "+o.name()+" FROM "+col.Table+" WHERE length("+col.Value+") > 0")
		if err != nil {
			return out, fmt.Errorf("rekey: %s.%s: %w", col.Table, col.Value, err)
		}
		if len(names) == 0 {
			continue
		}
		i, ok := at[col.Table]
		if !ok {
			i = len(out)
			at[col.Table] = i
			out = append(out, Holder{Table: col.Table, What: o.what})
		}
		for _, n := range names {
			if n = o.ownerName(n); !slices.Contains(out[i].Owners, n) {
				out[i].Owners = append(out[i].Owners, n)
			}
		}
	}
	for i := range out {
		slices.Sort(out[i].Owners)
	}
	return out, nil
}

// listNames runs query, one text column, and closes the rows.
func listNames(ctx context.Context, db *store.DB, query string) ([]string, error) {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n sql.NullString
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n.String)
	}
	return out, rows.Err()
}
