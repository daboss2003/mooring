package settingsstore

import (
	"context"
	"fmt"
)

// FromCounts is what CountFrom found in the stored versions.
type FromCounts struct {
	Previous int   // versions whose mac verifies only under the previous key
	NewestID int64 // the newest version's id when it is one of Previous; 0 otherwise
	Current  int   // versions whose mac verifies under the current key
	Invalid  int   // versions whose mac verifies under neither
}

// countPage is how many versions CountFrom reads at a time (a var: tests lower it).
var countPage = 64

// CountFrom sorts the stored versions the way ResignFrom does, under the current key or the key derived
// from prevMasterKey (the decoded encryption_key_previous), and counts them. It writes nothing: after a
// change from a leaked key the versions that key signed are left as they are, and not accepted. It never
// runs a statement while rows are open.
func (s *Store) CountFrom(ctx context.Context, prevMasterKey []byte) (FromCounts, error) {
	var n FromCounts
	if len(prevMasterKey) != 32 {
		return n, fmt.Errorf("settings: the previous encryption key is %d bytes, want 32", len(prevMasterKey))
	}
	prev := deriveKey(prevMasterKey)
	var after int64
	for {
		if err := ctx.Err(); err != nil {
			return n, fmt.Errorf("settings: count the stored versions: %w", err)
		}
		page, err := s.countPageAfter(ctx, after, countPage)
		if err != nil {
			return n, fmt.Errorf("settings: count the stored versions: %w", err)
		}
		for i := range page {
			r := &page[i]
			n.NewestID = 0 // the rows come oldest first: only the last one read is the newest
			switch {
			case r.signedBy(s.key):
				n.Current++
			case r.signedBy(prev):
				n.Previous++
				n.NewestID = r.id
			default:
				n.Invalid++
			}
		}
		if len(page) < countPage {
			return n, nil
		}
		after = page[len(page)-1].id
	}
}

// countPageAfter reads up to limit versions with an id above after, oldest first, and closes its rows
// before returning.
func (s *Store) countPageAfter(ctx context.Context, after int64, limit int) ([]storedRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+versionColumns+` FROM settings_versions WHERE id > ? ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storedRow
	for rows.Next() {
		var r storedRow
		if err := rows.Scan(r.fields()...); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
