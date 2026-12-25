package definition

import (
	"context"
	"fmt"
)

// FromCounts is what CountFrom found in the stored versions.
type FromCounts struct {
	Previous map[string]int // per app: versions that verify only under the keys derived from the previous encryption key
	Current  int            // versions that verify under this store's keys
	Invalid  int            // versions that verify under neither
}

// countPage is how many versions CountFrom reads at a time (a var: tests lower it).
var countPage = 64

// CountFrom sorts the stored versions the way ResignFrom does, under this store's keys or the keys
// derived from prevEncKey (encryption_key_previous, decoded), and counts them. It writes nothing: after a
// change from a leaked key, the versions that key signed stay as they are, refused, and the operator is
// told which apps have them. It never runs a statement while rows are open.
func (s *Store) CountFrom(ctx context.Context, prevEncKey []byte) (FromCounts, error) {
	n := FromCounts{Previous: map[string]int{}}
	if len(prevEncKey) != 32 {
		return n, fmt.Errorf("definition: the previous encryption key is %d bytes, want 32", len(prevEncKey))
	}
	key, meantKey := tagKeys(prevEncKey)
	prev := &Store{key: key, meantKey: meantKey}
	var after int64
	for {
		if err := ctx.Err(); err != nil {
			return n, fmt.Errorf("definition: counting stored versions: %w", err)
		}
		page, err := s.versionPage(ctx, after, countPage)
		if err != nil {
			return n, fmt.Errorf("definition: counting stored versions: %w", err)
		}
		for _, r := range page {
			canon := []byte(r.yaml)
			if _, ok := s.verifyRow(canon, r.mac, r.commit); ok {
				n.Current++
			} else if _, ok := prev.verifyRow(canon, r.mac, r.commit); ok {
				n.Previous[r.slug]++
			} else {
				n.Invalid++
			}
		}
		if len(page) < countPage {
			return n, nil
		}
		after = page[len(page)-1].id
	}
}

type pageRow struct {
	latestRow
	id int64
}

// versionPage reads up to limit versions with an id above after, oldest first, and closes its rows
// before returning.
func (s *Store) versionPage(ctx context.Context, after int64, limit int) ([]pageRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, slug, yaml, hmac, commit_sha FROM definition_versions WHERE id > ? ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []pageRow
	for rows.Next() {
		var r pageRow
		if err := rows.Scan(&r.id, &r.slug, &r.yaml, &r.mac, &r.commit); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
