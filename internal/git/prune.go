package git

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"strings"

	"github.com/daboss2003/mooring/internal/safefs"
)

// PruneDeleted removes from dest the tracked files that oldSha has and newSha no longer has (see
// RemoveDeleted): `git archive` only adds and overwrites, so without it a file deleted in a commit
// would linger in the reused run dir.
func (r *Repo) PruneDeleted(ctx context.Context, oldSha, newSha, dest string, skip func(rel string) bool) (int, error) {
	oldFiles, err := r.LsFiles(ctx, oldSha)
	if err != nil {
		return 0, err
	}
	newFiles, err := r.LsFiles(ctx, newSha)
	if err != nil {
		return 0, err
	}
	return RemoveDeleted(dest, oldFiles, newFiles, skip)
}

// RemoveDeleted removes from dest each path of oldFiles that newFiles lacks and skip does not mark,
// when it is a regular file reached without passing a link. A directory (a bind-mounted data dir), a
// link, a missing path and a path that is not inside dest are left alone. It returns how many files
// it removed and, after trying every path, the first refusal: a link or a non-directory on the way, or
// a failed removal.
func RemoveDeleted(dest string, oldFiles, newFiles []string, skip func(rel string) bool) (int, error) {
	keep := make(map[string]bool, len(newFiles))
	for _, f := range newFiles {
		keep[f] = true
	}
	removed := 0
	var first error
	for _, f := range oldFiles {
		rel := strings.TrimPrefix(path.Clean("/"+f), "/")
		if keep[f] || rel != f || (skip != nil && skip(rel)) {
			continue // kept, not a clean relative path (git never lists one), or Mooring's own
		}
		err := safefs.Remove(dest, rel)
		var e *safefs.Error
		switch {
		case err == nil:
			removed++
		case errors.Is(err, fs.ErrNotExist):
		case errors.As(err, &e) && e.Path == rel && (errors.Is(err, safefs.ErrSymlink) || errors.Is(err, safefs.ErrNotRegular)):
			// Not a plain file any more (a directory, or a link a container made): never pruned.
		default:
			if first == nil {
				first = err
			}
		}
	}
	return removed, first
}
