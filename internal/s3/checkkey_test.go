package s3_test

import (
	"context"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/backupsched"
	"github.com/daboss2003/mooring/internal/s3"
	"github.com/daboss2003/mooring/internal/siem/archive"
)

type oneKey string

func (k oneKey) List(context.Context, string) ([]s3.Object, error) {
	return []s3.Object{{Key: string(k), Size: 0}}, nil
}

// The object Check writes has a fixed key that no layout reads: left behind (a failed delete, a
// versioned bucket), it is never taken for a log segment, a seal or a backup, and never pruned as
// one.
func TestCheckKeyIsOutsideEveryLayout(t *testing.T) {
	for _, prefix := range []string{"", "siem/", "mooring/", "a/b/", "noslash"} {
		key := s3.CheckKey(prefix)
		if key != prefix+"mooring-check/write-test" {
			t.Fatalf("CheckKey(%q) = %q", prefix, key)
		}
		if ki, ok := archive.ParseKey(prefix, key); ok {
			t.Errorf("archive.ParseKey(%q, %q) took the test object for a log object: %+v", prefix, key, ki)
		}
		objs, err := backupsched.StateBackups(context.Background(), oneKey(key), prefix)
		if err != nil || len(objs) != 0 {
			t.Errorf("backupsched.StateBackups(%q) lists the test object as a state backup: %v, %v", prefix, objs, err)
		}
		// An app backup is <prefix><id>.mbk; the state backups are under <prefix>mooring-state/;
		// the log archive is under <prefix>v1/.
		rest := strings.TrimPrefix(key, prefix)
		if strings.HasSuffix(key, ".mbk") || strings.HasPrefix(rest, backupsched.StateDir) || strings.HasPrefix(rest, "v1/") {
			t.Errorf("test object key %q falls inside a layout", key)
		}
	}
}
