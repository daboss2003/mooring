package archive

import (
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/s3"
)

// With KeepAll the daily prune deletes no object for its age; uploads go on as before.
func TestSrvKeepAllPrunesNothing(t *testing.T) {
	for _, keep := range []bool{true, false} {
		r := newRig(t, 1)
		r.a.opt.KeepAll = keep
		old := t0.Add(-400 * 24 * time.Hour)
		key := r.a.opt.Prefix + "v1/" + old.Format(hourLayout) + "/" + baseName("web-1", 1) + EncSuffix
		r.up.list = []s3.Object{{Key: key, LastModified: old.Add(time.Hour)}}
		r.a.nextPrune = r.clk.Now()
		r.step()
		if len(r.up.puts) == 0 {
			t.Errorf("KeepAll %v: the sealed segment was not uploaded", keep)
		}
		switch {
		case keep && len(r.up.deleted) != 0:
			t.Errorf("KeepAll: deleted %v", r.up.deleted)
		case !keep && (len(r.up.deleted) != 1 || r.up.deleted[0] != key):
			t.Errorf("without KeepAll: deleted %v, want %s", r.up.deleted, key)
		}
		if r.a.nextPrune.Before(r.clk.Now().Add(pruneInterval)) {
			t.Errorf("KeepAll %v: next prune at %s, want a day later (not the failed-listing retry)", keep, r.a.nextPrune)
		}
	}
}
