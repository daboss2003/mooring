package store

import (
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/siem"
)

// srvAgedHours appends one event in each of three capture hours from h10 and seals them; hour 10 is
// archived. The clock is then at hour 13.
func srvAgedHours(t *testing.T, s *Store, c *clock) []string {
	t.Helper()
	for i := 0; i < 3; i++ {
		mustAppend(t, s, mkev(c, "auth.login", siem.LvlInfo, i))
		c.add(time.Hour)
	}
	if err := s.SealDue(); err != nil {
		t.Fatal(err)
	}
	names := strings.Fields(srvSealed(s))
	if len(names) != 3 {
		t.Fatalf("segments %q", names)
	}
	if err := s.MarkArchived(names[0], "k/"+names[0], c.now()); err != nil {
		t.Fatal(err)
	}
	return names
}

// srvSealed is the names of the sealed segments (a recorded loss opens a segment of its own).
func srvSealed(s *Store) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, g := range s.segs {
		if !g.open {
			out = append(out, g.name)
		}
	}
	return strings.Join(out, " ")
}

// With KeepAged no segment is removed for its age: not an archived one past HotRetention, not an
// unarchived one past HotRetention + 7 days (no loss is recorded), and the seq records stay.
func TestSrvKeepAgedRemovesNothingForAge(t *testing.T) {
	c := newClock(h10)
	s := openStore(t, storeDir(t), c, func(o *Options) {
		o.HotRetention = 24 * time.Hour
		o.KeepAged = true
	})
	names := srvAgedHours(t, s, c)
	seqs := countRows(t, s, `seqs`)
	c.add(300 * 24 * time.Hour) // far past every age rule
	if err := s.Prune(); err != nil {
		t.Fatal(err)
	}
	if got := srvSealed(s); got != strings.Join(names, " ") {
		t.Fatalf("KeepAged: after 300 days %q, want %q", got, names)
	}
	if n := countRows(t, s, `seqs`); n != seqs || n == 0 {
		t.Errorf("KeepAged: %d seq records, had %d", n, seqs)
	}
	mustFlush(t, s)
	if r := searchAll(t, s, "kind:siem.dropped"); len(r.Events) != 0 {
		t.Errorf("KeepAged recorded a loss: %+v", r.Events)
	}

	// The premise: without KeepAged the same store removes them.
	s.opt.KeepAged = false
	if err := s.Prune(); err != nil {
		t.Fatal(err)
	}
	if got := srvSealed(s); got != "" {
		t.Fatalf("without KeepAged: %q left", got)
	}
}

// KeepAged leaves the disk cap in force: over hot_max_disk_mb the oldest segments go as before
// (archived first, then unarchived ones recorded as a loss, never the newest unarchived one).
func TestSrvKeepAgedKeepsTheDiskCap(t *testing.T) {
	c := newClock(h10)
	s := openStore(t, storeDir(t), c, func(o *Options) { o.KeepAged = true })
	names := srvAgedHours(t, s, c)
	s.opt.MaxDiskBytes = 1
	if err := s.Prune(); err != nil {
		t.Fatal(err)
	}
	if got := srvSealed(s); got != names[2] {
		t.Fatalf("KeepAged over the disk cap: %q left (from %q)", got, names)
	}
	mustFlush(t, s)
	r := searchAll(t, s, "kind:siem.dropped")
	if len(r.Events) != 1 || r.Events[0].F["segment"] != names[1] || r.Events[0].F["reason"] != "disk cap" {
		t.Fatalf("dropped events = %+v", r.Events)
	}
	// The seq records of the hours the cap emptied are not removed for their age either.
	gone := h10.Add(2 * time.Hour).Unix() // hours 10 and 11
	before := countRows(t, s, `seqs WHERE hour < ?`, gone)
	c.add(300 * 24 * time.Hour)
	s.opt.MaxDiskBytes = 1 << 30
	if err := s.Prune(); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, `seqs WHERE hour < ?`, gone); n != before || n != 2 {
		t.Errorf("KeepAged: %d seq records of the emptied hours, had %d", n, before)
	}
}

// KeepAged leaves the disk-pressure check in force: at the threshold archived segments go.
func TestSrvKeepAgedKeepsTheDiskPressureCheck(t *testing.T) {
	c := newClock(h10)
	fake := &diskFake{pcts: []float64{50}}
	s := openStore(t, storeDir(t), c, func(o *Options) {
		o.KeepAged = true
		o.DiskUsage, o.DiskThresholdPct = fake.usage, 90
	})
	names := srvAgedHours(t, s, c)
	fake.set(95, 50)
	if err := s.Prune(); err != nil {
		t.Fatal(err)
	}
	if got := srvSealed(s); got != strings.Join(names[1:], " ") {
		t.Fatalf("KeepAged under disk pressure: %q (from %q)", got, names)
	}
}
