package edgemetrics

import (
	"context"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// steppedAcrossTheLook steps the clock back 2.5 s inside minute m0-60, with a request on each side. The
// next look starts at m0-0.5 by the new clock (Run's timer, set at m0-58 for a minute) and its read of
// logOn takes 0.6 s, so the recorder closes m0-60 and hands over its step after the look started: the
// look can't decide m0-60. It returns the recorder, its store and the clock, with slow reads off.
func steppedAcrossTheLook(t *testing.T, beforeLook func(s *HistoryStore)) (*History, *HistoryStore, *clock, time.Time) {
	t.Helper()
	db := openHistDB(t)
	c := &clock{}
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0.Add(-118 * time.Second))
	var slow atomic.Bool
	logOn := func() bool {
		if slow.Load() {
			c.add(600 * time.Millisecond)
		}
		return true
	}
	h, s := newTestHistory(t, db, c, logOn)
	k := Key{App: "shop", Service: "api"}
	flushAt(t, s, c, m0.Add(-58*time.Second))
	c.set(m0.Add(-10 * time.Second))
	h.Record(k, 200, 5, false)
	c.set(m0.Add(-11*time.Second - 500*time.Millisecond)) // the clock steps back 2.5 s at m0-9
	h.Record(k, 200, 5, false)
	if beforeLook != nil {
		beforeLook(s)
	}
	slow.Store(true)
	c.set(m0.Add(-500 * time.Millisecond))
	_ = s.Flush(context.Background(), false)
	slow.Store(false)
	return h, s, c, m0
}

// The reaudit2 finding (R2-A): the minute the clock stepped back in, closed while the look's read of
// logOn crossed the minute's end, was handed over and forgotten, so the next look marked it measured.
// The store keeps it until a look decides it: not measured. Its requests are stored.
func TestHistorySteppedMinuteAcrossTheLookIsNotMeasured(t *testing.T) {
	h, s, c, m0 := steppedAcrossTheLook(t, nil)
	if s.decided != m0.Unix()-60 {
		t.Fatalf("the straddling look decided up to m0%+d, want m0-60 (the minute ended after it started)", s.decided-m0.Unix())
	}
	if len(h.stepped) != 0 {
		t.Fatalf("the recorder still holds %v: it hands every closed stepped minute over", h.stepped)
	}
	// Run: from m0+0.1 the next timer is 61.9 s.
	flushAt(t, s, c, m0.Add(62*time.Second))
	got, req := minuteCoverage(t, s, m0.Unix()-60, 2)
	if got[0] != 0 {
		t.Errorf("minute m0-60, in which the clock stepped back 2.5 s (62.5 s of requests), covered %d, want 0", got[0])
	}
	if req[0] != 2 {
		t.Errorf("minute m0-60 holds %d requests, want its 2 (stored, not measured)", req[0])
	}
	if got[1] != 60 {
		t.Errorf("minute m0 covered %d, want 60 (whole minute)", got[1])
	}
	if len(s.stepped) != 0 {
		t.Errorf("the store still keeps %v after the look that decided it", s.stepped)
	}
}

// R2-A2: the same step with a fast read: the look decides the minute itself.
func TestHistorySteppedMinuteFastRead(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0.Add(-118 * time.Second))
	h, s := newTestHistory(t, db, &c, nil)
	k := Key{App: "shop", Service: "api"}
	flushAt(t, s, &c, m0.Add(-58*time.Second))
	c.set(m0.Add(-10 * time.Second))
	h.Record(k, 200, 5, false)
	c.set(m0.Add(-11*time.Second - 500*time.Millisecond))
	h.Record(k, 200, 5, false)
	flushAt(t, s, &c, m0.Add(-500*time.Millisecond))
	flushAt(t, s, &c, m0.Add(62*time.Second))
	if got, _ := minuteCoverage(t, s, m0.Unix()-60, 2); got[0] != 0 || got[1] != 60 {
		t.Errorf("fast read: covered %v, want [0 60]", got)
	}
}

// The look after the straddling one fails to write: its measured minutes wait in pendingMarks and the
// kept stepped minute is still decided by it, not measured. The next write stores them.
func TestHistorySteppedMinuteAcrossTheLookWithAFailedWrite(t *testing.T) {
	_, s, c, m0 := steppedAcrossTheLook(t, nil)
	if _, err := s.db.Exec(`ALTER TABLE edge_metrics_minutes RENAME TO edge_metrics_minutes_away`); err != nil {
		t.Fatal(err)
	}
	c.set(m0.Add(62 * time.Second))
	if err := s.Flush(context.Background(), false); err == nil {
		t.Fatal("the write must fail while the minutes table is away")
	}
	if len(s.stepped) != 0 {
		t.Fatalf("the look decided m0-60 though its write failed; the store still keeps %v", s.stepped)
	}
	if len(s.pendingMarks) != 1 || s.pendingMarks[0] != m0.Unix() {
		t.Fatalf("pendingMarks %v, want [m0]", s.pendingMarks)
	}
	if _, err := s.db.Exec(`ALTER TABLE edge_metrics_minutes_away RENAME TO edge_metrics_minutes`); err != nil {
		t.Fatal(err)
	}
	flushAt(t, s, c, m0.Add(122*time.Second))
	got, _ := minuteCoverage(t, s, m0.Unix()-60, 3)
	wantCoverage(t, got, []int64{0, 60, 60}, []string{"the clock stepped back inside it", "whole minute (a failed write, kept)", "whole minute"})
}

// The write of the straddling look itself fails: the rows wait in pending, the stepped minute waits for
// the next look, which decides it unmeasured and writes everything.
func TestHistorySteppedMinuteAcrossAFailedLook(t *testing.T) {
	var restore func()
	_, s, c, m0 := steppedAcrossTheLook(t, func(s *HistoryStore) {
		if _, err := s.db.Exec(`ALTER TABLE edge_metrics_minutes RENAME TO edge_metrics_minutes_away`); err != nil {
			t.Fatal(err)
		}
		restore = func() {
			if _, err := s.db.Exec(`ALTER TABLE edge_metrics_minutes_away RENAME TO edge_metrics_minutes`); err != nil {
				t.Fatal(err)
			}
		}
	})
	if len(s.pending) == 0 {
		t.Fatal("the straddling look's write was meant to fail")
	}
	restore()
	flushAt(t, s, c, m0.Add(62*time.Second))
	got, req := minuteCoverage(t, s, m0.Unix()-60, 2)
	if got[0] != 0 || got[1] != 60 || req[0] != 2 {
		t.Errorf("covered %v requests %v, want [0 60] and 2 requests in m0-60", got, req)
	}
}

// A look whose read takes 62 s, with the clock stepped back in the minute before it and in the minute
// it waits through: both minutes ended after the look started, so it decides neither, and the next look
// (63 s after it, so not late) decides both unmeasured.
func TestHistoryTwoSteppedMinutesAcrossASlowLook(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0.Add(-178 * time.Second))
	k := Key{App: "shop", Service: "api"}
	var slow atomic.Bool
	var h *History
	logOn := func() bool {
		if slow.Load() {
			c.set(m0.Add(20 * time.Second))
			h.Record(k, 200, 5, false)
			c.set(m0.Add(19 * time.Second)) // the clock steps back 1 s inside m0
			h.Record(k, 200, 5, false)
			c.set(m0.Add(61 * time.Second))
		}
		return true
	}
	var s *HistoryStore
	h, s = newTestHistory(t, db, &c, logOn)
	flushAt(t, s, &c, m0.Add(-118*time.Second))
	flushAt(t, s, &c, m0.Add(-58*time.Second))
	c.set(m0.Add(-10 * time.Second))
	h.Record(k, 200, 5, false)
	c.set(m0.Add(-11 * time.Second)) // the clock steps back 1 s inside m0-60
	h.Record(k, 200, 5, false)
	slow.Store(true)
	flushAt(t, s, &c, m0.Add(-1*time.Second)) // the read returns at m0+61
	slow.Store(false)
	if want := []int64{m0.Unix() - 60, m0.Unix()}; len(s.stepped) != 2 || s.stepped[0] != want[0] || s.stepped[1] != want[1] {
		t.Errorf("kept %v, want m0-60 and m0 (decided up to m0%+d)", s.stepped, s.decided-m0.Unix())
	}
	flushAt(t, s, &c, m0.Add(62*time.Second))
	flushAt(t, s, &c, m0.Add(122*time.Second))
	got, req := minuteCoverage(t, s, m0.Unix()-120, 4)
	wantCoverage(t, got, []int64{60, 0, 0, 60}, []string{"whole minute", "stepped", "stepped", "whole minute"})
	if req[1] != 2 || req[2] != 2 {
		t.Errorf("requests %v, want 2 in each stepped minute", req)
	}
	if len(s.stepped) != 0 {
		t.Errorf("kept %v after the look that decided them", s.stepped)
	}
}

// The stepped minutes the store keeps are bounded: a minute older than the oldest one a look can still
// mark is dropped (it can never be measured), and a minute is kept once.
func TestHistoryKeptSteppedMinutesAreBounded(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0.Add(-118 * time.Second))
	k := Key{App: "shop", Service: "api"}
	var slow atomic.Bool
	var h *History
	logOn := func() bool {
		if slow.Load() {
			// Every look's read waits 70 minutes, with a step back in every minute meanwhile.
			start := c.now()
			for i := range 70 {
				c.set(start.Add(time.Duration(i)*time.Minute + 30*time.Second))
				h.Record(k, 200, 5, false)
				c.set(start.Add(time.Duration(i)*time.Minute + 29*time.Second))
				h.Record(k, 200, 5, false)
			}
			c.set(start.Add(70 * time.Minute))
		}
		return true
	}
	var s *HistoryStore
	h, s = newTestHistory(t, db, &c, logOn)
	flushAt(t, s, &c, m0.Add(-58*time.Second))
	slow.Store(true)
	maxKept := 0
	for i := range 20 {
		c.add(2 * time.Second)
		if err := s.Flush(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		maxKept = max(maxKept, len(s.stepped))
		for j := 1; j < len(s.stepped); j++ {
			if s.stepped[j] <= s.stepped[j-1] {
				t.Fatalf("look %d: kept %v, not distinct and in order", i, s.stepped)
			}
		}
		for _, m := range s.stepped {
			if m < s.decided {
				t.Fatalf("look %d: kept %d, which is decided (before %d)", i, m, s.decided)
			}
		}
	}
	if maxKept == 0 || maxKept > maxClosedMinutes {
		t.Errorf("kept at most %d stepped minutes, want between 1 and %d", maxKept, maxClosedMinutes)
	}
}

// A kept stepped minute that no look can measure any more (older than the oldest minute a look can
// mark) is dropped, even before a look decides it: the clock stepped back between two looks, and the
// second one's read waits 11 minutes.
func TestHistoryKeptSteppedMinuteTooOldIsDropped(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0.Add(-118 * time.Second))
	var during atomic.Pointer[func()]
	logOn := func() bool {
		if f := during.Load(); f != nil {
			(*f)()
		}
		return true
	}
	h, s := newTestHistory(t, db, &c, logOn)
	k := Key{App: "shop", Service: "api"}
	flushAt(t, s, &c, m0.Add(-58*time.Second))
	c.set(m0.Add(-10 * time.Second))
	h.Record(k, 200, 5, false)
	c.set(m0.Add(-11*time.Second - 500*time.Millisecond))
	h.Record(k, 200, 5, false)
	straddle := func() { c.add(600 * time.Millisecond) }
	during.Store(&straddle)
	flushAt(t, s, &c, m0.Add(-500*time.Millisecond))
	if len(s.stepped) != 1 || s.stepped[0] != m0.Unix()-60 {
		t.Fatalf("kept %v, want m0-60", s.stepped)
	}
	long := func() { c.set(m0.Add(660 * time.Second)) }
	during.Store(&long)
	flushAt(t, s, &c, m0.Add(-2*time.Second)) // the clock stepped back to m0-2
	during.Store(nil)
	oldest := h.minute - maxClosedMinutes*60 // the oldest minute a look can still mark
	for _, m := range s.stepped {
		if m < oldest {
			t.Errorf("kept m0%+d, older than the oldest minute a look can mark (m0%+d)", m-m0.Unix(), oldest-m0.Unix())
		}
	}
	flushAt(t, s, &c, m0.Add(662*time.Second))
	if got, _ := minuteCoverage(t, s, m0.Unix()-60, 1); got[0] != 0 {
		t.Errorf("minute m0-60 covered %d, want 0", got[0])
	}
}

// The retention prune still runs while a stepped minute is kept, and the kept minute is still decided.
func TestHistoryPruneWithAKeptSteppedMinute(t *testing.T) {
	_, s, c, m0 := steppedAcrossTheLook(t, nil)
	old := m0.Unix() - 8*24*3600
	old -= old % 60
	for i := range 3 {
		if _, err := s.db.Exec(`INSERT INTO edge_metrics(project, service, ts, requests, hist) VALUES('shop', 'api', ?, 1, x'01')`, old+int64(i)*60); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`INSERT INTO edge_metrics_minutes(ts) VALUES(?)`, old+int64(i)*60); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.stepped) != 1 {
		t.Errorf("kept %v, want m0-60", s.stepped)
	}
	flushAt(t, s, c, m0.Add(62*time.Second))
	if n := countRows(t, s.db, `SELECT COUNT(*) FROM edge_metrics WHERE ts < ?`, old+3600); n != 0 {
		t.Errorf("%d rows past the retention left", n)
	}
	if n := countRows(t, s.db, `SELECT COUNT(*) FROM edge_metrics_minutes WHERE ts < ?`, old+3600); n != 0 {
		t.Errorf("%d minute marks past the retention left", n)
	}
	if got, _ := minuteCoverage(t, s, m0.Unix()-60, 2); got[0] != 0 || got[1] != 60 {
		t.Errorf("covered %v, want [0 60]", got)
	}
}

// Drain hands over no stepped minute: it is for callers that don't mark minutes measured.
func TestHistoryDrainDropsTheSteppedMinutes(t *testing.T) {
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	h := NewHistory()
	h.now = c.now
	k := Key{App: "shop", Service: "api"}
	c.set(m0.Add(30 * time.Second))
	h.Record(k, 200, 5, false)
	c.set(m0.Add(29 * time.Second))
	h.Record(k, 200, 5, false)
	if rows, through := h.Drain(m0.Add(61*time.Second), false); len(rows) != 1 || through != m0.Unix()+60 {
		t.Fatalf("Drain: %d rows through %d", len(rows), through)
	}
	if _, _, stepped := h.drain(m0.Add(122*time.Second), false); len(stepped) != 0 {
		t.Fatalf("a drain after Drain handed over %v", stepped)
	}
}

// R2-B, as documented: a step back of less than a second is noticed only when it crosses a whole-second
// reading.
func TestHistorySmallStepBack(t *testing.T) {
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	k := Key{App: "shop", Service: "api"}
	for _, tc := range []struct {
		frac time.Duration
		want int64
	}{{10 * time.Millisecond, 0}, {29 * time.Millisecond, 0}, {31 * time.Millisecond, 60}, {500 * time.Millisecond, 60}} {
		db := openHistDB(t)
		var c clock
		c.set(m0.Add(-118 * time.Second))
		h, s := newTestHistory(t, db, &c, nil)
		flushAt(t, s, &c, m0.Add(-58*time.Second))
		flushAt(t, s, &c, m0.Add(2*time.Second))
		stepAt := m0.Add(30*time.Second + tc.frac) // traffic every 5 ms; the clock steps back 30 ms here
		for at := stepAt.Add(-100 * time.Millisecond); at.Before(stepAt); at = at.Add(5 * time.Millisecond) {
			c.set(at)
			h.Record(k, 200, 5, false)
		}
		for at := stepAt.Add(-30 * time.Millisecond); at.Before(stepAt.Add(70 * time.Millisecond)); at = at.Add(5 * time.Millisecond) {
			c.set(at)
			h.Record(k, 200, 5, false)
		}
		flushAt(t, s, &c, m0.Add(62*time.Second))
		flushAt(t, s, &c, m0.Add(122*time.Second))
		if got, _ := minuteCoverage(t, s, m0.Unix(), 1); got[0] != tc.want {
			t.Errorf("30 ms step back at m0+30%+v: minute m0 covered %d, want %d", tc.frac, got[0], tc.want)
		}
	}
}

// R2-C: concurrent Record on a jittering clock and drain: every stepped minute is handed over at most
// once, never the open minute, and the recorder's list stays bounded. Run with -race.
func TestHistorySteppedRace(t *testing.T) {
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	var base atomic.Int64
	base.Store(m0.UnixNano())
	h := NewHistory()
	var jitter atomic.Int64
	h.now = func() time.Time {
		n := base.Add(int64(40 * time.Millisecond)) // mostly forward, sometimes 3 s back
		if jitter.Add(1)%211 == 0 {
			base.Add(-int64(3 * time.Second))
		}
		return time.Unix(0, n)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				h.Record(Key{App: "shop", Service: "api"}, 200, 5, false)
			}
		}()
	}
	seen := map[int64]int{}
	maxLen := 0
	for range 20000 {
		_, through, stepped := h.drain(time.Unix(0, base.Load()), false)
		for _, m := range stepped {
			seen[m]++
			if m >= through {
				t.Errorf("handed over minute %d at or after through %d", m, through)
			}
		}
		h.mu.Lock()
		maxLen = max(maxLen, len(h.stepped))
		h.mu.Unlock()
	}
	close(stop)
	wg.Wait()
	for m, n := range seen {
		if n > 1 {
			t.Errorf("minute %d handed over %d times", m, n)
		}
	}
	if maxLen > maxClosedMinutes+1 {
		t.Errorf("the recorder held %d stepped minutes, want at most %d", maxLen, maxClosedMinutes+1)
	}
}

// R2-D: Run's schedule on the fake clock: the timer is set at the end of a flush for untilNextFlush,
// fires late by up to maxLate, the read waits up to maxRead, the write up to maxWrite. While the looks
// stay within maxLookGap of each other, every whole minute is measured.
func TestHistoryRunScheduleSim(t *testing.T) {
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	for _, tc := range []struct {
		name                       string
		maxLate, maxRead, maxWrite time.Duration
	}{
		{"healthy", 500 * time.Millisecond, 50 * time.Millisecond, 500 * time.Millisecond},
		{"loaded", 5 * time.Second, 10 * time.Second, 20 * time.Second},
		{"late up to 15 s", 15 * time.Second, 15 * time.Second, 20 * time.Second},
	} {
		db := openHistDB(t)
		var c clock
		start := m0.Add(17*time.Second + 123*time.Millisecond)
		c.set(start)
		rng := rand.New(rand.NewSource(7))
		upTo := func(d time.Duration) time.Duration { return time.Duration(rng.Int63n(int64(d) + 1)) }
		var lastAt time.Time
		var maxGap time.Duration
		logOn := func() bool {
			at := c.now()
			if !lastAt.IsZero() && at.Sub(lastAt) > maxGap {
				maxGap = at.Sub(lastAt)
			}
			lastAt = at
			c.add(upTo(tc.maxRead))
			return true
		}
		_, s := newTestHistory(t, db, &c, logOn)
		const minutes = 300
		for c.now().Before(start.Add(minutes * time.Minute)) {
			c.add(s.wait(c.now()) + upTo(tc.maxLate))
			if err := s.Flush(context.Background(), false); err != nil {
				t.Fatal(err)
			}
			c.add(upTo(tc.maxWrite))
		}
		got, _ := minuteCoverage(t, s, m0.Unix()+60, minutes-2)
		for i, g := range got {
			if g != 60 {
				t.Errorf("%s: whole minute %d not measured (largest gap between looks %v)", tc.name, i, maxGap)
				break
			}
		}
	}
}
