package edgemetrics

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// flushAt sets the clock to at and flushes, as Run does 2 s past each minute of the clock it reads.
func flushAt(t *testing.T, s *HistoryStore, c *clock, at time.Time) {
	t.Helper()
	c.set(at)
	if err := s.Flush(context.Background(), false); err != nil {
		t.Fatal(err)
	}
}

// The clock steps back an hour inside minute m0. A look taken while the clock reads earlier than the
// latest look counts as off, so m0 is not measured; measuring resumes once the clock is past that look.
func TestHistoryClockStepBackMinuteIsNotMeasured(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0.Add(-118 * time.Second))
	h, s := newTestHistory(t, db, &c, nil)
	flushAt(t, s, &c, m0.Add(-58*time.Second))
	flushAt(t, s, &c, m0.Add(2*time.Second))
	c.set(m0.Add(5 * time.Second))
	h.Record(Key{App: "shop", Service: "api"}, 200, 5, false)
	// At m0+10 the clock steps back an hour; no request comes in until it is past m0 again.
	for at := m0.Add(62*time.Second - time.Hour); at.Before(m0.Add(3 * time.Minute)); at = at.Add(time.Minute) {
		flushAt(t, s, &c, at)
	}
	got, req := minuteCoverage(t, s, m0.Unix()-60, 4)
	for i, want := range []int64{60, 0, 60, 0} {
		if got[i] != want {
			t.Errorf("minute m0%+d: covered %d, want %d (%s)", (i-1)*60, got[i], want,
				[]string{"looked at on time", "the clock stepped back inside it", "the clock is past the last look again", "open"}[i])
		}
	}
	if req[1] != 1 {
		t.Errorf("minute m0 holds %d requests, want its 1 (stored, not measured)", req[1])
	}
}

// The log is found off, then the clock steps back 90 s and the log is turned on: the look the clock
// reads as earlier than the off look does not start a run of on looks, so the minute the off look was
// taken in is not measured.
func TestHistoryClockStepBackAfterAnOffLook(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0.Add(-118 * time.Second))
	var on atomic.Bool
	on.Store(true)
	_, s := newTestHistory(t, db, &c, on.Load)
	flushAt(t, s, &c, m0.Add(-58*time.Second))
	flushAt(t, s, &c, m0.Add(2*time.Second))
	on.Store(false)
	flushAt(t, s, &c, m0.Add(62*time.Second)) // off
	// At m0+65 the clock steps back 90 s and the log is turned on. Run's timer, set at m0+62 for a
	// minute, fires at m0+32 by the new clock; from there it flushes 2 s past each minute.
	on.Store(true)
	for _, sec := range []time.Duration{32, 62, 122, 182, 242} {
		flushAt(t, s, &c, m0.Add(sec*time.Second))
	}
	got, _ := minuteCoverage(t, s, m0.Unix(), 5)
	wantCoverage(t, got, []int64{0, 0, 60, 60, 0}, []string{"log off at the look that closed it",
		"log off at the look at m0+62, taken inside it before the clock stepped back", "whole minute with the log on",
		"whole minute with the log on", "open"})
}

// The clock steps back less than a minute, between two looks: the minute that took requests from
// before and after the step is not measured, whether the step stays inside the minute or crosses its
// start. Its requests are stored.
func TestHistoryRecorderClockStepBackMinuteIsNotMeasured(t *testing.T) {
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	k := Key{App: "shop", Service: "api"}
	t.Run("inside the minute", func(t *testing.T) {
		db := openHistDB(t)
		var c clock
		c.set(m0.Add(-118 * time.Second))
		h, s := newTestHistory(t, db, &c, nil)
		flushAt(t, s, &c, m0.Add(-58*time.Second))
		flushAt(t, s, &c, m0.Add(2*time.Second))
		c.set(m0.Add(30 * time.Second))
		h.Record(k, 200, 5, false)
		c.set(m0.Add(25 * time.Second)) // at m0+40 the clock steps back 15 s
		h.Record(k, 200, 5, false)
		// Run's timer, set at m0+2 for a minute, fires at m0+47 by the new clock.
		for _, sec := range []time.Duration{47, 62, 122, 182} {
			flushAt(t, s, &c, m0.Add(sec*time.Second))
		}
		got, req := minuteCoverage(t, s, m0.Unix(), 3)
		wantCoverage(t, got, []int64{0, 60, 60}, []string{"the clock stepped back inside it", "whole minute", "whole minute"})
		if req[0] != 2 {
			t.Errorf("minute m0 holds %d requests, want 2", req[0])
		}
	})
	t.Run("across the minute start", func(t *testing.T) {
		db := openHistDB(t)
		var c clock
		c.set(m0.Add(-118 * time.Second))
		h, s := newTestHistory(t, db, &c, nil)
		flushAt(t, s, &c, m0.Add(-58*time.Second))
		flushAt(t, s, &c, m0.Add(2*time.Second))
		c.set(m0.Add(30 * time.Second))
		h.Record(k, 200, 5, false)
		flushAt(t, s, &c, m0.Add(62*time.Second))
		c.set(m0.Add(45 * time.Second)) // at m0+75 the clock steps back 30 s
		h.Record(k, 200, 5, false)      // recorded in the open minute, m0+60
		// Run's timer, set at m0+62 for a minute, fires at m0+92 by the new clock.
		for _, sec := range []time.Duration{92, 122, 182} {
			flushAt(t, s, &c, m0.Add(sec*time.Second))
		}
		got, req := minuteCoverage(t, s, m0.Unix(), 3)
		wantCoverage(t, got, []int64{60, 0, 60}, []string{"closed before the step", "took a request read at m0+45 after the step", "whole minute"})
		if req[0] != 1 || req[1] != 1 {
			t.Errorf("requests %v, want 1 in m0 and 1 in m0+60", req[:2])
		}
	})
}

// A flush 390 s after the look before it (Mooring paused, or starved of CPU): the minutes between the
// two looks are not measured; the first whole minute after the late look is. Two looks 75 s apart still
// count as watched, 76 s apart do not.
func TestHistoryLateLookMarksNoUnwatchedMinute(t *testing.T) {
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	db := openHistDB(t)
	var c clock
	c.set(m0.Add(-70 * time.Second))
	_, s := newTestHistory(t, db, &c, nil)
	for _, sec := range []time.Duration{2, 392, 452, 512} {
		flushAt(t, s, &c, m0.Add(sec*time.Second))
	}
	got, _ := minuteCoverage(t, s, m0.Unix()-60, 9)
	for i, want := range []int64{60, 0, 0, 0, 0, 0, 0, 0, 60} {
		if got[i] != want {
			t.Errorf("minute m0%+d: covered %d, want %d", (i-1)*60, got[i], want)
		}
	}
	for _, tc := range []struct {
		gap  time.Duration
		want int64
	}{{75 * time.Second, 60}, {76 * time.Second, 0}} {
		db := openHistDB(t)
		var c clock
		c.set(m0.Add(-10 * time.Second))
		_, s := newTestHistory(t, db, &c, nil)
		flushAt(t, s, &c, m0.Add(-10*time.Second+tc.gap))
		if got, _ := minuteCoverage(t, s, m0.Unix(), 1); got[0] != tc.want {
			t.Errorf("looks %v apart: minute m0 covered %d, want %d", tc.gap, got[0], tc.want)
		}
	}
}

// logOn can wait for the database. The look decides only the minutes that ended by the time it
// started; the rows of the others are written now, and the next look decides them.
func TestHistorySlowLogOnDecidesOnlyMinutesThatEndedBeforeIt(t *testing.T) {
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	k := Key{App: "shop", Service: "api"}
	for _, offAfter := range []bool{true, false} {
		db := openHistDB(t)
		var c clock
		c.set(m0.Add(-50 * time.Second))
		var on, slow atomic.Bool
		on.Store(true)
		var h *History
		logOn := func() bool {
			v := on.Load()
			if slow.Load() {
				c.add(28 * time.Second) // m0+90: a request, and the log may be turned off
				h.Record(k, 200, 5, false)
				if offAfter {
					on.Store(false)
				}
				c.add(37 * time.Second) // the read returns at m0+127
			}
			return v
		}
		var s *HistoryStore
		h, s = newTestHistory(t, db, &c, logOn)
		flushAt(t, s, &c, m0.Add(2*time.Second))
		slow.Store(true)
		flushAt(t, s, &c, m0.Add(62*time.Second))
		slow.Store(false)
		got, req := minuteCoverage(t, s, m0.Unix(), 2)
		if got[0] != 60 || got[1] != 0 || req[1] != 1 {
			t.Errorf("log off after the slow read %v: after it, covered %v requests %v; want m0 measured, m0+60 written and not decided", offAfter, got, req)
		}
		on.Store(!offAfter)
		for _, sec := range []time.Duration{182, 242, 302} {
			flushAt(t, s, &c, m0.Add(sec*time.Second))
		}
		got, _ = minuteCoverage(t, s, m0.Unix(), 5)
		want := []int64{60, 0, 0, 0, 60} // the look at m0+182 is 120 s after the slow one started
		if offAfter {
			want[4] = 0
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("log off after the slow read %v: minute m0+%d covered %d, want %d", offAfter, i*60, got[i], want[i])
			}
		}
	}
}

// A run of on looks starts when the look's read returned: a log turned on while the read waited for the
// database is not taken as on from when the read started.
func TestHistorySlowLogOnStartsTheRunWhenTheReadReturns(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0.Add(-10 * time.Second))
	var on atomic.Bool
	first := true
	logOn := func() bool {
		if first { // Run's first look: the read waits 30 s; the log is turned on at m0+5
			first = false
			c.add(15 * time.Second)
			on.Store(true)
			c.add(15 * time.Second)
		}
		return on.Load()
	}
	_, s := newTestHistory(t, db, &c, logOn)
	for _, sec := range []time.Duration{62, 122, 182} {
		flushAt(t, s, &c, m0.Add(sec*time.Second))
	}
	got, _ := minuteCoverage(t, s, m0.Unix(), 3)
	wantCoverage(t, got, []int64{0, 60, 60}, []string{"turned on inside it", "whole minute", "whole minute"})
}

// Looks round a fractional second up: Run started at m0+0.9 s, or a flush at m0+0.5 s that is the first
// to find the log on, did not look at or before m0's start.
func TestHistoryLookInTheFirstSecondOfAMinute(t *testing.T) {
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	for _, tc := range []struct {
		start time.Duration
		want  int64
	}{{900 * time.Millisecond, 0}, {0, 60}} {
		db := openHistDB(t)
		var c clock
		c.set(m0.Add(tc.start))
		_, s := newTestHistory(t, db, &c, nil)
		flushAt(t, s, &c, m0.Add(62*time.Second))
		flushAt(t, s, &c, m0.Add(122*time.Second))
		if got, _ := minuteCoverage(t, s, m0.Unix(), 2); got[0] != tc.want || got[1] != 60 {
			t.Errorf("Run started at m0+%v: covered %v, want [%d 60]", tc.start, got, tc.want)
		}
	}
	db := openHistDB(t)
	var c clock
	c.set(m0.Add(-58 * time.Second))
	var on atomic.Bool
	_, s := newTestHistory(t, db, &c, on.Load) // off
	on.Store(true)
	flushAt(t, s, &c, m0.Add(500*time.Millisecond))
	flushAt(t, s, &c, m0.Add(62*time.Second))
	flushAt(t, s, &c, m0.Add(122*time.Second))
	if got, _ := minuteCoverage(t, s, m0.Unix(), 2); got[0] != 0 || got[1] != 60 {
		t.Errorf("first on look at m0+0.5 s: covered %v, want [0 60]", got)
	}
}

// A look whose read waits for the database for 11 minutes: the minutes the recorder dropped meanwhile
// are not marked, and neither is a minute that ended after the look started.
func TestHistorySlowLookMarksNoDroppedMinute(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0.Add(-118 * time.Second))
	k := Key{App: "shop", Service: "api"}
	var slow atomic.Bool
	var h *History
	logOn := func() bool {
		if slow.Load() {
			for i := range 11 {
				c.set(m0.Add(time.Duration(i)*time.Minute + 5*time.Second))
				h.Record(k, 200, 5, false)
			}
			c.set(m0.Add(662 * time.Second))
		}
		return true
	}
	var s *HistoryStore
	h, s = newTestHistory(t, db, &c, logOn)
	flushAt(t, s, &c, m0.Add(-58*time.Second))
	c.set(m0.Add(-30 * time.Second))
	h.Record(k, 200, 5, false) // m0-60
	slow.Store(true)
	flushAt(t, s, &c, m0.Add(2*time.Second))
	if h.Dropped() != 2 {
		t.Fatalf("dropped %d, want the requests of m0-60 and m0", h.Dropped())
	}
	got, req := minuteCoverage(t, s, m0.Unix()-60, 12)
	for i := range got {
		wantReq := uint64(1)
		if i < 2 {
			wantReq = 0 // dropped
		}
		if got[i] != 0 || req[i] != wantReq {
			t.Errorf("minute m0%+d: covered %d, %d requests; want 0 and %d", (i-1)*60, got[i], req[i], wantReq)
		}
	}
}

// The record of the minutes the clock stepped back in holds at most the minutes a flush can still mark.
func TestHistoryStepBackRecordIsBounded(t *testing.T) {
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	h := NewHistory()
	h.now = c.now
	k := Key{App: "shop", Service: "api"}
	for i := range 30 {
		c.set(m0.Add(time.Duration(i)*time.Minute + 30*time.Second))
		h.Record(k, 200, 5, false)
		c.set(m0.Add(time.Duration(i)*time.Minute + 10*time.Second)) // the clock steps back 20 s
		h.Record(k, 200, 5, false)
	}
	if n := len(h.stepped); n > maxClosedMinutes+1 {
		t.Fatalf("%d minutes recorded, want at most %d", n, maxClosedMinutes+1)
	}
	_, _, stepped := h.drain(m0.Add(30*time.Minute+10*time.Second), false)
	if len(stepped) != maxClosedMinutes || stepped[0] != m0.Unix()+20*60 || stepped[len(stepped)-1] != m0.Unix()+29*60 {
		t.Fatalf("drained %v, want the %d newest minutes from m0+1200", stepped, maxClosedMinutes)
	}
	if _, _, again := h.drain(m0.Add(31*time.Minute), false); len(again) != 0 {
		t.Fatalf("drained twice: %v", again)
	}
}
