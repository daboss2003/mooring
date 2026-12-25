package edgemetrics

import (
	"context"
	"math"
	"sync/atomic"
	"testing"
	"time"
)

// minuteCoverage reads n one-minute buckets of shop/api from from: each one's measured seconds and
// requests.
func minuteCoverage(t *testing.T, s *HistoryStore, from int64, n int) (covered []int64, requests []uint64) {
	t.Helper()
	b, err := s.Series(context.Background(), "shop", "api", from, n, 60)
	if err != nil {
		t.Fatal(err)
	}
	for i := range b {
		covered = append(covered, b[i].Covered)
		requests = append(requests, b[i].Requests)
	}
	return covered, requests
}

func wantCoverage(t *testing.T, got, want []int64, why []string) {
	t.Helper()
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("minute m0+%d: covered %d, want %d (%s)", i, got[i], want[i], why[i])
		}
	}
}

// A minute is decided measured or not by the look at the access log that closes it, whatever happens
// to the write: a flush that found the log off and failed to write does not let a later flush mark its
// minutes. Nor is a minute measured that the log may have been turned on inside.
func TestHistoryMarksFollowTheLogWhenTheMinuteCloses(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0)
	var on atomic.Bool
	on.Store(true)
	h, s := newTestHistory(t, db, &c, on.Load)
	k := Key{App: "shop", Service: "api"}
	flush := func() {
		t.Helper()
		if err := s.Flush(context.Background(), false); err != nil {
			t.Fatal(err)
		}
	}
	c.add(5 * time.Second)
	h.Record(k, 200, 5, false) // m0
	c.add(time.Minute)         // m0+65
	flush()                    // m0: measured
	on.Store(false)
	h.Record(k, 200, 5, false) // m0+60, before the log went off
	c.add(time.Minute)         // m0+125
	if _, err := db.Exec(`ALTER TABLE edge_metrics_minutes RENAME TO edge_metrics_minutes_away`); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background(), false); err == nil {
		t.Fatal("flush with the measured-minutes table missing succeeded")
	}
	if _, err := db.Exec(`ALTER TABLE edge_metrics_minutes_away RENAME TO edge_metrics_minutes`); err != nil {
		t.Fatal(err)
	}
	on.Store(true) // turned on some time after the look at m0+125
	for range 3 {
		c.add(time.Minute) // m0+185, m0+245, m0+305
		flush()
	}
	got, req := minuteCoverage(t, s, m0.Unix(), 6)
	wantCoverage(t, got, []int64{60, 0, 0, 0, 60, 0}, []string{
		"log on at both looks", "log off at the look that closed it (that write failed)",
		"turned on inside it or later", "log on only from a look inside it", "whole minute with the log on", "open"})
	if req[0] != 1 || req[1] != 1 {
		t.Errorf("requests %v: the failed write's row must still be written", req)
	}
}

// Turning the log on: the minute it is turned on in, and the one before the first look that finds it
// on, are not measured; the first whole minute after that look is.
func TestHistorySwitchOnMinuteIsNotMeasured(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0)
	var on atomic.Bool
	_, s := newTestHistory(t, db, &c, on.Load) // log off at the start
	flush := func() {
		t.Helper()
		if err := s.Flush(context.Background(), false); err != nil {
			t.Fatal(err)
		}
	}
	c.set(m0.Add(62 * time.Second))
	flush()
	c.set(m0.Add(90 * time.Second))
	on.Store(true)
	for _, sec := range []time.Duration{122, 182, 242} { // 2 s past each minute, as Run flushes
		c.set(m0.Add(sec * time.Second))
		flush()
	}
	got, _ := minuteCoverage(t, s, m0.Unix(), 5)
	wantCoverage(t, got, []int64{0, 0, 0, 60, 0}, []string{
		"log off", "turned on inside it", "log on only from a look inside it", "whole minute with the log on", "open"})
}

// The start minute: recording started at :50, so the minute is not measured even when a request came
// in it, and the next one is.
func TestHistoryStartMinuteIsNotMeasured(t *testing.T) {
	for _, early := range []bool{true, false} {
		db := openHistDB(t)
		var c clock
		m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
		c.set(m0.Add(50 * time.Second))
		h, s := newTestHistory(t, db, &c, nil)
		k := Key{App: "shop", Service: "api"}
		if early {
			c.add(5 * time.Second)
			h.Record(k, 200, 5, false) // m0+55, in the start minute
		}
		c.set(m0.Add(62 * time.Second))
		if err := s.Flush(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		h.Record(k, 200, 5, false) // m0+62
		c.add(time.Minute)         // m0+122
		if err := s.Flush(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		got, _ := minuteCoverage(t, s, m0.Unix(), 2)
		if got[0] != 0 || got[1] != 60 {
			t.Errorf("request in the start minute %v: covered %v, want [0 60]", early, got)
		}
		b, err := s.Series(context.Background(), "shop", "api", m0.Unix(), 1, 120)
		if err != nil {
			t.Fatal(err)
		}
		if r, ok := b[0].Rate(); !ok || math.Abs(r-1.0/60) > 1e-12 {
			t.Errorf("request in the start minute %v: rate %v (%v), want 1/60 (the measured minute's request over its 60 s)", early, r, ok)
		}
	}
}

// A point's rate counts only the requests of its measured minutes: a partly measured minute (a start, a
// stop, the log turned on or off) has a row but no measured seconds.
func TestHistoryRateCountsMeasuredMinutesOnly(t *testing.T) {
	db := openHistDB(t)
	var c clock
	c.set(time.Unix(1_800_000_000, 0))
	_, s := newTestHistory(t, db, &c, nil)
	for _, q := range []string{
		`INSERT INTO edge_metrics(project, service, ts, requests, status_4xx, status_5xx, hist) VALUES('shop', 'api', 600, 60, 4, 2, x'01')`,
		`INSERT INTO edge_metrics(project, service, ts, requests, status_4xx, status_5xx, hist) VALUES('shop', 'api', 660, 600, 40, 20, x'01')`,
		`INSERT INTO edge_metrics_minutes(ts) VALUES(600)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	b, err := s.Series(context.Background(), "shop", "api", 600, 1, 120)
	if err != nil {
		t.Fatal(err)
	}
	if b[0].Requests != 660 || b[0].Status4xx != 44 || b[0].Status5xx != 22 || b[0].Covered != 60 {
		t.Fatalf("bucket %+v: the counts keep every row", b[0])
	}
	if r, ok := b[0].Rate(); !ok || r != 1 {
		t.Errorf("rate %v (%v), want 1: 60 requests over the measured 60 s", r, ok)
	}
	if e, ok := b[0].ErrorsPerMinute(); !ok || e != 6 {
		t.Errorf("errors per minute %v (%v), want 6: the measured minute's 4 + 2", e, ok)
	}
	if b, _ := s.Series(context.Background(), "shop", "api", 660, 1, 60); b[0].Requests != 600 {
		t.Fatalf("unmeasured bucket %+v", b[0])
	} else if _, ok := b[0].Rate(); ok {
		t.Error("a bucket with no measured minute has no rate")
	} else if _, ok := b[0].ErrorsPerMinute(); ok {
		t.Error("a bucket with no measured minute has no error rate")
	}
}

// A database outage longer than the minutes a failed write keeps: a minute is marked only when its rows
// are written with it, so no minute reads as measured with requests missing.
func TestHistoryLongOutageMarksOnlyMinutesWithTheirRows(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0)
	h, s := newTestHistory(t, db, &c, nil)
	k := Key{App: "shop", Service: "api"}
	if _, err := db.Exec(`ALTER TABLE edge_metrics RENAME TO edge_metrics_away`); err != nil {
		t.Fatal(err)
	}
	for i := range 15 {
		c.set(m0.Add(time.Duration(i)*time.Minute + 5*time.Second))
		h.Record(k, 200, 5, false)
		c.add(57 * time.Second) // 2 s past the next minute
		if err := s.Flush(context.Background(), false); err == nil {
			t.Fatal("flush into a missing table succeeded")
		}
	}
	if _, err := db.Exec(`ALTER TABLE edge_metrics_away RENAME TO edge_metrics`); err != nil {
		t.Fatal(err)
	}
	h.Record(k, 200, 5, false) // m0+900
	c.add(time.Minute)         // m0+962
	if err := s.Flush(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	got, req := minuteCoverage(t, s, m0.Unix(), 17)
	for i := range got {
		kept := i >= 5 && i <= 15 // the newest maxClosedMinutes minutes of the outage, and the one after it
		if wantReq, wantCov := map[bool]uint64{true: 1}[kept], map[bool]int64{true: 60}[kept]; req[i] != wantReq || got[i] != wantCov {
			t.Errorf("minute m0+%d: %d requests, covered %d; want %d and %d", i, req[i], got[i], wantReq, wantCov)
		}
	}
}

// A writer that did not flush for longer than the recorder keeps closed minutes (Mooring paused): no
// minute since its last look is measured, the minutes the recorder kept are written, and measuring
// starts again with the first whole minute after the late look.
func TestHistoryStalledWriterMarksNoMinuteItDidNotWatch(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0)
	h, s := newTestHistory(t, db, &c, nil)
	k := Key{App: "shop", Service: "api"}
	for i := range 15 {
		c.set(m0.Add(time.Duration(i)*time.Minute + 5*time.Second))
		h.Record(k, 200, 5, false)
	}
	for _, sec := range []time.Duration{902, 962, 1022} {
		c.set(m0.Add(sec * time.Second))
		if err := s.Flush(context.Background(), false); err != nil {
			t.Fatal(err)
		}
	}
	if h.Dropped() != 5 {
		t.Fatalf("dropped %d, want the 5 oldest minutes' requests", h.Dropped())
	}
	got, req := minuteCoverage(t, s, m0.Unix(), 17)
	for i := range got {
		kept := i >= 5 && i <= 14
		if wantReq, wantCov := map[bool]uint64{true: 1}[kept], map[bool]int64{true: 60}[i == 16]; req[i] != wantReq || got[i] != wantCov {
			t.Errorf("minute m0+%d: %d requests, covered %d; want %d and %d", i, req[i], got[i], wantReq, wantCov)
		}
	}
}

// Run looks at the access log when it starts, so the first whole minute after the start is measured;
// the start minute is not.
func TestHistoryRunMeasuresFromItsStart(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0.Add(50 * time.Second))
	h := NewHistory()
	h.now = c.now
	s := NewHistoryStore(db, h, 7*24*time.Hour, nil, nil)
	s.now = c.now
	k := Key{App: "shop", Service: "api"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	s.wait = func(time.Time) time.Duration {
		calls++ // Run's goroutine only
		switch calls {
		case 1:
			c.add(5 * time.Second)
			h.Record(k, 200, 5, false) // m0+55: the start minute
			c.set(m0.Add(62 * time.Second))
		case 2:
			h.Record(k, 200, 5, false) // m0+62
			c.set(m0.Add(122 * time.Second))
		default:
			cancel()
		}
		return time.Millisecond
	}
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	got, req := minuteCoverage(t, s, m0.Unix(), 3)
	if got[0] != 0 || got[1] != 60 || got[2] != 0 || req[0] != 1 || req[1] != 1 {
		t.Errorf("covered %v requests %v, want [0 60 0] (start minute, first whole minute, open) and [1 1 0]", got, req)
	}
}
