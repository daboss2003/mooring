package edgemetrics

import (
	"context"
	"log/slog"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/store"
)

func openHistDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// newTestHistory is a recorder and its store on one settable clock, started now as Run starts it (its
// first look at the access log).
func newTestHistory(t *testing.T, db *store.DB, c *clock, logOn func() bool) (*History, *HistoryStore) {
	t.Helper()
	h := NewHistory()
	h.now = c.now
	s := NewHistoryStore(db, h, 7*24*time.Hour, logOn, nil)
	s.now = c.now
	s.begin()
	return h, s
}

func countRows(t *testing.T, db *store.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The owner's test: a bucket's p95 is read from the merged histograms, never averaged from the
// minutes' own p95s. Minute A has 1000 requests at 10 ms, minute B 10 at 900 ms: the true p95 of the
// 1010 is 10 ms, the average of the two stored p95s is 455 ms.
func TestHistoryMergedP95IsTrue(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0) // recording starts on a minute boundary: m0 is a whole minute
	h, s := newTestHistory(t, db, &c, nil)
	c.add(5 * time.Second)
	k := Key{App: "shop", Service: "api"}
	for i := 0; i < 1000; i++ {
		h.Record(k, 200, 10, false)
	}
	c.add(time.Minute)
	if err := s.Flush(context.Background(), false); err != nil { // a look each minute, as Run takes them
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		h.Record(k, 200, 900, false)
	}
	c.add(time.Minute)
	if err := s.Flush(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	var p95a, p95b float64
	if err := db.QueryRow(`SELECT p95_ms FROM edge_metrics WHERE ts = ?`, m0.Unix()).Scan(&p95a); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT p95_ms FROM edge_metrics WHERE ts = ?`, m0.Unix()+60).Scan(&p95b); err != nil {
		t.Fatal(err)
	}
	if math.Abs(p95a-10)/10 > HistMaxRelErr || math.Abs(p95b-900)/900 > HistMaxRelErr {
		t.Fatalf("stored minute p95s %v and %v, want ≈10 and ≈900", p95a, p95b)
	}
	b, err := s.Series(context.Background(), "shop", "api", m0.Unix()-m0.Unix()%360, 1, 360)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := b[0].Quantile(0.95)
	if !ok || math.Abs(got-10)/10 > HistMaxRelErr {
		t.Fatalf("merged p95 = %v, want 10 ms ± %.1f%% (the average of the minute p95s is %v)", got, HistMaxRelErr*100, (p95a+p95b)/2)
	}
	if b[0].Requests != 1010 || b[0].Covered != 120 || b[0].MaxMs != 900 || b[0].Streams() != 0 {
		t.Fatalf("bucket %+v", b[0])
	}
	if r, ok := b[0].Rate(); !ok || math.Abs(r-1010.0/120) > 1e-9 {
		t.Fatalf("rate %v (%v), want requests over the measured seconds", r, ok)
	}
}

// Mooring restarts inside a minute: the shutdown flush wrote the minute's first part, and the new
// process's part is added to the stored row, not lost.
func TestHistoryRestartInsideAMinuteMerges(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0.Add(10 * time.Second))
	k := Key{App: "shop", Service: "api"}
	h1, s1 := newTestHistory(t, db, &c, nil)
	for i := 0; i < 5; i++ {
		h1.Record(k, 200, 10, false)
	}
	if err := s1.Flush(context.Background(), true); err != nil { // shutdown at m0+10s
		t.Fatal(err)
	}
	c.add(5 * time.Second) // restart, same minute
	h2, s2 := newTestHistory(t, db, &c, nil)
	for i := 0; i < 7; i++ {
		h2.Record(k, 503, 900, false)
	}
	c.add(time.Minute)
	if err := s2.Flush(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	var req, s5 int
	var p95, mx float64
	if err := db.QueryRow(`SELECT requests, status_5xx, p95_ms, max_ms FROM edge_metrics WHERE ts = ?`, m0.Unix()).Scan(&req, &s5, &p95, &mx); err != nil {
		t.Fatal(err)
	}
	if req != 12 || s5 != 7 || mx != 900 || math.Abs(p95-900)/900 > HistMaxRelErr {
		t.Fatalf("merged minute: requests %d 5xx %d p95 %v max %v", req, s5, p95, mx)
	}
}

func TestHistoryPruneCatchesUpAndRetention(t *testing.T) {
	db := openHistDB(t)
	var c clock
	c.set(time.Unix(1_800_000_000, 0))
	_, s := newTestHistory(t, db, &c, nil)
	old := c.now().Add(-8 * 24 * time.Hour).Unix()
	old -= old % 60
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2500; i++ {
		if _, err := tx.Exec(`INSERT INTO edge_metrics(project, service, ts, requests, hist) VALUES('a', 's', ?, 1, x'01')`, old-int64(i)*60); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO edge_metrics_minutes(ts) VALUES(?)`, old-int64(i)*60); err != nil {
			t.Fatal(err)
		}
	}
	recent := c.now().Add(-time.Hour).Unix()
	if _, err := tx.Exec(`INSERT INTO edge_metrics(project, service, ts, requests, hist) VALUES('a', 's', ?, 1, x'01')`, recent-recent%60); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO edge_metrics_minutes(ts) VALUES(?)`, recent-recent%60); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM edge_metrics`); n != 1 {
		t.Fatalf("%d rows left, want only the recent one", n)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM edge_metrics_minutes`); n != 1 {
		t.Fatalf("%d measured minutes left, want only the recent one", n)
	}
}

// A failed write keeps its rows and its measured minutes for the next flush.
func TestHistoryFailedWriteIsRetried(t *testing.T) {
	db := openHistDB(t)
	var c clock
	c.set(time.Unix(1_800_000_000, 0)) // a minute boundary
	h, s := newTestHistory(t, db, &c, nil)
	h.Record(Key{App: "shop", Service: "api"}, 200, 5, false)
	c.add(time.Minute)
	if _, err := db.Exec(`ALTER TABLE edge_metrics RENAME TO edge_metrics_away`); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background(), false); err == nil {
		t.Fatal("flush into a missing table succeeded")
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM edge_metrics_minutes`); n != 0 {
		t.Fatalf("a failed write stored %d measured minutes", n)
	}
	if _, err := db.Exec(`ALTER TABLE edge_metrics_away RENAME TO edge_metrics`); err != nil {
		t.Fatal(err)
	}
	c.add(time.Minute)
	if err := s.Flush(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, db, `SELECT COALESCE(SUM(requests), 0) FROM edge_metrics`); n != 1 {
		t.Fatalf("after the retry: %d requests stored, want 1", n)
	}
	// The minute of the failed flush is measured too (written by the retry).
	if n := countRows(t, db, `SELECT COUNT(*) FROM edge_metrics_minutes`); n != 2 {
		t.Fatalf("%d measured minutes, want 2", n)
	}
}

// App delete: every stored row of the app, in bounded statements; another app with a similar name and
// the global measured minutes are kept.
func TestHistoryDeleteAppRemovesStoredRows(t *testing.T) {
	db := openHistDB(t)
	var c clock
	c.set(time.Unix(1_800_000_000, 0))
	_, s := newTestHistory(t, db, &c, nil)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2500; i++ {
		if _, err := tx.Exec(`INSERT INTO edge_metrics(project, service, ts, requests, hist) VALUES('gone', ?, ?, 1, x'01')`, []string{"api", "web"}[i%2], int64(i)*60); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(`INSERT INTO edge_metrics(project, service, ts, requests, hist) VALUES('gone-2', 'api', 0, 1, x'01')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO edge_metrics_minutes(ts) VALUES(0)`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteApp(context.Background(), "gone"); err != nil {
		t.Fatal(err)
	}
	gone := countRows(t, db, `SELECT COUNT(*) FROM edge_metrics WHERE project = 'gone'`)
	other := countRows(t, db, `SELECT COUNT(*) FROM edge_metrics WHERE project = 'gone-2'`)
	minutes := countRows(t, db, `SELECT COUNT(*) FROM edge_metrics_minutes`)
	if gone != 0 || other != 1 || minutes != 1 {
		t.Fatalf("after delete: gone %d (want 0), other app %d (want 1), measured minutes %d (want 1)", gone, other, minutes)
	}
	var nilStore *HistoryStore
	if err := nilStore.DeleteApp(context.Background(), "gone"); err != nil {
		t.Errorf("a nil store deletes nothing: %v", err)
	}
}

// App delete racing a flush: none of the deleted app's requests is ever written, and a late access-log
// line for it (the host index refreshes every 15 s) is not recorded either.
func TestHistoryDeleteAppVsFlush(t *testing.T) {
	db := openHistDB(t)
	for round := 0; round < 20; round++ {
		if _, err := db.Exec(`DELETE FROM edge_metrics`); err != nil {
			t.Fatal(err)
		}
		var c clock
		c.set(time.Unix(1_800_000_000, 0))
		h, s := newTestHistory(t, db, &c, nil)
		for i := 0; i < 50; i++ {
			h.Record(Key{App: "gone", Service: "api"}, 200, 5, false)
			h.Record(Key{App: "kept", Service: "api"}, 200, 5, false)
		}
		c.add(time.Minute)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = s.Flush(context.Background(), false) }()
		go func() { defer wg.Done(); _ = s.DeleteApp(context.Background(), "gone") }()
		wg.Wait()
		h.Record(Key{App: "gone", Service: "api"}, 200, 5, false) // a late line, before the index refresh
		c.add(time.Minute)
		if err := s.Flush(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		gone := countRows(t, db, `SELECT COUNT(*) FROM edge_metrics WHERE project = 'gone'`)
		kept := countRows(t, db, `SELECT COUNT(*) FROM edge_metrics WHERE project = 'kept'`)
		if gone != 0 || kept != 1 {
			t.Fatalf("round %d: gone rows %d (want 0), kept rows %d (want 1)", round, gone, kept)
		}
	}
}

// App delete also drops the app's rows a failed write kept for the next flush.
func TestHistoryDeleteAppDropsPending(t *testing.T) {
	db := openHistDB(t)
	var c clock
	c.set(time.Unix(1_800_000_000, 0))
	h, s := newTestHistory(t, db, &c, nil)
	h.Record(Key{App: "gone", Service: "api"}, 200, 5, false)
	h.Record(Key{App: "kept", Service: "api"}, 200, 5, false)
	c.add(time.Minute)
	if _, err := db.Exec(`ALTER TABLE edge_metrics RENAME TO edge_metrics_away`); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background(), false); err == nil {
		t.Fatal("flush into a missing table succeeded")
	}
	if _, err := db.Exec(`ALTER TABLE edge_metrics_away RENAME TO edge_metrics`); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteApp(context.Background(), "gone"); err != nil {
		t.Fatal(err)
	}
	c.add(time.Minute)
	if err := s.Flush(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	gone := countRows(t, db, `SELECT COUNT(*) FROM edge_metrics WHERE project = 'gone'`)
	kept := countRows(t, db, `SELECT COALESCE(SUM(requests), 0) FROM edge_metrics WHERE project = 'kept'`)
	if gone != 0 || kept != 1 {
		t.Fatalf("gone rows %d (want 0), kept requests %d (want 1)", gone, kept)
	}
}

func TestHistorySeriesCoverageAndStreams(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0)
	h, s := newTestHistory(t, db, &c, nil)
	c.add(10 * time.Second)
	k := Key{App: "shop", Service: "ws"}
	h.Record(k, 101, 600000, true)
	h.Record(k, 200, 900000, true)
	c.add(time.Minute) // m0+70
	if err := s.Flush(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	b, err := s.Series(context.Background(), "shop", "ws", m0.Unix()-120, 4, 60)
	if err != nil {
		t.Fatal(err)
	}
	// buckets: m0-120, m0-60 (before recording started: not measured), m0 (measured), m0+60 (open)
	want := []int64{0, 0, 60, 0}
	for i := range b {
		if b[i].T != m0.Unix()-120+int64(i)*60 || b[i].Covered != want[i] {
			t.Errorf("bucket %d: t %d covered %d, want t %d covered %d", i, b[i].T, b[i].Covered, m0.Unix()-120+int64(i)*60, want[i])
		}
	}
	if b[2].Requests != 2 || b[2].Streams() != 2 || b[2].MaxMs != 0 {
		t.Errorf("stream bucket %+v", b[2])
	}
	if _, ok := b[2].Quantile(0.95); ok {
		t.Error("streams only: p95 must be absent")
	}
	if r, ok := b[2].Rate(); !ok || r != 2.0/60 {
		t.Errorf("streams count toward the rate: %v %v", r, ok)
	}
	if _, ok := b[0].Rate(); ok {
		t.Error("an unmeasured bucket has no rate")
	}
	var p95 *float64
	if err := db.QueryRow(`SELECT p95_ms FROM edge_metrics WHERE ts = ?`, m0.Unix()).Scan(&p95); err != nil || p95 != nil {
		t.Errorf("an untimed minute's p95_ms must be NULL: %v %v", p95, err)
	}
}

func TestHistoryLogOffAndDowntimeAreNotMeasured(t *testing.T) {
	db := openHistDB(t)
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0)
	var on atomic.Bool
	on.Store(true)
	h, s := newTestHistory(t, db, &c, on.Load)
	k := Key{App: "shop", Service: "api"}
	flush := func(s *HistoryStore, final bool) {
		t.Helper()
		if err := s.Flush(context.Background(), final); err != nil {
			t.Fatal(err)
		}
	}
	c.add(5 * time.Second)
	h.Record(k, 200, 5, false) // m0
	c.add(time.Minute)
	flush(s, false) // m0+65: marks m0
	c.add(time.Minute)
	flush(s, false) // m0+125: marks m0+60 (no traffic: measured zero)
	on.Store(false)
	c.add(time.Minute)
	flush(s, false) // m0+185: m0+120 not measured (log off)
	on.Store(true)
	for range 3 {
		c.add(time.Minute)
		flush(s, false) // m0+245 (on from here), m0+305, m0+365 (marks m0+300)
	}
	c.add(15 * time.Second)
	h.Record(k, 200, 5, false)
	flush(s, true) // shutdown at m0+380: m0+360 is not a whole minute
	// Mooring is down until m0+425, when a new process starts inside m0+420.
	c.set(m0.Add(425 * time.Second))
	h2, s2 := newTestHistory(t, db, &c, nil)
	h2.Record(k, 200, 5, false)
	c.add(time.Minute)
	flush(s2, false) // m0+485: m0+420 is the start minute
	c.add(time.Minute)
	flush(s2, false) // m0+545: marks m0+480
	b, err := s2.Series(context.Background(), "shop", "api", m0.Unix(), 10, 60)
	if err != nil {
		t.Fatal(err)
	}
	want := []int64{60, 60, 0, 0, 0, 60, 0, 0, 60, 0}
	why := []string{"measured", "measured, no traffic", "log off", "turned on inside it or later", "on only from a look inside it",
		"measured", "Mooring stopped inside it", "Mooring started inside it", "measured", "open"}
	for i := range b {
		if b[i].Covered != want[i] {
			t.Errorf("minute +%d: covered %d, want %d (%s)", i, b[i].Covered, want[i], why[i])
		}
	}
	if b[6].Requests != 1 || b[7].Requests != 1 {
		t.Errorf("the stop and start minutes' requests are stored: %d and %d", b[6].Requests, b[7].Requests)
	}
	// pruned with the rows
	c.add(8 * 24 * time.Hour)
	flush(s2, false)
	if n := countRows(t, db, `SELECT COUNT(*) FROM edge_metrics_minutes WHERE ts < ?`, c.now().Add(-7*24*time.Hour).Unix()); n != 0 {
		t.Errorf("%d measured minutes older than the retention kept", n)
	}
}

// Without the edge (rec nil) the store records nothing, marks no minute, and still prunes.
func TestHistoryWithoutEdgeOnlyPrunes(t *testing.T) {
	db := openHistDB(t)
	var c clock
	c.set(time.Unix(1_800_000_000, 0))
	s := NewHistoryStore(db, nil, 7*24*time.Hour, nil, nil)
	s.now = c.now
	if s.Recording() {
		t.Error("no recorder: not recording")
	}
	old := c.now().Add(-8*24*time.Hour).Unix() / 60 * 60
	if _, err := db.Exec(`INSERT INTO edge_metrics(project, service, ts, requests, hist) VALUES('a', 's', ?, 1, x'01')`, old); err != nil {
		t.Fatal(err)
	}
	c.add(3 * time.Minute)
	if err := s.Flush(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM edge_metrics`) + countRows(t, db, `SELECT COUNT(*) FROM edge_metrics_minutes`); n != 0 {
		t.Errorf("%d rows left", n)
	}
	if !NewHistoryStore(db, NewHistory(), time.Hour, nil, nil).Recording() {
		t.Error("with a recorder: recording")
	}
	if r := NewHistoryStore(db, nil, 0, nil, nil).retention; r != 7*24*time.Hour {
		t.Errorf("a zero retention must not prune every row: %v", r)
	}
}

// Requests the recorder had to leave out are reported in the log (at most once every 10 minutes).
func TestHistoryRunWarnsAboutDroppedRequests(t *testing.T) {
	db := openHistDB(t)
	h := NewHistory()
	var buf syncBuffer
	s := NewHistoryStore(db, h, 7*24*time.Hour, nil, slog.New(slog.NewTextHandler(&buf, nil)))
	s.wait = func(time.Time) time.Duration { return 10 * time.Millisecond }
	for i := 0; i < maxHistoryKeys+3; i++ {
		h.Record(Key{App: "a", Service: string(rune(0x4e00 + i))}, 200, 1, false)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(buf.String(), "requests not recorded") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if out := buf.String(); !strings.Contains(out, "requests not recorded") || !strings.Contains(out, "3 requests left out") {
		t.Fatalf("log: %s", out)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (w *syncBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *syncBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

func TestHistoryRunJoinsAndWritesOpenMinute(t *testing.T) {
	db := openHistDB(t)
	h := NewHistory()
	s := NewHistoryStore(db, h, 7*24*time.Hour, nil, nil)
	s.wait = func(time.Time) time.Duration { return 20 * time.Millisecond }
	h.Record(Key{App: "shop", Service: "api"}, 200, 5, false)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	time.Sleep(60 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(6 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if n := countRows(t, db, `SELECT COALESCE(SUM(requests), 0) FROM edge_metrics`); n != 1 {
		t.Fatalf("requests written %d, want 1 (the open minute at shutdown)", n)
	}
}

// A stored histogram that can't be read still counts its requests; only its latency is left out.
func TestHistorySeriesMalformedBlob(t *testing.T) {
	db := openHistDB(t)
	var c clock
	c.set(time.Unix(1_800_000_000, 0))
	_, s := newTestHistory(t, db, &c, nil)
	if _, err := db.Exec(`INSERT INTO edge_metrics(project, service, ts, requests, status_5xx, max_ms, hist) VALUES('shop', 'api', 600, 9, 2, 40, x'02')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO edge_metrics(project, service, ts, requests, max_ms, hist) VALUES('shop', 'api', 660, 1, 7, x'011101')`); err != nil {
		t.Fatal(err)
	}
	b, err := s.Series(context.Background(), "shop", "api", 600, 1, 120)
	if err != nil {
		t.Fatal(err)
	}
	if b[0].Requests != 10 || b[0].Status5xx != 2 || b[0].MaxMs != 7 || b[0].Hist.Total() != 1 {
		t.Fatalf("bucket %+v, want 10 requests, 2 5xx, latency from the readable row only", b[0])
	}
	// The other service's rows are not in this series.
	if b, _ := s.Series(context.Background(), "shop", "web", 600, 1, 120); b[0].Requests != 0 {
		t.Errorf("another service's rows: %+v", b[0])
	}
}

func TestHistorySeriesArgs(t *testing.T) {
	db := openHistDB(t)
	s := NewHistoryStore(db, NewHistory(), time.Hour, nil, nil)
	ctx := context.Background()
	for _, c := range []struct {
		name string
		from int64
		n    int
		step int64
	}{
		{"step not a multiple of 60", 0, 10, 90},
		{"step zero", 0, 10, 0},
		{"negative step", 0, 10, -60},
		{"from not on the step", 60, 10, 120},
		{"n zero", 0, 0, 60},
		{"n negative", 0, -1, 60},
		{"n too large", 0, maxSeriesPoints + 1, 60},
		{"span overflows", math.MaxInt64 - math.MaxInt64%60 - 60, 2, 60},
		{"step too large", 0, 1, maxSeriesStep + 60},
	} {
		if b, err := s.Series(ctx, "shop", "api", c.from, c.n, c.step); err == nil {
			t.Errorf("%s: accepted (%d buckets)", c.name, len(b))
		}
	}
	if b, err := s.Series(ctx, "shop", "api", 0, maxSeriesPoints, 60); err != nil || len(b) != maxSeriesPoints {
		t.Errorf("the largest series: %d buckets, %v", len(b), err)
	}
	if b, err := s.Series(ctx, "shop", "api", -7200, 2, 3600); err != nil || len(b) != 2 || b[1].T != -3600 {
		t.Errorf("a negative start on the step: %v %v", b, err)
	}
}
