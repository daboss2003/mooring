package edgemetrics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daboss2003/mooring/internal/store"
)

// HistoryStore writes the recorder's closed minutes to edge_metrics once a minute, prunes rows older
// than the retention, deletes an app's rows, and reads a service's history for the service page.
type HistoryStore struct {
	db        *store.DB
	rec       *History    // nil when Mooring doesn't own the edge: Run then only prunes
	logOn     func() bool // whether Caddy's access log is on; nil = always
	retention time.Duration
	log       *slog.Logger
	now       func() time.Time
	wait      func(now time.Time) time.Duration // until the next flush

	mu           sync.Mutex   // one flush, or one app delete's in-memory part, at a time
	pending      []MinuteRow  // drained rows whose write failed; written at the next flush
	pendingMarks []int64      // measured minutes of a failed write; written at the next flush, with their rows
	onFrom       int64        // the access log was on at every look since this time (unix s); 0 = off at the last look
	lastLook     int64        // when the latest look started (unix s, rounded up); looks never move back
	decided      int64        // every minute before this one is decided, measured or not (unix s)
	stepped      []int64      // minutes the clock stepped back in that the recorder handed over and no look decided yet, oldest first
	warnedAt     atomic.Int64 // unix seconds of the last warning (Run and the page's reads both warn)
	droppedSeen  uint64       // rec.Dropped() at the last check; Run's goroutine only
}

// Bounds of one flush's retention prune: a statement deletes at most pruneBatch rows (about 8 ms
// measured), and a flush runs at most pruneMaxBatches of them, so a lowered retention is caught up
// at 30 000 rows a minute without holding the database connection for long.
const (
	pruneBatch      = 1000
	pruneMaxBatches = 30
	flushTimeout    = 20 * time.Second
	finalTimeout    = 5 * time.Second
	forgetFor       = 2 * time.Minute
)

// maxLookGap is the most seconds between two looks at the access log (one flush period, with slack)
// for the minutes between them to count as watched.
const maxLookGap = 75

// NewHistoryStore returns the writer/reader of edge_metrics. rec is nil when Mooring doesn't own the
// edge; logOn reports whether Caddy's access log is on (nil: always). A retention ≤ 0 is the
// monitor.metrics_retention default, 7 days (config never passes one; a zero would prune every row).
func NewHistoryStore(db *store.DB, rec *History, retention time.Duration, logOn func() bool, log *slog.Logger) *HistoryStore {
	if retention <= 0 {
		retention = 7 * 24 * time.Hour
	}
	return &HistoryStore{db: db, rec: rec, logOn: logOn, retention: retention, log: log, now: time.Now, wait: untilNextFlush}
}

// untilNextFlush is the time to 2 s past the next minute boundary.
func untilNextFlush(now time.Time) time.Duration {
	return now.Truncate(time.Minute).Add(time.Minute + 2*time.Second).Sub(now)
}

// Recording reports whether the edge feeds this store (Mooring owns the edge).
func (s *HistoryStore) Recording() bool { return s != nil && s.rec != nil }

// Run flushes once a minute until ctx ends, then writes what is left (the open minute included) on a
// detached, bounded context, and returns. Serve joins it before closing the database. Its first look at
// the access log is when it starts: the first whole minute after that can count as measured (see
// decideLocked).
func (s *HistoryStore) Run(ctx context.Context) {
	s.begin()
	for {
		t := time.NewTimer(s.wait(s.now()))
		select {
		case <-ctx.Done():
			t.Stop()
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalTimeout)
			if err := s.Flush(fctx, true); err != nil {
				s.warn("edge request history: could not write the last minutes at shutdown", err)
			}
			cancel()
			return
		case <-t.C:
			fctx, cancel := context.WithTimeout(ctx, flushTimeout)
			if err := s.Flush(fctx, false); err != nil {
				s.warn("edge request history: could not write; retrying next minute", err)
			}
			cancel()
			if d := s.rec.Dropped(); d > s.droppedSeen {
				s.warn("edge request history: requests not recorded", fmt.Errorf("%d requests left out (more than %d services in a minute, or more than %d minutes not written)", d-s.droppedSeen, maxHistoryKeys, maxClosedMinutes))
				s.droppedSeen = d
			}
		}
	}
}

func (s *HistoryStore) warn(msg string, err error) {
	if s.log == nil {
		return
	}
	now, last := s.now().Unix(), s.warnedAt.Load()
	if now-last >= 600 && s.warnedAt.CompareAndSwap(last, now) {
		s.log.Warn(msg, "err", err)
	}
}

const insertMinute = `INSERT INTO edge_metrics(project, service, ts, requests, status_4xx, status_5xx, p50_ms, p95_ms, p99_ms, max_ms, hist)
	VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(project, service, ts) DO NOTHING`

const pruneOld = `DELETE FROM edge_metrics WHERE (project, service, ts) IN
	(SELECT project, service, ts FROM edge_metrics WHERE ts < ? ORDER BY ts LIMIT ?)`

const pruneOldMinutes = `DELETE FROM edge_metrics_minutes WHERE ts IN
	(SELECT ts FROM edge_metrics_minutes WHERE ts < ? ORDER BY ts LIMIT ?)`

const markMinute = `INSERT INTO edge_metrics_minutes(ts) VALUES(?) ON CONFLICT(ts) DO NOTHING`

// begin is the first look at the access log, when Run starts.
func (s *HistoryStore) begin() {
	if s.rec == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at := s.now()
	on := s.logOn == nil || s.logOn()
	s.lookLocked(on, ceilUnix(at), ceilUnix(s.now()))
}

// lookLocked records one look at the access log: logOn was called at at and returned at to (unix
// seconds, rounded up). It returns whether the look counts as on.
func (s *HistoryStore) lookLocked(on bool, at, to int64) bool {
	if at < s.lastLook {
		// Intentional: the clock stepped back. The look counts as off and takes the last look's time,
		// so measuring starts again only from a look the clock reads at or after that one.
		on, at = false, s.lastLook
	}
	late := at-s.lastLook > maxLookGap
	s.lastLook = at
	switch {
	case !on:
		s.onFrom = 0
	case s.onFrom == 0 || late:
		// The run of on looks starts when this look's read returned (logOn can wait for the database).
		// After a late look (Mooring paused or starved of CPU) the minutes since the last look were not
		// watched.
		s.onFrom = max(at, to)
	}
	return on
}

// decideLocked decides every minute before hi (a minute start) that no flush has decided yet, and
// returns the measured ones. A minute is measured when Mooring looked at the access log at or before
// its start (Run's first look, or a flush) and found it on at every look since, this one included, with
// no two looks more than maxLookGap apart: the log was on for all of it. So the minutes Mooring starts
// or stops in, those the log may have been turned on or off in, and those between two looks too far
// apart are not. Minutes before keep are not either (their rows may have been dropped), nor those in
// stepped (the clock stepped back in them: their rows hold more than 60 s).
func (s *HistoryStore) decideLocked(on bool, hi, keep int64, stepped []int64) []int64 {
	lo := max(s.decided, keep, ceilMinute(s.onFrom))
	s.decided = max(s.decided, hi)
	if !on {
		return nil
	}
	var marks []int64
	for m := lo; m < hi; m += 60 {
		if !slices.Contains(stepped, m) {
			marks = append(marks, m)
		}
	}
	return marks
}

func ceilMinute(t int64) int64 {
	if r := t % 60; r > 0 {
		return t + 60 - r
	}
	return t
}

// ceilUnix is t in unix seconds, a fraction of a second rounded up: a look at m+0.9 s is not at or
// before minute m's start.
func ceilUnix(t time.Time) int64 {
	if t.Nanosecond() > 0 {
		return t.Unix() + 1
	}
	return t.Unix()
}

// Flush writes the closed minutes (and with final the open one) in one transaction together with the
// minutes it finds measured and one bounded prune, then catches up a prune backlog. The rows and
// measured minutes of a failed write are kept for the next flush, at most maxClosedMinutes minutes of
// them.
func (s *HistoryStore) Flush(ctx context.Context, final bool) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at := s.now()
	// Intentional: logOn reads the database (the scaling policies), so it runs before the transaction.
	on := s.rec != nil && (s.logOn == nil || s.logOn())
	now := s.now()
	rows, through, stepped := s.rec.drain(now, final)
	rows = append(s.pending, rows...)
	s.pending = nil
	cutoff := now.Add(-s.retention).Unix()
	marks := s.pendingMarks
	s.pendingMarks = nil
	var keep int64 // the oldest minute whose rows a failed write keeps
	if s.rec != nil {
		on = s.lookLocked(on, ceilUnix(at), ceilUnix(now))
		// The newest minute this flush can hold rows of: the last closed one, or with final the open
		// one, which is never measured (Mooring stops inside it).
		hi := through - through%60
		last := hi - 60
		if final {
			last = hi
		}
		keep = last - (maxClosedMinutes-1)*60
		// Intentional: the look decides only the minutes that ended by the time it started (logOn can
		// wait for the database). The rows of the later ones are written now and the next look decides
		// their minutes.
		started := at.Unix()
		stepped = append(s.stepped, stepped...)
		// Intentional: the minutes are decided by this look even when the write below fails: the
		// measured ones wait in pendingMarks, and an off look is never undone by a later on look.
		marks = append(marks, s.decideLocked(on, min(hi, started-started%60), keep, stepped)...)
		// The stepped minutes this look did not decide (they ended after it started) wait for the next
		// look, which decides them not measured. One older than keep can't be measured by any look.
		s.stepped = nil
		for _, m := range stepped {
			if m >= s.decided && m >= keep {
				s.stepped = append(s.stepped, m)
			}
		}
	}

	pruned, err := s.writeLocked(ctx, rows, marks, cutoff)
	if err != nil {
		s.pending = keepNewest(rows, maxClosedMinutes)
		// keepNewest keeps every row from keep on (the newest row is at most last), so each kept
		// mark is still written with all its rows.
		for _, m := range marks {
			if m >= keep {
				s.pendingMarks = append(s.pendingMarks, m)
			}
		}
		return err
	}
	for i := 1; pruned == pruneBatch && i < pruneMaxBatches; i++ {
		res, perr := s.db.ExecContext(ctx, pruneOld, cutoff, pruneBatch)
		if perr != nil {
			return perr
		}
		pruned, _ = res.RowsAffected()
		if res, perr = s.db.ExecContext(ctx, pruneOldMinutes, cutoff, pruneBatch); perr != nil {
			return perr
		}
		if n, _ := res.RowsAffected(); n == pruneBatch {
			pruned = pruneBatch
		}
	}
	return nil
}

func (s *HistoryStore) writeLocked(ctx context.Context, rows []MinuteRow, marks []int64, cutoff int64) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	for i := range rows {
		r := &rows[i]
		blob, _ := r.Hist.MarshalBinary()
		var p50, p95, p99, mx sql.NullFloat64
		if r.Timed() {
			p50 = quantileCol(&r.Hist, 0.50, r.MaxMs)
			p95 = quantileCol(&r.Hist, 0.95, r.MaxMs)
			p99 = quantileCol(&r.Hist, 0.99, r.MaxMs)
			mx = sql.NullFloat64{Float64: r.MaxMs, Valid: true}
		}
		res, err := tx.ExecContext(ctx, insertMinute, r.App, r.Service, r.Minute, r.Requests, r.Status4xx, r.Status5xx,
			p50, p95, p99, mx, blob)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			// The minute is already stored: Mooring restarted inside it (the shutdown flush wrote its
			// first part). Add this part to it.
			if err := mergeMinuteTx(ctx, tx, r); err != nil {
				return 0, err
			}
		}
	}
	for _, m := range marks {
		if _, err := tx.ExecContext(ctx, markMinute, m); err != nil {
			return 0, err
		}
	}
	res, err := tx.ExecContext(ctx, pruneOld, cutoff, pruneBatch)
	if err != nil {
		return 0, err
	}
	pruned, _ := res.RowsAffected()
	res, err = tx.ExecContext(ctx, pruneOldMinutes, cutoff, pruneBatch)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == pruneBatch {
		pruned = pruneBatch // more to catch up
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	committed = true
	return pruned, nil
}

// mergeMinuteTx adds r to the stored row of the same service and minute. The read is a single row,
// scanned before the update runs (one connection: no statement while rows are open).
func mergeMinuteTx(ctx context.Context, tx *sql.Tx, r *MinuteRow) error {
	var req, s4, s5 int64
	var mx sql.NullFloat64
	var blob []byte
	if err := tx.QueryRowContext(ctx, `SELECT requests, status_4xx, status_5xx, max_ms, hist FROM edge_metrics
		WHERE project = ? AND service = ? AND ts = ?`, r.App, r.Service, r.Minute).Scan(&req, &s4, &s5, &mx, &blob); err != nil {
		return err
	}
	m := *r
	m.Requests = satAdd(m.Requests, req)
	m.Status4xx = satAdd(m.Status4xx, s4)
	m.Status5xx = satAdd(m.Status5xx, s5)
	var old Histogram
	if old.UnmarshalBinary(blob) == nil { // Intentional: a malformed stored histogram is replaced, not fatal
		m.Hist.Merge(&old)
		if mx.Valid && mx.Float64 > m.MaxMs {
			m.MaxMs = mx.Float64
		}
	}
	nb, _ := m.Hist.MarshalBinary()
	var p50, p95, p99, mxo sql.NullFloat64
	if m.Timed() {
		p50 = quantileCol(&m.Hist, 0.50, m.MaxMs)
		p95 = quantileCol(&m.Hist, 0.95, m.MaxMs)
		p99 = quantileCol(&m.Hist, 0.99, m.MaxMs)
		mxo = sql.NullFloat64{Float64: m.MaxMs, Valid: true}
	}
	_, err := tx.ExecContext(ctx, `UPDATE edge_metrics SET requests = ?, status_4xx = ?, status_5xx = ?, p50_ms = ?, p95_ms = ?,
		p99_ms = ?, max_ms = ?, hist = ? WHERE project = ? AND service = ? AND ts = ?`,
		m.Requests, m.Status4xx, m.Status5xx, p50, p95, p99, mxo, nb, r.App, r.Service, r.Minute)
	return err
}

func satAdd(a uint32, b int64) uint32 {
	if s := int64(a) + max(b, 0); s < math.MaxUint32 {
		return uint32(s) // #nosec G115 -- 0 <= s < MaxUint32: a is a uint32 and b is clamped to >= 0
	}
	return math.MaxUint32
}

func quantileCol(h *Histogram, q, maxMs float64) sql.NullFloat64 {
	v, ok := h.Quantile(q, maxMs)
	return sql.NullFloat64{Float64: v, Valid: ok}
}

// keepNewest keeps the rows of the newest n minutes.
func keepNewest(rows []MinuteRow, n int) []MinuteRow {
	if len(rows) == 0 {
		return nil
	}
	var newest int64
	for _, r := range rows {
		newest = max(newest, r.Minute)
	}
	out := rows[:0]
	for _, r := range rows {
		if r.Minute > newest-int64(n)*60 {
			out = append(out, r)
		}
	}
	return out
}

// DeleteApp deletes everything recorded for app: in memory (and its requests for the next
// forgetFor), the rows of a failed write, and its edge_metrics rows, a bounded statement at a time.
func (s *HistoryStore) DeleteApp(ctx context.Context, app string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock() // a flush in progress commits first, so none of app's rows is written after the delete
	s.rec.Forget(app, s.now().Add(forgetFor))
	kept := s.pending[:0]
	for _, r := range s.pending {
		if r.App != app {
			kept = append(kept, r)
		}
	}
	s.pending = kept
	s.mu.Unlock()
	for {
		res, err := s.db.ExecContext(ctx, `DELETE FROM edge_metrics WHERE (project, service, ts) IN
			(SELECT project, service, ts FROM edge_metrics WHERE project = ? LIMIT ?)`, app, pruneBatch)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n < pruneBatch {
			return nil
		}
	}
}

// Bucket is one display bucket of a service's request history.
type Bucket struct {
	T         int64 // bucket start, unix seconds
	Covered   int64 // seconds of the bucket inside recorded history; 0 = not measured
	Requests  uint64
	Status4xx uint64
	Status5xx uint64
	MaxMs     float64
	Hist      Histogram

	measuredRequests uint64 // the requests of the bucket's measured minutes
	measuredErrors   uint64 // their 4xx and 5xx responses
}

// Rate is requests per second over the bucket's measured minutes; false when none is measured. A minute
// that is not measured adds to Requests but not here: it can have a row (Mooring started or stopped
// inside it, or the access log was turned on or off) and no measured seconds.
func (b *Bucket) Rate() (float64, bool) {
	if b.Covered <= 0 {
		return 0, false
	}
	return float64(b.measuredRequests) / float64(b.Covered), true
}

// ErrorsPerMinute is 4xx and 5xx responses per measured minute, counted as Rate counts requests; false
// when no minute of the bucket is measured.
func (b *Bucket) ErrorsPerMinute() (float64, bool) {
	if b.Covered <= 0 {
		return 0, false
	}
	return float64(b.measuredErrors) * 60 / float64(b.Covered), true
}

// Quantile is the q-quantile of the bucket's timed requests; false when it had none.
func (b *Bucket) Quantile(q float64) (float64, bool) { return b.Hist.Quantile(q, b.MaxMs) }

// Streams is the bucket's WebSocket and event-stream requests (counted, not timed).
func (b *Bucket) Streams() uint64 {
	t := b.Hist.Total()
	if t >= b.Requests {
		return 0
	}
	return b.Requests - t
}

// Bounds of a Series: at most maxSeriesPoints buckets, each at most maxSeriesStep seconds.
const (
	maxSeriesPoints = 20000
	maxSeriesStep   = 366 * 24 * 3600
)

var errSeriesArgs = errors.New("edgemetrics: a series needs 0 < n ≤ 20000 buckets of a step that is a multiple of 60 (at most 366 days), from a multiple of the step")

// Series reads one service's history as n buckets of step seconds (a multiple of 60) from from (a
// multiple of step). A bucket's Covered is 60 s per measured minute in it (edge_metrics_minutes), and
// each row is joined to its minute's mark for Rate and ErrorsPerMinute. Two statements, each read to
// the end and closed before the next (one database connection).
func (s *HistoryStore) Series(ctx context.Context, app, service string, from int64, n int, step int64) ([]Bucket, error) {
	if s == nil {
		return nil, errors.New("edgemetrics: no request history store")
	}
	if n <= 0 || n > maxSeriesPoints || step <= 0 || step%60 != 0 || step > maxSeriesStep || from%step != 0 ||
		from > math.MaxInt64-int64(n)*step {
		return nil, errSeriesArgs
	}
	out := make([]Bucket, n)
	for i := range out {
		out[i].T = from + int64(i)*step
	}
	end := from + int64(n)*step
	mins, err := s.db.QueryContext(ctx, `SELECT ts FROM edge_metrics_minutes WHERE ts >= ? AND ts < ?`, from, end)
	if err != nil {
		return nil, err
	}
	for mins.Next() {
		var ts int64
		if err := mins.Scan(&ts); err != nil {
			_ = mins.Close()
			return nil, err
		}
		out[(ts-from)/step].Covered += 60
	}
	if err := mins.Err(); err != nil {
		_ = mins.Close()
		return nil, err
	}
	_ = mins.Close()
	rows, err := s.db.QueryContext(ctx, `SELECT e.ts, e.requests, e.status_4xx, e.status_5xx, e.max_ms, e.hist, m.ts IS NOT NULL
		FROM edge_metrics e LEFT JOIN edge_metrics_minutes m ON m.ts = e.ts
		WHERE e.project = ? AND e.service = ? AND e.ts >= ? AND e.ts < ? ORDER BY e.ts`, app, service, from, end)
	if err != nil {
		return nil, err
	}
	var bad int
	for rows.Next() {
		var ts, req, s4, s5 int64
		var mx sql.NullFloat64
		var blob []byte
		var measured bool
		if err := rows.Scan(&ts, &req, &s4, &s5, &mx, &blob, &measured); err != nil {
			_ = rows.Close()
			return nil, err
		}
		b := &out[(ts-from)/step]
		b.Requests += uint64(max(req, 0))
		b.Status4xx += uint64(max(s4, 0))
		b.Status5xx += uint64(max(s5, 0))
		if measured {
			b.measuredRequests += uint64(max(req, 0))
			b.measuredErrors += uint64(max(s4, 0)) + uint64(max(s5, 0))
		}
		var h Histogram
		if err := h.UnmarshalBinary(blob); err != nil {
			bad++
			continue
		}
		b.Hist.Merge(&h)
		if mx.Valid && mx.Float64 > b.MaxMs {
			b.MaxMs = mx.Float64
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()
	if bad > 0 {
		s.warn("edge request history: some stored latency histograms could not be read", errors.New("malformed histogram"))
	}
	return out, nil
}
