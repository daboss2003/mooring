// Package cronstore persists the last-run time + outcome of each app's scheduled tasks, so the
// scheduler knows when a task is next due and a restart doesn't re-fire everything.
package cronstore

import (
	"context"
	"database/sql"
	"errors"

	"github.com/daboss2003/mooring/internal/store"
)

// Store records scheduled-task runs.
type Store struct{ db *store.DB }

// New builds a Store.
func New(db *store.DB) *Store { return &Store{db: db} }

// Run is one task's last-run bookkeeping.
type Run struct {
	LastRun int64
	LastOK  bool
}

// Get returns the last run for (slug, task); zero value (LastRun=0) if never run.
func (s *Store) Get(ctx context.Context, slug, task string) (Run, error) {
	var r Run
	var ok int
	err := s.db.QueryRowContext(ctx,
		`SELECT last_run, last_ok FROM scheduled_task_runs WHERE slug=? AND task=?`, slug, task).
		Scan(&r.LastRun, &ok)
	if errors.Is(err, sql.ErrNoRows) {
		return Run{}, nil
	}
	if err != nil {
		return Run{}, err
	}
	r.LastOK = ok != 0
	return r, nil
}

// Record upserts the last-run time + outcome for a task.
func (s *Store) Record(ctx context.Context, slug, task string, at int64, ok bool) error {
	okI := 0
	if ok {
		okI = 1
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO scheduled_task_runs(slug, task, last_run, last_ok) VALUES(?,?,?,?)
		 ON CONFLICT(slug, task) DO UPDATE SET last_run=excluded.last_run, last_ok=excluded.last_ok`,
		slug, task, at, okI)
	return err
}

// DeleteApp removes all scheduled-task rows for a slug (app teardown).
func (s *Store) DeleteApp(ctx context.Context, slug string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM scheduled_task_runs WHERE slug=?`, slug); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM scheduled_task_history WHERE slug=?`, slug)
	return err
}

// --- per-run history (the operator-facing run log) ---

// HistoryRow is one recorded scheduled-task run. While a run is in flight, Finished is false and
// FinishedAt/OK are zero. Log is populated only by GetRun (the listing queries omit it).
type HistoryRow struct {
	ID         int64
	Slug       string // the app that owns the task
	Task       string
	Service    string
	StartedAt  int64
	FinishedAt int64 // 0 while running; for a skip, the last attempt it covers
	Finished   bool
	OK         bool
	Skipped    bool // the task was due but not started, and stays due (RecordSkip); OK is false
	ExitCode   int
	Detail     string
	Log        string
}

// Running reports whether the run is still in flight.
func (r HistoryRow) Running() bool { return !r.Finished }

// SkippedUntil is the last attempt a skip covers when it covers more than one, else 0.
func (r HistoryRow) SkippedUntil() int64 {
	if r.Skipped && r.FinishedAt > r.StartedAt {
		return r.FinishedAt
	}
	return 0
}

// SkippedExitCode is the exit_code of a skipped run (stored with ok=0). Exit codes below 0 are Mooring's own:
// a container's is 0-255 and a killed CLI's -1, which Mooring also stores for a run it refused or that a
// restart interrupted.
//
// Intentional: a skip is a convention on the existing columns, not a status column: no migration, and a
// binary from before it shows the row as failed (as it did), never as ok.
const SkippedExitCode = -2

const (
	maxCronLogBytes = 64 << 10
	maxCronDetail   = 500
)

// boundDetail cuts detail to the stored maximum.
func boundDetail(detail string) string {
	if len(detail) > maxCronDetail {
		return detail[:maxCronDetail]
	}
	return detail
}

// SkipSpan is the skip row RecordSkip recorded an attempt in.
type SkipSpan struct {
	First int64 // the row's first attempt
	Prev  int64 // the row's last attempt before this one; 0 when this attempt started the row
}

// RecordSkip records an attempt at a due task that was not started and stays due. id, when not 0, is the
// running row StartRun opened for the attempt; it is removed. When the newest row of (slug, task) is a skip
// with the same detail, it is extended to at instead of a new row being added, so a skip repeated at every
// tick (a deploy, an outage of the container view) leaves one row from its first attempt to its last.
// Last-run bookkeeping (Record) is not touched. It returns the row's span.
func (s *Store) RecordSkip(ctx context.Context, id int64, slug, task, service string, at int64, detail string) (SkipSpan, error) {
	detail = boundDetail(detail)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SkipSpan{}, err
	}
	defer tx.Rollback()
	if id != 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM scheduled_task_history WHERE id=? AND finished_at IS NULL`, id); err != nil {
			return SkipSpan{}, err
		}
	}
	var rowID int64
	var span SkipSpan
	err = tx.QueryRowContext(ctx,
		`SELECT id, started_at, finished_at FROM scheduled_task_history
		 WHERE id=(SELECT id FROM scheduled_task_history WHERE slug=? AND task=? ORDER BY started_at DESC, id DESC LIMIT 1)
		   AND finished_at IS NOT NULL AND ok=0 AND exit_code=? AND detail=?`,
		slug, task, SkippedExitCode, detail).Scan(&rowID, &span.First, &span.Prev)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		span = SkipSpan{First: at}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO scheduled_task_history(slug, task, service, started_at, finished_at, ok, exit_code, detail) VALUES(?,?,?,?,?,0,?,?)`,
			slug, task, service, at, at, SkippedExitCode, detail); err != nil {
			return SkipSpan{}, err
		}
	case err != nil:
		return SkipSpan{}, err
	default:
		if _, err := tx.ExecContext(ctx, `UPDATE scheduled_task_history SET finished_at=MAX(finished_at, ?) WHERE id=?`, at, rowID); err != nil {
			return SkipSpan{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return SkipSpan{}, err
	}
	return span, nil
}

// StartRun records the start of a task run (a "running" row) and returns its id.
func (s *Store) StartRun(ctx context.Context, slug, task, service string, at int64) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO scheduled_task_history(slug, task, service, started_at) VALUES(?,?,?,?)`,
		slug, task, service, at)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FinishRun records the outcome of a run started with StartRun. The log is bounded (tail kept, where
// the error usually is) so a chatty task can't bloat the DB.
func (s *Store) FinishRun(ctx context.Context, id, at int64, ok bool, exitCode int, detail, log string) error {
	if id == 0 {
		return nil
	}
	if len(log) > maxCronLogBytes {
		log = log[len(log)-maxCronLogBytes:]
	}
	detail = boundDetail(detail)
	okI := 0
	if ok {
		okI = 1
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE scheduled_task_history SET finished_at=?, ok=?, exit_code=?, detail=?, log=? WHERE id=?`,
		at, okI, exitCode, detail, log, id)
	return err
}

// historyOrder lists rows newest first by their latest attempt: a skip's last attempt (finished_at), any
// other row's start. Its one parameter is SkippedExitCode.
//
// Intentional: an expression, so the listing sorts instead of walking idx_sth_started. Ordering a collapsed
// skip by its first attempt left an ongoing skip below every newer row; an index on the expression would
// need a migration, and the rows sorted are bounded by the 7-day retention.
const historyOrder = `ORDER BY CASE WHEN finished_at IS NOT NULL AND ok=0 AND exit_code=? THEN finished_at ELSE started_at END DESC, id DESC`

// History returns one page of run history (newest first, historyOrder), for one app (slug != "") or all
// apps (slug == ""). It fetches limit+1 in a single query so the caller can page without a COUNT (no
// nested query — the single-conn DB forbids that). The (large) log column is NOT fetched here.
func (s *Store) History(ctx context.Context, slug string, limit, offset int) (out []HistoryRow, hasMore bool, err error) {
	if limit <= 0 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}
	const cols = `id, slug, task, service, started_at, finished_at, ok, exit_code, detail`
	var rows *sql.Rows
	if slug == "" {
		rows, err = s.db.QueryContext(ctx, `SELECT `+cols+` FROM scheduled_task_history `+historyOrder+` LIMIT ? OFFSET ?`,
			SkippedExitCode, limit+1, offset)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT `+cols+` FROM scheduled_task_history WHERE slug=? `+historyOrder+` LIMIT ? OFFSET ?`,
			slug, SkippedExitCode, limit+1, offset)
	}
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		r, serr := scanHistory(rows)
		if serr != nil {
			return nil, false, serr
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		hasMore = true
		out = out[:limit]
	}
	return out, hasMore, nil
}

// Running returns every in-flight run (finished_at IS NULL), oldest first.
func (s *Store) Running(ctx context.Context) ([]HistoryRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, slug, task, service, started_at, finished_at, ok, exit_code, detail FROM scheduled_task_history WHERE finished_at IS NULL ORDER BY started_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HistoryRow
	for rows.Next() {
		r, serr := scanHistory(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetRun returns one run WITH its captured log (for the log view); ok=false if the id is unknown.
func (s *Store) GetRun(ctx context.Context, id int64) (HistoryRow, bool, error) {
	var r HistoryRow
	var fin, ok sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT id, slug, task, service, started_at, finished_at, ok, exit_code, detail, log FROM scheduled_task_history WHERE id=?`, id).
		Scan(&r.ID, &r.Slug, &r.Task, &r.Service, &r.StartedAt, &fin, &ok, &r.ExitCode, &r.Detail, &r.Log)
	if errors.Is(err, sql.ErrNoRows) {
		return HistoryRow{}, false, nil
	}
	if err != nil {
		return HistoryRow{}, false, err
	}
	if fin.Valid {
		r.Finished, r.FinishedAt = true, fin.Int64
	}
	if ok.Valid {
		r.OK = ok.Int64 != 0
	}
	r.Skipped = r.Finished && !r.OK && r.ExitCode == SkippedExitCode
	return r, true, nil
}

// scanHistory scans the common (log-less) column set into a HistoryRow.
func scanHistory(rows *sql.Rows) (HistoryRow, error) {
	var r HistoryRow
	var fin, ok sql.NullInt64
	if err := rows.Scan(&r.ID, &r.Slug, &r.Task, &r.Service, &r.StartedAt, &fin, &ok, &r.ExitCode, &r.Detail); err != nil {
		return HistoryRow{}, err
	}
	if fin.Valid {
		r.Finished, r.FinishedAt = true, fin.Int64
	}
	if ok.Valid {
		r.OK = ok.Int64 != 0
	}
	r.Skipped = r.Finished && !r.OK && r.ExitCode == SkippedExitCode
	return r, nil
}

// PruneHistory deletes FINISHED runs that ended before olderThan (unix seconds): for a skip, its last
// attempt, so a skip still going on keeps its row and its first attempt. In-flight runs are never pruned.
// The TTL is the operator-facing retention (default 7 days). A row ends after it starts, so the started_at
// bound only lets the delete use idx_sth_started.
func (s *Store) PruneHistory(ctx context.Context, olderThan int64) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM scheduled_task_history WHERE finished_at IS NOT NULL AND started_at < ? AND finished_at < ?`, olderThan, olderThan)
	return err
}

// ReconcileRunningOnBoot marks any run still flagged running as finished+interrupted. A one-shot cron
// container cannot survive a Mooring restart, so a leftover "running" row is a phantom — clearing it
// on boot keeps the "running now" view honest.
func (s *Store) ReconcileRunningOnBoot(ctx context.Context, at int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE scheduled_task_history SET finished_at=?, ok=0, exit_code=-1, detail='interrupted — Mooring restarted mid-run' WHERE finished_at IS NULL`, at)
	return err
}
