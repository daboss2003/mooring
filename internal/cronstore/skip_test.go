package cronstore

import (
	"context"
	"strings"
	"testing"
)

// A skipped run is stored as a finished, not-ok run with SkippedExitCode, and reads back as Skipped (not as a
// failure). A skip repeated with the same reason extends the task's newest row instead of adding one, so a
// long outage leaves one row; a new reason, a run in between, or another task starts a new row. The row
// StartRun opened for the attempt is removed.
func TestRecordSkipStoresASkipAndCollapsesRepeats(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	rows := func() []HistoryRow {
		t.Helper()
		h, _, err := s.History(ctx, "shop", 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	if _, err := s.RecordSkip(ctx, 0, "shop", "nightly", "report", 1000, "service report: skipped: one"); err != nil {
		t.Fatal(err)
	}
	h := rows()
	if len(h) != 1 {
		t.Fatalf("rows = %+v, want one", h)
	}
	if r := h[0]; !r.Finished || r.OK || !r.Skipped || r.ExitCode != SkippedExitCode || r.StartedAt != 1000 || r.FinishedAt != 1000 ||
		r.Service != "report" || r.Detail != "service report: skipped: one" {
		t.Fatalf("skip row = %+v", r)
	}
	if full, ok, _ := s.GetRun(ctx, h[0].ID); !ok || !full.Skipped {
		t.Fatalf("GetRun must read the skip back as skipped: %+v", full)
	}

	// The same reason again (the attempt's running row passed in): one row, extended to the latest attempt.
	id, _ := s.StartRun(ctx, "shop", "nightly", "report", 1060)
	if _, err := s.RecordSkip(ctx, id, "shop", "nightly", "report", 1060, "service report: skipped: one"); err != nil {
		t.Fatal(err)
	}
	if h := rows(); len(h) != 1 || h[0].StartedAt != 1000 || h[0].FinishedAt != 1060 {
		t.Fatalf("a repeated skip must extend the newest row, rows = %+v", h)
	}
	if run, _ := s.Running(ctx); len(run) != 0 {
		t.Fatalf("the attempt's running row must be gone, running = %+v", run)
	}

	// Another reason: a new row.
	if _, err := s.RecordSkip(ctx, 0, "shop", "nightly", "report", 1120, "service report: skipped: two"); err != nil {
		t.Fatal(err)
	}
	if h := rows(); len(h) != 2 || h[0].Detail != "service report: skipped: two" {
		t.Fatalf("a skip with another reason is a new row, rows = %+v", h)
	}

	// A run in between: the next skip with an older row's reason is a new row, the old one is not extended.
	rid, _ := s.StartRun(ctx, "shop", "nightly", "report", 1180)
	if err := s.FinishRun(ctx, rid, 1190, false, -1, "service report: not run: no", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordSkip(ctx, 0, "shop", "nightly", "report", 1240, "service report: skipped: two"); err != nil {
		t.Fatal(err)
	}
	h = rows()
	if len(h) != 4 || !h[0].Skipped || h[0].StartedAt != 1240 || h[1].Skipped || h[2].FinishedAt != 1120 {
		t.Fatalf("after a run, a skip starts a new row, rows = %+v", h)
	}
	if h[1].OK || h[1].ExitCode != -1 {
		t.Fatalf("a refused run stays a failure, not a skip: %+v", h[1])
	}

	// Another task's skip never extends this task's row.
	if _, err := s.RecordSkip(ctx, 0, "shop", "weekly", "report", 1300, "service report: skipped: two"); err != nil {
		t.Fatal(err)
	}
	if h := rows(); len(h) != 5 || h[0].Task != "weekly" || h[1].FinishedAt != 1240 {
		t.Fatalf("another task's skip is its own row, rows = %+v", h)
	}

	// A long reason is bounded before it is compared, so it collapses too.
	long := "service report: skipped: " + strings.Repeat("x", 2*maxCronDetail)
	for at := int64(1400); at <= 1460; at += 60 {
		if _, err := s.RecordSkip(ctx, 0, "shop", "monthly", "report", at, long); err != nil {
			t.Fatal(err)
		}
	}
	if h := rows(); len(h) != 6 || len(h[0].Detail) != maxCronDetail || h[0].FinishedAt != 1460 {
		t.Fatalf("a long reason is bounded and collapses, rows = %+v", h[:1])
	}
}
