package cronstore

import (
	"context"
	"testing"
)

// RecordSkip reports the row the attempt was recorded in: its first attempt, and the row's last attempt
// before this one (0 when the attempt started the row). The scheduler's skip alert is timed from them.
func TestRecordSkipReportsTheSkipsSpan(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	want := func(got SkipSpan, err error, first, prev int64) {
		t.Helper()
		if err != nil || got.First != first || got.Prev != prev {
			t.Fatalf("span = %+v (%v), want first %d, prev %d", got, err, first, prev)
		}
	}
	got, err := s.RecordSkip(ctx, 0, "shop", "nightly", "report", 1000, "service report: skipped: one")
	want(got, err, 1000, 0)
	got, err = s.RecordSkip(ctx, 0, "shop", "nightly", "report", 1060, "service report: skipped: one")
	want(got, err, 1000, 1000)
	got, err = s.RecordSkip(ctx, 0, "shop", "nightly", "report", 1120, "service report: skipped: one")
	want(got, err, 1000, 1060)
	// Another reason starts a row of its own.
	got, err = s.RecordSkip(ctx, 0, "shop", "nightly", "report", 1180, "service report: skipped: two")
	want(got, err, 1180, 0)
}

// The history lists a collapsed skip by its latest attempt, so a skip that is still going on stays at the
// top while newer runs of other tasks are recorded; every other row is listed by its start. Both listings
// (one app, all apps).
func TestHistoryListsASkipByItsLatestAttempt(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	skip := "service report: skipped: one"
	if _, err := s.RecordSkip(ctx, 0, "shop", "nightly", "report", 1000, skip); err != nil {
		t.Fatal(err)
	}
	id, _ := s.StartRun(ctx, "shop", "hourly", "report", 1500)
	if err := s.FinishRun(ctx, id, 1510, true, 0, "service report", ""); err != nil {
		t.Fatal(err)
	}
	other, _ := s.StartRun(ctx, "blog", "hourly", "report", 1800)
	if err := s.FinishRun(ctx, other, 1801, true, 0, "service report", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartRun(ctx, "shop", "weekly", "report", 1900); err != nil { // still running: listed by its start
		t.Fatal(err)
	}
	if _, err := s.RecordSkip(ctx, 0, "shop", "nightly", "report", 2000, skip); err != nil {
		t.Fatal(err)
	}

	order := func(slug string) []int64 {
		t.Helper()
		h, _, err := s.History(ctx, slug, 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		var out []int64
		for _, r := range h {
			if r.Skipped {
				out = append(out, r.FinishedAt)
			} else {
				out = append(out, r.StartedAt)
			}
		}
		return out
	}
	if got := order(""); len(got) != 4 || got[0] != 2000 || got[1] != 1900 || got[2] != 1800 || got[3] != 1500 {
		t.Fatalf("all apps: order = %v, want the skip (last attempt 2000) first, then the rest by start", got)
	}
	if got := order("shop"); len(got) != 3 || got[0] != 2000 || got[1] != 1900 || got[2] != 1500 {
		t.Fatalf("one app: order = %v, want the skip first", got)
	}
	// Paging follows the same order.
	page2, more, err := s.History(ctx, "", 2, 2)
	if err != nil || more || len(page2) != 2 || page2[0].StartedAt != 1800 || page2[1].StartedAt != 1500 {
		t.Fatalf("page 2 = %+v (more %v, %v)", page2, more, err)
	}
}

// The prune keeps a skip that is still being extended: a row goes once its LAST attempt is past the
// retention, so a long outage keeps its one row (and its first attempt) instead of starting a new one.
func TestPruneKeepsASkipThatIsStillGoingOn(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	skip := "service report: skipped: one"
	for _, at := range []int64{1000, 5000} {
		if _, err := s.RecordSkip(ctx, 0, "shop", "nightly", "report", at, skip); err != nil {
			t.Fatal(err)
		}
	}
	id, _ := s.StartRun(ctx, "shop", "hourly", "report", 1000)
	if err := s.FinishRun(ctx, id, 1010, true, 0, "service report", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneHistory(ctx, 3000); err != nil {
		t.Fatal(err)
	}
	h, _, _ := s.History(ctx, "shop", 50, 0)
	if len(h) != 1 || !h[0].Skipped || h[0].StartedAt != 1000 || h[0].FinishedAt != 5000 {
		t.Fatalf("after the prune: %+v, want only the skip, whole", h)
	}
	if span, err := s.RecordSkip(ctx, 0, "shop", "nightly", "report", 5060, skip); err != nil || span.First != 1000 {
		t.Fatalf("the skip goes on in its row: %+v (%v)", span, err)
	}
	if err := s.PruneHistory(ctx, 6000); err != nil {
		t.Fatal(err)
	}
	if h, _, _ := s.History(ctx, "shop", 50, 0); len(h) != 0 {
		t.Fatalf("a skip whose last attempt is past the retention goes: %+v", h)
	}
}
