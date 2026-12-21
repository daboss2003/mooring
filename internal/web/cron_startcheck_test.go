package web

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/cronstore"
	"github.com/daboss2003/mooring/internal/dockerexec"
)

// cronAlertSummaries returns the summaries of the alerts queued for the app shop's task.
func cronAlertSummaries(t *testing.T, e *testEnv, task string) []string {
	t.Helper()
	rows, err := e.srv.db.QueryContext(context.Background(),
		`SELECT summary FROM alert_outbox WHERE dedupe_key=? ORDER BY id`, "cron:shop:"+task)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// guardWith installs a start guard that returns refuse() for every start.
func guardWith(e *testEnv, refuse func() error) {
	e.srv.runner.SetStartGuard(func(context.Context, dockerexec.StartRequest) error { return refuse() })
}

// The start check refuses a task's run before compose starts anything: the run is recorded as not run with the
// check's message as the reason (there is no output line to take one from), the alert and the audit row carry
// it, and the task waits its interval as after any refusal. No docker call is made: there is no one-off to reap.
func TestScheduledTaskRecordsWhyTheStartCheckRefusedIt(t *testing.T) {
	ctx := context.Background()
	calls := lcDocker(t, "")
	e := cronEnv(t)
	why := "container shop-web-1 of this app can write data, which contains data/sub that service report mounts; deploy the app again (a deploy stops such containers first) or stop shop-web-1"
	// Wrapped, as a caller between the guard and the runner may return it.
	guardWith(e, func() error { return fmt.Errorf("compose run: %w", &StartRefusal{Msg: "not started: " + why}) })
	now := time.Now().Unix()
	if ran := e.srv.runScheduledTask(ctx, "shop", nightly, now); !ran {
		t.Fatal("a refused run counts as an attempt: the task waits its interval")
	}
	if c := calls(); len(c) != 0 {
		t.Fatalf("the refusal comes before any docker call: %q", c)
	}
	runs, err := cronRuns(e, "nightly")
	want := "service report: not run: " + why
	if err != nil || len(runs) != 1 || runs[0].Running() || runs[0].OK || runs[0].Skipped || runs[0].ExitCode != -1 || runs[0].Detail != want {
		t.Fatalf("runs = %+v (%v), want one refused run %q", runs, err, want)
	}
	if last, _ := e.srv.cronStore.Get(ctx, "shop", "nightly"); last.LastRun != now || last.LastOK {
		t.Fatalf("the refused run is the task's last run, failed: %+v", last)
	}
	if got := cronAlertSummaries(t, e, "nightly"); len(got) != 1 || got[0] != `scheduled task "nightly" for shop was not run: `+why {
		t.Fatalf("alerts = %q, want one naming the refusal", got)
	}
	if rows := secAuditRows(t, e, "scheduled_task"); len(rows) != 1 || rows[0].Outcome != string(audit.Deny) || rows[0].Detail != want {
		t.Fatalf("audit = %+v, want one deny row with the reason", rows)
	}
}

// Without the container view the start check can't judge a run. The run is a skip, not a failure: no alert, no
// audit row, the last run is not moved (the task stays due and runs on the first tick that can read the
// containers again), and the attempts of a long outage share one history row.
func TestScheduledTaskSkipsWhileTheContainersCantBeRead(t *testing.T) {
	ctx := context.Background()
	calls := lcDocker(t, "")
	e := cronEnv(t)
	unavailable := true
	guardWith(e, func() error {
		if unavailable {
			return &StartRefusal{Unavailable: true,
				Msg: "not started: this app's containers can't be checked (connection refused); Mooring starts no container of an app while it can't see what the others mount"}
		}
		return nil
	})
	start := time.Now().Unix()
	for i := int64(0); i < 3; i++ {
		if ran := e.srv.runScheduledTask(ctx, "shop", nightly, start+60*i); ran {
			t.Fatal("a skipped run must report that it did not run (it stays due)")
		}
	}
	if c := calls(); len(c) != 0 {
		t.Fatalf("no docker call runs for a skipped task: %q", c)
	}
	runs, err := cronRuns(e, "nightly")
	want := "service report: skipped: Mooring can't read this app's containers right now, so it can't check what the task would mount; the task stays due and runs once they can be read"
	if err != nil || len(runs) != 1 || runs[0].Running() || runs[0].OK || !runs[0].Skipped || runs[0].Detail != want ||
		runs[0].StartedAt != start || runs[0].FinishedAt != start+120 {
		t.Fatalf("runs = %+v (%v), want one skipped run %q from the first attempt to the last", runs, err, want)
	}
	if running, _ := e.srv.cronStore.Running(ctx); len(running) != 0 {
		t.Fatalf("no attempt stays running: %+v", running)
	}
	if last, _ := e.srv.cronStore.Get(ctx, "shop", "nightly"); last.LastRun != 0 {
		t.Fatalf("the task must stay due, last run = %+v", last)
	}
	if got := cronAlertSummaries(t, e, "nightly"); len(got) != 0 {
		t.Fatalf("a skip alerts nobody: %q", got)
	}
	if rows := secAuditRows(t, e, "scheduled_task"); len(rows) != 0 {
		t.Fatalf("a skip writes no audit row: %+v", rows)
	}

	// The containers can be read again: the task runs on the next tick.
	unavailable = false
	if ran := e.srv.runScheduledTask(ctx, "shop", nightly, start+180); !ran {
		t.Fatal("with the containers readable the task runs")
	}
	if c := calls(); len(c) != 1 || !strings.Contains(c[0], " run --rm --no-deps -- report") {
		t.Fatalf("calls = %q, want the task's run", c)
	}
	if runs, _ := cronRuns(e, "nightly"); len(runs) != 2 || !runs[0].OK || !runs[1].Skipped {
		t.Fatalf("runs = %+v, want the run above the skip", runs)
	}
}

// The Scheduled tasks page and a run's own page show a skipped run with its own badge, never as failed. A
// collapsed skip is listed at its last attempt (the order of the history), with its first one below.
func TestCronPagesShowASkippedRun(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.cronStore = cronstore.New(e.srv.db)
	ctx := context.Background()
	cs := e.srv.cronStore
	skipped := "service report: skipped: the app is being deployed or restarted; the task stays due and runs when that ends"
	for _, at := range []int64{1000, 1600} {
		if _, err := cs.RecordSkip(ctx, 0, "shop", "nightly", "report", at, skipped); err != nil {
			t.Fatal(err)
		}
	}
	fid, _ := cs.StartRun(ctx, "shop", "weekly", "report", 900)
	if err := cs.FinishRun(ctx, fid, 905, false, 3, "service report: boom", "boom"); err != nil {
		t.Fatal(err)
	}
	hist, _, _ := cs.History(ctx, "shop", 10, 0)
	if len(hist) != 2 || !hist[0].Skipped {
		t.Fatalf("history = %+v", hist)
	}
	if v := historyView(hist[0]); v.DurationText != "" || v.SkippedUntil != 1600 || !v.Skipped {
		t.Fatalf("view of a skip = %+v, want no duration and the last attempt", v)
	}
	if v := historyView(hist[1]); v.DurationText != "5s" || v.SkippedUntil != 0 || v.Skipped {
		t.Fatalf("view of a failed run = %+v", v)
	}

	sess, _ := e.authed(t)
	resp, body := e.get(t, "/cron", sess)
	if resp.StatusCode != 200 {
		t.Fatalf("GET /cron = %d", resp.StatusCode)
	}
	if strings.Count(body, `<span class="badge badge-muted">skipped</span>`) != 1 || strings.Count(body, "health-unhealthy") != 1 ||
		!strings.Contains(body, skipped) || !strings.Contains(body, `skipped at each check from <time data-ts="1000">`) ||
		!strings.Contains(body, `<td class="mono"><time data-ts="1600">`) || strings.Contains(body, `<td class="mono"><time data-ts="1000">`) ||
		!strings.Contains(body, `<td class="mono"><time data-ts="900">`) {
		t.Fatalf("the page must show one skipped badge (at its last attempt, with its first) and one failed one:\n%s", body)
	}

	resp, body = e.get(t, "/cron/runs/"+strconv.FormatInt(hist[0].ID, 10), sess)
	if resp.StatusCode != 200 {
		t.Fatalf("GET the run = %d", resp.StatusCode)
	}
	if !strings.Contains(body, `<span class="badge badge-muted">skipped</span>`) || strings.Contains(body, "health-unhealthy") ||
		!strings.Contains(body, `<time data-ts="1600">`) || !strings.Contains(body, "The task was skipped, so there is no output.") {
		t.Fatalf("the run's page must show it as skipped:\n%s", body)
	}
}
