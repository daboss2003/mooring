package web

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/cronstore"
)

// unreadableSkip is the history detail of a run of nightly the start check skipped because it can't read
// the app's containers.
const unreadableSkip = "service report: skipped: Mooring can't read this app's containers right now, so it can't check what the task would mount; the task stays due and runs once they can be read"

const cronDay = int64(24 * 3600)

type cronOutboxRow struct {
	Kind, Level, Transition, Summary, Target string
	SentAt                                   int64
}

// skipAlertRows returns the outbox rows of the app shop's task's skip alert, oldest first.
func skipAlertRows(t *testing.T, e *testEnv, task string) []cronOutboxRow {
	t.Helper()
	rows, err := e.srv.db.QueryContext(context.Background(),
		`SELECT kind, level, transition, summary, target, sent_at FROM alert_outbox WHERE dedupe_key=? ORDER BY id`, "cron-skipped:shop:"+task)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []cronOutboxRow
	for rows.Next() {
		var r cronOutboxRow
		if err := rows.Scan(&r.Kind, &r.Level, &r.Transition, &r.Summary, &r.Target, &r.SentAt); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// guardUnreadable installs a start guard that refuses every start as unable to read the containers while
// *on is true, and admits it otherwise.
func guardUnreadable(e *testEnv, on *bool) {
	guardWith(e, func() error {
		if *on {
			return &StartRefusal{Unavailable: true,
				Msg: "not started: this app's containers can't be checked (connection refused); Mooring starts no container of an app while it can't see what the others mount"}
		}
		return nil
	})
}

// markAlertsSent marks every queued alert delivered, as the notifier does, so a test sees rows the outbox's
// own dedupe (it skips a row equal to the key's newest UNSENT one) would not have stopped.
func markAlertsSent(t *testing.T, e *testEnv) {
	t.Helper()
	if _, err := e.srv.db.ExecContext(context.Background(), `UPDATE alert_outbox SET sent_at=? WHERE sent_at=0`, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
}

func notRunSince(first int64) string {
	return fmt.Sprintf(`scheduled task "nightly" for shop has not run since %s: Mooring can't read the app's containers`,
		time.Unix(first, 0).UTC().Format("2006-01-02 15:04 UTC"))
}

const ranAgain = `scheduled task "nightly" for shop ran again`

// A task skipped because Mooring can't read the app's containers raises one alert once the skip has lasted
// longer than the task's own interval: none before, none again at the later skips (delivered or not), none
// again after a restart (all the state is stored). It resolves when the task runs again; the next outage is
// a new alert, again only after the interval.
func TestSkippedTaskAlertsOnceWhenSkippedLongerThanItsInterval(t *testing.T) {
	ctx := context.Background()
	calls := lcDocker(t, "")
	e := cronEnv(t)
	unreadable := true
	guardUnreadable(e, &unreadable)
	skip := func(at int64) {
		t.Helper()
		if ran := e.srv.runScheduledTask(ctx, "shop", nightly, at); ran {
			t.Fatal("a skipped run stays due")
		}
	}
	start := time.Now().Unix()
	for _, at := range []int64{start, start + 60, start + cronDay} {
		skip(at)
	}
	if rows := skipAlertRows(t, e, "nightly"); len(rows) != 0 {
		t.Fatalf("a skip no longer than the task's interval (24h) raises nothing: %+v", rows)
	}

	skip(start + cronDay + 60)
	want := cronOutboxRow{Kind: "scheduled_task_skipped", Level: alert.LevelWarning, Transition: "firing", Summary: notRunSince(start), Target: "shop"}
	if rows := skipAlertRows(t, e, "nightly"); len(rows) != 1 || rows[0] != want {
		t.Fatalf("rows = %+v, want one %+v", rows, want)
	}

	markAlertsSent(t, e)
	for at := start + cronDay + 120; at <= start+cronDay+300; at += 60 {
		skip(at)
	}
	if rows := skipAlertRows(t, e, "nightly"); len(rows) != 1 {
		t.Fatalf("the later skips of the same outage raise nothing more: %+v", rows)
	}
	if got := cronAlertSummaries(t, e, "nightly"); len(got) != 0 {
		t.Fatalf("a skip raises no failed-task alert: %q", got)
	}
	if rows := secAuditRows(t, e, "scheduled_task"); len(rows) != 0 {
		t.Fatalf("a skip writes no audit row: %+v", rows)
	}

	// A restart: new stores over the same database, nothing carried in memory.
	e.srv.cronStore = cronstore.New(e.srv.db)
	e.srv.alertStore = alertstore.New(e.srv.db, nil)
	e.srv.cronHeld = nil
	skip(start + cronDay + 360)
	if rows := skipAlertRows(t, e, "nightly"); len(rows) != 1 {
		t.Fatalf("a restart raises the open alert again: %+v", rows)
	}
	if runs, _ := cronRuns(e, "nightly"); len(runs) != 1 || runs[0].StartedAt != start || runs[0].FinishedAt != start+cronDay+360 {
		t.Fatalf("runs = %+v, want the one skip row from the first attempt to the last", runs)
	}

	// The task runs: the alert resolves.
	unreadable = false
	if ran := e.srv.runScheduledTask(ctx, "shop", nightly, start+cronDay+420); !ran {
		t.Fatal("with the containers readable the task runs")
	}
	if len(calls()) != 1 {
		t.Fatalf("calls = %q, want the task's run", calls())
	}
	rows := skipAlertRows(t, e, "nightly")
	if len(rows) != 2 || rows[1].Transition != "resolved" || rows[1].Summary != ranAgain || rows[1].Level != alert.LevelWarning ||
		rows[1].Kind != "scheduled_task_skipped" || rows[1].Target != "shop" {
		t.Fatalf("rows = %+v, want the firing and its resolve", rows)
	}
	// Another run resolves nothing more (the resolve delivered, so the outbox's own dedupe doesn't hide one).
	markAlertsSent(t, e)
	if ran := e.srv.runScheduledTask(ctx, "shop", nightly, start+2*cronDay); !ran {
		t.Fatal("the task runs")
	}
	if rows := skipAlertRows(t, e, "nightly"); len(rows) != 2 {
		t.Fatalf("a run with no alert open resolves nothing: %+v", rows)
	}

	// A new outage: a new alert, once it has lasted longer than the interval.
	markAlertsSent(t, e)
	unreadable = true
	skip(start + 3*cronDay)
	skip(start + 4*cronDay)
	if rows := skipAlertRows(t, e, "nightly"); len(rows) != 2 {
		t.Fatalf("the new outage is no longer than the interval yet: %+v", rows)
	}
	skip(start + 4*cronDay + 60)
	if rows := skipAlertRows(t, e, "nightly"); len(rows) != 3 || rows[2].Transition != "firing" || rows[2].Summary != notRunSince(start+3*cronDay) {
		t.Fatalf("rows = %+v, want a new firing for the new outage", rows)
	}
}

// The alert is timed from the stored skip row, so the attempts recorded before a restart count. A restart
// after the interval passed while Mooring was down raises it at the first attempt, however long ago the skip
// began; a skip that passed its interval before the restart, more than a week ago, isn't raised again once
// the outbox has dropped its firing row (it was raised then).
func TestSkippedTaskAlertCountsTheSkipStoredBeforeARestart(t *testing.T) {
	ctx := context.Background()
	t.Run("the interval passed while Mooring was down", func(t *testing.T) {
		lcDocker(t, "")
		e := cronEnv(t)
		unreadable := true
		guardUnreadable(e, &unreadable)
		now := time.Now().Unix()
		first := now - 9*cronDay
		for _, at := range []int64{first, first + 3600} { // the last attempt before the restart: within the interval
			if _, err := e.srv.cronStore.RecordSkip(ctx, 0, "shop", "nightly", "report", at, unreadableSkip); err != nil {
				t.Fatal(err)
			}
		}
		e.srv.runScheduledTask(ctx, "shop", nightly, now)
		want := cronOutboxRow{Kind: "scheduled_task_skipped", Level: alert.LevelWarning, Transition: "firing", Summary: notRunSince(first), Target: "shop"}
		if rows := skipAlertRows(t, e, "nightly"); len(rows) != 1 || rows[0] != want {
			t.Fatalf("rows = %+v, want one %+v", rows, want)
		}
	})
	t.Run("raised more than a week ago", func(t *testing.T) {
		lcDocker(t, "")
		e := cronEnv(t)
		unreadable := true
		guardUnreadable(e, &unreadable)
		now := time.Now().Unix()
		first := now - 9*cronDay
		// Attempts past the interval were recorded before (the alert was raised then, and its rows are pruned).
		for _, at := range []int64{first, first + cronDay + 60, now - 60} {
			if _, err := e.srv.cronStore.RecordSkip(ctx, 0, "shop", "nightly", "report", at, unreadableSkip); err != nil {
				t.Fatal(err)
			}
		}
		e.srv.runScheduledTask(ctx, "shop", nightly, now)
		if rows := skipAlertRows(t, e, "nightly"); len(rows) != 0 {
			t.Fatalf("an outage alerted more than a week ago is not alerted again: %+v", rows)
		}
	})
}

// Owner decision (round 7): a task skipped because its app is being deployed or restarted raises no alert,
// however long the skip: the lease that causes it ends with the deploy (at most gitDeployTimeout), and a
// deploy longer than a frequent task's interval is routine.
func TestDeploySkipRaisesNoAlert(t *testing.T) {
	ctx := context.Background()
	lcDocker(t, "")
	e := cronEnv(t)
	release := e.srv.leaseExpectedDown(ctx, "shop")
	defer release()
	start := time.Now().Unix()
	for _, at := range []int64{start, start + cronDay + 60, start + 2*cronDay} {
		if ran := e.srv.runScheduledTask(ctx, "shop", nightly, at); ran {
			t.Fatal("a task skipped for the lease stays due")
		}
	}
	if runs, _ := cronRuns(e, "nightly"); len(runs) != 1 || !runs[0].Skipped || runs[0].FinishedAt != start+2*cronDay {
		t.Fatalf("runs = %+v, want one skip", runs)
	}
	if rows := skipAlertRows(t, e, "nightly"); len(rows) != 0 {
		t.Fatalf("a deploy skip raises no alert: %+v", rows)
	}
	if got := cronAlertSummaries(t, e, "nightly"); len(got) != 0 {
		t.Fatalf("a deploy skip raises no alert: %q", got)
	}
}

// readableAgain is the resolve of shop's nightly skip alert by a run the start check refused for a conflict or
// a link: it read the app's containers, so the skip's cause is over.
const readableAgain = `scheduled task "nightly" for shop is no longer skipped: Mooring can read the app's containers again, and the start check refused the run`

// A run resolves the alert, and so does a start-check refusal that isn't about the container view (a conflict
// or a link: the check read the containers, so what the alert says is over; the refusal raises its own
// scheduled_task alert). A refusal made before the start check (a compose file refused, the env file) says
// nothing about the containers: the alert stays open. A run that fails resolves it (it ran; its failure is
// the scheduled_task alert's).
func TestSkippedTaskAlertResolvesWhenTheContainersWereRead(t *testing.T) {
	ctx := context.Background()
	lcDocker(t, lcFailOn(" run --rm"))
	e := cronEnv(t)
	refuse := ""
	unreadable := true
	guardWith(e, func() error {
		switch {
		case unreadable:
			return &StartRefusal{Unavailable: true, Msg: "not started: this app's containers can't be checked (connection refused)"}
		case refuse != "":
			return &StartRefusal{Msg: "not started: " + refuse}
		}
		return nil
	})
	start := time.Now().Unix()
	outage := func(at int64) {
		t.Helper()
		unreadable, refuse = true, ""
		e.srv.runScheduledTask(ctx, "shop", nightly, at)
		e.srv.runScheduledTask(ctx, "shop", nightly, at+cronDay+60)
		if rows := skipAlertRows(t, e, "nightly"); len(rows) == 0 || rows[len(rows)-1].Transition != "firing" {
			t.Fatalf("rows = %+v, want a firing last", rows)
		}
		markAlertsSent(t, e)
	}

	outage(start)
	// Refused before the start check: the compose file of the deployed app is gone. The alert stays open.
	composeFile, err := e.srv.composeFile("shop")
	if err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(composeFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(composeFile); err != nil {
		t.Fatal(err)
	}
	unreadable = false
	if ran := e.srv.runScheduledTask(ctx, "shop", nightly, start+cronDay+120); !ran {
		t.Fatal("a refused run counts as an attempt")
	}
	if runs, _ := cronRuns(e, "nightly"); len(runs) == 0 || !strings.Contains(runs[0].Detail, "not run: ") {
		t.Fatalf("runs = %+v, want the refusal first", runs)
	}
	if rows := skipAlertRows(t, e, "nightly"); len(rows) != 1 {
		t.Fatalf("a refusal that read no container leaves the alert open: %+v", rows)
	}
	if err := e.srv.writeComposeFile("shop", saved); err != nil {
		t.Fatal(err)
	}

	// Refused by the start check for a conflict: the containers were read. The alert resolves.
	refuse = "container shop-web-1 of this app can write data, which contains data/sub that service report mounts"
	if ran := e.srv.runScheduledTask(ctx, "shop", nightly, start+cronDay+180); !ran {
		t.Fatal("a refused run counts as an attempt")
	}
	rows := skipAlertRows(t, e, "nightly")
	if len(rows) != 2 || rows[1].Transition != "resolved" || rows[1].Summary != readableAgain || rows[1].Kind != "scheduled_task_skipped" || rows[1].Target != "shop" {
		t.Fatalf("rows = %+v, want the alert resolved by the refusal", rows)
	}
	if got := cronAlertSummaries(t, e, "nightly"); len(got) != 2 || !strings.HasSuffix(got[1], refuse) {
		t.Fatalf("each refusal raises its own alert: %q", got)
	}
	// Another refusal resolves nothing more.
	markAlertsSent(t, e)
	if ran := e.srv.runScheduledTask(ctx, "shop", nightly, start+2*cronDay+240); !ran {
		t.Fatal("a refused run counts as an attempt")
	}
	if rows := skipAlertRows(t, e, "nightly"); len(rows) != 2 {
		t.Fatalf("with no alert open a refusal resolves nothing: %+v", rows)
	}

	// A new outage, ended by a run that fails: the run resolves it.
	outage(start + 3*cronDay)
	unreadable, refuse = false, ""
	if ran := e.srv.runScheduledTask(ctx, "shop", nightly, start+4*cronDay+120); !ran {
		t.Fatal("the task runs")
	}
	if runs, _ := cronRuns(e, "nightly"); len(runs) == 0 || runs[0].OK || runs[0].Skipped {
		t.Fatalf("runs = %+v, want the failed run first", runs)
	}
	if rows := skipAlertRows(t, e, "nightly"); len(rows) != 4 || rows[3].Transition != "resolved" || rows[3].Summary != ranAgain {
		t.Fatalf("rows = %+v, want the alert resolved by the failed run", rows)
	}
}

// The scheduler closes, without a message, the skip alert of a task its app no longer declares (removed or
// renamed): it would never resolve, and a task declared again under that name would not be alerted. An app
// whose definition the tick did not read keeps its alerts.
func TestCronTickClosesTheSkipAlertOfATaskNoLongerDeclared(t *testing.T) {
	ctx := context.Background()
	lcDocker(t, "")
	e := cronEnv(t)
	now := time.Now().Unix()
	if err := e.srv.cronStore.Record(ctx, "shop", "nightly", now, true); err != nil { // not due: the tick runs nothing
		t.Fatal(err)
	}
	for _, k := range [][2]string{{"shop", "gone"}, {"shop", "nightly"}, {"blog", "gone"}} {
		if err := e.srv.alertStore.EnqueueInfra(ctx, alert.Outbox{Target: k[0], Kind: "scheduled_task_skipped", Level: alert.LevelWarning,
			Transition: "firing", Summary: "x", DedupeKey: "cron-skipped:" + k[0] + ":" + k[1]}); err != nil {
			t.Fatal(err)
		}
	}
	e.srv.cronTick(ctx)
	open, err := e.srv.alertStore.OpenInfraAlerts(ctx, "scheduled_task_skipped")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := open["cron-skipped:shop:gone"]; ok || len(open) != 2 {
		t.Fatalf("open = %v, want shop/gone closed and the others open", open)
	}
	for _, r := range skipAlertRows(t, e, "gone") {
		if r.SentAt == 0 {
			t.Fatalf("closed without a message, every row is closed: %+v", r)
		}
	}
}
