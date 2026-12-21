package web

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A scheduled task never runs while its app holds the expected_down lease (a deploy between its stop step and
// its up, or another write-plane action): checked with the docker slot held, so a deploy that began after the
// tick looked is seen too. The skip is recorded with its reason, the task stays due (its last run is not
// moved), and it runs once the lease is gone.
func TestScheduledTaskSkipsAnAppBeingDeployed(t *testing.T) {
	ctx := context.Background()
	calls := lcDocker(t, "")
	e := cronEnv(t)
	release := e.srv.leaseExpectedDown(ctx, "shop")
	now := time.Now().Unix()
	// Two ticks during the deploy: the second attempt extends the first one's row.
	for _, at := range []int64{now, now + 60} {
		if ran := e.srv.runScheduledTask(ctx, "shop", nightly, at); ran {
			t.Fatal("a task skipped for the lease must report that it did not run (it stays due)")
		}
	}
	if len(calls()) != 0 {
		t.Fatalf("no docker call may run while the app is being deployed: %q", calls())
	}
	runs, err := cronRuns(e, "nightly")
	want := "service report: skipped: the app is being deployed or restarted; the task stays due and runs when that ends"
	if err != nil || len(runs) != 1 || runs[0].Running() || !runs[0].Skipped || runs[0].OK || runs[0].Detail != want ||
		runs[0].StartedAt != now || runs[0].FinishedAt != now+60 {
		t.Fatalf("runs = %+v (%v), want one skipped run %q covering both attempts", runs, err, want)
	}
	if got := cronAlertSummaries(t, e, "nightly"); len(got) != 0 {
		t.Fatalf("a skip alerts nobody: %q", got)
	}
	if last, _ := e.srv.cronStore.Get(ctx, "shop", "nightly"); last.LastRun != 0 {
		t.Fatalf("the task must stay due, last run = %d", last.LastRun)
	}
	release()
	if ran := e.srv.runScheduledTask(ctx, "shop", nightly, now); !ran {
		t.Fatal("without the lease the task runs")
	}
	if c := calls(); len(c) != 1 || !strings.Contains(c[0], " run --rm --no-deps -- report") {
		t.Fatalf("calls = %q, want the task's run", c)
	}
}
