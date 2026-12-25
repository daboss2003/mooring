package selfheal

import (
	"context"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/monitor"
)

// setsUnreadableMsg is the warning of a check skipped because the held services or the leases can't be read.
const setsUnreadableMsg = `msg="selfheal: nothing checked: the held services or the apps being deployed can't be read"`

// moveTable renames table so every read of it fails, until the returned func puts it back.
func moveTable(t *testing.T, s *Store, table string) (restore func()) {
	t.Helper()
	if _, err := s.db.Exec(`ALTER TABLE ` + table + ` RENAME TO ` + table + `_away`); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if _, err := s.db.Exec(`ALTER TABLE ` + table + `_away RENAME TO ` + table); err != nil {
			t.Fatal(err)
		}
	}
}

// pendingRestart is a crash-looping service waiting out the backoff after its first restart: the next
// decision past BackoffUntil recreates it and uses its second attempt.
func pendingRestart() FSM {
	return FSM{Phase: Degraded, UnhealthyStreak: 3, Attempts: 1, LastRung: RungRestart, BackoffUntil: 1100,
		WindowStart: 1000, DegradedSince: 990, ReplicasAtAction: 1}
}

func savedFSM(t *testing.T, s *Store, k Key) FSM {
	t.Helper()
	all, err := s.LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	return all[k]
}

// A held service is never remediated while the held services can't be read: the check is skipped as a
// whole. The FSM keeps its pending state and attempt count (in memory and stored), no alert is raised, and
// once the holds can be read again the service is HELD.
func TestUnreadableHoldsSkipTheCheck(t *testing.T) {
	var clock int64 = 1000
	snap := snapOf(downSvc(), 2<<30, 1<<30)
	w, alerts := watcherWithAlerts(t, &snap, &clock)
	act := w.cfg.Act.(*fakeActioner)
	logs := &logBuffer{}
	w.cfg.Log = slog.New(slog.NewTextHandler(logs, nil))
	ctx := context.Background()
	key := Key{App: "shop", Service: "web"}
	if err := w.cfg.Store.SetHeld(ctx, key, "operator", 900); err != nil {
		t.Fatal(err)
	}
	w.fsms[key] = pendingRestart()
	if err := w.cfg.Store.Save(ctx, key, pendingRestart(), 1000); err != nil {
		t.Fatal(err)
	}
	restore := moveTable(t, w.cfg.Store, "service_held")
	for _, at := range []int64{1200, 1300, 1400} { // every one past the backoff
		clock = at
		w.Tick(ctx)
	}
	if n := act.count(); n != 0 {
		t.Fatalf("a held service was remediated %d times while the holds could not be read: %v", n, act.calls)
	}
	if got := w.fsms[key]; !reflect.DeepEqual(got, pendingRestart()) {
		t.Fatalf("the FSM moved on a skipped check: %+v, want %+v", got, pendingRestart())
	}
	if got := savedFSM(t, w.cfg.Store, key); !reflect.DeepEqual(got, pendingRestart()) {
		t.Fatalf("the stored FSM moved on a skipped check: %+v", got)
	}
	if rows := deliverAll(t, alerts); len(rows) != 0 {
		t.Fatalf("a skipped check raises no alert: %+v", rows)
	}
	if n := strings.Count(logs.String(), setsUnreadableMsg); n != 1 {
		t.Fatalf("want one warning for three skipped checks in 5 minutes, got %d; log:\n%s", n, logs.String())
	}
	restore()
	clock = 1500
	w.Tick(ctx)
	if n := act.count(); n != 0 {
		t.Fatalf("held: remediated %d times", n)
	}
	if got := w.fsms[key].Phase; got != Held {
		t.Fatalf("once the holds can be read the service is %s, want HELD", got)
	}
}

// A service of an app being deployed is never remediated, and a service the deploy took away is not
// pruned (nor its alert resolved), while the leases can't be read. Once they can, the service resumes from
// the state it had: its second attempt recreates it.
func TestUnreadableLeasesSkipTheCheck(t *testing.T) {
	var clock int64 = 1000
	snap := snapOf(downSvc(), 2<<30, 1<<30)
	w, alerts := watcherWithAlerts(t, &snap, &clock)
	act := w.cfg.Act.(*fakeActioner)
	ctx := context.Background()
	web, api := Key{App: "shop", Service: "web"}, Key{App: "shop", Service: "api"}
	if err := w.cfg.Store.AcquireExpectedDown(ctx, "shop", 1<<40); err != nil {
		t.Fatal(err)
	}
	w.fsms[web] = pendingRestart()
	if err := w.cfg.Store.Save(ctx, web, pendingRestart(), 1000); err != nil {
		t.Fatal(err)
	}
	gone := FSM{Phase: CircuitOpen, Open: true}
	w.fsms[api] = gone // not in the snapshot: the deploy removed its containers
	if err := w.emitInfra(ctx, monitor.App{Project: "shop"}, "api", "crashloop_capped", "firing"); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, alerts)

	restore := moveTable(t, w.cfg.Store, "expected_down")
	for _, at := range []int64{1200, 1300, 1400} {
		clock = at
		w.Tick(ctx)
	}
	if n := act.count(); n != 0 {
		t.Fatalf("a leased app's service was remediated %d times while the leases could not be read: %v", n, act.calls)
	}
	if got := w.fsms[web]; !reflect.DeepEqual(got, pendingRestart()) {
		t.Fatalf("the FSM moved on a skipped check: %+v", got)
	}
	if got, ok := w.fsms[api]; !ok || !reflect.DeepEqual(got, gone) {
		t.Fatalf("a skipped check must not prune: %+v (kept %v)", got, ok)
	}
	if rows := deliverAll(t, alerts); len(rows) != 0 {
		t.Fatalf("a skipped check resolves no alert: %+v", rows)
	}

	restore()
	if err := w.cfg.Store.ReleaseExpectedDown(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	clock = 1500
	w.Tick(ctx)
	if n := act.count(); n != 1 || act.calls[0] != "web:recreate" {
		t.Fatalf("the next readable check resumes the ladder: calls %v, want [web:recreate]", act.calls)
	}
	if got := w.fsms[web].Attempts; got != 2 {
		t.Fatalf("attempts = %d, want 2 (the skipped checks used none)", got)
	}
}

// The skipped-check warning is logged at most once every 5 minutes while the state stays unreadable, and
// again at once after a readable check.
func TestUnreadableStateWarnsEveryFiveMinutes(t *testing.T) {
	var clock int64
	snap := snapOf(upSvc(), 2<<30, 1<<30)
	w := newTestWatcher(t, &snap, &clock, &fakeActioner{})
	logs := &logBuffer{}
	w.cfg.Log = slog.New(slog.NewTextHandler(logs, nil))
	ctx := context.Background()
	warnings := func() int { return strings.Count(logs.String(), setsUnreadableMsg) }
	tickAt := func(at int64) { clock = at; w.Tick(ctx) }

	restore := moveTable(t, w.cfg.Store, "service_held")
	for _, at := range []int64{1000, 1100, 1299} {
		tickAt(at)
	}
	if n := warnings(); n != 1 {
		t.Fatalf("within 5 minutes: %d warnings, want 1", n)
	}
	tickAt(1300)
	if n := warnings(); n != 2 {
		t.Fatalf("after 5 minutes: %d warnings, want 2", n)
	}
	restore()
	tickAt(1310)
	if n := warnings(); n != 2 {
		t.Fatalf("a readable check warns nothing: %d warnings", n)
	}
	restore = moveTable(t, w.cfg.Store, "expected_down")
	defer restore()
	tickAt(1320)
	if n := warnings(); n != 3 {
		t.Fatalf("unreadable again after a readable check: %d warnings, want 3", n)
	}
	if !strings.Contains(logs.String(), "apps with a running deploy or action") {
		t.Fatalf("the warning names the set that can't be read; log:\n%s", logs.String())
	}
}
