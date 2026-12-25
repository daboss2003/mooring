package selfheal

import (
	"context"
	"log/slog"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/monitor"
)

// stateUnreadableMsg is the warning of a check skipped because the saved self-healing state can't be read.
const stateUnreadableMsg = `msg="selfheal: nothing checked: the saved self-healing state can't be read"`

// gaveUp is a service self-heal gave up on: its circuit is open.
func gaveUp() FSM {
	return FSM{Phase: CircuitOpen, Open: true, Attempts: 3, LastRung: RungRecreate, WindowStart: 900, DegradedSince: 900,
		UnhealthyStreak: 9, ReplicasAtAction: 1}
}

// breakSavedState stores a row that LoadAll can't scan (another app's), so the saved state can't be read
// while every other row still takes writes. The returned func repairs it.
func breakSavedState(t *testing.T, s *Store) (repair func()) {
	t.Helper()
	if _, err := s.db.Exec(`INSERT INTO supervisor_state(app, service, phase, attempts, updated_at) VALUES('old', 'x', 'HEALTHY', 'x', 900)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadAll(); err == nil {
		t.Fatal("the broken row must make LoadAll fail")
	}
	return func() {
		t.Helper()
		if _, err := s.db.Exec(`UPDATE supervisor_state SET attempts = 0 WHERE app = 'old'`); err != nil {
			t.Fatal(err)
		}
	}
}

// rowKept reports whether k has a saved row.
func rowKept(t *testing.T, s *Store, k Key) bool {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM supervisor_state WHERE app = ? AND service = ?`, k.App, k.Service).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// savedRow reads k's saved phase, attempts and open flag.
func savedRow(t *testing.T, s *Store, k Key) (FSM, bool) {
	t.Helper()
	if !rowKept(t, s, k) {
		return FSM{}, false
	}
	var f FSM
	var open int
	if err := s.db.QueryRow(`SELECT phase, attempts, open FROM supervisor_state WHERE app = ? AND service = ?`, k.App, k.Service).
		Scan(&f.Phase, &f.Attempts, &open); err != nil {
		t.Fatal(err)
	}
	f.Open = open == 1
	return f, true
}

// A service self-heal gave up on is never restarted while the saved state can't be read at start: no
// check runs (the service would be taken for healthy and its open circuit overwritten). The read is
// retried on every check, with one warning every 5 minutes. Once it succeeds, checks continue from the
// saved state: the circuit stays open, and the service is restarted only after an operator clear.
func TestUnreadSavedStateChecksNothing(t *testing.T) {
	var clock int64 = 1000
	snap := snapOf(downSvc(), 2<<30, 1<<30)
	w, alerts := watcherWithAlerts(t, &snap, &clock)
	act := w.cfg.Act.(*fakeActioner)
	logs := &logBuffer{}
	w.cfg.Log = slog.New(slog.NewTextHandler(logs, nil))
	ctx := context.Background()
	web := Key{App: "shop", Service: "web"}
	if err := w.cfg.Store.Save(ctx, web, gaveUp(), 900); err != nil {
		t.Fatal(err)
	}
	repair := breakSavedState(t, w.cfg.Store)
	warnings := func() int { return strings.Count(logs.String(), stateUnreadableMsg) }

	if !w.boot(ctx) {
		t.Fatal("boot refused to start")
	}
	for _, at := range []int64{1100, 1200, 1250} { // each past the service's sustain window and backoff
		clock = at
		w.Tick(ctx)
	}
	if n := act.count(); n != 0 {
		t.Fatalf("restarted %d times while the saved state could not be read: %v", n, act.calls)
	}
	if got, _ := savedRow(t, w.cfg.Store, web); got.Phase != CircuitOpen || !got.Open || got.Attempts != 3 {
		t.Fatalf("the saved row was overwritten while the saved state could not be read: %+v", got)
	}
	if len(w.fsms) != 0 {
		t.Fatalf("the FSM map was written while the saved state could not be read: %+v", w.fsms)
	}
	if !rowKept(t, w.cfg.Store, Key{App: "old", Service: "x"}) {
		t.Fatal("a row was pruned while the saved state could not be read")
	}
	if rows := deliverAll(t, alerts); len(rows) != 0 {
		t.Fatalf("an alert was raised while the saved state could not be read: %+v", rows)
	}
	if n := warnings(); n != 1 {
		t.Fatalf("want one warning for the start and three checks in 5 minutes, got %d; log:\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "converting") {
		t.Fatalf("the warning carries the read error; log:\n%s", logs.String())
	}
	clock = 1300
	w.Tick(ctx)
	if n := warnings(); n != 2 {
		t.Fatalf("after 5 minutes: %d warnings, want 2", n)
	}

	repair()
	clock = 1400
	w.Tick(ctx)
	if n := act.count(); n != 0 {
		t.Fatalf("a service with an open circuit was restarted once the saved state was read: %v", act.calls)
	}
	if got := w.fsms[web]; got.Phase != CircuitOpen || !got.Open || got.Attempts != 3 {
		t.Fatalf("the check after the read did not continue from the saved state: %+v", got)
	}
	if got, _ := savedRow(t, w.cfg.Store, web); got.Phase != CircuitOpen || !got.Open {
		t.Fatalf("saved row after the read: %+v, want the open circuit", got)
	}
	if rowKept(t, w.cfg.Store, Key{App: "old", Service: "x"}) {
		t.Fatal("the check after the read prunes as usual: the gone app's row is kept")
	}
	if n := warnings(); n != 2 {
		t.Fatalf("a check that reads the state warns nothing: %d warnings", n)
	}

	w.ClearCircuit(web)
	for _, at := range []int64{1500, 1600} {
		clock = at
		w.Tick(ctx)
	}
	if n := act.count(); n != 1 || act.calls[0] != "web:restart" {
		t.Fatalf("after the clear the service is checked as usual: calls %v, want [web:restart]", act.calls)
	}
}

// A clear requested while the saved state can't be read waits: it writes neither the FSM nor the saved
// row (and closes no alert) until the state is read, then it is applied.
func TestClearWaitsForTheSavedState(t *testing.T) {
	var clock int64 = 1000
	snap := snapOf(downSvc(), 2<<30, 1<<30)
	w, alerts := watcherWithAlerts(t, &snap, &clock)
	act := w.cfg.Act.(*fakeActioner)
	ctx := context.Background()
	web := Key{App: "shop", Service: "web"}
	if err := w.cfg.Store.Save(ctx, web, gaveUp(), 900); err != nil {
		t.Fatal(err)
	}
	w.fsms[web] = gaveUp()
	if err := w.emitInfra(ctx, monitor.App{Project: "shop"}, "web", "crashloop_capped", "firing"); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, alerts)
	w = New(w.cfg) // a restart: nothing in memory
	repair := breakSavedState(t, w.cfg.Store)
	if !w.boot(ctx) {
		t.Fatal("boot refused to start")
	}
	w.ClearCircuit(web)
	for _, at := range []int64{1100, 1200} {
		clock = at
		w.Tick(ctx)
	}
	if got, _ := savedRow(t, w.cfg.Store, web); got.Phase != CircuitOpen || !got.Open {
		t.Fatalf("the clear wrote the saved row before the saved state was read: %+v", got)
	}
	if len(w.fsms) != 0 {
		t.Fatalf("the clear wrote the FSM map before the saved state was read: %+v", w.fsms)
	}
	if lvl, ok := alerts.InfraResolveLevel(ctx, "selfheal:shop/web"); !ok || lvl == "" {
		t.Fatal("the alert was closed before the saved state was read")
	}
	if n := act.count(); n != 0 {
		t.Fatalf("restarted while the saved state could not be read: %v", act.calls)
	}

	repair()
	for _, at := range []int64{1300, 1400} {
		clock = at
		w.Tick(ctx)
	}
	if n := act.count(); n != 1 || act.calls[0] != "web:restart" {
		t.Fatalf("the clear is applied once the saved state is read: calls %v, want [web:restart]", act.calls)
	}
}

// Run wires it: a watcher started while the saved state can't be read checks nothing until a check reads
// it, then continues from it.
func TestRunWaitsForTheSavedState(t *testing.T) {
	st := testStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	web := Key{App: "shop", Service: "web"}
	if err := st.Save(ctx, web, gaveUp(), 900); err != nil {
		t.Fatal(err)
	}
	repair := breakSavedState(t, st)
	snap := snapOf(downSvc(), 2<<30, 1<<30)
	act := &fakeActioner{}
	logs := &logBuffer{}
	var clock atomic.Int64
	clock.Store(1000)
	w := New(Config{
		Store:        st,
		Snap:         func() *monitor.Snapshot { return snap },
		Sem:          dockerexec.NewSemaphore(),
		Act:          act,
		Policy:       testPolicy(),
		Log:          slog.New(slog.NewTextHandler(logs, nil)),
		FloorBytes:   256 << 20,
		WritePlaneOK: true,
		Interval:     2 * time.Millisecond,
		Now:          func() int64 { return clock.Add(301) }, // every check is 5 minutes after the one before
	})
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !cond(); {
			if n := act.count(); n != 0 {
				t.Fatalf("restarted %d times while waiting for %s: %v", n, what, act.calls)
			}
			if time.Now().After(end) {
				t.Fatalf("timed out waiting for %s; log:\n%s", what, logs.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor("five skipped checks", func() bool { return strings.Count(logs.String(), stateUnreadableMsg) >= 5 })
	if n := act.count(); n != 0 {
		t.Fatalf("restarted %d times while the saved state could not be read: %v", n, act.calls)
	}
	if got, _ := savedRow(t, st, web); got.Phase != CircuitOpen || !got.Open || got.Attempts != 3 {
		t.Fatalf("the saved row was overwritten while the saved state could not be read: %+v", got)
	}
	repair()
	waitFor("a check that reads the state", func() bool { return !rowKept(t, st, Key{App: "old", Service: "x"}) })
	time.Sleep(50 * time.Millisecond) // more checks after the read
	cancel()
	<-done
	if n := act.count(); n != 0 {
		t.Fatalf("a service with an open circuit was restarted: %v", act.calls)
	}
	if got, _ := savedRow(t, st, web); got.Phase != CircuitOpen || !got.Open {
		t.Fatalf("saved row after the read: %+v, want the open circuit", got)
	}
}

// A watcher whose saved state reads at start checks at once, without a warning.
func TestReadableSavedStateChecksAtOnce(t *testing.T) {
	var clock int64 = 1000
	snap := snapOf(downSvc(), 2<<30, 1<<30)
	w := newTestWatcher(t, &snap, &clock, &fakeActioner{})
	logs := &logBuffer{}
	w.cfg.Log = slog.New(slog.NewTextHandler(logs, nil))
	ctx := context.Background()
	web := Key{App: "shop", Service: "web"}
	if err := w.cfg.Store.Save(ctx, web, gaveUp(), 900); err != nil {
		t.Fatal(err)
	}
	if !w.boot(ctx) {
		t.Fatal("boot refused to start")
	}
	if got := w.fsms[web]; !reflect.DeepEqual(got, gaveUp()) {
		t.Fatalf("boot loads the saved state: %+v", got)
	}
	clock = 1100
	w.Tick(ctx)
	if got := w.fsms[web]; got.Phase != CircuitOpen || got.UnhealthyStreak != gaveUp().UnhealthyStreak+1 {
		t.Fatalf("the first check steps the saved state: %+v", got)
	}
	if strings.Contains(logs.String(), stateUnreadableMsg) {
		t.Fatalf("no warning when the state reads; log:\n%s", logs.String())
	}
}
