package scale

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/selfheal"
)

const (
	policiesWarn = `level=WARN msg="scale: nothing scaled: the scaling policies can't be read"`
	cappedWarn   = `level=WARN msg="scale: nothing scaled: the host runs more containers than one poll lists (500), so copies can be missing from the list"`
)

// captureLog sends w's log lines to the returned buffer.
func captureLog(w *Watcher) *bytes.Buffer {
	var b bytes.Buffer
	w.cfg.Log = slog.New(slog.NewTextHandler(&b, nil))
	return &b
}

// The whole database unreadable, with the skip sets read from the self-heal store on the same database as serve
// wires them: the policies read fails first. Nothing is scaled or removed, the pending "Stop this copy" and −1
// wait, and the log says so once in 3 minutes.
func TestWholeDatabaseOutageScalesNothingAndSaysSo(t *testing.T) {
	w, snap, clock, sc, rm, _ := openWatcher(t, 1, 5, 3)
	sh := selfheal.NewStore(w.cfg.Store.db)
	w.cfg.Held, w.cfg.CircuitOpen, w.cfg.SelfHealBusy, w.cfg.BusyApps = HeldFrom(sh), CircuitOpenFrom(sh), SelfHealBusyFrom(sh), BusyAppsFrom(sh)
	logs := captureLog(w)
	w.StopReplica("shop", "web", "a")
	w.Nudge("shop", "web", -1)
	if err := w.cfg.Store.db.Close(); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	for i := range 3 {
		*clock += 60
		*snap = numbered(t0.Add(time.Duration(i)*time.Second), "healthy", "healthy", "healthy")
		w.Tick(context.Background())
	}
	if sc.count() != 0 || len(rm.ids()) != 0 {
		t.Fatalf("scaled with the database closed: scale %v removals %v", sc.calls, rm.ids())
	}
	if n := strings.Count(logs.String(), policiesWarn); n != 1 {
		t.Fatalf("%d warnings over 3 ticks in 3 minutes, want 1:\n%s", n, logs.String())
	}
	if ids, delta := pendingOf(w, webKey); !slices.Equal(ids, []string{"a"}) || delta != -1 {
		t.Fatalf("pending requests not kept: stop %v nudge %d", ids, delta)
	}
}

// The policies read warning shares the self-healing state warning's limit: at most once every 5 minutes, and at
// once for a new outage after a tick read everything again.
func TestPoliciesReadWarningIsRateLimited(t *testing.T) {
	st := testStore(t)
	minPolicy(t, st, 1, 5)
	var snap *monitor.Snapshot
	var clock int64 = 1000
	w := newWatcher(t, st, &snap, &clock, &fakeScaler{}, nil)
	logs := captureLog(w)
	rename := func(from, to string) {
		t.Helper()
		if _, err := st.db.Exec(`ALTER TABLE ` + from + ` RENAME TO ` + to); err != nil {
			t.Fatal(err)
		}
	}
	t0 := time.Now()
	n := 0
	tick := func(dt int64) int {
		clock += dt
		n++
		snap = numbered(t0.Add(time.Duration(n)*time.Second), "healthy")
		w.Tick(context.Background())
		return strings.Count(logs.String(), policiesWarn)
	}
	rename("scaling_policy", "scaling_policy_gone")
	for range 3 {
		tick(60)
	}
	if got := tick(60); got != 1 {
		t.Fatalf("%d warnings, want 1:\n%s", got, logs.String())
	}
	if got := tick(120); got != 2 {
		t.Fatalf("%d warnings 5 minutes after the first, want 2", got)
	}
	rename("scaling_policy_gone", "scaling_policy")
	tick(10)
	rename("scaling_policy", "scaling_policy_gone")
	if got := tick(10); got != 3 {
		t.Fatalf("%d warnings: a new outage after a readable tick is not warned at once", got)
	}
}

// With no enabled policy the tick ends without a word, whatever else can't be read or seen.
func TestNoEnabledPolicyLogsNothing(t *testing.T) {
	st := testStore(t)
	var snap *monitor.Snapshot
	var clock int64 = 1000
	w := newWatcher(t, st, &snap, &clock, &fakeScaler{}, nil)
	logs := captureLog(w)
	w.cfg.CircuitOpen = func() (map[Key]bool, error) { return nil, errStateRead }
	snap = numbered(time.Now(), "healthy", "healthy")
	snap.Truncated = true
	w.Tick(context.Background())
	if logs.Len() != 0 {
		t.Fatalf("logged with no enabled policy:\n%s", logs.String())
	}
}

// cappedCase is a scale call the scaler makes on a full list, and must not make on a capped one.
type cappedCase struct {
	name              string
	min, max, desired int
	circuit           bool // self-healing gave up on shop/web
	lostCandidacy     bool
	cpu               float64
	states            []string // the copies of shop/web the list shows; desired may count more
	full              []string // the copies a full list shows (nil: states)
	nudge             int      // a ±1 clicked before the first tick (0: none)
}

var cappedCases = []cappedCase{
	{name: "reconcile up to desired (3 of 5 listed)", min: 1, max: 5, desired: 5, cpu: 50, states: []string{"healthy", "healthy", "healthy"}},
	{name: "up to min", min: 3, max: 5, desired: 1, cpu: 50, states: []string{"healthy"}},
	{name: "up on load", min: 1, max: 5, desired: 3, cpu: 95, states: []string{"healthy", "healthy", "healthy"}},
	{name: "down on no load (compose)", min: 1, max: 5, desired: 3, cpu: 3, states: []string{"healthy", "healthy", "healthy"}},
	{name: "down to a lowered max (3 of 5 listed)", min: 1, max: 4, desired: 5, cpu: 50, states: []string{"healthy", "healthy", "healthy"},
		full: []string{"healthy", "healthy", "healthy", "healthy", "healthy"}},
	{name: "down to a lowered max with a copy stopped (by id)", min: 1, max: 2, desired: 5, cpu: 50, states: []string{"exited", "exited", "healthy", "healthy", "healthy"}},
	{name: "back to min after losing candidacy", min: 1, max: 5, desired: 3, lostCandidacy: true, cpu: 50, states: []string{"healthy", "healthy", "healthy"}},
	{name: "+1 replica", min: 1, max: 5, desired: 3, cpu: 50, states: []string{"healthy", "healthy", "healthy"}, nudge: 1},
	{name: "−1 replica", min: 1, max: 5, desired: 3, cpu: 50, states: []string{"healthy", "healthy", "healthy"}, nudge: -1},
	{name: "self-healing gave up: copies above max", min: 1, max: 2, desired: 5, circuit: true, cpu: 50, states: []string{"exited", "exited", "unhealthy", "healthy", "healthy"}},
	{name: "self-healing gave up: −1 replica", min: 1, max: 5, desired: 3, circuit: true, cpu: 50, states: []string{"healthy", "healthy", "healthy"}, nudge: -1},
}

// On a capped container list (more than 500 containers) the scaler makes no scale call for any service: no
// addition, no compose scale-down, no reconcile, no removal by id, no shed. Desired isn't changed, a pending ±1
// stays pending, and the log says why once. The same ticks on a full list do make the call, so each case is one
// the cap holds back.
func TestCappedListMakesNoScaleCall(t *testing.T) {
	for _, tc := range cappedCases {
		t.Run(tc.name, func(t *testing.T) {
			w, snap, clock, sc, rm, _ := openWatcher(t, tc.min, tc.max, tc.desired)
			if !tc.circuit {
				w.cfg.CircuitOpen = nil
			}
			if tc.lostCandidacy {
				w.cfg.IsCandidate = func(string, string) (ServiceSpec, bool) { return ServiceSpec{}, true }
			}
			logs := captureLog(w)
			if tc.nudge != 0 {
				w.Nudge("shop", "web", tc.nudge)
			}
			t0 := time.Now()
			tick := func(i int, capped bool) {
				*clock += 70
				states := tc.states
				if !capped && tc.full != nil {
					states = tc.full
				}
				s := withCPU(numbered(t0.Add(time.Duration(i)*70*time.Second), states...), tc.cpu)
				s.Truncated = capped
				*snap = s
				w.Tick(context.Background())
			}
			for i := range 3 {
				tick(i, true)
			}
			if sc.count() != 0 || len(rm.ids()) != 0 {
				t.Fatalf("on a capped list: scale calls %v removals %v", sc.calls, rm.ids())
			}
			if got := w.states[webKey].Replicas; got != tc.desired {
				t.Fatalf("desired %d after the capped ticks, want %d", got, tc.desired)
			}
			if n := strings.Count(logs.String(), cappedWarn); n != 1 {
				t.Fatalf("%d capped-list warnings over 3 ticks in 3.5 minutes, want 1:\n%s", n, logs.String())
			}
			if _, delta := pendingOf(w, webKey); delta != tc.nudge {
				t.Fatalf("pending ±1 %d after the capped ticks, want %d", delta, tc.nudge)
			}
			for i := 3; i < 6 && sc.count() == 0 && len(rm.ids()) == 0; i++ {
				tick(i, false)
			}
			if sc.count() == 0 && len(rm.ids()) == 0 {
				t.Fatal("no call on the full list either: the case doesn't test the cap")
			}
		})
	}
}

// The capped-list warning is logged at most once every 5 minutes while the list stays capped, and at once when
// the list is capped again after a full one.
func TestCappedListWarningIsRateLimited(t *testing.T) {
	w, snap, clock, _, _, _ := openWatcher(t, 1, 5, 1)
	w.cfg.CircuitOpen = nil
	logs := captureLog(w)
	t0 := time.Now()
	n := 0
	tick := func(dt int64, capped bool) int {
		*clock += dt
		n++
		*snap = withCPU(numbered(t0.Add(time.Duration(n)*time.Second), "healthy"), 50)
		(*snap).Truncated = capped
		w.Tick(context.Background())
		return strings.Count(logs.String(), cappedWarn)
	}
	for range 3 {
		tick(60, true)
	}
	if got := tick(60, true); got != 1 {
		t.Fatalf("%d warnings, want 1:\n%s", got, logs.String())
	}
	if got := tick(120, true); got != 2 {
		t.Fatalf("%d warnings 5 minutes after the first, want 2", got)
	}
	tick(10, false)
	if got := tick(10, true); got != 3 {
		t.Fatalf("%d warnings: a capped list after a full one is not warned at once", got)
	}
}

// A "Stop this copy" whose copy the capped list leaves out stays pending (it isn't dropped as a copy that is
// gone), and is applied once a full list shows the copy running. 5 copies run; the capped list shows a, b and c;
// e is stopped.
func TestStopThisCopyLeftOutOfACappedListStaysPending(t *testing.T) {
	for _, circuit := range []bool{false, true} {
		name := "circuit closed"
		if circuit {
			name = "circuit open"
		}
		t.Run(name, func(t *testing.T) {
			w, snap, clock, _, rm, _ := openWatcher(t, 1, 5, 5)
			if !circuit {
				w.cfg.CircuitOpen = nil
				// Holds back additions (the reconcile would read 3 of 5 as missing copies), never removals.
				w.cfg.SelfHealBusy = func() (map[Key]bool, error) { return map[Key]bool{webKey: true}, nil }
			}
			t0 := time.Now()
			s := withCPU(numbered(t0, "healthy", "healthy", "healthy"), 50)
			s.Truncated = true
			*snap = s
			w.StopReplica("shop", "web", "e")
			w.Tick(context.Background())
			if ids, _ := pendingOf(w, webKey); !slices.Equal(ids, []string{"e"}) {
				t.Fatalf("a Stop of a copy the capped list leaves out was dropped: pending %v", ids)
			}
			if got := rm.ids(); len(got) != 0 || w.states[webKey].Replicas != 5 {
				t.Fatalf("on a capped list: removed %v desired %d, want nothing removed and desired 5", got, w.states[webKey].Replicas)
			}
			*clock += 10
			*snap = withCPU(numbered(t0.Add(10*time.Second), "healthy", "healthy", "healthy", "healthy", "healthy"), 50)
			w.Tick(context.Background())
			if got := rm.ids(); len(got) != 1 || !slices.Equal(got[0], []string{"e"}) || w.states[webKey].Replicas != 4 {
				t.Fatalf("on the full list: removed %v desired %d, want [e] and 4", got, w.states[webKey].Replicas)
			}
		})
	}
}

// SetLogger's logger gets the store's warnings (serve passes the logger whose WARN lines reach Activity).
func TestStoreSetLoggerGetsTheEdgeMetricWarning(t *testing.T) {
	st := testStore(t)
	var buf bytes.Buffer
	st.SetLogger(slog.New(slog.NewTextHandler(&buf, nil)))
	if err := st.db.Close(); err != nil {
		t.Fatal(err)
	}
	st.HasEdgeMetric()
	if !strings.Contains(buf.String(), `level=WARN msg="scale: the scaling policies can't be read; the edge access log keeps its last setting"`) {
		t.Fatalf("the warning didn't reach the store's logger: %q", buf.String())
	}
}

// On a capped list the reservations count as on a full one: a circuit-open service reserves at least its desired
// count, so another service's room is sized against the copies the list leaves out. a wants 3 copies and the list
// shows 1; b is hot. With a's 3 copies reserved there's no room for a second b, which is refused (and nothing is
// scaled); with only the listed copy reserved b would have room.
func TestCappedListKeepsTheReservationOfUnlistedCopies(t *testing.T) {
	w, sc, rm, clock, set := twoApps(t, 5)
	logs := captureLog(w)
	w.states[Key{"a", "web"}] = State{Replicas: 3}
	w.states[Key{"b", "web"}] = State{Replicas: 1} // a capped list seeds no count: b needs a saved one to be stepped
	for range 4 {
		*clock += 70
		set(1)
		w.cfg.Snap().Truncated = true
		w.Tick(context.Background())
	}
	if sc.count() != 0 || len(rm.ids()) != 0 {
		t.Fatalf("scaled on a capped list: scale %v removals %v", sc.calls, rm.ids())
	}
	if !strings.Contains(logs.String(), "scale: up refused") {
		t.Fatalf("b was not refused for room a's unlisted copies hold:\n%s", logs.String())
	}
}
