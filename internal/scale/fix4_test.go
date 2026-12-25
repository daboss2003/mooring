package scale

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/monitor"
)

// More cases for TestCappedListMakesNoScaleCall (fix3_test.go).
func init() {
	cappedCases = append(cappedCases,
		cappedCase{name: "first sight: no saved count (1 of 4 listed)", min: 1, max: 5, cpu: 95, states: []string{"healthy"},
			full: []string{"healthy", "healthy", "healthy", "healthy"}},
		cappedCase{name: "self-healing gave up: max lowered, no more copies listed than max (1 of 5 listed)", min: 1, max: 2, desired: 5,
			circuit: true, cpu: 50, states: []string{"healthy"}, full: []string{"exited", "exited", "unhealthy", "healthy", "healthy"}},
	)
}

// savedState is k's row in w's store (ok false: no row).
func savedState(t *testing.T, w *Watcher, k Key) (State, bool) {
	t.Helper()
	all, err := w.cfg.Store.LoadStates()
	if err != nil {
		t.Fatal(err)
	}
	st, ok := all[k]
	return st, ok
}

// A service with no saved count gets none from a capped list (more than 500 containers), which shows 1 of its 4
// copies: nothing is saved or kept in memory for it, whatever the tick would decide on the copy listed. The first full
// list seeds the count from the 4 copies, so a load step adds a fifth copy (a count seeded from the capped list made it
// target 2, and compose removed 2 running copies), and a service that lost candidacy is scaled back to min.
func TestFirstSightOnACappedListSavesNoCount(t *testing.T) {
	for _, tc := range []struct {
		name          string
		cpu           float64 // on the capped ticks; the full lists are hot
		lostCandidacy bool
		want          int // the first scale call on the full lists
	}{
		{name: "steady", cpu: 50, want: 5},
		{name: "hot", cpu: 95, want: 5},
		{name: "lost candidacy", cpu: 50, lostCandidacy: true, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, snap, clock, sc, rm, _ := openWatcher(t, 1, 5, 0)
			w.cfg.CircuitOpen = nil
			if tc.lostCandidacy {
				w.cfg.IsCandidate = func(string, string) (ServiceSpec, bool) { return ServiceSpec{}, true }
			}
			t0 := time.Now()
			for i := range 3 {
				*clock += 70
				s := withCPU(numbered(t0.Add(time.Duration(i)*70*time.Second), "healthy"), tc.cpu)
				s.Truncated = true
				*snap = s
				w.Tick(context.Background())
			}
			if st, ok := w.states[webKey]; ok {
				t.Fatalf("in memory after the capped ticks: %+v, want no state", st)
			}
			if st, ok := savedState(t, w, webKey); ok {
				t.Fatalf("saved after the capped ticks: %+v, want no row", st)
			}
			if sc.count() != 0 || len(rm.ids()) != 0 {
				t.Fatalf("on a capped list: scale calls %v removals %v", sc.calls, rm.ids())
			}
			for i := 3; i < 6 && sc.count() == 0; i++ {
				*clock += 70
				*snap = withCPU(numbered(t0.Add(time.Duration(i)*70*time.Second), "healthy", "healthy", "healthy", "healthy"), 95)
				w.Tick(context.Background())
				if got := w.states[webKey].Replicas; i == 3 && !tc.lostCandidacy && got != 4 {
					t.Fatalf("desired %d after the first full list, want the 4 copies it shows", got)
				}
			}
			if sc.count() == 0 || sc.calls[0] != tc.want {
				t.Fatalf("scale calls %v on the full lists, want the first to %d", sc.calls, tc.want)
			}
		})
	}
}

// On a capped list a service with no saved count raises no scale_refused_no_capacity: the copy listed is below min 3
// and the host has CPU for 1 copy, but the list may leave out copies that run. With a saved count of 1 the same tick
// refuses and saves, as it does on a full list.
func TestFirstSightOnACappedListRaisesNoRefusal(t *testing.T) {
	for _, saved := range []bool{false, true} {
		t.Run(fmt.Sprintf("saved count %v", saved), func(t *testing.T) {
			st := testStore(t)
			pr := PolicyRow{
				Policy:  Policy{Min: 3, Max: 5, UpCPUPct: 80, DownCPUPct: 40, UpMemPct: 80, DownMemPct: 40, BreachForSecs: 60, CooldownUpSecs: 60, CooldownDownSecs: 300},
				Enabled: true, PerReplicaMem: 256 << 20, PerReplicaCPU: 5000, // 8000 milli of CPU: room for 1 copy
			}
			if err := st.SavePolicy(context.Background(), webKey, pr); err != nil {
				t.Fatal(err)
			}
			var snap *monitor.Snapshot
			var clock int64 = 1000
			sc := &fakeScaler{}
			w := newWatcher(t, st, &snap, &clock, sc, nil)
			logs := captureLog(w)
			if saved {
				w.states[webKey] = State{Replicas: 1}
				if err := st.SaveState(context.Background(), webKey, State{Replicas: 1}, clock); err != nil {
					t.Fatal(err)
				}
			}
			snap = withCPU(numbered(time.Now(), "healthy"), 50)
			snap.Truncated = true
			w.Tick(context.Background())
			if got := strings.Contains(logs.String(), "scale: up refused"); got != saved {
				t.Fatalf("refused %v, want %v:\n%s", got, saved, logs.String())
			}
			if _, ok := w.states[webKey]; ok != saved {
				t.Fatalf("a state in memory %v, want %v", ok, saved)
			}
			if _, ok := savedState(t, w, webKey); ok != saved {
				t.Fatalf("a saved row %v, want %v", ok, saved)
			}
			if sc.count() != 0 {
				t.Fatalf("scale calls %v on a capped list", sc.calls)
			}
		})
	}
}

// The reservation Tick made for a service with no saved count stays in the live budget when stepService leaves the
// service alone on a capped list, so the services stepped after it in the tick are sized against its copies.
func TestCappedFirstSightKeepsItsReservation(t *testing.T) {
	w, _, _, _, _, _ := openWatcher(t, 1, 5, 0)
	w.cfg.CircuitOpen = nil
	policies, err := w.cfg.Store.EnabledPolicies()
	if err != nil {
		t.Fatal(err)
	}
	p := policies[webKey]
	s := withCPU(numbered(time.Now(), "healthy", "healthy"), 95)
	s.Truncated = true
	g := w.groupReplicas(s)[webKey]
	n := w.desired(webKey, g, p) // what Tick reserves for it
	lb := &liveBudget{mem: adjust(0, n, p.PerReplicaMem), cpu: adjust(0, n, p.PerReplicaCPU)}
	want := *lb
	w.stepService(context.Background(), s, webKey, p, g, lb, 1000)
	if *lb != want {
		t.Fatalf("live budget %+v after the step, want %+v", *lb, want)
	}
	if st, ok := w.states[webKey]; ok {
		t.Fatalf("in memory after the step: %+v, want no state", st)
	}
}

// A service with a saved count is stepped on a capped list as on a full one, also while a "Stop this copy" waits for a
// full list: the breach timer is saved, the count isn't changed and nothing is scaled or removed.
func TestCappedListStillStepsASavedCount(t *testing.T) {
	for _, stop := range []bool{false, true} {
		t.Run(fmt.Sprintf("stop pending %v", stop), func(t *testing.T) {
			w, snap, clock, sc, rm, _ := openWatcher(t, 1, 5, 3)
			w.cfg.CircuitOpen = nil
			if stop {
				w.StopReplica("shop", "web", "e") // a copy the capped list leaves out
			}
			s := withCPU(numbered(time.Now(), "healthy", "healthy", "healthy"), 95)
			s.Truncated = true
			*snap = s
			*clock += 70
			w.Tick(context.Background())
			want := State{Replicas: 3, BreachSince: *clock}
			if got := w.states[webKey]; got != want {
				t.Fatalf("in memory %+v, want %+v", got, want)
			}
			if got, _ := savedState(t, w, webKey); got != want {
				t.Fatalf("saved %+v, want %+v", got, want)
			}
			if sc.count() != 0 || len(rm.ids()) != 0 {
				t.Fatalf("on a capped list: scale calls %v removals %v", sc.calls, rm.ids())
			}
			if ids, _ := pendingOf(w, webKey); stop && !slices.Equal(ids, []string{"e"}) {
				t.Fatalf("pending stop %v, want [e]", ids)
			}
		})
	}
}

// A service self-healing gave up on wants 5 copies and its max is lowered to 2: a capped list showing 1 copy doesn't
// lower the count to max, since the list may leave out the copies above max. The first full list removes the 3 copies
// above max and lowers the count to 2.
func TestCircuitOpenShedKeepsDesiredOnACappedList(t *testing.T) {
	w, snap, clock, sc, rm, _ := openWatcher(t, 1, 2, 5)
	if err := w.cfg.Store.SaveState(context.Background(), webKey, State{Replicas: 5}, *clock); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	s := numbered(t0, "healthy")
	s.Truncated = true
	*snap = s
	w.Tick(context.Background())
	if got := w.states[webKey]; got != (State{Replicas: 5}) {
		t.Fatalf("in memory %+v after the capped tick, want desired 5", got)
	}
	if got, _ := savedState(t, w, webKey); got != (State{Replicas: 5}) {
		t.Fatalf("saved %+v after the capped tick, want desired 5", got)
	}
	if sc.count() != 0 || len(rm.ids()) != 0 {
		t.Fatalf("on a capped list: scale calls %v removals %v", sc.calls, rm.ids())
	}
	*clock += 10
	*snap = numbered(t0.Add(10*time.Second), "exited", "exited", "unhealthy", "healthy", "healthy")
	w.Tick(context.Background())
	if got := rm.ids(); len(got) != 1 || !slices.Equal(got[0], []string{"b", "a", "c"}) || w.states[webKey].Replicas != 2 {
		t.Fatalf("on the full list: removed %v desired %d, want [b a c] and 2", got, w.states[webKey].Replicas)
	}
}

// The count a capped list leaves a service self-healing gave up on keeps reserving its unlisted copies on the next
// capped ticks too. a wants 3 copies with max lowered to 1, and the list shows 1; b (a saved count of 1) is hot. With
// a's 3 copies reserved there's no room for a second b, which is refused; had a's count been lowered to the 1 copy
// listed, b would have room from the second tick on.
func TestCappedListKeepsTheReservationAboveALoweredMax(t *testing.T) {
	w, sc, rm, clock, set := twoApps(t, 1)
	logs := captureLog(w)
	w.states[Key{"a", "web"}] = State{Replicas: 3}
	w.states[Key{"b", "web"}] = State{Replicas: 1}
	for range 4 {
		*clock += 70
		set(1)
		w.cfg.Snap().Truncated = true
		w.Tick(context.Background())
	}
	if sc.count() != 0 || len(rm.ids()) != 0 {
		t.Fatalf("scaled on a capped list: scale %v removals %v", sc.calls, rm.ids())
	}
	if got := w.states[Key{"a", "web"}].Replicas; got != 3 {
		t.Fatalf("a's desired %d after the capped ticks, want 3", got)
	}
	if !strings.Contains(logs.String(), "scale: up refused") {
		t.Fatalf("b was not refused for room a's unlisted copies hold:\n%s", logs.String())
	}
}
