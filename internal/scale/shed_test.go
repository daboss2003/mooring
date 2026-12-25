package scale

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/hostmon"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/selfheal"
)

var webKey = Key{App: "shop", Service: "web"}

// removal is one RemoveContainers call.
type removal struct {
	app, service string
	ids          []string
}

// remover records RemoveContainers calls and returns err.
type remover struct {
	mu    sync.Mutex
	calls []removal
	err   error
}

func (r *remover) remove(_ context.Context, app, service string, ids []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, removal{app, service, slices.Clone(ids)})
	return r.err
}

func (r *remover) ids() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out [][]string
	for _, c := range r.calls {
		out = append(out, c.ids)
	}
	return out
}

// fakeEdge is an EdgeReconciler + EdgeDrainer that records what it was asked.
type fakeEdge struct {
	drained, undrained [][]string
	pools              int
}

func (f *fakeEdge) ReconcilePool(context.Context, string, string, int) error { f.pools++; return nil }
func (f *fakeEdge) DrainContainers(_ context.Context, ids []string) error {
	f.drained = append(f.drained, slices.Clone(ids))
	return nil
}
func (f *fakeEdge) UndrainContainers(_ context.Context, ids []string) error {
	f.undrained = append(f.undrained, slices.Clone(ids))
	return nil
}

// numbered is copies(at, states...) with compose numbers 1, 2, … in list order.
func numbered(at time.Time, states ...string) *monitor.Snapshot {
	s := copies(at, states...)
	for i := range s.Apps[0].Services {
		s.Apps[0].Services[i].Number = i + 1
	}
	return s
}

// openWatcher is a watcher over shop/web (policy min..max, desired) whose self-heal circuit is open.
func openWatcher(t *testing.T, min, max, desired int) (*Watcher, **monitor.Snapshot, *int64, *fakeScaler, *remover, *fakeEdge) {
	t.Helper()
	st := testStore(t)
	minPolicy(t, st, min, max)
	snap := new(*monitor.Snapshot)
	clock := new(int64)
	*clock = 1000
	sc, rm, edge := &fakeScaler{}, &remover{}, &fakeEdge{}
	w := newWatcher(t, st, snap, clock, sc, nil)
	w.cfg.RemoveContainers = rm.remove
	w.cfg.Edge = edge
	w.cfg.CircuitOpen = func() (map[Key]bool, error) { return map[Key]bool{webKey: true}, nil }
	if desired > 0 {
		w.states[webKey] = State{Replicas: desired}
	}
	return w, snap, clock, sc, rm, edge
}

// T1: max lowered to 2 on a circuit-open service with 5 copies: one removal of exactly the 3 sick ones,
// no compose call, desired 2.
func TestCircuitOpenShedsSickCopiesAboveMax(t *testing.T) {
	w, snap, _, sc, rm, edge := openWatcher(t, 1, 2, 5)
	*snap = numbered(time.Now(), "exited", "exited", "unhealthy", "healthy", "healthy")
	w.Tick(context.Background())
	if got := rm.ids(); len(got) != 1 || !slices.Equal(got[0], []string{"b", "a", "c"}) {
		t.Fatalf("removed %v, want one call [b a c]", got)
	}
	if rm.calls[0].app != "shop" || rm.calls[0].service != "web" {
		t.Errorf("removal for %s/%s", rm.calls[0].app, rm.calls[0].service)
	}
	if sc.count() != 0 {
		t.Errorf("compose scale calls %v", sc.calls)
	}
	if got := w.states[webKey].Replicas; got != 2 {
		t.Errorf("desired %d, want 2", got)
	}
	if len(edge.drained) != 1 || !slices.Equal(edge.drained[0], []string{"b", "a", "c"}) || edge.pools != 1 || len(edge.undrained) != 0 {
		t.Errorf("edge: drained %v undrained %v pools %d", edge.drained, edge.undrained, edge.pools)
	}
}

// T2: a circuit-open service below desired and below min never gets a compose call (no reconcile, no min
// floor); a max lowered below desired lowers desired without any docker call. Every copy runs and is
// healthy, so only the open circuit holds the addition back.
func TestCircuitOpenNeverStartsACopy(t *testing.T) {
	w, snap, clock, sc, rm, _ := openWatcher(t, 3, 4, 5)
	t0 := time.Now()
	for i := 0; i < 6; i++ {
		*clock += 10
		*snap = numbered(t0.Add(time.Duration(i)*10*time.Second), "healthy", "healthy")
		w.Tick(context.Background())
	}
	if sc.count() != 0 || len(rm.ids()) != 0 {
		t.Fatalf("scale calls %v removals %v", sc.calls, rm.ids())
	}
	if got := w.states[webKey].Replicas; got != 4 {
		t.Errorf("desired %d, want min(5, max 4)", got)
	}
}

// T3: only a service skipped for its circuit alone is shed; held, busy and policy-less ones are not.
func TestOnlyACircuitOpenServiceIsShed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  func(w *Watcher)
		remove bool
	}{
		{"circuit open", func(*Watcher) {}, true},
		{"held too", func(w *Watcher) { w.cfg.Held = func() (map[Key]bool, error) { return map[Key]bool{webKey: true}, nil } }, false},
		{"app busy too", func(w *Watcher) {
			w.cfg.BusyApps = func() (map[string]bool, error) { return map[string]bool{"shop": true}, nil }
		}, false},
		{"no enabled policy", func(w *Watcher) {
			_ = w.cfg.Store.SavePolicy(context.Background(), webKey, PolicyRow{Policy: Policy{Min: 1, Max: 2, UpCPUPct: 80, DownCPUPct: 40, UpMemPct: 80, DownMemPct: 40, BreachForSecs: 60, CooldownUpSecs: 60, CooldownDownSecs: 300}})
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, snap, _, sc, rm, _ := openWatcher(t, 1, 2, 5)
			tc.setup(w)
			*snap = numbered(time.Now(), "exited", "exited", "unhealthy", "healthy", "healthy")
			w.Tick(context.Background())
			if got := len(rm.ids()) == 1; got != tc.remove || sc.count() != 0 {
				t.Fatalf("removals %v (want removal %v), scale calls %v", rm.ids(), tc.remove, sc.calls)
			}
			if !tc.remove && w.states[webKey].Replicas != 5 {
				t.Errorf("desired changed to %d", w.states[webKey].Replicas)
			}
		})
	}
}

// T4: the shed never waits for the docker slot; it runs on the next tick once the slot is free.
func TestCircuitOpenShedWaitsForTheDockerSlot(t *testing.T) {
	w, snap, clock, _, rm, _ := openWatcher(t, 1, 2, 5)
	t0 := time.Now()
	*snap = numbered(t0, "exited", "exited", "unhealthy", "healthy", "healthy")
	if !w.cfg.Sem.TryAcquire() {
		t.Fatal("pre-acquire")
	}
	done := make(chan struct{})
	go func() { w.Tick(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the tick waited for the docker slot")
	}
	if len(rm.ids()) != 0 || w.states[webKey].Replicas != 5 {
		t.Fatalf("acted without the slot: %v desired %d", rm.ids(), w.states[webKey].Replicas)
	}
	if _, backing := w.failed[webKey]; backing {
		t.Fatal("a busy slot started a back-off")
	}
	w.cfg.Sem.Release()
	*clock += 10
	*snap = numbered(t0.Add(10*time.Second), "exited", "exited", "unhealthy", "healthy", "healthy")
	w.Tick(context.Background())
	if len(rm.ids()) != 1 {
		t.Fatalf("not shed once the slot was free: %v", rm.ids())
	}
}

// T5: no copy is picked from a truncated list, nor while writes are closed or paused.
func TestCircuitOpenShedNeedsAFullListAndOpenWrites(t *testing.T) {
	for _, tc := range []struct {
		name  string
		block func(w *Watcher, s *monitor.Snapshot)
	}{
		{"truncated list", func(_ *Watcher, s *monitor.Snapshot) { s.Truncated = true }},
		{"write plane closed", func(w *Watcher, _ *monitor.Snapshot) { w.cfg.WritePlaneOK = false }},
		{"writes paused", func(w *Watcher, _ *monitor.Snapshot) { w.cfg.Paused = func() bool { return true } }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, snap, clock, _, rm, _ := openWatcher(t, 1, 2, 5)
			t0 := time.Now()
			*snap = numbered(t0, "exited", "exited", "unhealthy", "healthy", "healthy")
			tc.block(w, *snap)
			w.Tick(context.Background())
			if len(rm.ids()) != 0 || w.states[webKey].Replicas != 5 {
				t.Fatalf("removed %v desired %d", rm.ids(), w.states[webKey].Replicas)
			}
			w.cfg.WritePlaneOK, w.cfg.Paused = true, nil
			*clock += 10
			*snap = numbered(t0.Add(10*time.Second), "exited", "exited", "unhealthy", "healthy", "healthy")
			w.Tick(context.Background())
			if len(rm.ids()) != 1 {
				t.Fatalf("not shed from the full list with writes open: %v", rm.ids())
			}
		})
	}
}

// T6: which copies go first.
func TestCircuitOpenShedOrder(t *testing.T) {
	for _, tc := range []struct {
		name   string
		max    int
		states []string // compose numbers 1, 2, … in this order; ids a, b, …
		want   []string
	}{
		{"not running first", 2, []string{"healthy", "exited", "healthy"}, []string{"b"}},
		{"then failing its healthcheck", 3, []string{"healthy", "unhealthy", "healthy", "starting"}, []string{"b"}},
		{"unhealthy before starting", 2, []string{"starting", "unhealthy", "healthy"}, []string{"b"}},
		{"then starting", 2, []string{"healthy", "starting", "healthy"}, []string{"b"}},
		{"not inspected counts as starting", 2, []string{"healthy", "unknown", "healthy"}, []string{"b"}},
		{"starting before an older healthy", 1, []string{"starting", "healthy"}, []string{"a"}},
		{"then the newest healthy", 1, []string{"healthy", "healthy", "healthy"}, []string{"c", "b"}},
		{"highest number first within a tier", 2, []string{"exited", "healthy", "exited", "exited"}, []string{"d", "c"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, snap, _, _, rm, _ := openWatcher(t, 1, tc.max, len(tc.states))
			*snap = numbered(time.Now(), tc.states...)
			w.Tick(context.Background())
			if got := rm.ids(); len(got) != 1 || !slices.Equal(got[0], tc.want) {
				t.Fatalf("removed %v, want %v", got, tc.want)
			}
		})
	}
	// Compose numbers, not list order, pick the newest healthy copy.
	w, snap, _, _, rm, _ := openWatcher(t, 1, 1, 2)
	s := numbered(time.Now(), "healthy", "healthy")
	s.Apps[0].Services[0].Number, s.Apps[0].Services[1].Number = 7, 3
	*snap = s
	w.Tick(context.Background())
	if got := rm.ids(); len(got) != 1 || !slices.Equal(got[0], []string{"a"}) {
		t.Fatalf("removed %v, want the copy numbered 7", got)
	}
}

// T7: a failed removal puts the copies back in the edge, keeps desired, and backs off.
func TestCircuitOpenFailedShedBacksOff(t *testing.T) {
	w, snap, clock, _, rm, edge := openWatcher(t, 1, 2, 5)
	rm.err = errors.New("boom")
	t0 := time.Now()
	tick := func(dt int64) {
		*clock += dt
		*snap = numbered(t0.Add(time.Duration(*clock-1000)*time.Second), "exited", "exited", "unhealthy", "healthy", "healthy")
		w.Tick(context.Background())
	}
	tick(0)
	if len(rm.ids()) != 1 || w.states[webKey].Replicas != 5 {
		t.Fatalf("removals %v desired %d", rm.ids(), w.states[webKey].Replicas)
	}
	if len(edge.undrained) != 1 || !slices.Equal(edge.undrained[0], edge.drained[0]) || edge.pools != 0 {
		t.Errorf("edge after a failed removal: drained %v undrained %v pools %d", edge.drained, edge.undrained, edge.pools)
	}
	tick(10)
	if len(rm.ids()) != 1 {
		t.Fatalf("retried inside the back-off: %v", rm.ids())
	}
	rm.err = nil
	tick(60)
	if len(rm.ids()) != 2 || w.states[webKey].Replicas != 2 {
		t.Fatalf("after the back-off: removals %v desired %d", rm.ids(), w.states[webKey].Replicas)
	}
	if _, backing := w.failed[webKey]; backing {
		t.Error("a successful removal left the back-off")
	}
}

// T9: "Stop this copy" and −1 are applied to a circuit-open service; +1 is dropped.
func TestCircuitOpenAppliesStopThisCopyAndMinusOne(t *testing.T) {
	w, snap, clock, sc, rm, _ := openWatcher(t, 1, 5, 3)
	t0 := time.Now()
	*snap = numbered(t0, "healthy", "healthy", "healthy")
	w.StopReplica("shop", "web", "b")
	w.Tick(context.Background())
	if got := rm.ids(); len(got) != 1 || !slices.Equal(got[0], []string{"b"}) || w.states[webKey].Replicas != 2 {
		t.Fatalf("stop this copy: removed %v desired %d", got, w.states[webKey].Replicas)
	}
	// −1 with copies a (healthy #1), c (healthy #3), d (exited #4): desired 2 → 1, the exited copy and
	// then the newest healthy one go.
	s := numbered(t0.Add(10*time.Second), "healthy", "healthy", "healthy", "exited")
	s.Apps[0].Services = slices.Delete(s.Apps[0].Services, 1, 2)
	*snap, *clock = s, *clock+10
	w.Nudge("shop", "web", -1)
	w.Tick(context.Background())
	if got := rm.ids(); len(got) != 2 || !slices.Equal(got[1], []string{"d", "c"}) || w.states[webKey].Replicas != 1 {
		t.Fatalf("−1: removed %v desired %d", got, w.states[webKey].Replicas)
	}
	// +1 never adds a copy, now or once the circuit closes.
	*snap, *clock = numbered(t0.Add(20*time.Second), "healthy"), *clock+10
	w.Nudge("shop", "web", 1)
	w.Tick(context.Background())
	w.cfg.CircuitOpen = nil
	*snap, *clock = numbered(t0.Add(30*time.Second), "healthy"), *clock+10
	w.Tick(context.Background())
	if sc.count() != 0 || w.states[webKey].Replicas != 1 {
		t.Fatalf("+1: scale calls %v desired %d", sc.calls, w.states[webKey].Replicas)
	}
}

// T10: a down-move of a service with a stopped copy removes copies by id instead of `compose up --scale`
// (which starts the stopped copies it keeps); with every copy running, compose still does it.
func TestDownMoveWithAStoppedCopyRemovesByID(t *testing.T) {
	st := testStore(t)
	minPolicy(t, st, 1, 2)
	var snap *monitor.Snapshot
	var clock int64 = 1000
	sc, rm := &fakeScaler{}, &remover{}
	w := newWatcher(t, st, &snap, &clock, sc, nil)
	w.cfg.RemoveContainers = rm.remove
	w.states[webKey] = State{Replicas: 5}
	snap = numbered(time.Now(), "exited", "exited", "healthy", "healthy", "healthy")
	w.Tick(context.Background())
	if got := rm.ids(); sc.count() != 0 || len(got) != 1 || !slices.Equal(got[0], []string{"b", "a", "e"}) {
		t.Fatalf("scale calls %v removals %v", sc.calls, got)
	}
	if w.states[webKey].Replicas != 2 {
		t.Errorf("desired %d", w.states[webKey].Replicas)
	}

	w2 := newWatcher(t, st, &snap, &clock, sc, nil)
	w2.cfg.RemoveContainers = rm.remove
	w2.states[webKey] = State{Replicas: 5}
	snap = numbered(time.Now().Add(time.Minute), "healthy", "healthy", "healthy", "healthy", "healthy")
	w2.Tick(context.Background())
	if sc.last() != 2 || len(rm.ids()) != 1 {
		t.Fatalf("all running: want compose --scale 2, got scale %v removals %v", sc.calls, rm.ids())
	}
}

// T11: a view taken before the last removal ended may still list the removed copies: nothing more is
// removed until a later view.
func TestShedWaitsForAViewTakenAfterTheRemoval(t *testing.T) {
	w, snap, clock, _, rm, _ := openWatcher(t, 1, 2, 5)
	t0 := time.Now()
	*snap = numbered(t0.Add(-10*time.Second), "exited", "exited", "unhealthy", "healthy", "healthy")
	w.Tick(context.Background())
	// Older than the removal and still listing every copy (one healthy copy now unhealthy).
	*clock += 10
	*snap = numbered(t0.Add(-5*time.Second), "exited", "exited", "unhealthy", "unhealthy", "healthy")
	w.Tick(context.Background())
	if len(rm.ids()) != 1 {
		t.Fatalf("planned on a view older than the removal: %v", rm.ids())
	}
	*clock += 10
	s := numbered(time.Now().Add(10*time.Second), "exited", "exited", "unhealthy", "healthy", "healthy")
	s.Apps[0].Services = s.Apps[0].Services[3:]
	*snap = s
	w.Tick(context.Background())
	if len(rm.ids()) != 1 {
		t.Fatalf("removed again with 2 copies at max 2: %v", rm.ids())
	}
}

// T12: a circuit-open service's running copies stay reserved: another app can't scale into them. a's desired
// (1) is below its running copies (3), so a reservation by desired count would let b grow.
func TestCircuitOpenServiceReservesItsRunningCopies(t *testing.T) {
	w, sc, rm, clock, set := twoApps(t, 5)
	w.states[Key{"a", "web"}] = State{Replicas: 1}
	for i := 0; i < 4; i++ {
		*clock += 70
		set(3)
		w.Tick(context.Background())
	}
	if sc.count() != 0 || len(rm.ids()) != 0 {
		t.Fatalf("b grew into a's running copies: scale %v removals %v", sc.calls, rm.ids())
	}
}

// T13: the copies a sheds free their reservation for services stepped later in the same tick.
func TestCircuitOpenShedFreesRoomInTheSameTick(t *testing.T) {
	w, sc, rm, clock, set := twoApps(t, 1)
	w.states[Key{"a", "web"}] = State{Replicas: 3}
	w.states[Key{"b", "web"}] = State{Replicas: 1, BreachSince: *clock - 100}
	set(3)
	w.Tick(context.Background())
	if got := rm.ids(); len(got) != 1 || len(got[0]) != 2 || rm.calls[0].app != "a" {
		t.Fatalf("a not shed to max 1: %v", rm.calls)
	}
	if sc.count() != 1 || sc.last() != 2 {
		t.Fatalf("b did not use the room a freed this tick: %v", sc.calls)
	}
}

// twoApps: app a (circuit open, policy max aMax, 1 GiB a copy) and app b (hot CPU, one copy, 1 GiB a copy)
// on a 4 GiB host with little memory in use, so the declared reservations bind. set(n) shows n healthy
// copies of a.
func twoApps(t *testing.T, aMax int) (*Watcher, *fakeScaler, *remover, *int64, func(n int)) {
	t.Helper()
	st := testStore(t)
	for app, max := range map[string]int{"a": aMax, "b": 5} {
		pr := PolicyRow{Policy: Policy{Min: 1, Max: max, UpCPUPct: 80, DownCPUPct: 40, UpMemPct: 80, DownMemPct: 40, BreachForSecs: 60, CooldownUpSecs: 0, CooldownDownSecs: 300},
			Enabled: true, PerReplicaMem: 1 * GiBw, PerReplicaCPU: 100}
		if err := st.SavePolicy(context.Background(), Key{App: app, Service: "web"}, pr); err != nil {
			t.Fatal(err)
		}
	}
	var snap *monitor.Snapshot
	clock := new(int64)
	*clock = 1000
	t0 := time.Now()
	sc, rm := &fakeScaler{}, &remover{}
	w := newWatcher(t, st, &snap, clock, sc, nil)
	w.cfg.RemoveContainers = rm.remove
	w.cfg.HostCPUMilli = 16000
	w.cfg.Reserves = Reserves{MemReserveBytes: 512 << 20, MemFreeFloor: 256 << 20, PerReplicaMemFloor: 16 << 20}
	w.cfg.CircuitOpen = func() (map[Key]bool, error) { return map[Key]bool{{App: "a", Service: "web"}: true}, nil }
	web := func(id string, n int, cpu float64) monitor.ServiceStatus {
		return monitor.ServiceStatus{Service: "web", ContainerID: id, Number: n, State: "running", Health: "healthy", CPUPercent: cpu,
			MemBytes: 100 << 20, MemLimit: 512 << 20, Inspected: true}
	}
	set := func(n int) {
		var as []monitor.ServiceStatus
		for i := 1; i <= n; i++ {
			as = append(as, web(fmt.Sprintf("a%d", i), i, 10))
		}
		snap = &monitor.Snapshot{At: t0.Add(time.Duration(*clock) * time.Second), DockerOK: true, HostOK: true,
			Host: hostmon.Sample{MemTotal: 4 * GiBw, MemUsed: 256 << 20},
			Apps: []monitor.App{{Project: "a", Services: as}, {Project: "b", Services: []monitor.ServiceStatus{web("b1", 1, 95)}}}}
	}
	return w, sc, rm, clock, set
}

// T14: "Stop this copy" never removes the last running copy.
func TestStopThisCopyKeepsOneRunningCopy(t *testing.T) {
	st := testStore(t)
	minPolicy(t, st, 1, 5)
	var snap *monitor.Snapshot
	var clock int64 = 1000
	rm := &remover{}
	w := newWatcher(t, st, &snap, &clock, &fakeScaler{}, nil)
	w.cfg.RemoveContainers = rm.remove
	w.states[webKey] = State{Replicas: 2}
	snap = numbered(time.Now(), "healthy", "healthy")
	w.StopReplica("shop", "web", "a")
	w.StopReplica("shop", "web", "b")
	w.Tick(context.Background())
	if got := rm.ids(); len(got) != 1 || !slices.Equal(got[0], []string{"a"}) || w.states[webKey].Replicas != 1 {
		t.Fatalf("removed %v desired %d, want [a] and 1", got, w.states[webKey].Replicas)
	}
}

// T15: a removal the app's lease stopped ran nothing: no back-off, the copies serve again, a "Stop this copy"
// and a −1 stay pending.
func TestLeasedRemovalIsNotAFailure(t *testing.T) {
	leased := fmt.Errorf("shop/web: not run: the app is being deployed or restarted (%w)", selfheal.ErrLeased)
	w, snap, clock, _, rm, edge := openWatcher(t, 1, 5, 4)
	rm.err = leased
	t0 := time.Now()
	*snap = numbered(t0, "healthy", "healthy", "healthy", "exited")
	w.Nudge("shop", "web", -1)
	w.Tick(context.Background())
	if len(rm.ids()) != 1 || len(edge.undrained) != 1 || w.states[webKey].Replicas != 4 {
		t.Fatalf("removals %v undrained %v desired %d", rm.ids(), edge.undrained, w.states[webKey].Replicas)
	}
	if _, backing := w.failed[webKey]; backing {
		t.Fatal("a leased removal started a back-off")
	}
	rm.err = nil
	*clock += 10
	*snap = numbered(t0.Add(10*time.Second), "healthy", "healthy", "healthy", "exited")
	w.Tick(context.Background())
	if got := rm.ids(); len(got) != 2 || !slices.Equal(got[1], []string{"d"}) || w.states[webKey].Replicas != 3 {
		t.Fatalf("the −1 after the lease: removals %v desired %d", got, w.states[webKey].Replicas)
	}

	rm.err = leased
	w.StopReplica("shop", "web", "a")
	*clock += 10
	*snap = numbered(t0.Add(20*time.Second), "healthy", "healthy", "healthy")
	w.Tick(context.Background())
	w.mu.Lock()
	pending := slices.Clone(w.pendingRemove[webKey])
	w.mu.Unlock()
	if !slices.Equal(pending, []string{"a"}) {
		t.Fatalf("a leased \"Stop this copy\" was dropped: pending %v", pending)
	}
}

// T16: the server-room limit never sheds a circuit-open service; only its max does.
func TestCircuitOpenShedIgnoresTheCapacityLimit(t *testing.T) {
	for _, tc := range []struct {
		max  int
		want int
	}{{5, 0}, {2, 1}} {
		w, snap, _, _, rm, _ := openWatcher(t, 1, tc.max, 3)
		s := numbered(time.Now(), "healthy", "healthy", "healthy")
		s.HostOK = false // no host metrics: the capacity limit would be 1
		*snap = s
		w.Tick(context.Background())
		if got := len(rm.ids()); got != tc.want {
			t.Errorf("max %d: %d removals %v, want %d", tc.max, got, rm.ids(), tc.want)
		}
	}
}

// T17: a "Stop this copy" planned on a view taken before the last removal ended waits for a later view: the
// older one may still list the removed copy as running, and the last running copy would go.
func TestStopThisCopyWaitsForAViewTakenAfterTheRemoval(t *testing.T) {
	for _, circuit := range []bool{true, false} {
		t.Run(fmt.Sprintf("circuit open %v", circuit), func(t *testing.T) {
			w, snap, clock, sc, rm, _ := openWatcher(t, 1, 5, 2)
			if !circuit {
				w.cfg.CircuitOpen = nil
			}
			t0 := time.Now().Add(-30 * time.Second) // views taken before the removals below
			*snap = numbered(t0, "healthy", "healthy")
			w.StopReplica("shop", "web", "a")
			w.Tick(context.Background())
			// The next view is older than the removal of a and still lists it as running.
			w.StopReplica("shop", "web", "b")
			*clock += 10
			*snap = numbered(t0.Add(5*time.Second), "healthy", "healthy")
			w.Tick(context.Background())
			if got := rm.ids(); len(got) != 1 || !slices.Equal(got[0], []string{"a"}) || w.states[webKey].Replicas != 1 {
				t.Fatalf("planned on a view older than the removal: removed %v desired %d", got, w.states[webKey].Replicas)
			}
			w.mu.Lock()
			pending := slices.Clone(w.pendingRemove[webKey])
			w.mu.Unlock()
			if !slices.Equal(pending, []string{"b"}) {
				t.Fatalf("the request was not kept for a later view: pending %v", pending)
			}
			// A later view lists b alone: the last running copy stays.
			*clock += 10
			s := numbered(time.Now().Add(time.Second), "healthy", "healthy")
			s.Apps[0].Services = s.Apps[0].Services[1:]
			*snap = s
			w.Tick(context.Background())
			if got := rm.ids(); len(got) != 1 || sc.count() != 0 || w.states[webKey].Replicas != 1 {
				t.Fatalf("after a later view: removed %v scale calls %v desired %d", got, sc.calls, w.states[webKey].Replicas)
			}
		})
	}
}

// T18: a compose scale-down counts as a removal: a "Stop this copy" planned on a view taken before the call
// ended waits for a later view (compose removed b, the older view still lists it running beside a).
func TestStopThisCopyWaitsForAViewTakenAfterAComposeScaleDown(t *testing.T) {
	st := testStore(t)
	minPolicy(t, st, 1, 5)
	var snap *monitor.Snapshot
	var clock int64 = 1000
	sc, rm := &fakeScaler{}, &remover{}
	w := newWatcher(t, st, &snap, &clock, sc, nil)
	w.cfg.RemoveContainers = rm.remove
	w.states[webKey] = State{Replicas: 2}
	t0 := time.Now().Add(-30 * time.Second)
	snap = numbered(t0, "healthy", "healthy")
	w.Nudge("shop", "web", -1)
	w.Tick(context.Background())
	if sc.count() != 1 || sc.last() != 1 {
		t.Fatalf("−1: scale calls %v", sc.calls)
	}
	w.StopReplica("shop", "web", "a")
	clock += 10
	snap = numbered(t0.Add(5*time.Second), "healthy", "healthy")
	w.Tick(context.Background())
	if got := rm.ids(); len(got) != 0 {
		t.Fatalf("planned on a view older than the scale-down: removed %v", got)
	}
}

// T10b: a down-move with a stopped copy is never planned on a truncated list (nor run through compose).
func TestDownMoveWithAStoppedCopySkipsATruncatedList(t *testing.T) {
	st := testStore(t)
	minPolicy(t, st, 1, 2)
	var snap *monitor.Snapshot
	var clock int64 = 1000
	sc, rm := &fakeScaler{}, &remover{}
	w := newWatcher(t, st, &snap, &clock, sc, nil)
	w.cfg.RemoveContainers = rm.remove
	w.states[webKey] = State{Replicas: 5}
	snap = numbered(time.Now(), "exited", "exited", "healthy", "healthy", "healthy")
	snap.Truncated = true
	w.Tick(context.Background())
	if sc.count() != 0 || len(rm.ids()) != 0 || w.states[webKey].Replicas != 5 {
		t.Fatalf("scale calls %v removals %v desired %d", sc.calls, rm.ids(), w.states[webKey].Replicas)
	}
}

// T11b: the same for a down-move by id of a service with a stopped copy.
func TestDownMoveByIDWaitsForAViewTakenAfterTheRemoval(t *testing.T) {
	st := testStore(t)
	minPolicy(t, st, 1, 2)
	var snap *monitor.Snapshot
	var clock int64 = 1000
	sc, rm := &fakeScaler{}, &remover{}
	w := newWatcher(t, st, &snap, &clock, sc, nil)
	w.cfg.RemoveContainers = rm.remove
	w.states[webKey] = State{Replicas: 5}
	t0 := time.Now()
	snap = numbered(t0.Add(-10*time.Second), "exited", "exited", "healthy", "healthy", "healthy")
	w.Tick(context.Background())
	// The next view is older than the removal; desired is now 2, so lower max to 1 to ask for another move.
	minPolicy(t, st, 1, 1)
	clock += 10
	snap = numbered(t0.Add(-5*time.Second), "exited", "exited", "healthy", "healthy", "healthy")
	w.Tick(context.Background())
	if len(rm.ids()) != 1 || sc.count() != 0 {
		t.Fatalf("planned on a view older than the removal: removals %v scale %v", rm.ids(), sc.calls)
	}
}
