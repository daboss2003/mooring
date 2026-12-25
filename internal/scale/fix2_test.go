package scale

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// pendingOf returns the "Stop this copy" ids and the ±1 still waiting for a tick.
func pendingOf(w *Watcher, k Key) ([]string, int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.pendingRemove[k]), w.pendingNudge[k]
}

// "Stop this copy" on a truncated container list (more than 500 containers) is kept pending: nothing is removed and
// desired isn't lowered from the copies the list happens to show. On the next full list it applies. 5 copies run;
// the capped list shows 3 of them.
func TestStopThisCopyWaitsOnATruncatedList(t *testing.T) {
	for _, circuit := range []bool{false, true} {
		t.Run(fmt.Sprintf("circuit open %v", circuit), func(t *testing.T) {
			w, snap, clock, _, rm, _ := openWatcher(t, 1, 5, 5)
			if !circuit {
				w.cfg.CircuitOpen = nil
				// Holds back additions only (the reconcile would read 3 of 5 as missing copies), never removals.
				w.cfg.SelfHealBusy = func() (map[Key]bool, error) { return map[Key]bool{webKey: true}, nil }
			}
			t0 := time.Now()
			s := withCPU(numbered(t0, "healthy", "healthy", "healthy"), 50) // between the thresholds: no load step
			s.Truncated = true
			*snap = s
			w.StopReplica("shop", "web", "a")
			w.Tick(context.Background())
			if got := rm.ids(); len(got) != 0 || w.states[webKey].Replicas != 5 {
				t.Fatalf("on a truncated list: removed %v desired %d, want nothing removed and desired 5", got, w.states[webKey].Replicas)
			}
			if ids, _ := pendingOf(w, webKey); !slices.Equal(ids, []string{"a"}) {
				t.Fatalf("the request was dropped on a truncated list: pending %v", ids)
			}
			*clock += 10
			*snap = withCPU(numbered(t0.Add(10*time.Second), "healthy", "healthy", "healthy", "healthy", "healthy"), 50)
			w.Tick(context.Background())
			if got := rm.ids(); len(got) != 1 || !slices.Equal(got[0], []string{"a"}) || w.states[webKey].Replicas != 4 {
				t.Fatalf("on the full list: removed %v desired %d, want [a] and 4", got, w.states[webKey].Replicas)
			}
		})
	}
}

// A −1 clicked while a "Stop this copy" waits for a fresh view is kept, not lost in the waiting tick; it is kept
// again in the tick the Stop is applied, and runs on the tick after.
func TestMinusOneClickedWhileStopThisCopyWaitsIsKept(t *testing.T) {
	w, snap, clock, sc, rm, _ := openWatcher(t, 1, 5, 4)
	w.cfg.CircuitOpen = nil
	t0 := time.Now().Add(-30 * time.Second) // views taken before the first removal
	*snap = numbered(t0, "healthy", "healthy", "healthy", "healthy")
	w.StopReplica("shop", "web", "a")
	w.Tick(context.Background())
	if got := rm.ids(); len(got) != 1 || w.states[webKey].Replicas != 3 {
		t.Fatalf("first stop: removed %v desired %d", got, w.states[webKey].Replicas)
	}

	// The Stop of b waits for a view taken after the removal of a; the −1 waits with it.
	w.StopReplica("shop", "web", "b")
	w.Nudge("shop", "web", -1)
	*clock += 10
	*snap = numbered(t0.Add(5*time.Second), "healthy", "healthy", "healthy", "healthy")
	w.Tick(context.Background())
	if ids, delta := pendingOf(w, webKey); !slices.Equal(ids, []string{"b"}) || delta != -1 {
		t.Fatalf("after the waiting tick: pending stop %v, pending nudge %d, want [b] and -1", ids, delta)
	}

	// A fresh view: the Stop of b is applied, and the −1 goes back for the next tick (one docker call per tick).
	*clock += 10
	s := numbered(time.Now().Add(time.Second), "healthy", "healthy", "healthy", "healthy")
	s.Apps[0].Services = s.Apps[0].Services[1:] // b, c, d
	*snap = s
	w.Tick(context.Background())
	if got := rm.ids(); len(got) != 2 || !slices.Equal(got[1], []string{"b"}) || w.states[webKey].Replicas != 2 {
		t.Fatalf("stop of b: removed %v desired %d", got, w.states[webKey].Replicas)
	}
	if _, delta := pendingOf(w, webKey); delta != -1 || sc.count() != 0 {
		t.Fatalf("the −1 drained in the tick the Stop was applied: pending nudge %d, scale calls %v", delta, sc.calls)
	}

	// The next fresh view (c, d): the −1 runs, 2 → 1.
	*clock += 10
	s = numbered(time.Now().Add(2*time.Second), "healthy", "healthy", "healthy", "healthy")
	s.Apps[0].Services = s.Apps[0].Services[2:]
	*snap = s
	w.Tick(context.Background())
	if sc.count() != 1 || sc.last() != 1 || w.states[webKey].Replicas != 1 {
		t.Fatalf("the −1 after the Stop: scale calls %v desired %d, want [1] and 1", sc.calls, w.states[webKey].Replicas)
	}
}

// A +1 or −1 clicked together with a "Stop this copy" is kept for the next tick when the Stop is applied.
func TestNudgeClickedWithStopThisCopyRunsOnTheNextTick(t *testing.T) {
	for _, delta := range []int{-1, 1} {
		t.Run(fmt.Sprintf("delta %d", delta), func(t *testing.T) {
			w, snap, clock, sc, rm, _ := openWatcher(t, 1, 5, 3)
			w.cfg.CircuitOpen = nil
			t0 := time.Now().Add(-30 * time.Second)
			*snap = numbered(t0, "healthy", "healthy", "healthy")
			w.StopReplica("shop", "web", "a")
			w.Nudge("shop", "web", delta)
			w.Tick(context.Background())
			if got := rm.ids(); len(got) != 1 || w.states[webKey].Replicas != 2 || sc.count() != 0 {
				t.Fatalf("stop: removed %v desired %d scale calls %v", got, w.states[webKey].Replicas, sc.calls)
			}
			if _, d := pendingOf(w, webKey); d != delta {
				t.Fatalf("the %+d clicked with the Stop was lost: pending nudge %d", delta, d)
			}
			*clock += 10
			s := numbered(time.Now().Add(time.Second), "healthy", "healthy", "healthy")
			s.Apps[0].Services = s.Apps[0].Services[1:]
			*snap = s
			w.Tick(context.Background())
			if want := 2 + delta; sc.count() != 1 || w.states[webKey].Replicas != want {
				t.Fatalf("the %+d on the next tick: scale calls %v desired %d, want desired %d", delta, sc.calls, w.states[webKey].Replicas, want)
			}
		})
	}
}

// Self-healing removes copies by id too (NoteRemoval): a "Stop this copy" planned on a view taken before that
// removal waits for a later view. Here self-healing removed a; the older view still lists a and b running, so the
// Stop of b would remove the last running copy.
func TestStopThisCopyWaitsForAViewTakenAfterASelfHealRemoval(t *testing.T) {
	for _, circuit := range []bool{false, true} {
		t.Run(fmt.Sprintf("circuit open %v", circuit), func(t *testing.T) {
			w, snap, clock, sc, rm, _ := openWatcher(t, 1, 5, 2)
			if !circuit {
				w.cfg.CircuitOpen = nil
			}
			t0 := time.Now().Add(-30 * time.Second)
			w.NoteRemoval("shop", "web")
			w.NoteRemoval("shop", "api") // another service's removal doesn't hold this one back
			w.StopReplica("shop", "web", "b")
			*snap = numbered(t0, "healthy", "healthy")
			w.Tick(context.Background())
			if got := rm.ids(); len(got) != 0 {
				t.Fatalf("planned on a view older than self-healing's removal: removed %v", got)
			}
			if ids, _ := pendingOf(w, webKey); !slices.Equal(ids, []string{"b"}) {
				t.Fatalf("the request was not kept for a later view: pending %v", ids)
			}
			// A later view lists b alone: the last running copy stays.
			*clock += 10
			s := numbered(time.Now().Add(time.Second), "healthy", "healthy")
			s.Apps[0].Services = s.Apps[0].Services[1:]
			*snap = s
			w.Tick(context.Background())
			if got := rm.ids(); len(got) != 0 || sc.count() != 0 {
				t.Fatalf("after a later view: removed %v scale calls %v", got, sc.calls)
			}
			w.removedMu.Lock()
			_, kept := w.removedAt[webKey]
			w.removedMu.Unlock()
			if kept {
				t.Error("the removal time is kept after a view taken after it")
			}
		})
	}
}

// The same for a down-move by id (a service with a stopped copy): planned on a view taken before self-healing's
// removal, it waits; the −2 is kept and runs on a later view.
func TestDownMoveByIDWaitsForAViewTakenAfterASelfHealRemoval(t *testing.T) {
	w, snap, clock, sc, rm, _ := openWatcher(t, 1, 5, 4)
	w.cfg.CircuitOpen = nil
	w.NoteRemoval("shop", "web")
	*snap = numbered(time.Now().Add(-30*time.Second), "healthy", "healthy", "healthy", "exited")
	w.Nudge("shop", "web", -2)
	w.Tick(context.Background())
	if got := rm.ids(); len(got) != 0 || sc.count() != 0 {
		t.Fatalf("planned on a view older than self-healing's removal: removed %v scale calls %v", got, sc.calls)
	}
	if _, delta := pendingOf(w, webKey); delta != -2 {
		t.Fatalf("pending nudge %d, want -2", delta)
	}
	*clock += 10
	*snap = numbered(time.Now().Add(time.Second), "healthy", "healthy", "healthy", "exited")
	w.Tick(context.Background())
	if got := rm.ids(); len(got) != 1 || !slices.Equal(got[0], []string{"d", "c"}) || w.states[webKey].Replicas != 2 {
		t.Fatalf("on a later view: removed %v desired %d, want [d c] and 2", got, w.states[webKey].Replicas)
	}
}

// A removal self-healing ends after the freshness check but before the scaler takes the docker slot is still
// seen: the check is made again with the slot held (self-healing notes its removal before it gives the slot
// back). Paused runs between the two checks, so it stands in for that removal.
func TestRemovalNotedBeforeTheSlotIsTakenHoldsTheRemoval(t *testing.T) {
	noteOnce := func(w *Watcher) func() bool {
		var once sync.Once
		return func() bool { once.Do(func() { w.NoteRemoval("shop", "web") }); return false }
	}
	t.Run("stop this copy", func(t *testing.T) {
		w, snap, _, _, rm, _ := openWatcher(t, 1, 5, 3)
		w.cfg.CircuitOpen = nil
		w.cfg.Paused = noteOnce(w)
		*snap = numbered(time.Now().Add(-30*time.Second), "healthy", "healthy", "healthy")
		w.StopReplica("shop", "web", "b")
		w.Tick(context.Background())
		if got := rm.ids(); len(got) != 0 {
			t.Fatalf("removed %v on a view older than a removal noted before the slot was taken", got)
		}
		if ids, _ := pendingOf(w, webKey); !slices.Equal(ids, []string{"b"}) {
			t.Fatalf("pending %v, want [b]", ids)
		}
	})
	t.Run("copies above max of a service self-healing gave up on", func(t *testing.T) {
		w, snap, _, _, rm, _ := openWatcher(t, 1, 1, 3)
		w.cfg.Paused = noteOnce(w)
		*snap = numbered(time.Now().Add(-30*time.Second), "healthy", "healthy", "healthy")
		w.Nudge("shop", "web", -1)
		w.Tick(context.Background())
		if got := rm.ids(); len(got) != 0 {
			t.Fatalf("removed %v on a view older than a removal noted before the slot was taken", got)
		}
		if _, delta := pendingOf(w, webKey); delta != -1 {
			t.Fatalf("the −1 was not kept: pending nudge %d", delta)
		}
	})
}

// NoteRemoval is called from self-healing's goroutine while ticks run.
func TestNoteRemovalFromAnotherGoroutine(t *testing.T) {
	w, snap, clock, _, _, _ := openWatcher(t, 1, 5, 3)
	w.cfg.CircuitOpen = nil
	t0 := time.Now()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				w.NoteRemoval("shop", "web")
			}
		}
	}()
	for i := 0; i < 50; i++ {
		*clock += 10
		*snap = numbered(t0.Add(time.Duration(i)*time.Second), "healthy", "healthy", "healthy")
		w.StopReplica("shop", "web", "c")
		w.Tick(context.Background())
	}
	close(stop)
	wg.Wait()
}

// HasEdgeMetric keeps its last answer when the policies can't be read: a database error must not turn the edge's
// access log (request history, the Errors page, source: edge) off. Before any answer was read, it is false. The
// warning is logged once per 5 minutes, and again after a read succeeded.
func TestHasEdgeMetricKeepsItsLastAnswerOnAReadError(t *testing.T) {
	st := testStore(t)
	var logBuf bytes.Buffer
	var logMu sync.Mutex
	st.log = slog.New(slog.NewTextHandler(lockedWriter{&logMu, &logBuf}, nil))
	warnings := func() int {
		logMu.Lock()
		defer logMu.Unlock()
		return strings.Count(logBuf.String(), "can't be read")
	}
	pr := PolicyRow{Policy: Policy{Min: 1, Max: 3, UpCPUPct: 80, DownCPUPct: 40, UpMemPct: 80, DownMemPct: 40, BreachForSecs: 60, CooldownUpSecs: 60, CooldownDownSecs: 300},
		Enabled: true, PerReplicaMem: 256 << 20, PerReplicaCPU: 100,
		Metrics: []MetricSpec{{Name: "lat", Source: "edge", Select: selEdgeP95, Up: 500, Down: 200}}}
	if err := st.SavePolicy(context.Background(), webKey, pr); err != nil {
		t.Fatal(err)
	}
	if !st.HasEdgeMetric() {
		t.Fatal("an enabled source: edge policy reads as none")
	}
	if _, err := st.db.Exec(`ALTER TABLE scaling_policy RENAME TO scaling_policy_gone`); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !st.HasEdgeMetric() {
				t.Error("a read error turned the edge access log off")
			}
		}()
	}
	wg.Wait()
	if n := warnings(); n != 1 {
		t.Errorf("%d warnings for 8 read errors in a row, want 1", n)
	}

	// Readable again, with no edge metric: false; the next read error keeps false and warns again.
	if _, err := st.db.Exec(`ALTER TABLE scaling_policy_gone RENAME TO scaling_policy`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE scaling_policy SET signals_json=''`); err != nil {
		t.Fatal(err)
	}
	if st.HasEdgeMetric() {
		t.Fatal("no source: edge policy reads as one")
	}
	if _, err := st.db.Exec(`ALTER TABLE scaling_policy RENAME TO scaling_policy_gone`); err != nil {
		t.Fatal(err)
	}
	if st.HasEdgeMetric() {
		t.Error("a read error turned the edge access log on")
	}
	if n := warnings(); n != 2 {
		t.Errorf("%d warnings, want a second one after a successful read", n)
	}

	// Never read: false.
	fresh := NewStore(st.db)
	fresh.log = st.log
	if fresh.HasEdgeMetric() {
		t.Error("a store that never read the policies answers true")
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
