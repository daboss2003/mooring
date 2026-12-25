package scale

import (
	"context"
	"slices"
	"testing"
)

// Two "Stop this copy" clicks on the same copy before a tick remove it once and lower desired by one.
func TestStopReplicaTwiceRemovesItOnce(t *testing.T) {
	st := testStore(t)
	enablePolicy(t, st, 256<<20)
	k := Key{App: "shop", Service: "web"}
	var clock int64 = 1000
	sc := &fakeScaler{}
	snap := snapWeb(3, 5, 40<<20, 512<<20, 8*GiBw, 1*GiBw)
	for i := range snap.Apps[0].Services {
		snap.Apps[0].Services[i].ContainerID = []string{"c1", "c2", "c3"}[i]
	}
	w := newWatcher(t, st, &snap, &clock, sc, nil)
	var removed []string
	w.cfg.RemoveContainers = func(_ context.Context, _, _ string, ids []string) error {
		removed = append(removed, ids...)
		return nil
	}
	w.states[k] = State{Replicas: 3}
	w.StopReplica("shop", "web", "c2")
	w.StopReplica("shop", "web", "c2")
	w.Tick(context.Background())
	if !slices.Equal(removed, []string{"c2"}) {
		t.Errorf("removed %v, want [c2]", removed)
	}
	if got := w.states[k].Replicas; got != 2 {
		t.Errorf("desired %d, want 2", got)
	}
}
