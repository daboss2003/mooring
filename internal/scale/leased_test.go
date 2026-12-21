package scale

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// A scale call skipped because a deploy of the app holds its lease is not a failure: no back-off, so the
// next tick (after the deploy) tries again.
func TestLeasedScaleCallIsNotAFailure(t *testing.T) {
	st := testStore(t)
	minPolicy(t, st, 2, 5)
	var snap *monitor.Snapshot
	var clock int64 = 1000
	sc := &fakeScaler{err: fmt.Errorf("shop/web: not run: the app is being deployed or restarted (%w)", selfheal.ErrLeased)}
	w := newWatcher(t, st, &snap, &clock, sc, nil)
	w.states[Key{App: "shop", Service: "web"}] = State{Replicas: 2}
	t0 := time.Now()
	tick := func(dt int64) {
		clock += dt
		snap = copies(t0.Add(time.Duration(clock-1000)*time.Second), "healthy")
		w.Tick(context.Background())
	}
	tick(0) // reconcile 1→2 is skipped: the app is leased
	if _, backing := w.failed[Key{App: "shop", Service: "web"}]; backing {
		t.Fatal("a leased skip started a back-off")
	}
	sc.err = nil
	tick(10)
	if sc.count() != 2 {
		t.Fatalf("the next tick tries again, got %v", sc.calls)
	}
}
