package web

import (
	"context"
	"testing"
	"time"
)

// panicInCall is a context whose Value panics when asked for upCallsKey: the first thing an `up` step does
// inside its docker call (runUpWithConflictReap), so the panic comes from r.call with the slot held.
type panicInCall struct{ context.Context }

func (c panicInCall) Value(key any) any {
	if _, ok := key.(upCallsKey); ok {
		panic("the docker call panicked")
	}
	return c.Context.Value(key)
}

// A panic in a rollout's docker call gives the docker slot and o.Lock back as the call's end does: otherwise the
// only docker slot stays held until Mooring restarts (an HTTP handler's panic is recovered, the process goes on)
// and every docker call after it waits forever. Each is given back once.
func TestRolloutGivesTheSlotBackWhenTheDockerCallPanics(t *testing.T) {
	s, w := newRolloutTest(t, "", nil)
	locks, unlocks := 0, 0
	o := rolloutOpts{Lock: func() bool { locks++; return true }, Unlock: func() { unlocks++ }}
	var rec any
	func() {
		defer func() { rec = recover() }()
		runRolloutTest(panicInCall{roCtx(t)}, s, []rolloutStep{roUp("api", 5*time.Second)}, o)
	}()
	if rec != "the docker call panicked" {
		t.Fatalf("the test's premise: the docker call panics (recovered %v)", rec)
	}
	sem := s.runner.Semaphore()
	if !sem.TryAcquire() {
		t.Fatal("the docker slot is still held after a panic in the docker call")
	}
	sem.Release()
	if locks != 1 || unlocks != 1 {
		t.Fatalf("Lock %d, Unlock %d; want the lock given back once", locks, unlocks)
	}
	if got := w.argvs(); len(got) != 0 {
		t.Fatalf("docker calls = %v, want none", got)
	}
	// A rollout that doesn't panic gives the slot back once: a second Release blocks while the slot is free (and
	// would take another holder's slot otherwise).
	done := make(chan roResult, 1)
	go func() { done <- runRolloutTest(roCtx(t), s, []rolloutStep{roUp("api", 5*time.Second)}, o) }()
	select {
	case res := <-done:
		if res.err != nil || len(res.problems) != 0 {
			t.Fatalf("the next rollout: err=%v problems=%v", res.err, res.problems)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the next rollout never ended: the slot was given back twice")
	}
	if !sem.TryAcquire() {
		t.Fatal("the docker slot is held after the rollout")
	}
	sem.Release()
	if locks != 2 || unlocks != 2 {
		t.Fatalf("Lock %d, Unlock %d after two rollouts", locks, unlocks)
	}
}
