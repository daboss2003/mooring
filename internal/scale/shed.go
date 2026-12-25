package scale

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// Removal tiers of a copy (shedOrder): a lower tier is removed first.
const (
	tierNotRunning = iota // exited, created, restarting, paused, dead
	tierUnhealthy         // running and failing its healthcheck
	tierStarting          // running, but its healthcheck hasn't passed, it wasn't inspected this poll, or the start gate counts it unsettled
	tierHealthy
)

// shedOpenCircuit runs, for k — skipped only because self-healing gave up on it (circuit open) — the
// scaler actions that remove copies, and nothing else: the operator's pending "Stop this copy", else a
// pending −1 replica, else the removal of the copies above policy max. It never starts a copy, never
// calls Scaler, never applies the min floor, the reconcile or the capacity limit, and makes at most one
// docker call per tick. lb loses the reservation of every running copy it removes.
func (w *Watcher) shedOpenCircuit(ctx context.Context, snap *monitor.Snapshot, k Key, p PolicyRow, g replicaGroup, lb *liveBudget, now int64) {
	delta := w.nudges[k]
	delete(w.nudges, k)
	if delta > 0 {
		// Intentional: dropped — nothing starts a copy of a service self-healing gave up on.
		w.cfg.Log.Info("scale: +1 replica dropped: self-healing gave up on the service", "app", k.App, "service", k.Service)
		delta = 0
	}
	requeue := func() {
		if delta < 0 {
			w.Nudge(k.App, k.Service, delta) // not applied this tick: the next one tries again
		}
	}

	if consumed, removed := w.removeReplicas(ctx, snap, k, g, now); consumed {
		lb.mem = adjust(lb.mem, -removed, p.PerReplicaMem)
		lb.cpu = adjust(lb.cpu, -removed, p.PerReplicaCPU)
		requeue() // one docker call per tick
		return
	}

	st, ok := w.states[k]
	if !ok || st.Replicas == 0 {
		st = State{Replicas: w.desired(k, g, p)}
	}
	keep, reason := p.Max, "above max"
	if delta < 0 {
		keep, reason = min(max(st.Replicas+delta, p.Min, 1), p.Max), "manual scale"
	}
	newDesired := min(st.Replicas, keep)

	if snap.Truncated {
		// Intentional: a capped container list may leave out copies of k: neither the victims nor a desired count
		// lowered to the copies it shows are planned on part of them.
		requeue()
		return
	}
	all := copiesOf(snap, k)
	if len(all) <= keep {
		if newDesired != st.Replicas || delta < 0 {
			next := st
			next.Replicas = newDesired
			if delta < 0 {
				next.LastChange = now
			}
			w.save(ctx, k, next, now)
		}
		return
	}
	if !w.freshAfterShed(snap, k) || w.cfg.RemoveContainers == nil || !w.writesAllowed() || now < w.failed[k].until {
		requeue()
		return
	}
	if !w.cfg.Sem.TryAcquire() {
		requeue()
		return
	}
	defer w.cfg.Sem.Release()
	if !w.freshAfterShed(snap, k) {
		requeue() // self-healing removed copies of k since the check above
		return
	}
	victims := w.shedOrder(all, snapTime(snap))[:len(all)-keep]
	ids := copyIDs(victims)
	err := w.removeCopies(ctx, k, ids, keep)
	switch {
	case errors.Is(err, selfheal.ErrLeased):
		w.cfg.Log.Info("scale: not run (the app is being deployed or restarted)", "app", k.App, "service", k.Service)
		requeue()
		return
	case err != nil:
		w.noteFailure(k, now)
		w.cfg.Log.Warn("scale: removing copies of a service self-healing gave up on failed", "app", k.App, "service", k.Service,
			"copies", shortIDs(ids), "reason", reason, "err", err)
		return // a −1 is dropped, as a failed manual scale-down is
	}
	delete(w.failed, k)
	r := runningCount(victims)
	lb.mem = adjust(lb.mem, -r, p.PerReplicaMem)
	lb.cpu = adjust(lb.cpu, -r, p.PerReplicaCPU)
	next := st
	next.Replicas, next.LastChange, next.BreachSince = newDesired, now, 0
	w.save(ctx, k, next, now)
	w.cfg.Log.Warn("scale: removed copies of a service self-healing gave up on", "app", k.App, "service", k.Service,
		"removed", len(ids), "copies", shortIDs(ids), "kept", keep, "desired", newDesired, "reason", reason)
}

// removeDown applies a down-move of k to d.Target copies, while one of its copies isn't running, by removing
// copies by id in shedOrder: what `compose up --scale` would do, without starting the stopped copies it keeps.
func (w *Watcher) removeDown(ctx context.Context, snap *monitor.Snapshot, k Key, d Decision, now int64) scaleOutcome {
	if snap == nil || snap.Truncated {
		return scaleDeferred
	}
	next := d.Next
	next.Replicas = d.Target
	all := copiesOf(snap, k)
	if len(all) <= d.Target {
		// A view older than the last removal lists the removed copies too: the copies left are fewer still.
		w.save(ctx, k, next, now)
		return scaleApplied
	}
	if !w.cfg.Sem.TryAcquire() {
		return scaleDeferred
	}
	defer w.cfg.Sem.Release()
	if !w.freshAfterShed(snap, k) {
		return scaleDeferred // checked with the slot held, so a removal self-healing just made is seen
	}
	ids := copyIDs(w.shedOrder(all, snapTime(snap))[:len(all)-d.Target])
	err := w.removeCopies(ctx, k, ids, d.Target)
	switch {
	case errors.Is(err, selfheal.ErrLeased):
		w.cfg.Log.Info("scale: not run (the app is being deployed or restarted)", "app", k.App, "service", k.Service, "target", d.Target)
		return scaleDeferred
	case err != nil:
		w.noteFailure(k, now)
		w.cfg.Log.Warn("scale: action failed", "app", k.App, "service", k.Service, "target", d.Target, "err", err)
		return scaleFailed
	}
	delete(w.failed, k)
	w.cfg.Log.Info("scaled", "app", k.App, "service", k.Service, "replicas", d.Target, "desired", next.Replicas, "reason", d.Reason, "removed", shortIDs(ids))
	w.save(ctx, k, next, now)
	return scaleApplied
}

// removeCopies removes copies of k by id, with the docker slot held by the caller: it takes them out of the
// edge first, puts them back when the removal fails, settles the edge pool on keep when it succeeds, and
// records when the call ended (shedEnd).
func (w *Watcher) removeCopies(ctx context.Context, k Key, ids []string, keep int) error {
	// Intentional: no stop grace added (unlike a scale call): docker rm -f kills at once.
	ctx, cancel := context.WithTimeout(ctx, scaleCallTimeout)
	defer cancel()
	// Drain first: the edge stops dialing exactly these containers before they go, and — because the
	// exclusion lives in the edge — a concurrent reconcile can't put them back in the meantime.
	drainer, _ := w.cfg.Edge.(EdgeDrainer)
	if drainer != nil {
		_ = drainer.DrainContainers(ctx, ids)
	}
	err := w.cfg.RemoveContainers(ctx, k.App, k.Service, ids)
	w.shedEnd[k] = time.Now()
	if err != nil {
		if drainer != nil {
			_ = drainer.UndrainContainers(ctx, ids) // still there: let them serve again
		}
		return err
	}
	if w.cfg.Edge != nil {
		_ = w.cfg.Edge.ReconcilePool(ctx, k.App, k.Service, keep) // settle the pool on what is left
	}
	return nil
}

// freshAfterShed reports whether snap was taken after the last removal of k's copies by id ended, the scaler's
// own (shedEnd) or self-healing's (NoteRemoval): an older view may still list the removed copies, and planning
// on it would remove others in their place. Self-healing removes copies with the docker slot held and notes it
// before giving the slot back, so the check made again with the slot held sees every such removal.
func (w *Watcher) freshAfterShed(snap *monitor.Snapshot, k Key) bool {
	end := w.shedEnd[k]
	w.removedMu.Lock()
	defer w.removedMu.Unlock()
	if at := w.removedAt[k]; at.After(end) {
		end = at
	}
	switch {
	case end.IsZero():
		return true
	case snap.At.After(end):
		delete(w.shedEnd, k)
		delete(w.removedAt, k)
		return true
	}
	return snap.At.IsZero() // a view without a time (tests) can't be told apart
}

// shedOrder returns copies in the order they are removed: not running, failing the healthcheck, starting or
// not inspected, healthy; within a tier the highest compose number first, then by container id.
func (w *Watcher) shedOrder(copies []monitor.ServiceStatus, at time.Time) []monitor.ServiceStatus {
	out := slices.Clone(copies)
	slices.SortStableFunc(out, func(a, b monitor.ServiceStatus) int {
		return cmp.Or(cmp.Compare(w.tier(a, at), w.tier(b, at)), cmp.Compare(b.Number, a.Number), strings.Compare(a.ContainerID, b.ContainerID))
	})
	return out
}

// tier is c's removal tier (shedOrder), judged as groupReplicas judges a copy.
func (w *Watcher) tier(c monitor.ServiceStatus, at time.Time) int {
	switch {
	case !c.Running():
		return tierNotRunning
	case !c.Inspected:
		return tierStarting
	case c.Health == "unhealthy":
		return tierUnhealthy
	case c.Health == "starting", w.cfg.Gate != nil && c.Health != "healthy" && w.cfg.Gate.Unsettled(c.ContainerID, at):
		return tierStarting
	}
	return tierHealthy
}

// copiesOf returns k's containers in snap, whatever their state, that have a container id.
func copiesOf(snap *monitor.Snapshot, k Key) []monitor.ServiceStatus {
	app := snap.AppByProject(k.App)
	if app == nil {
		return nil
	}
	var out []monitor.ServiceStatus
	for _, c := range app.Services {
		if c.Service == k.Service && c.ContainerID != "" {
			out = append(out, c)
		}
	}
	return out
}

func copyIDs(cs []monitor.ServiceStatus) []string {
	ids := make([]string, len(cs))
	for i, c := range cs {
		ids[i] = c.ContainerID
	}
	return ids
}

func runningCount(cs []monitor.ServiceStatus) int {
	n := 0
	for _, c := range cs {
		if c.Running() {
			n++
		}
	}
	return n
}

// snapTime is the snapshot's time, or now for a snapshot without one.
func snapTime(snap *monitor.Snapshot) time.Time {
	if snap.At.IsZero() {
		return time.Now()
	}
	return snap.At
}

// sortedKeys returns the policies' keys by app, then service.
func sortedKeys(policies map[Key]PolicyRow) []Key {
	keys := make([]Key, 0, len(policies))
	for k := range policies {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b Key) int {
		return cmp.Or(strings.Compare(a.App, b.App), strings.Compare(a.Service, b.Service))
	})
	return keys
}

func shortIDs(ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id[:min(len(id), 12)]
	}
	return out
}
