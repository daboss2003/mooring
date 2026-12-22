package scale

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"math/bits"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/ops"
	"github.com/daboss2003/mooring/internal/selfheal"
	"github.com/daboss2003/mooring/internal/startgate"
)

// scaleCallTimeout bounds one docker call the scaler makes (a scale step or a copy removal). A scale
// step also gets the service's stop grace (callTimeout).
const scaleCallTimeout = 5 * time.Minute

// customSignal reads one custom metric spec into a per-replica controller Signal. Phase 1 sources
// only "ops" (queue depth from the app's ops probe).
//
// Present distinguishes "can't measure" from "measured zero", which the controller treats very
// differently (absent → HOLD; zero → permits scale-down). It is Present:false ONLY when the probe
// itself is unavailable — no ops interface, a degraded/errored (BASIC) response, or running==0. A
// HEALTHY (RICH) response whose selector matches nothing means the queue DRAINED / was delisted →
// value 0, Present:true, so an idle worker can actually scale back down (fixing the "drained queue
// disappears → pinned forever" trap).
func customSignal(app *monitor.App, spec MetricSpec, running int) Signal {
	sig := Signal{Name: spec.Name}
	if spec.Source != "ops" || app == nil || app.Ops == nil || running <= 0 {
		return sig // probe unavailable → hold
	}
	res := app.Ops
	if res.Mode != ops.RICH || res.Err != "" {
		return sig // probe degraded / errored → hold (can't measure the backlog)
	}
	sig.Value = float64(sumQueue(res, spec.Select)) / float64(running) // service-total → per-replica
	sig.Present = true
	return sig
}

// Edge-metric selectors (source:edge): the two edge-measured values a policy can scale on.
const (
	selEdgeP95 = "p95_latency_ms" // service p95 request latency (ms), absolute
	selEdgeRPS = "req_per_sec"    // service request rate (req/s), tracked per replica
)

// edgeSignal reads one source:edge metric spec into a controller Signal from the edge's rolling
// latency/rate aggregator. The value is measured by Mooring's own edge (not self-reported by the
// app), so the app can't fabricate it — though, like any latency/rate signal, a client shaping
// traffic still influences it. Returns (signal, include): include=false OMITS the signal entirely
// (it neither votes up nor pins down) when there is no managed edge to measure with.
//
// The subtle case is ABSENCE of samples for this service, which must be split two ways:
//   - edge is LIVE (delivering logs for some service) but this one is silent → genuinely idle → a
//     MEASURED 0 (Present) so an idle service can scale down.
//   - edge is NOT live (enable-time lag, a broken/stalled capture) → we are BLIND → HOLD
//     (Present:false), because the low-CPU/mem I/O-bound services this feature exists for would
//     otherwise be wrongly shed on data we simply don't have (CPU/mem can't protect them — they run
//     cool by definition).
func (w *Watcher) edgeSignal(spec MetricSpec, k Key, running int) (Signal, bool) {
	if w.cfg.EdgeStats == nil || running <= 0 {
		return Signal{}, false // no managed edge (or no replicas) → OMIT: inert, never pins scaling
	}
	sig := Signal{Name: spec.Name}
	p95, rps, present := w.cfg.EdgeStats(k.App, k.Service)
	if !present {
		if w.cfg.EdgeLive == nil || !w.cfg.EdgeLive() {
			return sig, true // blind → HOLD (Present:false)
		}
		sig.Present = true // edge live, this service silent → measured 0 (permits scale-down)
		return sig, true
	}
	switch spec.Select {
	case selEdgeP95:
		sig.Value = p95 // service-level latency; absolute (adding replicas lowers it)
	case selEdgeRPS:
		sig.Value = rps / float64(running) // service-total rate → per-replica
	default:
		return Signal{}, false // unknown selector (schema rejects this) → OMIT, defense in depth
	}
	sig.Present = true
	return sig, true
}

// cumulativeCounter reports whether an ops queue counter name is a monotonic LIFETIME total rather
// than current backlog. These are EXCLUDED from the unfiltered (select:"") sum so a counter like
// `completed` — which only ever grows — can't drive an unstoppable ramp to the capacity ceiling.
func cumulativeCounter(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "completed", "failed", "done", "processed", "total", "errored", "succeeded", "dead", "prioritized_completed":
		return true
	}
	return false
}

// sumQueue sums the ops queue counts selected by sel. sel=="" sums the BACKLOG — every counter
// EXCEPT cumulative lifetime totals (completed/failed/…), so a monotonic counter can't cause a
// runaway. A non-empty sel is the operator's explicit choice: counters under a queue whose Name==sel
// OR counters whose Name==sel (summed as-is — if they name a cumulative counter, that's on them).
// A selector that matches nothing returns 0 (the caller has already confirmed a healthy probe, so
// "no match" means drained, not missing).
func sumQueue(res *ops.Result, sel string) int64 {
	var total int64
	for _, q := range res.Queues {
		for _, c := range q.Counts {
			switch {
			case sel == "":
				if !cumulativeCounter(c.Name) {
					total += c.Value
				}
			case q.Name == sel || c.Name == sel:
				total += c.Value
			}
		}
	}
	if total < 0 { // an app reporting a negative count can't drag the signal below zero
		total = 0
	}
	return total
}

// Scaler performs the actual replica change for a service (static-argv
// `docker compose up -d --no-deps --no-recreate --scale <svc>=<n>`). The watcher
// calls it only after the §0 gate + a non-blocking semaphore acquire, holding the
// one-docker-child semaphore.
type Scaler interface {
	Scale(ctx context.Context, app, service string, replicas int) error
}

// EdgeReconciler updates the edge replica pool for a service after a count change
// (discover live replicas → validated pool → reload). May be nil when Mooring doesn't own
// the edge on this host (the pool then only updates with the edge's own refresh).
type EdgeReconciler interface {
	ReconcilePool(ctx context.Context, app, service string, replicas int) error
}

// EdgeDrainer is optionally implemented by the EdgeReconciler: stop dialing the given containers ahead
// of their removal (the exclusion survives concurrent reconciles until the containers are gone).
type EdgeDrainer interface {
	DrainContainers(ctx context.Context, ids []string) error
	UndrainContainers(ctx context.Context, ids []string) error
}

// Reserves are the host headroom the capacity guard subtracts before funding this
// app's replicas (control plane + edge slice + a safety floor), plus the near-OOM
// and per-replica-floor guards.
type Reserves struct {
	MemReserveBytes    uint64 // control plane + edge + safety floor (memory)
	CPUReserveMilli    uint64 // control plane + edge (cpu)
	MemFreeFloor       uint64 // keep at least this much memory free (measured budget)
	CPUFreeFloor       uint64
	NearOOMFreeBytes   uint64
	PerReplicaMemFloor uint64
}

// Config configures the auto-scaling Watcher.
type Config struct {
	Store  *Store
	Alerts *alertstore.Store // nil → refusals are logged only
	Snap   func() *monitor.Snapshot
	Sem    *dockerexec.Semaphore
	Scaler Scaler
	// RemoveContainers removes specific replica container(s) by id (docker rm -f), for the operator's
	// targeted per-replica stop. Called with the one-docker-child semaphore already held (like Scaler).
	// nil → the per-replica stop is a no-op.
	RemoveContainers func(ctx context.Context, app string, ids []string) error
	Edge             EdgeReconciler // optional
	Reserves         Reserves
	Log              *slog.Logger
	Interval         time.Duration
	WritePlaneOK     bool
	// Paused, when set and true, holds every docker write this tick (e.g. the docker read and write planes
	// reach different daemons, so a scale could act on containers the read plane doesn't see). nil = never.
	Paused       func() bool
	HostCPUMilli uint64                                        // total host CPU (milli); 0 disables the CPU budget
	IsCandidate  func(app, service string) (ServiceSpec, bool) // C1–C6 from compose; nil → trust the policy opt-in
	// EdgeStats returns the edge-measured p95 latency (ms) and request rate (req/s) for a service
	// over the rolling window, plus whether ANY request was sampled in it. It backs source:edge
	// metrics. nil = no managed edge on this host → source:edge metrics are OMITTED (inert), so they
	// neither help nor pin scaling.
	EdgeStats func(app, service string) (p95Ms, reqPerSec float64, present bool)
	// EdgeLive reports whether the edge is delivering access logs at all right now (any service).
	// It lets edgeSignal tell a genuinely-idle service (edge live, no samples → may scale down) from
	// a blind window (enable-time lag / broken capture → HOLD, never shed on data we don't have).
	// Wired together with EdgeStats (both set, or both nil).
	EdgeLive func() bool
	// Held returns the set of operator-HELD services (a manual stop / "pause auto-restart"). A held
	// service is skipped entirely each tick — never reconciled, scaled, or reserved-for — so a
	// service the operator deliberately stopped is not relaunched by the scaler. Read once per tick.
	// nil → nothing held.
	Held func() map[Key]bool
	// CircuitOpen returns services whose self-heal circuit is OPEN (self-heal gave up on a crash loop
	// and is paging instead of restarting). The scaler must NOT relaunch them — reconciling a crashed
	// replica back up would re-arm exactly the loop the breaker exists to stop. Read once per tick.
	CircuitOpen func() map[Key]bool
	// BusyApps returns apps holding a self-heal expected_down lease (an operator lifecycle/deploy
	// action is in flight). The scaler skips their services meanwhile — it must not fight the write
	// plane, and this also closes the brief window during an operator STOP before its hold row lands
	// (self-heal holds the lease until after the hold is written). Read once per tick.
	BusyApps func() map[string]bool
	// SelfHealBusy returns services self-heal is working on (remediating, waiting on a dependency, or
	// reporting unhealthy): no copy is added to them meanwhile. Read once per tick. nil → none.
	SelfHealBusy func() map[Key]bool
	// Gate paces container starts host-wide: an up-move waits until it admits the start and is
	// recorded with it. nil = no host-wide pacing (the per-service checks still apply).
	Gate *startgate.Gate
	// Observe folds a snapshot into Gate at the start of each tick (nil = the caller feeds Gate).
	Observe func(*monitor.Snapshot)
	Now     func() int64

	// StopGrace returns a service's stop_grace_period (0 = Docker's default), so a scale call that
	// stops copies gets time for them to stop. nil → 0.
	StopGrace func(app, service string) time.Duration
	// Restorable reports whether a service with a policy but no containers may be restored: the app's
	// deployed definition declares it a long-running, autoscaled service. A stale policy (the service
	// was dropped, or now runs only on a schedule — naming it would start it as a long-running
	// container) must never be restored. nil → never restore.
	Restorable func(app, service string) bool
}

// Failed scale calls back off per service, doubling from scaleFailBackoff up to scaleFailBackoffMax,
// so a call that keeps failing neither runs every tick nor keeps holding the start gate.
const (
	scaleFailBackoff    = time.Minute
	scaleFailBackoffMax = 10 * time.Minute
)

// scaleFailure is a service's run of failed scale calls.
type scaleFailure struct {
	n     int   // consecutive failures
	until int64 // unix sec; no scale call for the service before this
}

// Watcher is the auto-scaling controller loop (plan §8A).
type Watcher struct {
	cfg           Config
	states        map[Key]State
	refused       map[string]bool // dedupe keys of the open scale_refused_no_capacity alerts
	refusedSeeded bool            // refused holds the alerts open before this process started
	lastAt        time.Time       // the last snapshot acted on (each is acted on once)

	// Copy additions (tick goroutine only).
	shBusy map[Key]bool            // this tick's SelfHealBusy
	waits  map[Key]*startgate.Wait // start-gate deferral of each service's pending copy addition
	upWant map[Key]bool            // services that wanted to add a copy this tick
	failed map[Key]scaleFailure    // services backing off after failed scale calls

	mu            sync.Mutex       // guards pendingNudge + pendingRemove (never held during tick I/O)
	pendingNudge  map[Key]int      // operator manual ±replica requests, applied at the next tick
	pendingRemove map[Key][]string // operator per-replica STOP requests (container ids), applied next tick
	nudges        map[Key]int      // this tick's drained nudges (tick goroutine only)
}

// Nudge requests a manual one-step change (+1 / −1) to a service's desired replica count. It only
// RECORDS the request under a short lock; the controller applies it at the start of the next tick,
// so it uses fresh capacity data and never races the state map. A nudged service stays under normal
// autoscaling afterward: it scales back down under sustained no-load (after the down-cooldown) and
// up under load — the manual step is a boost the controller still manages, not a pin. Repeated
// clicks before the next tick accumulate. A held or non-scalable service's nudge is a harmless no-op
// (the tick simply never applies it).
func (w *Watcher) Nudge(app, service string, delta int) {
	if delta == 0 {
		return
	}
	w.mu.Lock()
	if w.pendingNudge == nil {
		w.pendingNudge = map[Key]int{}
	}
	w.pendingNudge[Key{App: app, Service: service}] += delta
	w.mu.Unlock()
}

// StopReplica requests removal of ONE specific replica container of a service (the operator's per-copy
// "stop"). It is recorded under the lock and applied by the next tick, which removes exactly that
// container and lowers desired by one — so the controller does not relaunch it. Doing the removal and
// the state change together in the tick goroutine is what makes it race-free (a plain web-side remove
// would be undone by the reconcile that relaunches a service running below its desired count). A stale
// or already-gone id is verified against the live replicas at apply time, so it is a safe no-op.
func (w *Watcher) StopReplica(app, service, containerID string) {
	if containerID == "" {
		return
	}
	k := Key{App: app, Service: service}
	w.mu.Lock()
	if w.pendingRemove == nil {
		w.pendingRemove = map[Key][]string{}
	}
	w.pendingRemove[k] = append(w.pendingRemove[k], containerID)
	w.mu.Unlock()
}

// New builds a Watcher.
func New(cfg Config) *Watcher {
	if cfg.Now == nil {
		cfg.Now = func() int64 { return time.Now().Unix() }
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Watcher{cfg: cfg, states: map[Key]State{}, refused: map[string]bool{}, waits: map[Key]*startgate.Wait{},
		failed: map[Key]scaleFailure{}}
}

// Run recovers state and ticks until ctx is cancelled.
func (w *Watcher) Run(ctx context.Context) {
	if all, err := w.cfg.Store.LoadStates(); err == nil {
		w.states = all
	}
	t := time.NewTicker(w.cfg.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.Tick(ctx)
		}
	}
}

// replicaGroup aggregates the copies of one service in the snapshot.
type replicaGroup struct {
	running    int
	cpuSum     float64
	memMaxPct  float64
	allHealthy bool // no replica down or unhealthy (gates scale-down)
	allReady   bool // allHealthy AND no replica still starting up (gates scale-up)
	stopped    int  // copies not running (exited, created, restarting)
	starting   int  // running copies still starting up, or crash-looping
	unknown    int  // copies the monitor couldn't inspect this poll
}

// Tick runs one control pass. Exported for tests.
func (w *Watcher) Tick(ctx context.Context) {
	snap := w.cfg.Snap()
	// A failed container list shows no containers although they may be running: acting on it would
	// start copies that already exist.
	if snap == nil || !snap.DockerOK || snap.ListFailed {
		return
	}
	if !snap.At.IsZero() {
		if snap.At.Equal(w.lastAt) {
			return // no new observation: a step taken on this one isn't visible in it yet
		}
		w.lastAt = snap.At
	}
	if w.cfg.Observe != nil {
		w.cfg.Observe(snap)
	}
	now := w.cfg.Now()
	policies, err := w.cfg.Store.EnabledPolicies()
	if err != nil || len(policies) == 0 {
		return
	}

	groups := w.groupReplicas(snap)
	for k := range policies {
		if _, ok := groups[k]; !ok && w.restorable(snap, k) {
			// No container at all: no copy is down, unhealthy or starting, so nothing holds back
			// restoring the service (one copy at a time, like any addition).
			groups[k] = replicaGroup{allHealthy: true, allReady: true}
		}
	}
	w.shBusy = nil
	if w.cfg.SelfHealBusy != nil {
		w.shBusy = w.cfg.SelfHealBusy()
	}

	// Cross-app budget: memory/cpu reserved by ALL enabled services' DESIRED replicas
	// (red-team: reserve against desired, not observed). This is a LIVE running total
	// — when a service scales up earlier in this tick, the reservation grows so a
	// LATER service in the SAME tick is sized against it. Without this, two services
	// scaling in one tick would each see the other's stale (pre-scale) desired and
	// could jointly over-commit the host into an OOM.
	// A service is SKIPPED entirely this tick — not reconciled, scaled, or reserved-for — when the
	// operator held it, when self-heal gave up on it (circuit open), or while a lifecycle/deploy
	// action is in flight for its app (expected_down lease). In every case something else owns the
	// service's up/down state and the scaler must defer, so it never relaunches a service that is
	// intentionally down.
	var held, circuit map[Key]bool
	var busy map[string]bool
	if w.cfg.Held != nil {
		held = w.cfg.Held()
	}
	if w.cfg.CircuitOpen != nil {
		circuit = w.cfg.CircuitOpen()
	}
	if w.cfg.BusyApps != nil {
		busy = w.cfg.BusyApps()
	}
	skip := func(k Key) bool { return held[k] || circuit[k] || busy[k.App] }

	// Drain any operator manual ±replica requests for this tick (applied per service in stepService,
	// using this tick's fresh capacity ceiling).
	w.mu.Lock()
	w.nudges = w.pendingNudge
	w.pendingNudge = map[Key]int{}
	w.mu.Unlock()

	lb := &liveBudget{}
	for k, p := range policies {
		if skip(k) {
			continue // don't reserve capacity for a service that's intentionally down
		}
		d := w.desired(k, groups[k], p)
		lb.mem = adjust(lb.mem, d, p.PerReplicaMem)
		lb.cpu = adjust(lb.cpu, d, p.PerReplicaCPU)
	}

	w.upWant = map[Key]bool{}
	for k, p := range policies {
		if skip(k) {
			continue // never reconcile/scale a service that is held, given-up-on, or mid-lifecycle
		}
		w.stepService(ctx, snap, k, p, groups[k], lb, now)
	}
	for k := range w.waits {
		if !w.upWant[k] {
			delete(w.waits, k) // no copy pending any more: a later addition gets a fresh CPU budget
		}
	}
}

// restorable reports whether k, which has a policy but no container in snap, may be restored: the
// snapshot lists every container, k's app still has containers (the scale call needs the app's
// working directory and compose files, which come from them), and the deployed definition declares k
// a long-running autoscaled service (Config.Restorable).
func (w *Watcher) restorable(snap *monitor.Snapshot, k Key) bool {
	return !snap.Truncated && snap.AppByProject(k.App) != nil && w.cfg.Restorable != nil && w.cfg.Restorable(k.App, k.Service)
}

// liveBudget is the running cross-app reservation, mutated as services scale within
// a single tick so later services account for earlier in-tick scale-ups.
type liveBudget struct{ mem, cpu uint64 }

// adjust returns the reservation total v with delta copies of per added (delta > 0) or taken away (delta < 0),
// held between 0 and math.MaxUint64: a total that wrapped past either end would read as room on the host.
func adjust(v uint64, delta int, per uint64) uint64 {
	if delta >= 0 {
		return addSat(v, mulSat(uint64(delta), per))
	}
	// -(delta+1) is >= 0 here (delta < 0) and, unlike -delta, can't overflow at math.MinInt; the +1 is added
	// as a uint64, where it fits.
	sub := mulSat(uint64(-(delta+1))+1, per) // #nosec G115 -- -(delta+1) >= 0, see above
	if sub >= v {
		return 0
	}
	return v - sub
}

func addSat(a, b uint64) uint64 {
	if s, carry := bits.Add64(a, b, 0); carry == 0 {
		return s
	}
	return math.MaxUint64
}

func mulSat(a, b uint64) uint64 {
	if hi, lo := bits.Mul64(a, b); hi == 0 {
		return lo
	}
	return math.MaxUint64
}

func (w *Watcher) groupReplicas(snap *monitor.Snapshot) map[Key]replicaGroup {
	out := map[Key]replicaGroup{}
	at := snap.At
	if at.IsZero() {
		at = time.Now()
	}
	for _, app := range snap.Apps {
		for _, svc := range app.Services {
			k := Key{App: app.Project, Service: svc.Service}
			g, seen := out[k]
			if !seen {
				g.allHealthy, g.allReady = true, true // cleared by any down/unhealthy/starting copy
			}
			if !svc.Inspected {
				g.unknown++
			}
			if !svc.Running() {
				g.stopped++
				g.allHealthy, g.allReady = false, false
				out[k] = g
				continue
			}
			g.running++
			g.cpuSum += svc.CPUPercent
			if svc.MemLimit > 0 {
				if pct := float64(svc.MemBytes) / float64(svc.MemLimit) * 100; pct > g.memMaxPct {
					g.memMaxPct = pct
				}
			}
			switch {
			case svc.Health == "unhealthy":
				g.allHealthy, g.allReady = false, false
			case svc.Health == "starting",
				w.cfg.Gate != nil && svc.Health != "healthy" && w.cfg.Gate.Unsettled(svc.ContainerID, at):
				// Still coming up — its healthcheck hasn't passed, or (no healthcheck) it's inside the
				// start-up grace or still burning start-up CPU, or it is crash-looping. It isn't serving
				// yet: it blocks adding copies (don't pile on) but NOT scale-down.
				g.starting++
				g.allReady = false
			}
			out[k] = g
		}
	}
	return out
}

// desired returns the controller's current desired count for a service (persisted
// state, or the observed running count clamped to the policy floor on first sight).
func (w *Watcher) desired(k Key, g replicaGroup, p PolicyRow) int {
	if st, ok := w.states[k]; ok && st.Replicas > 0 {
		return st.Replicas
	}
	// First sight (no persisted state): seed from what's actually RUNNING, NOT clamped up to
	// the floor. Clamping to p.Min here was a bug: it made Decide see cur==min and hold, so a
	// service that a deploy launched with 1 replica but declares min:2 would sit at 1 forever
	// (nothing else reconciles running→desired). Seeding the observed count lets Decide's
	// min-floor branch see cur<min and grow it to the floor. Never seed 0 — a persisted 0 reads
	// as "no state" and would re-seed every tick.
	if g.running < 1 {
		return 1
	}
	return g.running
}

func (w *Watcher) stepService(ctx context.Context, snap *monitor.Snapshot, k Key, p PolicyRow, g replicaGroup, lb *liveBudget, now int64) {
	st, ok := w.states[k]
	if !ok || st.Replicas == 0 {
		st = State{Replicas: w.desired(k, g, p)}
	}
	oldDesired := st.Replicas
	// Keep the live cross-app budget in sync with whatever this service ends up at
	// (a no-op for ActNone/Refused; a delta for an actual scale) so later services in
	// THIS tick reserve against the new total.
	defer func() {
		delta := w.states[k].Replicas - oldDesired
		if delta != 0 {
			lb.mem = adjust(lb.mem, delta, p.PerReplicaMem)
			lb.cpu = adjust(lb.cpu, delta, p.PerReplicaCPU)
		}
	}()

	// Candidacy (C1–C6) is re-checked every tick: a service that lost candidacy
	// (gained a host port / RW volume) is scaled back to the floor and left alone.
	if w.cfg.IsCandidate != nil {
		spec, _ := w.cfg.IsCandidate(k.App, k.Service)
		spec.OptedIn = true // the enabled policy IS the opt-in (C7)
		if ok, reason := Candidacy(spec); !ok {
			st.BreachSince = 0 // clear stale hysteresis so a later re-gain starts fresh
			if st.Replicas > p.Min {
				// Through the same gates as every other scale (write plane, pause, the one docker slot).
				w.scaleGated(ctx, k, g, Decision{Target: p.Min, Action: ActDown, Reason: "lost candidacy: " + reason, Next: st}, now)
			} else {
				w.save(ctx, k, st, now)
			}
			return
		}
	}

	// Operator per-replica STOP: remove exactly the chosen container(s) and lower desired to match,
	// before any load-based decision this tick (race-free — see removeReplicas).
	if w.removeReplicas(ctx, snap, k, g, now) {
		return
	}

	// Host-capacity guard on fresh data, reserving against OTHER apps' desired (the
	// live running total minus this service's own current contribution).
	otherMem := adjust(lb.mem, -st.Replicas, p.PerReplicaMem)
	otherCPU := adjust(lb.cpu, -st.Replicas, p.PerReplicaCPU)
	ceiling, nearOOM, capReason := MaxReplicas(CapacityInput{
		Mem:       Budget{HostTotal: snap.Host.MemTotal, HostFree: hostFree(snap), Reserved: addSat(w.cfg.Reserves.MemReserveBytes, otherMem), FreeFloor: w.cfg.Reserves.MemFreeFloor, PerReplica: p.PerReplicaMem, Current: st.Replicas},
		CPU:       Budget{HostTotal: w.cfg.HostCPUMilli, HostFree: w.cfg.HostCPUMilli, Reserved: addSat(w.cfg.Reserves.CPUReserveMilli, otherCPU), FreeFloor: w.cfg.Reserves.CPUFreeFloor, PerReplica: p.PerReplicaCPU, Current: st.Replicas},
		PolicyMax: p.Max, PerReplicaMemFloor: w.cfg.Reserves.PerReplicaMemFloor, NearOOMFreeBytes: w.cfg.Reserves.NearOOMFreeBytes,
	})

	// Manual ±replica nudge: an explicit one-step operator override, applied this tick and bounded by
	// the SAME [min, policyMax, capacity-ceiling] limits as an automatic decision (a manual boost can
	// never push the host past the capacity guard). LastChange is armed so the boost survives at least
	// one down-cooldown before autoscaling may shed it. It then rejoins normal autoscaling.
	if delta := w.nudges[k]; delta != 0 {
		delete(w.nudges, k)
		target := st.Replicas + delta
		if target < p.Min {
			target = p.Min
		}
		if p.Max > 0 && target > p.Max {
			target = p.Max
		}
		if target > ceiling {
			target = ceiling
		}
		if target < 1 {
			target = 1
		}
		next := st
		next.Replicas = target
		next.LastChange = now
		switch {
		case g.running == target:
			w.save(ctx, k, next, now)
		case target > g.running:
			// Adding copies: record the new desired count at once; the copies are added one at a
			// time as each settles (below and by the reconcile on later ticks).
			if w.scaleGated(ctx, k, g, Decision{Target: target, Next: next, Reason: "manual scale"}, now) != scaleApplied {
				w.save(ctx, k, next, now)
			}
		default:
			switch w.scaleGated(ctx, k, g, Decision{Target: target, Next: next, Reason: "manual scale"}, now) {
			case scaleDeferred:
				w.Nudge(k.App, k.Service, delta) // couldn't act this tick (writes paused, docker busy): retry
			case scaleFailed:
				// Intentional: dropped, not re-queued. Retrying a failing call kept this branch returning
				// early on every tick, which froze the service's autoscaling.
				w.cfg.Log.Warn("scale: manual scale-down dropped after its scale call failed", "app", k.App, "service", k.Service, "target", target)
			}
		}
		return
	}

	// Intentional: not g.allHealthy alone. AllHealthy gates scale-down on load, and with no copy running
	// there is no load to measure: the zero CPU/memory must not shed desired while the copies are restored.
	metrics := Metrics{AllHealthy: g.allHealthy && g.running > 0, AllReady: g.allReady, Behind: g.running < st.Replicas}
	if g.running > 0 {
		metrics.CPUMeanPct = g.cpuSum / float64(g.running)
	}
	metrics.MemMaxPct = g.memMaxPct
	// Custom signals (Phase 1: queue depth from the app's ops probe), each aggregated to a
	// per-replica value. Absent data (no ops interface, probe degraded, unknown selector) yields
	// Present:false, which the controller treats as HOLD — never scale up on missing data, never
	// shed capacity we can't measure.
	if len(p.Metrics) > 0 {
		app := snap.AppByProject(k.App)
		for _, spec := range p.Metrics {
			switch spec.Source {
			case "edge":
				if sig, ok := w.edgeSignal(spec, k, g.running); ok {
					metrics.Signals = append(metrics.Signals, sig)
				}
			default:
				metrics.Signals = append(metrics.Signals, customSignal(app, spec, g.running))
			}
		}
	}

	d := Decide(st, metrics, p.Policy, ceiling, now)
	switch d.Action {
	case ActNone:
		w.resolveRefused(ctx, k) // load dropped → the refusal condition is gone
		// Reconcile observed→desired. The controller only issues Scale on a Decide state
		// transition, so a service whose RUNNING count is below its DESIRED — a deploy that
		// launched fewer replicas than the floor, or a replica that died with no load change —
		// would otherwise sit under-provisioned forever (this is the "desired 2 but only 1
		// running" symptom). If we are steady but short of desired and capacity allows, re-assert
		// desired. (A future manual "hold" on a service must also gate this, so a deliberately
		// stopped replica is not relaunched.)
		if g.running < d.Next.Replicas && d.Next.Replicas <= ceiling &&
			w.scaleGated(ctx, k, g, Decision{Target: d.Next.Replicas, Next: d.Next, Reason: "reconcile running→desired"}, now) == scaleApplied {
			return
		}
		w.save(ctx, k, d.Next, now)
	case ActUp, ActDown:
		w.scaleGated(ctx, k, g, d, now)
	case ActRefused:
		w.emitRefused(ctx, k, nearOOM, capReason)
		w.save(ctx, k, d.Next, now)
	}
}

// removeReplicas applies any pending per-replica STOP for k: it removes exactly the chosen container(s)
// and lowers desired to match, so the controller won't relaunch them. It returns true when it CONSUMED
// a pending request (the caller then skips normal autoscaling for this service this tick); false when
// there was nothing pending or it couldn't act yet (write plane closed / semaphore busy — the request
// stays pending and retries next tick). Race-free: it runs in the tick goroutine, changing state and
// containers together, so the running<desired reconcile can never relaunch the removed replica.
func (w *Watcher) removeReplicas(ctx context.Context, snap *monitor.Snapshot, k Key, g replicaGroup, now int64) bool {
	w.mu.Lock()
	ids := w.pendingRemove[k]
	w.mu.Unlock()
	if len(ids) == 0 {
		return false
	}
	clear := func() { w.mu.Lock(); delete(w.pendingRemove, k); w.mu.Unlock() }

	// Only remove ids that are CURRENTLY running replicas of this service (a stale id whose container
	// was already removed/recreated is dropped — a safe no-op).
	live := runningReplicaIDs(snap, k)
	var valid []string
	for _, id := range ids {
		// A copy stopped twice before a tick (two clicks) is removed once and lowers desired by one.
		if live[id] && !slices.Contains(valid, id) {
			valid = append(valid, id)
		}
	}
	if len(valid) == 0 {
		clear()
		return true
	}
	if w.cfg.RemoveContainers == nil || !w.writesAllowed() {
		return false // can't act now; keep pending, don't freeze normal autoscaling
	}
	if !w.cfg.Sem.TryAcquire() {
		return false // one docker child busy this tick — retry next tick
	}
	defer w.cfg.Sem.Release()
	// Intentional: no stop grace added (unlike a scale call): docker rm -f kills at once.
	ctx, cancel := context.WithTimeout(ctx, scaleCallTimeout)
	defer cancel()

	newDesired := g.running - len(valid)
	if newDesired < 1 {
		newDesired = 1
	}
	// Drain first: the edge stops dialing exactly these containers before they go, and — because the
	// exclusion lives in the edge — a concurrent reconcile can't put them back in the meantime.
	drainer, _ := w.cfg.Edge.(EdgeDrainer)
	if drainer != nil {
		_ = drainer.DrainContainers(ctx, valid)
	}
	if err := w.cfg.RemoveContainers(ctx, k.App, valid); err != nil {
		w.cfg.Log.Warn("scale: per-replica stop failed", "app", k.App, "service", k.Service, "err", err)
		if drainer != nil {
			_ = drainer.UndrainContainers(ctx, valid) // still running: let it serve again
		}
		clear() // drop rather than loop on a failing removal
		return true
	}
	if w.cfg.Edge != nil {
		_ = w.cfg.Edge.ReconcilePool(ctx, k.App, k.Service, newDesired) // settle the pool on what is left
	}
	st := w.states[k]
	st.Replicas = newDesired
	st.LastChange = now
	w.save(ctx, k, st, now)
	w.cfg.Log.Info("stopped replica(s)", "app", k.App, "service", k.Service, "removed", len(valid), "desired", newDesired)
	clear()
	return true
}

// runningReplicaIDs is the set of running container ids for one service in the snapshot.
func runningReplicaIDs(snap *monitor.Snapshot, k Key) map[string]bool {
	out := map[string]bool{}
	app := snap.AppByProject(k.App)
	if app == nil {
		return out
	}
	for _, svc := range app.Services {
		if svc.Service == k.Service && svc.Running() && svc.ContainerID != "" {
			out[svc.ContainerID] = true
		}
	}
	return out
}

// writesAllowed is the §0 write-plane gate plus any dynamic pause (Config.Paused).
func (w *Watcher) writesAllowed() bool {
	return w.cfg.WritePlaneOK && (w.cfg.Paused == nil || !w.cfg.Paused())
}

// scaleOutcome is what scaleGated did with a decision.
type scaleOutcome int

const (
	scaleDeferred scaleOutcome = iota // not tried: writes closed or paused, docker busy, or a copy addition blocked or not admitted
	scaleApplied                      // scaled; or, a down-move with nothing to remove, desired lowered
	scaleFailed                       // the scale call ran and failed
)

// scaleGated applies the §0 + semaphore gates, then scales + reconciles the pool, and reports the
// outcome. Removing copies is never held back. Adding copies goes ONE copy at a time (compose
// target running+1, while desired is persisted at d.Target so later ticks keep stepping) and only
// once the service is ready for it: every copy running and inspected, none unhealthy or still
// starting, self-heal not working on it, and the host-wide start gate admits the start.
func (w *Watcher) scaleGated(ctx context.Context, k Key, g replicaGroup, d Decision, now int64) scaleOutcome {
	if !w.writesAllowed() {
		return scaleDeferred // §0 write-plane gate closed, or writes paused — try next tick
	}
	if f := w.failed[k]; now < f.until {
		return scaleDeferred // backing off after a failed scale call
	}
	target := d.Target
	up := target > g.running
	if up && d.Action == ActDown {
		// Lowering desired while fewer copies run than even the new count: there is nothing to
		// remove, and the reconcile adds the missing copies one at a time.
		next := d.Next
		next.Replicas = d.Target
		w.save(ctx, k, next, now)
		return scaleApplied
	}
	if up {
		if w.upWant != nil {
			w.upWant[k] = true
		}
		if why := w.upBlocked(k, g); why != "" {
			w.cfg.Log.Debug("scale: adding a copy deferred", "app", k.App, "service", k.Service, "reason", why)
			return scaleDeferred
		}
		target = g.running + 1
	}
	if !w.cfg.Sem.TryAcquire() {
		return scaleDeferred // never queue a docker child — skip this tick (plan §8A)
	}
	defer w.cfg.Sem.Release()
	if up && w.cfg.Gate != nil {
		// Asked while holding the slot, so no other starter can start a container in between. A
		// service with no running copy is restored without waiting for CPU; restoring the operator's
		// count (min, a nudge, a copy that went missing) waits for CPU at most max_wait; a load-driven
		// step never overrides a busy host (another copy there adds contention, not capacity).
		wait := w.waits[k]
		if wait == nil {
			wait = &startgate.Wait{}
			w.waits[k] = wait
		}
		opts := startgate.AdmitOpts{IgnoreCPU: g.running == 0}
		var dec startgate.Decision
		if d.Reason == reasonLoad {
			dec = w.cfg.Gate.Admit(time.Now(), opts)
		} else {
			dec = wait.Admit(w.cfg.Gate, time.Now(), opts)
		}
		if !dec.OK {
			w.cfg.Log.Debug("scale: adding a copy deferred", "app", k.App, "service", k.Service, "reason", dec.Reason)
			return scaleDeferred
		}
	}
	next := d.Next
	next.Replicas = d.Target
	started := time.Now()
	ok, leased := w.act(ctx, k, target, next, now, d.Reason)
	if leased {
		return scaleDeferred // nothing ran: the next tick after the deploy tries again
	}
	if up {
		delete(w.waits, k)
		if w.cfg.Gate != nil {
			w.cfg.Gate.Record(k.App, k.Service, started, time.Now(), ok) // even on failure: it may have started one
		}
	}
	if !ok {
		w.noteFailure(k, now)
		return scaleFailed
	}
	delete(w.failed, k)
	return scaleApplied
}

// noteFailure starts or extends k's back-off after a failed scale call.
func (w *Watcher) noteFailure(k Key, now int64) {
	f := w.failed[k]
	f.n++
	d := scaleFailBackoff
	for i := 1; i < f.n && d < scaleFailBackoffMax; i++ {
		d *= 2
	}
	if d > scaleFailBackoffMax {
		d = scaleFailBackoffMax
	}
	f.until = now + int64(d.Seconds())
	w.failed[k] = f
}

// upBlocked reports why a copy can't be added to k now ("" when it can).
func (w *Watcher) upBlocked(k Key, g replicaGroup) string {
	switch {
	case g.running == 0 && g.stopped == 0 && !g.allHealthy:
		return "no container of the service, and it isn't one to restore"
	case g.stopped > 0:
		return "a copy is not running (self-heal restarts it first)"
	case g.unknown > 0:
		return "a copy's state is unknown this poll"
	case !g.allHealthy:
		return "a copy is unhealthy"
	case g.starting > 0:
		return "a copy is still starting"
	case w.shBusy[k]:
		return "self-heal is working on this service"
	}
	return ""
}

// act runs one scale call to target copies, reconciles the edge pool, and persists next (whose
// Replicas is the desired count, which may be above target while copies are added one at a time).
// It reports whether the scale call succeeded, and whether it was skipped because a deploy or restart of
// the app holds its lease (selfheal.ErrLeased: nothing ran, so it is neither a failure nor a start).
func (w *Watcher) act(ctx context.Context, k Key, target int, next State, now int64, reason string) (ok, leased bool) {
	ctx, cancel := context.WithTimeout(ctx, w.callTimeout(k))
	defer cancel()
	down := next.Replicas < currentDesired(w.states[k])
	if err := w.cfg.Scaler.Scale(ctx, k.App, k.Service, target); err != nil {
		if errors.Is(err, selfheal.ErrLeased) {
			w.cfg.Log.Info("scale: not run (the app is being deployed or restarted)", "app", k.App, "service", k.Service, "target", target)
			return false, true
		}
		w.cfg.Log.Warn("scale: action failed", "app", k.App, "service", k.Service, "target", target, "err", err)
		return false, false // don't persist a desired we couldn't apply
	}
	// Re-discover right after the change in either direction: a scale-up adds the new copy (the edge
	// admits it once it is ready), and a scale-down drops the removed copies' addresses at once rather
	// than at the next periodic refresh. (compose picks which copies a scale-down removes, so they
	// can't be drained by id beforehand; per-copy stop above can and does.)
	if w.cfg.Edge != nil {
		_ = w.cfg.Edge.ReconcilePool(ctx, k.App, k.Service, target)
	}
	if !down {
		w.resolveRefused(ctx, k) // a successful scale-up clears any open refusal
	}
	w.cfg.Log.Info("scaled", "app", k.App, "service", k.Service, "replicas", target, "desired", next.Replicas, "reason", reason)
	w.save(ctx, k, next, now)
	return true, false
}

// callTimeout bounds one scale call on k: scaleCallTimeout plus the service's stop grace, which a
// scale-down waits out for the copies it stops.
func (w *Watcher) callTimeout(k Key) time.Duration {
	d := scaleCallTimeout
	if w.cfg.StopGrace != nil {
		if grace := w.cfg.StopGrace(k.App, k.Service); grace > 0 {
			d += grace
		}
	}
	return d
}

func currentDesired(st State) int {
	if st.Replicas == 0 {
		return 1
	}
	return st.Replicas
}

func (w *Watcher) save(ctx context.Context, k Key, st State, now int64) {
	w.states[k] = st
	_ = w.cfg.Store.SaveState(ctx, k, st, now)
}

// emitRefused raises scale_refused_no_capacity (plan §8.4) — never a silent hold. It pages once per
// refusal episode: a refusal that persists re-enters here every tick, and resolveRefused ends the episode.
func (w *Watcher) emitRefused(ctx context.Context, k Key, nearOOM bool, reason string) {
	target := sanitizeName(k.App) + "/" + sanitizeName(k.Service)
	key := "scale:" + target
	w.seedRefused(ctx)
	if w.refused[key] {
		return
	}
	msg := "Service " + target + " wanted to scale up but the host has no capacity"
	if nearOOM {
		msg = "Service " + target + " wanted to scale up but the host is near OOM (scaling is a no-op until memory frees up)"
	}
	if reason != "" {
		msg += ": " + sanitizeName(reason)
	}
	if w.cfg.Alerts == nil {
		// The refusal is a HOST-CAPACITY decision — "no alert channels" only means we can't notify
		// beyond this log. Say so plainly (the old "refused (no channels configured)" read as if the
		// missing channel caused the refusal).
		w.cfg.Log.Warn("scale: up refused — the host has no capacity for another replica (add an alert channel to be notified of this)",
			"target", target, "reason", reason, "near_oom", nearOOM)
		w.refused[key] = true
		return
	}
	if err := w.cfg.Alerts.EnqueueInfra(ctx, alert.Outbox{
		RuleID: 0, Target: target, Kind: "scale_refused_no_capacity", Level: alert.LevelWarning,
		Transition: "firing", Summary: msg, DedupeKey: key,
	}); err == nil {
		w.refused[key] = true
	}
}

// resolveRefused clears an open scale_refused_no_capacity alert once the service can
// scale again (capacity returned) or no longer wants to (load dropped).
func (w *Watcher) resolveRefused(ctx context.Context, k Key) {
	target := sanitizeName(k.App) + "/" + sanitizeName(k.Service)
	key := "scale:" + target
	w.seedRefused(ctx)
	if !w.refused[key] {
		return
	}
	delete(w.refused, key)
	if w.cfg.Alerts == nil {
		return
	}
	_ = w.cfg.Alerts.EnqueueInfra(ctx, alert.Outbox{
		RuleID: 0, Target: target, Kind: "scale_refused_no_capacity", Level: alert.LevelWarning,
		Transition: "resolved", Summary: "Service " + target + " no longer needs more capacity (resolved).", DedupeKey: key,
	})
}

// seedRefused re-adopts, once, the refusal alerts left open before this process started, so a refusal
// that still holds isn't paged again and one that ended is resolved.
func (w *Watcher) seedRefused(ctx context.Context) {
	if w.refusedSeeded || w.cfg.Alerts == nil {
		return
	}
	open, err := w.cfg.Alerts.OpenInfraAlerts(ctx, "scale_refused_no_capacity")
	if err != nil {
		return // retried on the next call
	}
	w.refusedSeeded = true
	for key := range open {
		w.refused[key] = true
	}
}

func hostFree(snap *monitor.Snapshot) uint64 {
	if !snap.HostOK || snap.Host.MemTotal < snap.Host.MemUsed {
		return 0
	}
	return snap.Host.MemTotal - snap.Host.MemUsed
}

func sanitizeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return -1
		}
		return r
	}, s)
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}
