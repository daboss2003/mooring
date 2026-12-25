package web

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/cronstore"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/startgate"
)

// cronBaseInterval is how often the scheduler wakes to check which tasks are due.
const cronBaseInterval = time.Minute

// cronSkippedKind is the infra alert raised once a task has been skipped for longer than its interval because
// Mooring can't read its app's containers (alertSkippedTask). It resolves when the task runs again, or when the
// start check, having read the containers, refuses the run for a conflict or a link (resolveSkippedTask).
const cronSkippedKind = alert.AppKindScheduledTaskSkipped

// cronSkippedPrefix starts the dedupe key of a task's cronSkippedKind alert (cronSkippedKey).
const cronSkippedPrefix = "cron-skipped:"

// cronSkippedKey is the dedupe key of a task's cronSkippedKind alert. App slugs and task names have no ':'.
func cronSkippedKey(slug, task string) string { return cronSkippedPrefix + slug + ":" + task }

// cronUnreadable is the reason recorded for a run skipped because the start check can't read the app's
// containers.
const cronUnreadable = "Mooring can't read this app's containers right now, so it can't check what the task would mount; the task stays due and runs once they can be read"

// taskEvery is a task's interval: its every, at least the scheduler's one-minute tick.
func taskEvery(task definition.ScheduledTask) time.Duration {
	every, err := time.ParseDuration(task.Every)
	if err != nil || every < time.Minute {
		return time.Minute
	}
	return every
}

// A single scheduled-task run is capped by its per-task timeout (spec.scheduled_tasks[].timeout,
// default 30m via ScheduledTask.TimeoutD) — a stuck job can't hold the docker slot forever; the
// process group is reaped on timeout.

// cronHistoryTTL is how long a finished run (and its captured log) is kept on the Scheduled-tasks tab.
const cronHistoryTTL = 7 * 24 * time.Hour

// cronLog accumulates a scheduled task's output, bounded to the last cronLogKeep bytes (the tail —
// where the error usually is), so a chatty task can't blow up memory or the stored log.
const cronLogKeep = 64 << 10

type cronLog struct {
	lines []string
	bytes int
}

func (b *cronLog) add(l string) {
	b.lines = append(b.lines, l)
	b.bytes += len(l) + 1
	for b.bytes > cronLogKeep && len(b.lines) > 1 {
		b.bytes -= len(b.lines[0]) + 1
		b.lines = b.lines[1:]
	}
}

func (b *cronLog) String() string { return strings.Join(b.lines, "\n") }

// RunCron is the scheduled-task (cron) loop: each minute it checks every app's scheduled_tasks
// and runs any that are DUE (its interval has elapsed since the last run) as a fresh one-shot
// `docker compose run --rm --no-deps <service>` container — never an exec into a running one.
// It rides the one-docker-child slot via TryAcquire (skip-don't-queue): a task never QUEUES a
// docker child, and one that can't get the slot this minute retries the next. (A task that is
// already running does hold the slot for its duration, so a deploy triggered meanwhile waits
// behind it — bounded by cronTaskTimeout.) Last-run state is persisted so a restart doesn't
// re-fire everything.
func (s *Server) RunCron(ctx context.Context) {
	if s.cronStore == nil || s.gitStore == nil || s.defStore == nil || s.runner == nil || s.dockerSem == nil {
		return
	}
	// A one-shot cron container cannot survive a restart, so any run still flagged "running" is a
	// phantom from a prior crash/shutdown — clear it so the "running now" view is honest.
	_ = s.cronStore.ReconcileRunningOnBoot(context.WithoutCancel(ctx), time.Now().Unix())
	select {
	case <-time.After(90 * time.Second): // let boot settle
	case <-ctx.Done():
		return
	}
	t := time.NewTicker(cronBaseInterval)
	defer t.Stop()
	for {
		s.cronTick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) cronTick(ctx context.Context) {
	// Trim run history + logs past the TTL (indexed delete; usually a no-op).
	_ = s.cronStore.PruneHistory(context.WithoutCancel(ctx), time.Now().Add(-cronHistoryTTL).Unix())
	if ok, _ := s.runner.WriteAllowed(); !ok {
		return
	}
	// A deploy (or cert renewal / app delete) is running somewhere on the host. It runs several docker
	// steps back to back and releases the one docker slot between them; a task taking the slot in a gap
	// would hold it for its whole run (up to its timeout) and stall the deploy. Tasks stay due and run
	// on the next tick after it finishes. (Read-only git fetches don't count.)
	if s.foreground.Load() > 0 {
		return
	}
	apps, err := s.gitStore.List()
	if err != nil {
		return
	}
	now := time.Now().Unix()
	// An app that is mid-deploy (or mid lifecycle action) holds an expected_down lease. Its tasks wait
	// until that finishes — they stay due and run on the next tick after — so a task never pairs a new
	// compose/command with an old image, or the reverse.
	var leased map[string]bool
	if s.selfHeal != nil {
		leased, _ = s.selfHeal.ActiveExpectedDown(now)
	}
	due := map[string]bool{}                 // tasks due this tick
	declared := map[string]map[string]bool{} // app → its tasks, for the apps whose definition this tick read
	for _, a := range apps {
		if ctx.Err() != nil {
			return
		}
		if leased[a.Project] {
			continue
		}
		def, err := s.defStore.Current(a.Project)
		if err != nil || def == nil {
			continue
		}
		declared[a.Project] = map[string]bool{}
		for _, task := range def.Spec.ScheduledTasks {
			declared[a.Project][task.Name] = true
			every := taskEvery(task)
			last, _ := s.cronStore.Get(ctx, a.Project, task.Name)
			if now-last.LastRun < int64(every.Seconds()) {
				continue // not due yet
			}
			key := a.Project + "/" + task.Name
			due[key] = true
			if !s.cronMayStart(key) {
				continue // other containers are still starting, or the host CPU is busy: stays due
			}
			if s.runScheduledTask(ctx, a.Project, task, now) {
				delete(s.cronHeld, key) // it ran: a later hold starts a fresh clock
			}
		}
	}
	for key := range s.cronHeld {
		if !due[key] {
			delete(s.cronHeld, key) // not due any more (or no longer declared)
		}
	}
	s.closeUndeclaredSkipAlerts(context.WithoutCancel(ctx), declared)
}

// closeUndeclaredSkipAlerts closes, without a message (alertstore.CloseInfraAlert), the open skip alert of
// every task its app no longer declares, for the apps in declared (whose definition the tick read): nothing
// would resolve it, and a task declared again under the name would never be alerted while it stays open. The
// alerts of an app the tick did not read are kept; a deleted app's go with the app.
func (s *Server) closeUndeclaredSkipAlerts(bg context.Context, declared map[string]map[string]bool) {
	if s.alertStore == nil || len(declared) == 0 {
		return
	}
	open, err := s.alertStore.OpenInfraAlerts(bg, cronSkippedKind)
	if err != nil {
		return
	}
	for key, target := range open {
		slug, task, ok := strings.Cut(strings.TrimPrefix(key, cronSkippedPrefix), ":")
		tasks, read := declared[slug]
		if !ok || !read || tasks[task] {
			continue
		}
		if err := s.alertStore.CloseInfraAlert(bg, alert.Outbox{Target: target, Kind: cronSkippedKind, Level: alert.LevelWarning,
			Summary: fmt.Sprintf("scheduled task %q for %s is no longer declared", task, slug), DedupeKey: key}); err != nil {
			s.log.Warn("scheduled task: the skip alert of a task no longer declared can't be closed", "app", slug, "task", task, "err", err)
		}
	}
}

// cronMayStart reports whether the due task key may start its container now: the start gate admits
// it, or the gate has held it back for max_wait already (it then runs anyway). The hold clock is
// cleared once the task actually runs (cronTick). Called only from the cron loop.
func (s *Server) cronMayStart(key string) bool {
	if s.startGate == nil || s.startGate.Admit(time.Now(), startgate.AdmitOpts{}).OK {
		return true
	}
	if s.cronHeld == nil {
		s.cronHeld = map[string]time.Time{}
	}
	first, held := s.cronHeld[key]
	if !held {
		s.cronHeld[key] = time.Now()
		return false
	}
	return time.Since(first) >= s.startGate.Config().MaxWait
}

// runScheduledTask runs one due task under a briefly-held docker slot (TryAcquire; skip if a
// deploy holds it, or while the app holds the expected_down lease). It reuses the deploy machinery —
// the app's run dir, its generated compose file
// (checked by the §5.6 validator first, as a deploy checks it), and a freshly-rendered 0600 env-file —
// so the one-shot container gets the app's env, secrets, and network. Records the outcome and alerts
// on failure; a refused run is recorded and alerted the same way. A run the start check can't judge
// (it can't read the app's containers) is a skip, alerted once it lasts longer than the task's interval
// (alertSkippedTask); a run, or a start-check refusal that read the containers, resolves that alert. It
// returns false when the task stays due.
func (s *Server) runScheduledTask(ctx context.Context, slug string, task definition.ScheduledTask, now int64) bool {
	if !s.dockerSem.TryAcquire() {
		return false // a deploy/self-heal holds the slot — retry next tick
	}
	defer s.dockerSem.Release()

	bg := context.WithoutCancel(ctx)
	// The tick checked the expected_down lease before it took the slot; a deploy that began since may hold it
	// now. Its stop step takes the lease with the slot held, so with the slot held here every such deploy is
	// seen: a task started between that step and the deploy's `up` would make the start guard refuse the up.
	switch busy, lerr := s.appLeased(slug); {
	case lerr != nil:
		// Fail closed: a lease that can't be read may be held. The task stays due.
		s.log.Warn("scheduled task not started: the app's expected_down lease can't be read", "app", slug, "task", task.Name, "err", lerr)
		return false
	case busy:
		// Intentional: no skip alert (alertSkippedTask), however long the skip lasts (owner decision, round 7). The
		// lease ends with the deploy or action that holds it (at most expectedDownLease), and a deploy longer than
		// a frequent task's interval is routine.
		s.skipScheduledTask(bg, 0, slug, task, now, "the app is being deployed or restarted; the task stays due and runs when that ends")
		return false
	}
	job, err := s.composeTarget(slug)
	if err != nil {
		return true
	}
	if _, err := s.readComposeFile(slug); err != nil {
		if errors.Is(err, errNoComposeFile) {
			switch deployed, derr := s.appDeployed(ctx, slug); {
			case derr != nil:
				// Fail closed, as for the lease: an app whose repository can't be read may be deployed. The task
				// stays due.
				s.log.Warn("scheduled task not started: the app's repository settings can't be read", "app", slug, "task", task.Name, "err", derr)
				return false
			case !deployed:
				return true // app not deployed yet — nothing to run
			}
		}
		s.refuseScheduledTask(bg, slug, task, now, err.Error())
		return true
	}
	app, err := s.composeApp(slug, nil)
	if err != nil {
		return true
	}
	env := s.composeEnv(app)
	envFile, cleanup, ferr := s.renderEnvFile(app, env)
	defer cleanup()
	if ferr != nil {
		s.refuseScheduledTask(bg, slug, task, now, envFileProblem(ferr)) // names a file or a key, never a value
		return true
	}
	// `compose run` creates a container from the compose file: it gets the deploy's §5.6 check first.
	if why := s.composeRefusal(slug, env, func(l string) { s.log.Warn("scheduled task: "+l, "app", slug, "task", task.Name) }); why != "" {
		s.refuseScheduledTask(bg, slug, task, now, why)
		return true
	}
	job.EnvFile, job.Action, job.Service = envFile, []string{"run", "--rm", "--no-deps"}, task.Service
	// Bind the run to the SERVER ctx (+ the task's cap) so a Mooring shutdown reaps a hung task
	// instead of blocking the graceful stop for the whole timeout. Bookkeeping writes use a detached
	// context so the outcome is still recorded even as the server ctx cancels. The timeout is
	// per-task (spec.scheduled_tasks[].timeout), defaulting to 30m — a task holds the single docker
	// slot for its whole run, so the ceiling bounds how long it can block deploys/other tasks.
	timeout := task.TimeoutD()
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Record the run start (a "running" row) so the Scheduled-tasks tab shows it live.
	runID, _ := s.cronStore.StartRun(bg, slug, task.Name, task.Service, now)

	var lastLine string
	var lg cronLog
	runErr := s.runner.RunHeld(rctx, job, func(l string) { lastLine = l; lg.add(l) })
	// The start check refused the run inside the runner: compose was not started, so there is no output line
	// to take a reason from and no one-off container to reap.
	var refusal *StartRefusal
	if errors.As(runErr, &refusal) {
		if refusal.Unavailable {
			if span, ok := s.skipScheduledTask(bg, runID, slug, task, now, cronUnreadable, "check", refusal.Msg); ok {
				s.alertSkippedTask(bg, slug, task, now, span)
			}
			return false
		}
		// The row already says "not run: ".
		s.recordRefusedRun(bg, runID, slug, task, now, strings.TrimPrefix(refusal.Msg, "not started: "))
		// A conflict or a link: the check read the app's containers, so a skip alert for want of them is over (the
		// refusal raises its own scheduled_task alert). A refusal made before the check (refuseScheduledTask)
		// read none, and leaves it open.
		s.resolveSkippedTask(bg, slug, task, fmt.Sprintf("scheduled task %q for %s is no longer skipped: Mooring can read the app's containers again, and the start check refused the run", task.Name, slug))
		return true
	}
	ok := runErr == nil
	if runErr != nil {
		// `run --rm` auto-removes on a clean exit, but a KILLED CLI (timeout/shutdown) can't —
		// best-effort reap the app's orphaned one-shot container so it can't keep running or
		// accumulate. Safe because RunCron is serial (no other one-shot is live right now).
		s.runner.ReapOneOffHeld(bg, slug)
	}
	_ = s.cronStore.Record(bg, slug, task.Name, now, ok)
	detail := "service " + task.Service
	exitCode := 0
	if runErr != nil {
		detail += ": " + cronFailReason(lastLine, rctx.Err(), timeout)
		exitCode, _ = classifyExit(runErr)
	}
	_ = s.cronStore.FinishRun(bg, runID, time.Now().Unix(), ok, exitCode, detail, lg.String())
	s.resolveSkippedTask(bg, slug, task, fmt.Sprintf("scheduled task %q for %s ran again", task.Name, slug))
	outcome := audit.OK
	if runErr != nil {
		outcome = audit.Error
		s.log.Warn("scheduled task failed", "app", slug, "task", task.Name, "err", runErr)
		if s.alertStore != nil {
			_ = s.alertStore.EnqueueInfra(bg, alert.Outbox{
				Target: slug, Kind: alert.AppKindScheduledTask, Level: alert.LevelWarning, Transition: "firing",
				Summary:   fmt.Sprintf("scheduled task %q for %s failed: %s", task.Name, slug, lastLine),
				DedupeKey: "cron:" + slug + ":" + task.Name,
			})
		}
	}
	// Record WHY in the audit Detail too (the same concise reason recorded on the run). Previously
	// always blank, which made a failed task's incident row unable to show a reason.
	_ = s.audit.Log(bg, audit.Event{Actor: "scheduler", Action: "scheduled_task", Target: slug + "/" + task.Name, Outcome: outcome, Level: audit.Security, Detail: detail})
	return true
}

// refuseScheduledTask records a due task that was not run because its app's compose file is missing or fails
// the compose validator, or its env file can't be written: a failed run with the reason (so the task waits its
// interval, as after a failure), the audit row and the failed-task alert. No docker call is made.
func (s *Server) refuseScheduledTask(bg context.Context, slug string, task definition.ScheduledTask, now int64, why string) {
	runID, _ := s.cronStore.StartRun(bg, slug, task.Name, task.Service, now)
	s.recordRefusedRun(bg, runID, slug, task, now, why)
}

// recordRefusedRun finishes the run runID as refused (refuseScheduledTask; a start-check refusal the app has
// to resolve, which reaches the runner's caller as a *StartRefusal).
func (s *Server) recordRefusedRun(bg context.Context, runID int64, slug string, task definition.ScheduledTask, now int64, why string) {
	detail := "service " + task.Service + ": not run: " + cronFailReason(why, nil, 0)
	_ = s.cronStore.Record(bg, slug, task.Name, now, false)
	_ = s.cronStore.FinishRun(bg, runID, time.Now().Unix(), false, -1, detail, "")
	s.log.Warn("scheduled task not run", "app", slug, "task", task.Name, "reason", why)
	if s.alertStore != nil {
		_ = s.alertStore.EnqueueInfra(bg, alert.Outbox{
			Target: slug, Kind: alert.AppKindScheduledTask, Level: alert.LevelWarning, Transition: "firing",
			Summary:   fmt.Sprintf("scheduled task %q for %s was not run: %s", task.Name, slug, cronFailReason(why, nil, 0)),
			DedupeKey: "cron:" + slug + ":" + task.Name,
		})
	}
	_ = s.audit.Log(bg, audit.Event{Actor: "scheduler", Action: "scheduled_task", Target: slug + "/" + task.Name, Outcome: audit.Deny, Level: audit.Security, Detail: detail})
}

// skipScheduledTask records a due task that was not started because its app holds the expected_down lease, or
// because the start check could not read the app's containers: a skipped run with the reason (cronstore
// RecordSkip: it replaces the attempt's running row runID, when not 0, and a skip repeated at every tick with
// the same reason extends one row), and a log line.
// Intentional: unlike refuseScheduledTask, the last run is not recorded and nothing is audited, and the skip
// itself alerts nobody. The task stays due and runs on a later tick, once the deploy (or restart) that holds
// the lease is over or the containers can be read again; without the container view every task would
// otherwise fail and alert at each interval for as long as the outage lasts. A skip for want of the container
// view that lasts longer than the task's interval raises one alert (alertSkippedTask). It returns the skip
// row's span; ok is false when it could not be recorded.
func (s *Server) skipScheduledTask(bg context.Context, runID int64, slug string, task definition.ScheduledTask, now int64, why string, logAttrs ...any) (span cronstore.SkipSpan, ok bool) {
	span, err := s.cronStore.RecordSkip(bg, runID, slug, task.Name, task.Service, now, "service "+task.Service+": skipped: "+why)
	s.log.Info("scheduled task skipped", append([]any{"app", slug, "task", task.Name, "reason", why}, logAttrs...)...)
	return span, err == nil
}

// alertSkippedTask raises the task's skip alert (cronSkippedKind) once its skip for want of the container view
// has lasted longer than the task's interval, counted from the skip row's first attempt (span): once per
// outage, however many attempts follow and across restarts (the row and the outbox are stored).
//
// The alert is raised only at an attempt past the interval. When the row's attempt before this one was not
// past it, no attempt of this skip raised it, and the check is exact: a firing found is an earlier outage's,
// still open because the task has not run since. Otherwise an earlier attempt may have raised it, and the
// check also counts a firing the outbox may have pruned since (alertstore.InfraFiringRecorded, bounded by the
// time the interval passed): a skip longer than the outbox retention is not alerted again. A store error
// raises nothing; the next attempt checks again.
func (s *Server) alertSkippedTask(bg context.Context, slug string, task definition.ScheduledTask, now int64, span cronstore.SkipSpan) {
	if s.alertStore == nil {
		return
	}
	every := int64(taskEvery(task) / time.Second)
	if now-span.First <= every {
		return
	}
	key := cronSkippedKey(slug, task.Name)
	since := now
	if span.Prev-span.First > every {
		since = span.First + every
	}
	recorded, err := s.alertStore.InfraFiringRecorded(bg, key, since)
	if err != nil {
		s.log.Warn("scheduled task: can't read whether the skip alert was raised; checked again at the next attempt", "app", slug, "task", task.Name, "err", err)
		return
	}
	if recorded {
		return
	}
	if err := s.alertStore.EnqueueInfra(bg, alert.Outbox{
		Target: slug, Kind: cronSkippedKind, Level: alert.LevelWarning, Transition: "firing",
		Summary: fmt.Sprintf("scheduled task %q for %s has not run since %s: Mooring can't read the app's containers",
			task.Name, slug, time.Unix(span.First, 0).UTC().Format("2006-01-02 15:04 UTC")),
		DedupeKey: key,
	}); err != nil {
		s.log.Warn("scheduled task: the skip alert can't be recorded; tried again at the next attempt", "app", slug, "task", task.Name, "err", err)
	}
}

// resolveSkippedTask resolves the task's skip alert, when one is open, with summary: after the task ran
// (whatever the run's outcome: a failure raises the scheduled_task alert), or after the start check, having
// read the app's containers, refused it for a conflict or a link. A store error leaves the alert open until
// the next of those.
func (s *Server) resolveSkippedTask(bg context.Context, slug string, task definition.ScheduledTask, summary string) {
	if s.alertStore == nil {
		return
	}
	key := cronSkippedKey(slug, task.Name)
	// since = now: only a firing still recorded counts, so a task that was never alerted sends nothing.
	open, err := s.alertStore.InfraFiringRecorded(bg, key, time.Now().Unix())
	if err != nil || !open {
		return
	}
	_ = s.alertStore.EnqueueInfra(bg, alert.Outbox{
		Target: slug, Kind: cronSkippedKind, Level: alert.LevelWarning, Transition: "resolved", Summary: summary, DedupeKey: key,
	})
}

// appLeased reports whether slug holds the expected_down lease that self-heal and the autoscaler honour (a
// deploy, an operator lifecycle action, a certificate renewal or an app delete is under way). Without
// self-heal there are no leases.
func (s *Server) appLeased(slug string) (bool, error) {
	if s.selfHeal == nil {
		return false, nil
	}
	leased, err := s.selfHeal.ActiveExpectedDown(time.Now().Unix())
	if err != nil {
		return false, err
	}
	return leased[slug], nil
}

// appDeployed reports whether the git app slug has a deployed release. The caller holds the docker slot: the
// read waits for the database at most lifecycleAfterWait, and one that runs out of time is an error.
func (s *Server) appDeployed(ctx context.Context, slug string) (bool, error) {
	if s.gitStore == nil {
		return false, nil
	}
	rctx, cancel := context.WithTimeout(ctx, lifecycleAfterWait)
	defer cancel()
	cfg, ok, err := s.gitStore.Get(rctx, slug)
	if err != nil {
		return false, err
	}
	return ok && cfg.DeployedCommit != "", nil
}

// cronFailReason builds a concise, single-line reason for a failed scheduled task: the task's last
// output line if it produced one (that is where the real error usually is), else a classified reason
// for the empty-output cases (timeout uses the actual per-task cap). CR/LF/NUL are flattened and the
// string is length-bounded so it can't break the audit row.
func cronFailReason(lastLine string, ctxErr error, timeout time.Duration) string {
	r := strings.TrimSpace(lastLine)
	if r == "" {
		switch ctxErr {
		case context.DeadlineExceeded:
			return fmt.Sprintf("timed out after %s", timeout)
		case context.Canceled:
			return "cancelled (Mooring shutting down)"
		default:
			return "run failed"
		}
	}
	r = strings.Map(func(rn rune) rune {
		if rn == '\r' || rn == '\n' || rn == 0 {
			return ' '
		}
		return rn
	}, r)
	if len(r) > 300 {
		r = r[:300] + "…"
	}
	return r
}

// beginForeground marks a multi-step write operation (a deploy, a certificate-renewal recreate, an app
// delete) as running until the returned func is called. Scheduled tasks don't start while any is running.
// ForegroundBusy reports whether a deploy, certificate renewal, app delete or paced operator action is
// running. Background upkeep (backups, disk GC) yields the docker slot to it (cmd_serve).
func (s *Server) ForegroundBusy() bool { return s.foreground.Load() > 0 }

func (s *Server) beginForeground() func() {
	s.foreground.Add(1)
	return func() { s.foreground.Add(-1) }
}
