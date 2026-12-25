package web

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// actionArgs maps a lifecycle action to its static `docker compose` argv. Only
// these four are accepted; redeploy recreates with the current image/config.
var actionArgs = map[string][]string{
	"start":    {"start"},
	"stop":     {"stop"},
	"restart":  {"restart"},
	"redeploy": {"up", "-d", "--force-recreate"},
}

func (s *Server) handleAppAction(w http.ResponseWriter, r *http.Request) {
	s.runLifecycle(w, r, r.PathValue("project"), "", r.PathValue("action"))
}

func (s *Server) handleServiceAction(w http.ResponseWriter, r *http.Request) {
	s.runLifecycle(w, r, r.PathValue("project"), r.PathValue("service"), r.PathValue("action"))
}

// runLifecycle executes a gated, semaphored lifecycle action and streams its output back as the
// (chunked, flushed) response body. Start, restart and redeploy start services one at a time, each
// waited for (pacedLifecycle), unless the operator asked for all at once (now=1) or the start gate is
// off; then, and for a stop, it is one `docker compose` call.
func (s *Server) runLifecycle(w http.ResponseWriter, r *http.Request, project, service, action string) {
	ctx := r.Context()
	actor := sessionUser(r)
	peer := ClientIP(ctx).String()

	if s.runner == nil {
		http.Error(w, "write plane unavailable", http.StatusServiceUnavailable)
		return
	}
	args, ok := actionArgs[action]
	if !ok {
		http.Error(w, "unknown action", http.StatusNotFound)
		return
	}
	if action == "redeploy" && service != "" {
		// A service redeploy recreates just that service. Without --no-deps compose would also start the
		// services it depends on (stopped or held ones included) and recreate any whose config drifted.
		args = []string{"up", "-d", "--no-deps", "--force-recreate"}
	}
	// Protected set: the edge / socket-proxy are Mooring's, never lifecycle-able
	// as an app (plan §3).
	if s.cfg.IsProtectedProject(project) {
		_ = s.audit.Log(ctx, audit.Event{Actor: actor, IP: peer, Action: "lifecycle_" + action, Target: project, Outcome: audit.Deny, Level: audit.Security, Detail: "protected project"})
		http.Error(w, "this is a protected project and cannot be controlled as an app", http.StatusForbidden)
		return
	}
	if allowed, reason := s.runner.WriteAllowed(); !allowed {
		http.Error(w, reason, http.StatusForbidden)
		return
	}
	var app *monitor.App
	snap := s.snapshot()
	if snap != nil {
		app = snap.AppByProject(project)
	}
	if app == nil {
		http.Error(w, "app not found", http.StatusNotFound)
		return
	}
	// A deploy of the app replaces its files and its compose file, and holds the app's expected_down lease, from
	// its stop step to its end: a start, restart or redeploy meanwhile would start containers from a compose file
	// the deploy hasn't started (or is about to replace). An app delete removes its containers and volumes and
	// then the records that track them: a start meanwhile would leave containers no record knows. Every action
	// but a stop is refused until either ends, the per-copy ones too (lifecycleBlock). The action checks again
	// once it holds the docker slot, before each docker call (lifecycleSlot, runLifecycleRollout).
	// Intentional: a stop is never refused, a deploy or a delete running or not.
	if action != "stop" {
		if why := s.lifecycleBlock(project); why != "" {
			http.Error(w, actionBlocked(action, why), http.StatusConflict)
			return
		}
	}
	def := s.currentDef(project) // nil for an app without a stored definition
	// A scheduled-only service runs only as a one-shot `compose run` on its schedule. Naming it in a
	// start/restart/redeploy would enable its compose profile and start it as a long-running container.
	if action != "stop" && isScheduledService(def, service) {
		http.Error(w, "scheduled services run only on their schedule; they can't be started, restarted or redeployed", http.StatusConflict)
		return
	}
	paced := action != "stop" && r.URL.Query().Get("now") != "1" && s.pacedStartsEnabled()

	// A fixed-count service (`replicas` in mooring.yaml) has no per-copy stop: the autoscaler doesn't
	// manage it, and self-healing starts a missing copy again.
	if action == "stop" && r.URL.Query().Get("copy") != "" && declaredReplicas(def, service) > 0 {
		http.Error(w, "this service runs a fixed number of copies — stop the service instead", http.StatusConflict)
		return
	}

	// Per-copy stop of a SCALED service: remove just the chosen replica instead of every copy. The
	// auto-scaler applies it race-free and lowers desired so it isn't relaunched. Refused, nothing changed, while
	// the container list is capped (copies can be missing from it), and for a copy that is not a running copy of
	// the service (the page is out of date). Intentional: on the last running copy it falls through to the normal
	// whole-service stop, which holds the service.
	if action == "stop" && s.replicaStopper != nil {
		if copyID := r.URL.Query().Get("copy"); copyID != "" {
			if snap.Truncated {
				http.Error(w, copiesNotListed, http.StatusConflict)
				return
			}
			n, valid := replicaRunningCount(app, service, copyID)
			if !valid {
				http.Error(w, "this copy is no longer running; reload the page", http.StatusConflict)
				return
			}
			if n > 1 {
				s.replicaStopper(project, service, copyID)
				_ = s.audit.Log(ctx, audit.Event{Actor: actor, IP: peer, Action: "lifecycle_stop_replica", Target: project + "/" + service, Outcome: audit.OK, Level: audit.Info})
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				fmt.Fprintf(w, "Stopping this copy of %s — the autoscaler removes it and keeps the other copies running.\n", service)
				return
			}
		}
	}

	// Per-copy RESTART/START of a SCALED service: act on just the chosen container (`docker restart|start
	// <id>`) instead of `compose restart|start <service>`, which cycles/starts EVERY copy. The replica
	// count is unchanged, so — unlike a per-copy stop — no scaler coordination is needed. Runs on a
	// detached context so a client disconnect can't SIGKILL it mid-restart. Paced, it goes through a
	// one-step rollout (pacedCopyAction).
	if (action == "restart" || action == "start") && s.runner != nil {
		if copyID := r.URL.Query().Get("copy"); copyID != "" {
			if total, valid := serviceCopyStats(app, service, copyID); valid && total > 1 {
				if allowed, reason := s.runner.WriteAllowed(); !allowed {
					http.Error(w, reason, http.StatusForbidden)
					return
				}
				// The id goes to `docker restart|start <id>`, which has no `--` before it.
				if !hexIDRe.MatchString(copyID) {
					http.Error(w, "invalid copy id", http.StatusBadRequest)
					return
				}
				sw := newLineStream(w)
				defer sw.Close()
				sw.Linef("$ docker %s %s", action, shortContainerID(copyID)) // action is restart or start and copyID matched hexIDRe above
				// docker's output goes through a queue that never waits for the client (lineQueue), settled before
				// the result line.
				out := newLineQueue(sw)
				defer out.Settle()
				onl := out.Line
				if paced {
					s.pacedCopyAction(ctx, lifecycleReq{project: project, service: service, action: action, actor: actor, peer: peer, out: out}, def, copyID, onl)
					return
				}
				aCtx, aCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
				defer aCancel()
				defer s.leaseExpectedDown(aCtx, project)() // suppress self-heal during the intentional cycle
				copyStart := time.Now()
				release, why, e := s.lifecycleSlot(aCtx, project)
				if why != "" {
					out.Settle()
					sw.Line("\n[failed: " + actionBlocked(action, why) + "]")
					s.auditAction(ctx, audit.Event{Actor: actor, IP: peer, Action: "lifecycle_" + action + "_copy", Target: project + "/" + service, Outcome: audit.Deny, Level: audit.Info, Detail: why})
					return
				}
				if e == nil {
					copyStart = time.Now()
					e = func() error {
						defer release()
						if action == "restart" {
							return s.runner.RestartContainersHeld(aCtx, []string{copyID}, onl)
						}
						return s.runner.StartContainersHeld(aCtx, []string{copyID}, onl)
					}()
				}
				s.recordStart(project, service, copyStart, e == nil)
				if e == nil {
					s.reconcileEdgeAfter(aCtx)
				}
				out.Settle()
				outcome := audit.OK
				if e != nil {
					outcome = audit.Error
					sw.Linef("\n[failed: %v]", e)
				} else {
					sw.Line("\n[done]")
				}
				s.auditAction(ctx, audit.Event{Actor: actor, IP: peer, Action: "lifecycle_" + action + "_copy", Target: project + "/" + service, Outcome: outcome, Level: audit.Info})
				return
			}
		}
	}

	sw := newLineStream(w)
	defer sw.Close()
	writeln := sw.Linef

	// The compose target comes from the app's name: its run dir and the compose file Mooring generated —
	// never the snapshot's (container label) view of where they are.
	var ct dockerexec.Job
	var capp *monitor.App
	var env compose.Env
	envFile := ""
	noCompose := false // a stop of an app without a compose file
	if action == "stop" {
		if _, err := s.composeTarget(project); err != nil {
			sw.Status(http.StatusConflict)
			writeln("%s blocked: %v", action, err)
			return
		}
		// Intentional: a stop always runs by project name with the empty env file, compose file or not. A stop
		// needs no variables, and `docker compose -p <app> stop` with no -f reads no compose file at all (not
		// from the working directory, not from a parent): it finds the project's containers by their project
		// label, as app delete's `down` does (downJob), and each container stops with the timeout it was
		// created with (stop_grace_period). With the compose file, compose would fill in its variables first and
		// refuse the stop for one it can't (`${X:?…}` in a command, without .env's value), and with .env's copy
		// it would refuse for anything its .env parser refuses. So no app can be kept from stopping: not one
		// whose compose file can't be generated, nor one Mooring didn't deploy, nor one with any .env.
		_, terr := s.existingComposeTarget(project)
		noCompose = terr != nil
		ct, envFile = byNameJob(project), emptyEnvFile
	} else {
		var terr error
		if ct, terr = s.existingComposeTarget(project); terr != nil {
			sw.Status(http.StatusConflict)
			writeln("%s blocked: %v", action, terr)
			return
		}
		// Build the env used for BOTH validation and the deploy --env-file, so what
		// we validate is exactly what `docker compose` renders (validate == deploy).
		capp, _ = s.composeApp(project, app)
		env = s.composeEnv(capp)
		f, cleanup, ferr := s.renderEnvFile(capp, env)
		defer cleanup()
		if ferr != nil {
			code := http.StatusInternalServerError
			if errors.Is(ferr, errDotEnvUnsafe) {
				code = http.StatusConflict
			}
			sw.Status(code)
			// The error names a file or a key, never a value (renderEnvFile).
			writeln("%s blocked: %s", action, envFileProblem(ferr))
			return
		}
		envFile = f
	}

	// §5.6 gate before every action that can create a container: redeploy applies the compose, and a
	// start or restart brings up a service that has no container. Intentional: a stop is never refused —
	// it creates nothing, and refusing it would keep an app the validator now rejects running. In review mode
	// findings only warn, except the fill and work limits (Violation.Hard), which review mode doesn't waive.
	if action != "stop" {
		if res := s.validateAppCompose(project, env); !res.OK() {
			if review := s.cfg.ComposeValidation.Mode == "review"; res.Refused(review) {
				res.SortViolations()
				sw.Status(http.StatusUnprocessableEntity)
				writeln("%s blocked by the compose validator:", action)
				for _, v := range res.Refusing(review) {
					writeln("  - %s", v.String())
				}
				_ = s.audit.Log(ctx, audit.Event{Actor: actor, IP: peer, Action: action, Target: project, Outcome: audit.Deny, Level: audit.Security, Detail: "compose validation failed"})
				return
			}
			writeln("WARNING (review mode): compose has %d validator finding(s); proceeding.", len(res.Violations))
		}
	}
	if action == "redeploy" {
		// Materialize managed config files + enforce the cert-wait gate (M5b),
		// host-side, before `up`. Any missing binding/cert is a hard failure.
		if err := s.materializeConfigFiles(capp, env); err != nil {
			sw.Status(http.StatusUnprocessableEntity)
			writeln("redeploy blocked: %v", err)
			_ = s.audit.Log(ctx, audit.Event{Actor: actor, IP: peer, Action: "redeploy", Target: project, Outcome: audit.Deny, Level: audit.Security, Detail: "config-file materialization failed"})
			return
		}
	}

	// The client may have left during the checks above: the action runs all the same, and so is recorded.
	rctx, cancelRecord := afterAction(ctx)
	depID := s.recordDeployStart(rctx, project, service, action, actor)
	cancelRecord()
	// docker's output goes through a queue that never waits for the client (lineQueue), settled before the result
	// line. So do the lines written before it: a stop's hold and its docker call never wait for the client either.
	out := newLineQueue(sw)
	defer out.Settle()
	lr := lifecycleReq{project: project, service: service, action: action, actor: actor, peer: peer, out: out}
	ct.EnvFile = envFile
	if paced {
		s.pacedLifecycle(ctx, lr, app, def, ct, depID, func(format string, a ...any) { out.Line(fmt.Sprintf(format, a...)) })
		return
	}
	if noCompose {
		out.Line("this app has no compose file: stopping its containers by project name")
	}
	out.Line("$ docker compose " + strings.Join(args, " ") + serviceSuffix(service))

	job := ct
	job.Action, job.Service = args, service

	// Run the docker action on a DETACHED context, NOT the request context. Otherwise, if the operator
	// navigates away (or a proxy/network blip ends the streamed response) mid-action, r.Context() is
	// cancelled and the exec wrapper SIGKILLs the whole `docker compose` process group — leaving a stop
	// half-done (containers still up) and skipping the hold, so self-heal + the scaler relaunch it. That
	// is the "stop rarely works" bug. Detaching lets the action finish regardless of the client; output
	// still streams to w best-effort while the client is connected and harmlessly no-ops after it leaves.
	actionTimeout := 10 * time.Minute
	if action == "redeploy" {
		actionTimeout = 30 * time.Minute // a build can be slow
	}
	actionCtx, cancelAction := context.WithTimeout(context.WithoutCancel(ctx), actionTimeout)
	defer cancelAction()

	// A STOP records the hold BEFORE acting (durable intent): the service stays skipped by self-heal and
	// the scaler even if the stop is interrupted or errors, so it can never be relaunched behind the
	// operator's back. start/restart/redeploy CLEAR the hold, but only AFTER a successful action.
	if action == "stop" {
		s.applyHoldForAction(project, service, action, actor, app)
	}

	// Hold an expected_down lease so the self-healing supervisor doesn't read this
	// intentional restart/redeploy as a crash loop (plan §8.5).
	defer s.leaseExpectedDown(actionCtx, project)()
	onl := out.Line
	var runErr error
	actionStart := time.Now()
	if action == "stop" {
		runErr = s.runner.Run(actionCtx, job, onl)
	} else {
		up := len(args) > 0 && args[0] == "up"
		var declared map[string]bool
		if up {
			declared = s.reapScope(actionCtx, project)
		}
		release, why, err := s.lifecycleSlot(actionCtx, project)
		if why != "" {
			s.finishActionRecord(ctx, depID, -1, "error") // the wait for the slot may have outlasted the request
			out.Settle()
			writeln("\n[failed: %s]", actionBlocked(action, why))
			s.auditAction(ctx, audit.Event{Actor: actor, IP: peer, Action: "lifecycle_" + action, Target: lr.target(), Outcome: audit.Deny, Level: audit.Security, Detail: why})
			return
		}
		runErr = err
		if err == nil {
			actionStart = time.Now()
			runErr = func() error {
				defer release()
				if up {
					// A redeploy is an `up` — recover from a stranded name conflict (interrupted recreate).
					return s.runUpWithConflictReap(actionCtx, project, declared,
						func(c context.Context, ol func(string)) error { return s.runner.RunHeld(c, job, ol) },
						s.runner.RemoveContainersHeld, onl)
				}
				return s.runner.RunHeld(actionCtx, job, onl) // restart/start: no name-allocation to conflict
			}()
		}
		// The operator's action is never held back, but automatic starters wait for what it started.
		s.recordStart(project, service, actionStart, false)
	}
	code, outcome := classifyExit(runErr)
	s.finishActionRecord(ctx, depID, code, outcome)
	if runErr == nil && action != "stop" {
		// start/restart/redeploy RELEASE the hold after a successful action (stop already set it above).
		s.applyHoldForAction(project, service, action, actor, app)
	}
	if runErr == nil {
		// New/stopped containers: re-point the edge now (a stopped service answers 503 at once instead
		// of the edge dialing a dead address until the next refresh).
		s.reconcileEdgeAfter(actionCtx)
	}
	out.Settle()
	level := audit.Info
	auditOutcome := audit.OK
	if runErr != nil {
		level, auditOutcome = audit.Security, audit.Error
		writeln("\n[failed: %v]", runErr)
	} else {
		writeln("\n[done]")
	}
	s.auditAction(ctx, audit.Event{Actor: actor, IP: peer, Action: "lifecycle_" + action, Target: lr.target(), Outcome: auditOutcome, Level: level})
	if runErr == nil && action != "stop" {
		s.noteAppRulesAfterStart(ctx, project)
	}
}

// lifecycleAfterWait bounds each record and audit entry an operator action writes.
var lifecycleAfterWait = time.Minute

// afterAction is the context of the records and audit entries an operator action writes: detached from ctx (the
// client may leave at any time, and the action's own deadline may have passed) and bounded by lifecycleAfterWait.
func afterAction(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), lifecycleAfterWait)
}

// finishActionRecord closes an operator action's deploy record (recordDeployFinish) on a context of its own
// (afterAction). An action closes it before its result line, so the page shows the record once the line is out.
func (s *Server) finishActionRecord(ctx context.Context, depID int64, code int, outcome string) {
	rctx, cancel := afterAction(ctx)
	defer cancel()
	s.recordDeployFinish(rctx, depID, code, outcome)
}

// auditAction writes an operator action's audit entry on a context of its own (afterAction), made when it is
// called. An action calls it after its result line: the queued output and the line wait for the client
// (lineQueue.Settle, then streamWriteWait at most for the line), which would use up a bound made before them.
func (s *Server) auditAction(ctx context.Context, e audit.Event) {
	actx, cancel := afterAction(ctx)
	defer cancel()
	_ = s.audit.Log(actx, e)
}

// actionBlocked is the refusal of an operator action for why (lifecycleBlock).
func actionBlocked(action, why string) string {
	return action + " blocked: " + why
}

// deployRunningReason is why an operator action, or a step of a paced one, doesn't run while a deploy of the
// app runs.
const deployRunningReason = "a deploy of this app is running; try again when it ends"

// appDeletingReason is why an operator action, or a step of a paced one, doesn't run while the app is being
// deleted (deleteRunning).
const appDeletingReason = "this app is being deleted"

// lifecycleBlock is why an operator's start, restart or redeploy of project, or the next step of a paced one,
// may not run now: the app is being deleted (deleteRunning), or a deploy of it runs (deployRunning); "" when
// neither.
func (s *Server) lifecycleBlock(project string) string {
	switch {
	case s.deleteRunning(project):
		return appDeletingReason
	case s.deployRunning(project):
		return deployRunningReason
	}
	return ""
}

// lifecycleSlot takes the docker slot for an operator's start, restart or redeploy made as one docker call (not
// paced), then asks lifecycleBlock again with the slot held: runLifecycle asked before the wait for the slot,
// which has no bound of its own, and a deploy or an app delete may have begun meanwhile. A deploy sets its mark
// before it takes the slot for its stop step, the first thing it changes, and an app delete before its `down`,
// so the answer given while the slot is held stays true until it is released. It returns the slot's release; or
// why the action may not run, the slot given up; or the error of the wait.
func (s *Server) lifecycleSlot(ctx context.Context, project string) (release func(), why string, err error) {
	sem := s.runner.Semaphore()
	if err := sem.Acquire(ctx); err != nil {
		return nil, "", err
	}
	if why := s.lifecycleBlock(project); why != "" {
		sem.Release()
		return nil, why, nil
	}
	return sem.Release, "", nil
}

// noteAppRulesAfterStart checks project's record again (noteAppRules) after an operator's start, restart or
// redeploy worked, when the record says the app can't be started (blocked, no compose file): the action read
// the app's compose file and handed its env to docker compose, so what the record says may be fixed (a .env
// put right since), and its notice would stay until the next deploy or Mooring's next start. noteAppRules wants
// the git-deploy gate held, as every writer of an app's compose file holds it: taken without waiting; while it
// is busy the record is left as it is (a deploy checks it at its end). A next_deploy record is left alone: no
// start changes what it says.
func (s *Server) noteAppRulesAfterStart(ctx context.Context, project string) {
	if rec, ok := s.readAppRules(project); !ok || rec.Kind == AppRulesNextDeploy {
		return
	}
	if s.gitDeploy == nil || !s.gitDeploy.TryAcquire() {
		s.log.Info("app rules: the record of what keeps the app from running was not checked again after the start: the git-deploy gate is busy; a deploy checks it when it ends, and so does Mooring's next start", "app", project)
		return
	}
	defer s.gitDeploy.Release()
	// The action is done and reported; a panic here is logged, never the handler's.
	defer func() {
		if rec := recover(); rec != nil {
			s.logDeployPanic("app rules record after a start", project, rec)
		}
	}()
	nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	s.noteAppRules(nctx, project)
}

func serviceSuffix(service string) string {
	if service == "" {
		return ""
	}
	return " -- " + service
}

// envFileProblem is renderEnvFile's error for an operator: a refused .env says what to do itself; anything
// else is a failure to write the env file. renderEnvFile's errors name a file or a key, never a value.
func envFileProblem(err error) string {
	if errors.Is(err, errDotEnvUnsafe) {
		return err.Error()
	}
	return "could not write the env file: " + err.Error()
}

// lifecycleReq is one operator lifecycle action, as runLifecycle validated it.
type lifecycleReq struct {
	project, service, action, actor, peer string
	// out is the queue the action's output goes through (lineQueue), settled before its result line; nil when its
	// output is written straight.
	out *lineQueue
}

// target is the action's audit target: the app, or app/service.
func (lr lifecycleReq) target() string {
	if lr.service == "" {
		return lr.project
	}
	return lr.project + "/" + lr.service
}

// pacedStartsEnabled reports whether operator start/restart/redeploy actions and certificate renewals
// start services one at a time (a start gate is wired and server.start_gate is enabled).
func (s *Server) pacedStartsEnabled() bool {
	return s.startGate != nil && s.startGateSettings().Enabled
}

var lifecycleVerb = map[string]string{"start": "starting", "restart": "restarting", "redeploy": "redeploying"}

// pacedLifecycle starts, restarts or redeploys the service — or every non-scheduled service of the app,
// dependencies first — one at a time, each waited for (runRollout). base is the app's compose target with
// its env file. A service that fails to start or
// doesn't settle is reported and the rest still run: a lifecycle action is often the recovery action.
// Only when nothing started does the action fail, as the single compose call would have. Its lines go to writeln;
// lr.out, the queue behind it, is settled before the result line.
func (s *Server) pacedLifecycle(ctx context.Context, lr lifecycleReq, app *monitor.App, def *definition.Definition, base dockerexec.Job, depID int64, writeln func(string, ...any)) {
	defer s.beginForeground()() // scheduled tasks and backups don't take the docker slot between its steps
	steps, order, running := lifecycleSteps(app, def, lr.service, lr.action, base, s.startGateSettings())
	if lr.service == "" {
		writeln("%s %s one service at a time: %s", lifecycleVerb[lr.action], lr.project, strings.Join(order, ", "))
	} else {
		writeln("%s %s", lifecycleVerb[lr.action], lr.target())
	}
	for _, svc := range running {
		writeln("%s: already running", svc)
	}

	// Detached (a client disconnect must not SIGKILL a half-done action) and bounded like a deploy: the
	// rollout's waits come on top of the docker calls.
	actionCtx, cancelAction := context.WithTimeout(context.WithoutCancel(ctx), s.deployTimeout())
	defer cancelAction()
	defer s.leaseExpectedDown(actionCtx, lr.project)()
	problems, notStarted := s.runLifecycleRollout(actionCtx, steps, rolloutOpts{
		App:    lr.project,
		OnLine: func(line string) { writeln("%s", line) },
		Renew:  s.expectedDownRenewer(lr.project),
		// Each service's hold is released as soon as its own start succeeded.
		Started: func(svc string) { s.applyHoldForAction(lr.project, svc, lr.action, lr.actor, app) },
	})
	// The records and the audit entry outlive a closed browser tab (finishActionRecord, auditAction).
	if len(steps) > 0 && len(notStarted) == len(steps) {
		summary := lifecycleProblemSummary(problems)
		s.finishActionRecord(ctx, depID, -1, "error")
		lr.out.Settle()
		writeln("\n[failed: %s]", summary)
		s.auditAction(ctx, audit.Event{Actor: lr.actor, IP: lr.peer, Action: "lifecycle_" + lr.action, Target: lr.target(), Outcome: audit.Error, Level: audit.Security, Detail: summary})
		return
	}
	if len(notStarted) == 0 {
		s.applyHoldForAction(lr.project, lr.service, lr.action, lr.actor, app) // as the unpaced action: every hold
	} else {
		// Intentional: a service whose start failed keeps its hold (as after a failed unpaced action);
		// the ones that needed no start are released like the started ones.
		for _, svc := range running {
			s.applyHoldForAction(lr.project, svc, lr.action, lr.actor, app)
		}
	}
	if len(steps) > len(notStarted) {
		s.reconcileEdgeAfter(actionCtx) // new containers or addresses: re-point the edge now
	}
	outcome, detail := "ok", ""
	if len(problems) > 0 {
		outcome, detail = "problems", "problems: "+lifecycleProblemSummary(problems)
	}
	s.finishActionRecord(ctx, depID, 0, outcome)
	lr.out.Settle()
	if len(problems) > 0 {
		streamLifecycleProblems(func(line string) { writeln("%s", line) }, problems)
	} else {
		writeln("\n[done]")
	}
	s.auditAction(ctx, audit.Event{Actor: lr.actor, IP: lr.peer, Action: "lifecycle_" + lr.action, Target: lr.target(), Outcome: audit.OK, Level: audit.Info, Detail: detail})
	s.noteAppRulesAfterStart(ctx, lr.project)
}

// pacedCopyAction restarts or starts one copy of a scaled service through a one-step rollout: it waits
// for CPU headroom and other apps' starts (within deploy_wait), then for the copy to settle. Its lines go to
// onLine; lr.out, the queue behind it when there is one, is settled before the result line.
func (s *Server) pacedCopyAction(ctx context.Context, lr lifecycleReq, def *definition.Definition, copyID string, onLine func(string)) {
	defer s.beginForeground()()
	gs := s.startGateSettings()
	st := lifecycleStep(def, lr.service, gs)
	st.Copies, st.CopyAction = []string{copyID}, lr.action
	// The unpaced copy action's 3m for the docker call, plus the rollout's waits.
	aCtx, aCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute+gs.DeployWait+st.Deadline+time.Minute)
	defer aCancel()
	defer s.leaseExpectedDown(aCtx, lr.project)() // suppress self-heal during the intentional cycle
	problems, notStarted := s.runLifecycleRollout(aCtx, []rolloutStep{st}, rolloutOpts{
		App: lr.project, OnLine: onLine, Renew: s.expectedDownRenewer(lr.project),
	})
	if len(notStarted) == 0 {
		s.reconcileEdgeAfter(aCtx)
	}
	lr.out.Settle() // onLine writes to the stream itself from here
	outcome, detail := audit.OK, ""
	switch {
	case len(notStarted) > 0:
		outcome, detail = audit.Error, lifecycleProblemSummary(problems)
		onLine("\n[failed: " + detail + "]")
	case len(problems) > 0:
		detail = "problems: " + lifecycleProblemSummary(problems)
		streamLifecycleProblems(onLine, problems)
	default:
		onLine("\n[done]")
	}
	s.auditAction(ctx, audit.Event{Actor: lr.actor, IP: lr.peer, Action: "lifecycle_" + lr.action + "_copy", Target: lr.target(), Outcome: outcome, Level: audit.Info, Detail: detail}) // outlives a closed browser tab
}

// runLifecycleRollout runs steps (runRollout) and also reports which services' steps never started:
// their docker call failed, or the rollout ended before them — those get a problem too. Before each step it
// checks that no deploy or delete of the app has begun since the action did (lifecycleBlock, as runLifecycle
// checks it first), before the wait for the docker slot and again with the slot held (as lifecycleSlot): one
// that has stops the rollout there, and the steps left are not started.
func (s *Server) runLifecycleRollout(ctx context.Context, steps []rolloutStep, o rolloutOpts) ([]rolloutProblem, map[string]bool) {
	notStarted := map[string]bool{}
	if len(steps) == 0 {
		return nil, notStarted
	}
	ownLock := o.Lock == nil
	blocked := "" // what the check that stopped the rollout said
	if ownLock {
		check := func() bool {
			blocked = s.lifecycleBlock(o.App)
			return blocked == ""
		}
		o.Lock, o.SlotCheck = check, check
	}
	started := map[string]bool{}
	then := o.Started
	o.Started = func(svc string) {
		started[svc] = true
		if then != nil {
			then(svc)
		}
	}
	problems, err := s.runRollout(ctx, steps, o)
	reported := func(svc string) bool {
		for _, p := range problems {
			if p.Service == svc {
				return true
			}
		}
		return false
	}
	why := ""
	switch {
	case ownLock && errors.Is(err, errRolloutLocked):
		why = blocked
	case err != nil:
		why = err.Error()
	}
	for _, st := range steps {
		if started[st.Service] {
			continue
		}
		notStarted[st.Service] = true
		if err != nil && !reported(st.Service) {
			problems = append(problems, rolloutProblem{Service: st.Service, Reason: "not started: " + why})
		}
	}
	if last := steps[len(steps)-1].Service; err != nil && started[last] && !reported(last) {
		problems = append(problems, rolloutProblem{Service: last, Reason: "stopped waiting for it to settle: " + err.Error()})
	}
	return problems, notStarted
}

// lifecycleSteps plans a paced start/restart/redeploy: service, or else every non-scheduled service of
// the app, in dependency order (order), one step each. A start starts a service's stopped copies by id
// and leaves a service whose copies all run alone (running); a restart restarts every copy by id; a
// redeploy recreates the service. A service with no container at all is brought up.
func lifecycleSteps(app *monitor.App, def *definition.Definition, service, action string, base dockerexec.Job, gs config.StartGateSettings) (steps []rolloutStep, order, running []string) {
	names := []string{service}
	if service == "" {
		names = lifecycleServices(app, def)
	}
	order = rolloutOrder(names, lifecycleDeps(def))
	for _, svc := range order {
		st := lifecycleStep(def, svc, gs)
		ids, stopped := lifecycleCopies(app, svc)
		up := func(args ...string) {
			st.Job, st.Reap = base, true
			st.Job.Action, st.Job.Service = args, svc
		}
		switch {
		case action == "redeploy":
			up("up", "-d", "--no-deps", "--force-recreate")
			st.Timeout = 30 * time.Minute // an `up` without --no-build may build a missing image
		case len(ids) == 0:
			up("up", "-d", "--no-deps")
		case action == "restart":
			st.Copies, st.CopyAction = ids, "restart"
		case len(stopped) == 0:
			running = append(running, svc)
			continue
		default:
			st.Copies, st.CopyAction = stopped, "start"
		}
		steps = append(steps, st)
	}
	return steps, order, running
}

// lifecycleStep is svc's rollout step without its docker action: how long to wait for it to settle and
// how to judge what it started, from the definition (an app without one gets the defaults).
func lifecycleStep(def *definition.Definition, svc string, gs config.StartGateSettings) rolloutStep {
	st := rolloutStep{Service: svc}
	var hc *definition.Healthcheck
	if def != nil {
		if sd, ok := def.Spec.Compose.Services[svc]; ok {
			hc = sd.Healthcheck
			st.Notify = sd.OnUnhealthy() == definition.OnUnhealthyNotify
			st.Restarts = restartPolicy(sd.Restart)
			st.StopGrace = stopGrace(sd.StopGracePeriod)
		}
	}
	st.Deadline = settleDeadline(hc, gs.MaxSettle, gs.ServiceSettle)
	return st
}

// stopGrace parses a service's stop_grace_period (0 when unset or invalid).
func stopGrace(p string) time.Duration {
	if d, err := time.ParseDuration(p); err == nil && d > 0 {
		return d
	}
	return 0
}

// lifecycleServices lists the services an app-level action covers: the definition's non-scheduled
// services, or — for an app without a definition — the services it has containers for.
func lifecycleServices(app *monitor.App, def *definition.Definition) []string {
	if def == nil {
		return distinctServiceNames(app)
	}
	sched := def.Spec.ScheduledServiceSet()
	var out []string
	for name := range def.Spec.Compose.Services {
		if !sched[name] {
			out = append(out, name)
		}
	}
	return out
}

// lifecycleDeps is each service's depends_on (nil without a definition).
func lifecycleDeps(def *definition.Definition) map[string][]string {
	if def == nil {
		return nil
	}
	deps := make(map[string][]string, len(def.Spec.Compose.Services))
	for name, svc := range def.Spec.Compose.Services {
		deps[name] = svc.DependsOn
	}
	return deps
}

// lifecycleCopies returns the ids of svc's containers and of those not running. Only well-formed ids
// are kept: they go to `docker start|restart <id>`, which has no `--` before them.
func lifecycleCopies(app *monitor.App, svc string) (ids, stopped []string) {
	for _, c := range app.Services {
		if c.Service != svc || !hexIDRe.MatchString(c.ContainerID) {
			continue
		}
		ids = append(ids, c.ContainerID)
		if !c.Running() {
			stopped = append(stopped, c.ContainerID)
		}
	}
	return ids, stopped
}

// expectedDownRenewer renews project's expected_down lease after each rollout step (bounded; the
// request that started the rollout may be gone).
func (s *Server) expectedDownRenewer(project string) func() {
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.renewExpectedDown(ctx, project)
	}
}

// lifecycleProblemSummary is the problems on one line, for an audit detail or a failure line.
func lifecycleProblemSummary(problems []rolloutProblem) string {
	parts := make([]string, 0, len(problems))
	for _, p := range problems {
		parts = append(parts, p.Service+": "+p.Reason)
	}
	return strings.Join(parts, "; ")
}

// streamLifecycleProblems ends a stream whose rollout carried on past problems: one ⚠ line each.
func streamLifecycleProblems(onLine func(string), problems []rolloutProblem) {
	onLine("\n[done — with problems]")
	for _, p := range problems {
		onLine("⚠ " + p.Service + ": " + p.Reason)
	}
}

// applyHoldForAction records/releases operator holds after a successful lifecycle action, so a
// manual stop stays stopped (self-heal + auto-scaler skip a held service) and any start-intent
// releases it. A per-service action scopes to that service; an app-level action covers every
// service. No-op when self-heal is absent. Detached, bounded context (the request may be gone).
func (s *Server) applyHoldForAction(project, service, action, actor string, app *monitor.App) {
	if s.selfHeal == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	now := time.Now().Unix()
	switch action {
	case "stop":
		if service != "" {
			_ = s.selfHeal.SetHeld(ctx, selfheal.Key{App: project, Service: service}, actor, now)
			return
		}
		for _, svc := range appStopHolds(app, s.currentDef(project)) {
			_ = s.selfHeal.SetHeld(ctx, selfheal.Key{App: project, Service: svc}, actor, now)
		}
	case "start", "restart", "redeploy":
		if service != "" {
			_ = s.selfHeal.ClearHeld(ctx, selfheal.Key{App: project, Service: service})
			return
		}
		_ = s.selfHeal.ClearHeldApp(ctx, project) // app-level start/redeploy releases every hold
	}
}

// appStopHolds lists the services an app-level stop holds: every service the app has a container for,
// and every long-running service of its deployed definition — also one with no container at all (a
// fixed count self-healing gave up on), which self-heal would otherwise start again as soon as one
// sibling is started.
func appStopHolds(app *monitor.App, def *definition.Definition) []string {
	out := distinctServiceNames(app)
	seen := make(map[string]bool, len(out))
	for _, svc := range out {
		seen[svc] = true
	}
	if def == nil {
		return out
	}
	declared := lifecycleServices(app, def)
	sort.Strings(declared)
	for _, svc := range declared {
		if !seen[svc] {
			out = append(out, svc)
		}
	}
	return out
}

// serviceCopyStats returns how many containers a service has (running OR stopped) and whether copyID
// is one of them — used to decide between a per-copy restart/start (scaled, >1 copy) and the normal
// whole-service action. Unlike replicaRunningCount it counts stopped copies too (a "start this copy"
// targets a stopped one).
func serviceCopyStats(app *monitor.App, service, copyID string) (total int, validCopy bool) {
	if app == nil {
		return 0, false
	}
	for _, svc := range app.Services {
		if svc.Service != service {
			continue
		}
		total++
		if svc.ContainerID == copyID {
			validCopy = true
		}
	}
	return total, validCopy
}

// shortContainerID trims a container id to the conventional 12-char short form for display.
func shortContainerID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// replicaRunningCount returns how many replicas of a service are currently running, and whether
// copyID is one of them — used to decide between a per-copy stop (scaled, >1 running) and the normal
// whole-service stop.
func replicaRunningCount(app *monitor.App, service, copyID string) (n int, validCopy bool) {
	if app == nil {
		return 0, false
	}
	for _, svc := range app.Services {
		if svc.Service != service || !svc.Running() {
			continue
		}
		n++
		if svc.ContainerID == copyID {
			validCopy = true
		}
	}
	return n, validCopy
}

// distinctServiceNames returns the unique service names of an app's live containers (a scaled
// service has many copies sharing one name).
func distinctServiceNames(app *monitor.App) []string {
	if app == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, svc := range app.Services {
		if svc.Service == "" || seen[svc.Service] {
			continue
		}
		seen[svc.Service] = true
		out = append(out, svc.Service)
	}
	return out
}

// protectedHostPaths are Mooring-owned host paths a bind mount must never reach
// (the DB lives in DataDir; the master key lives in the config dir) — review #17.
func (s *Server) protectedHostPaths() []string {
	var p []string
	if s.cfg.DataDir != "" {
		p = append(p, s.cfg.DataDir)
	}
	if s.configPath != "" {
		p = append(p, filepath.Dir(s.configPath))
	}
	return p
}

// composeOptions are the compose validator's options for this server: the protected host paths and
// the host ports of Mooring's own configured listeners (the validator already refuses the defaults).
func (s *Server) composeOptions() compose.Options {
	opts := compose.Options{ProtectedPaths: s.protectedHostPaths(), ReservedPortKeys: map[int]string{}}
	for _, l := range []struct{ key, addr string }{
		{"bind_addr", s.cfg.BindAddr},
		{"admin.edge_listen", s.cfg.AdminEdgeListen()},
		{"docker.proxy_addr", s.cfg.Docker.ProxyAddr},
		{"admin.listen", s.cfg.Admin.Listen},
	} {
		_, port, err := net.SplitHostPort(strings.TrimSpace(l.addr))
		if err != nil {
			continue // empty, or a unix socket ("unix//run/…")
		}
		if n, err := strconv.Atoi(port); err == nil && n > 0 && n <= 65535 {
			opts.ReservedPorts = append(opts.ReservedPorts, n)
			if _, seen := opts.ReservedPortKeys[n]; !seen {
				opts.ReservedPortKeys[n] = l.key
			}
		}
	}
	return opts
}

// isSensitiveDir reports whether dir is (or is inside) a clearly sensitive host
// location that should never be an app run_dir.
func isSensitiveDir(dir string) bool {
	for _, sp := range []string{"/etc", "/proc", "/sys", "/dev", "/boot", "/root", "/var/run", "/run", "/var/lib/docker"} {
		if dir == sp || strings.HasPrefix(dir, sp+"/") {
			return true
		}
	}
	return false
}

func classifyExit(err error) (int, string) {
	if err == nil {
		return 0, "ok"
	}
	if errors.Is(err, dockerexec.ErrWritePlaneDisabled) {
		return -1, "disabled"
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), "error"
	}
	return -1, "error"
}

func (s *Server) recordDeployStart(ctx context.Context, project, service, action, actor string) int64 {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO deploys(project, service, action, source, actor, started_at) VALUES(?, ?, ?, 'manual', ?, ?)`,
		project, service, action, actor, time.Now().Unix())
	if err != nil {
		return 0
	}
	id, _ := res.LastInsertId()
	return id
}

func (s *Server) recordDeployFinish(ctx context.Context, id int64, code int, outcome string) {
	if id == 0 {
		return
	}
	// ctx is the caller's detached, bounded one (afterAction): the request's may have ended, and the single database
	// connection may be busy.
	_, _ = s.db.ExecContext(ctx, `UPDATE deploys SET finished_at=?, exit_code=?, outcome=? WHERE id=?`,
		time.Now().Unix(), code, outcome, id)
}

// handleServiceLogs streams a service's container logs over SSE through the
// read-only socket-proxy (read plane — no semaphore).
func (s *Server) handleServiceLogs(w http.ResponseWriter, r *http.Request) {
	if s.docker == nil {
		http.Error(w, "logs unavailable", http.StatusServiceUnavailable)
		return
	}
	project, service := r.PathValue("project"), r.PathValue("service")
	var containerID string
	if snap := s.snapshot(); snap != nil {
		if app := snap.AppByProject(project); app != nil {
			// ?copy=<id> streams a SPECIFIC replica's logs (a scaled service has many); the
			// selection is scoped to this app's own service containers, so a client can never
			// stream a container outside it. Empty/stale copy → the first (newest).
			if chosen, _, ok := selectCopy(app, service, r.URL.Query().Get("copy")); ok {
				containerID = chosen.ContainerID
			}
		}
	}
	if containerID == "" {
		http.Error(w, "service/container not found", http.StatusNotFound)
		return
	}
	// concurrency cap
	select {
	case s.logStreams <- struct{}{}:
		defer func() { <-s.logStreams }()
	default:
		http.Error(w, "too many concurrent log streams", http.StatusServiceUnavailable)
		return
	}

	sw := newEventStream(w)
	defer sw.Close()
	sw.Flush()

	// A quiet container gets a `: ping` comment after streamKeepalive, which EventSource ignores. Event keeps
	// each line one data field: a hostile log line can't inject events (#16).
	_ = s.docker.StreamLogs(r.Context(), containerID, 300, true, func(line string) { sw.Event("", 0, line) })
}
