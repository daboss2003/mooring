package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
)

// M8 app provisioning (plan §7). Mooring GENERATES and owns the compose from a
// typed spec (mooring.yaml under the hood) — there is deliberately NO raw-compose
// or Dockerfile paste path: the same definition drives the app from the web or the
// CLI, dangerous compose keys cannot be expressed, and the generated YAML still
// passes §5.6. Commit writes to a 0700 staging dir + atomic rename(2), then a
// §0-gated deploy.

// provisionSlugRe gates the app id BEFORE it is ever used to build a run-dir path,
// fail-closed, on every wizard route.
var provisionSlugRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)

type provisionedView struct {
	Slug     string
	Source   string
	Deployed bool
	UpCount  int
	Total    int
}

// handleProvisionNew redirects to the repo-connect flow. The single-service "New app"
// FORM was retired: a repo's mooring.yaml is the source of truth for an app, so
// creating an app means connecting a Git repo whose mooring.yaml defines it (Mooring
// scaffolds a starter if the repo has none). Old links/bookmarks land here.
func (s *Server) handleProvisionNew(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/git/new", http.StatusSeeOther)
}

// handleProvisionDeploy brings a committed provisioned app up — a §0-gated
// write-plane action: generate the compose from the stored spec and §5.6 it, write it
// to the app's compose file, materialize config files + env, then `docker compose up`
// under the one-docker-child semaphore.
func (s *Server) handleProvisionDeploy(w http.ResponseWriter, r *http.Request) {
	if s.provStore == nil || s.runner == nil {
		http.Error(w, "write plane unavailable", http.StatusServiceUnavailable)
		return
	}
	slug := r.PathValue("project")
	actor := sessionUser(r)
	peer := ClientIP(r.Context()).String()
	if s.cfg.IsProtectedProject(slug) {
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	app, ok, err := s.provStore.Get(slug)
	if err != nil || !ok {
		http.Error(w, "app not found", http.StatusNotFound)
		return
	}
	if allowed, reason := s.runner.WriteAllowed(); !allowed {
		http.Error(w, reason, http.StatusForbidden)
		return
	}
	if !s.gitDeploy.TryAcquire() { // shared single-flight with git deploys
		http.Error(w, "a deploy is already in progress; try again shortly", http.StatusConflict)
		return
	}
	defer s.gitDeploy.Release()
	defer func() { // runs before the gate is released
		nctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
		defer cancel()
		s.noteAppRules(nctx, slug)
	}()

	// The deploy runs to its end when the client leaves (a stop step or an `up` killed midway leaves the app
	// half-deployed), bounded like a git deploy's build and start.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), provisionDeployTimeout)
	defer cancel()
	sw := newLineStream(w)
	defer sw.Close()
	writeln := sw.Linef
	auditLog := func(e audit.Event) {
		actx, cancel := afterAction(ctx)
		defer cancel()
		_ = s.audit.Log(actx, e)
	}

	target, terr := s.composeTarget(slug)
	mapp, merr := s.composeApp(slug, nil)
	if terr != nil || merr != nil {
		sw.Status(http.StatusUnprocessableEntity)
		writeln("deploy blocked: %v", errors.Join(terr, merr))
		return
	}
	env := s.composeEnv(mapp)

	writeln("$ deploy %s", slug)
	// Intentional: the compose is generated again from the stored spec (the retired flow's source of truth)
	// on every deploy, like a git deploy generates it from mooring.yaml — never read back from a file.
	composeBytes, why := s.legacyProvisionCompose(app, env)
	if why != "" {
		sw.Status(http.StatusUnprocessableEntity)
		writeln("deploy blocked: %s", why)
		auditLog(audit.Event{Actor: actor, IP: peer, Action: "provision_deploy", Target: slug, Outcome: audit.Deny, Level: audit.Security, Detail: "compose generation or validation failed"})
		return
	}
	// An env renderEnvFile would refuse fails here, before the stop step and the compose write (a refusal
	// after them would leave the stopped containers and the new compose file). renderEnvFile checks again.
	if err := s.envFileRefusal(slug, env, runDirDotEnv(mapp), composeBytes); err != nil {
		writeln("deploy blocked: %s", envFileProblem(err)) // names a file or a key, never a value
		auditLog(audit.Event{Actor: actor, IP: peer, Action: "provision_deploy", Target: slug, Outcome: audit.Deny, Level: audit.Security, Detail: "env file refused"})
		return
	}
	// As a git deploy does, before anything is written: stop the running containers whose binds conflict
	// with this compose's (mountguard.go); if the up is never reached they are started again. The record and its
	// end are set up before the stop step runs, so a panic in it still ends its holds and its lease.
	failed := true
	mounts := &mountStops{slug: slug}
	defer func() {
		// The end's lines are written once it has returned: it holds the docker slot while it starts or removes
		// what the stop step stopped, and never waits for the client meanwhile.
		var lines []string
		s.finishMountStops(mounts, failed, func(l string) { lines = append(lines, l) })
		for _, l := range lines {
			sw.Line(l)
		}
	}()
	// From the stop step on, the deploy's lines (the stop step's, which it writes with the docker slot held, and
	// docker's output) go through a queue that never waits for the client (lineQueue), settled before each result
	// line (blocked) and before the end's lines above.
	out := newLineQueue(sw)
	defer out.Settle()
	blocked := func(code int, format string, a ...any) { // code 0: no status of its own
		out.Settle()
		if code != 0 {
			sw.Status(code)
		}
		writeln(format, a...)
	}
	// Suppress the self-healing supervisor for this app while we intentionally provision/recreate it (plan
	// §8.5), from before the compose file is written: self-heal and the autoscaler must not run it first.
	defer s.leaseExpectedDown(ctx, slug)()
	// stopBlocked ends a deploy refused from the stop step on, which may have stopped containers: its deploy record
	// (begun and closed at once: a deploy that reaches its up begins its own just before it), its result line, then
	// its audit entry.
	stopBlocked := func(code int, detail, format string, a ...any) {
		rctx, cancel := afterAction(ctx)
		id := s.recordRepoDeployStart(rctx, slug, "provision", actor, "deploy")
		s.recordDeployFinish(rctx, id, -1, "error")
		cancel()
		blocked(code, format, a...)
		auditLog(audit.Event{Actor: actor, IP: peer, Action: "provision_deploy", Target: slug, Outcome: audit.Deny, Level: audit.Security, Detail: detail})
	}
	if merr := s.stopMountConflicts(ctx, mounts, composeBytes, out.Line); merr != nil {
		stopBlocked(http.StatusConflict, "stop step failed", "deploy blocked: %v", merr)
		return
	}
	if err := s.writeComposeFile(slug, composeBytes); err != nil {
		stopBlocked(http.StatusInternalServerError, "compose file write failed", "deploy blocked: could not write the compose file: %v", err)
		return
	}
	s.retireLegacyCompose(slug)
	if err := s.materializeConfigFiles(mapp, env); err != nil {
		stopBlocked(http.StatusUnprocessableEntity, "config-file materialization failed", "deploy blocked: %v", err)
		return
	}
	envFile, cleanup, ferr := s.renderEnvFile(mapp, env)
	defer cleanup()
	if ferr != nil {
		stopBlocked(0, "env file refused", "deploy blocked: %s", envFileProblem(ferr)) // names a file or a key, never a value
		return
	}
	rctx, cancelRecord := afterAction(ctx)
	depID := s.recordRepoDeployStart(rctx, slug, "provision", actor, "deploy")
	cancelRecord()
	out.Line("$ docker compose up -d --remove-orphans")
	job := target
	job.EnvFile, job.Action = envFile, []string{"up", "-d", "--remove-orphans"}
	declared := s.reapScope(ctx, slug)
	upStart := time.Now()
	mounts.newReleaseStarting()
	runErr := s.runUpWithConflictReap(ctx, slug, declared,
		func(c context.Context, ol func(string)) error { return s.runner.Run(c, job, ol) },
		s.runner.RemoveContainers, out.Line)
	s.recordStart(slug, "", upStart, false) // never held back, but automatic starters wait for it
	if refusal := (*StartRefusal)(nil); errors.As(runErr, &refusal) {
		// The start guard refused the first up before compose ran: nothing of this compose was created or
		// started, so the containers the stop step stopped are started again, as a git deploy does.
		mounts.newReleaseNotStarted()
	}
	code, outcome := classifyExit(runErr)
	fctx, cancelFinish := afterAction(ctx)
	s.recordDeployFinish(fctx, depID, code, outcome)
	cancelFinish()
	out.Settle()
	if runErr != nil {
		s.streamOOMHint(ctx, slug, declared, func(l string) { sw.Line(l) })
		writeln("\n[failed: %v]", runErr)
		auditLog(audit.Event{Actor: actor, IP: peer, Action: "provision_deploy", Target: slug, Outcome: audit.Error, Level: audit.Security})
		return
	}
	failed = false
	writeln("\n[done]")
	auditLog(audit.Event{Actor: actor, IP: peer, Action: "provision_deploy", Target: slug, Outcome: audit.OK, Level: audit.Security})
}

// provisionDeployTimeout bounds a legacy provisioned app's deploy (handleProvisionDeploy), its waits for the
// docker slot included.
const provisionDeployTimeout = 30 * time.Minute

// handleProvisionDelete tears down a provisioned app: `compose down --remove-orphans` (its data volumes are kept),
// then everything else an app delete removes (removeAppData: the run dir, the compose directory with the app's
// record, every per-app record), the registry row last. It asks for what an app delete asks for (handleAppDelete):
// the user's password, plus the 2FA code when two-factor sign-in is set up for the user, behind the sign-in
// lockout, checked once the app is known to exist and the write plane is on, before anything else. All of the work
// runs under the deploy gate, as every writer of an app's compose directory: a provision deploy running meanwhile
// would otherwise write the compose file or the record back after the delete (an orphan record for an app that no
// longer exists). As for an app delete (teardownApp), the `down` is the gate: when it fails nothing is deleted, and
// the answer is 409 with an audit entry, as when the deploy gate is busy, a setup run's save outlasts its wait, or
// the run dir is missing while the app's containers mount files from it (deleteDownJob). A name that is also a
// repository app is refused before the gate is taken.
func (s *Server) handleProvisionDelete(w http.ResponseWriter, r *http.Request) {
	if s.provStore == nil {
		http.Error(w, "provisioning unavailable", http.StatusServiceUnavailable)
		return
	}
	// First: the checks below wait for the database (at most lifecycleAfterWait each), and their refusals must still
	// reach the browser.
	extendDeleteDeadline(w)
	_ = r.ParseForm()
	slug := r.PathValue("project")
	actor, peer := sessionUser(r), ClientIP(r.Context()).String()
	if s.cfg.IsProtectedProject(slug) {
		// Audited as an app delete's refusal is (handleAppDelete).
		pctx, cancel := afterAction(r.Context())
		_ = s.audit.Log(pctx, audit.Event{Actor: actor, IP: peer, Action: "provision_delete", Target: slug, Outcome: audit.Deny, Level: audit.Security, Detail: "protected project"})
		cancel()
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	lctx, cancelLookup := afterAction(r.Context())
	exists, lerr := s.provisionedLookup(lctx, slug)
	cancelLookup()
	switch {
	case lerr != nil:
		s.log.Warn("provisioned app delete: could not read whether the app exists; nothing was deleted", "project", slug, "err", lerr.Error())
		http.Error(w, deleteLookupRefusal(slug), http.StatusServiceUnavailable)
		return
	case !exists:
		http.Error(w, "app not found", http.StatusNotFound)
		return
	}
	// As for an app delete (handleAppDelete): the `down` needs the write plane, and without it nothing is deleted.
	if s.runner != nil {
		if ok, reason := s.runner.WriteAllowed(); !ok {
			http.Error(w, reason, http.StatusForbidden)
			return
		}
	}
	// Re-authenticate as for an app delete (handleAppDelete), before any check below reads more or takes the gate:
	// behind the sign-in lockout (a failed attempt counts toward it), with the same bounds, whether or not the
	// browser stays.
	rctx, cancelReauth := afterAction(r.Context())
	result := s.reauth(r.WithContext(rctx), "provision_delete", slug, false)
	late := rctx.Err() != nil
	cancelReauth()
	if late {
		// Intentional: refused whatever reauth returned, as an app delete is (handleAppDelete): past its bound, what
		// it writes after the check may not have reached the database.
		actx, cancel := afterAction(r.Context())
		_ = s.audit.Log(actx, audit.Event{Actor: actor, IP: peer, Action: "provision_delete", Target: slug, Outcome: audit.Deny, Level: audit.Security, Detail: "re-auth not completed: " + recordLate})
		cancel()
		http.Error(w, deleteReauthLate, http.StatusServiceUnavailable)
		return
	}
	switch result {
	case reauthOK:
	case reauthLocked:
		http.Error(w, "too many attempts — try again later", http.StatusTooManyRequests)
		return
	case reauthReused:
		http.Error(w, reauthCodeUsed+" App not deleted.", http.StatusUnprocessableEntity)
		return
	case reauthUnavailable:
		http.Error(w, deleteReauthUnavailable, http.StatusServiceUnavailable)
		return
	case reauthBusy:
		http.Error(w, deleteReauthBusy, http.StatusServiceUnavailable)
		return
	default:
		http.Error(w, "password or 2FA code incorrect — app not deleted", http.StatusForbidden)
		return
	}
	// refused ends a delete refused before anything was removed, as an app delete's gate does (handleAppDelete): its
	// audit entry, waiting for the database at most lifecycleAfterWait, then the 409.
	refused := func(reason error) {
		actx, cancel := afterAction(r.Context())
		_ = s.audit.Log(actx, audit.Event{Actor: actor, IP: peer, Action: "provision_delete", Target: slug, Outcome: audit.Deny, Level: audit.Security, Detail: "aborted before teardown: " + reason.Error()})
		cancel()
		http.Error(w, reason.Error(), http.StatusConflict)
	}
	// A name that is also a repository app (an older version could connect one under it): every store is keyed by
	// the name, so the cleanup below would remove the repository app's records too. Its own delete (teardownApp)
	// removes both apps.
	if s.gitStore != nil {
		gctx, cancelRepo := afterAction(r.Context())
		_, isRepo, gerr := s.gitStore.Get(gctx, slug)
		cancelRepo()
		switch {
		case gerr != nil:
			s.log.Warn("provisioned app delete: could not read whether the app is also a repository app; nothing was deleted", "project", slug, "err", gerr.Error())
			http.Error(w, deleteLookupRefusal(slug), http.StatusServiceUnavailable)
			return
		case isRepo:
			refused(fmt.Errorf("%q is also a repository app — nothing was deleted; delete it from its app page", slug))
			return
		}
	}
	if !s.gitDeploy.TryAcquire() {
		refused(errors.New("a deploy is in progress; delete the app when it has finished"))
		return
	}
	defer s.gitDeploy.Release()
	// As an app delete's (teardownApp): the work runs to its end when the client leaves, bounded, and the answer's
	// write deadline is past that bound (again: from here).
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), appTeardownTimeout)
	defer cancel()
	extendDeleteDeadline(w)
	// From before the `down` to the end, as for an app delete (teardownApp): an operator's start, restart or
	// redeploy waiting for the docker slot is refused once it has it, so it can't run `up` between the `down`
	// and the removal of the compose directory.
	s.markDelete(slug)
	defer s.endDeleteMark(slug)
	// As for an app delete: a setup run's save of what its script produced into the run dir ends first.
	if err := s.waitCaptures(ctx, slug); err != nil {
		refused(err)
		return
	}
	// GATE, as teardownApp's: the containers stop and are removed before anything else is, or nothing is (removing
	// the compose directory and the registry row would leave running containers nothing tracks). The error is
	// docker's exit status or a deadline, never its output.
	if s.runner != nil {
		// Intentional: without --volumes, unlike an app delete's `down`: the data volumes of an app deployed without
		// mooring.yaml are kept (docs/gitops.md). Everything else goes, as for an app delete.
		job, jerr := s.deleteDownJob(ctx, slug, "down", "--remove-orphans")
		if jerr != nil {
			refused(jerr)
			return
		}
		if derr := s.runner.Run(ctx, job, func(string) {}); derr != nil {
			refused(fmt.Errorf("could not stop and remove %q's containers — nothing was deleted: %w", slug, derr))
			return
		}
	}
	// The registry row goes last: while it stays, the app is listed and the delete can be run again.
	errs := s.removeAppData(ctx, slug)
	outcome, detail := audit.OK, ""
	if len(errs) > 0 {
		outcome, detail = audit.Error, fmt.Sprintf("%d teardown error(s) after containers were removed; first: %v", len(errs), errs[0])
		s.log.Warn("provisioned app delete completed with errors", "project", slug, "errors", len(errs), "first", errs[0])
	}
	actx, cancelAudit := afterAction(ctx)
	defer cancelAudit()
	_ = s.audit.Log(actx, audit.Event{Actor: actor, IP: peer, Action: "provision_delete", Target: slug, Outcome: outcome, Level: audit.Security, Detail: detail})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// provisionedLookup reports whether slug is a provisioned app (provStore.Get), waiting for the database at most until
// ctx ends. False and no error without a provisioned-app store.
func (s *Server) provisionedLookup(ctx context.Context, slug string) (bool, error) {
	if s.provStore == nil {
		return false, nil
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	type found struct {
		ok  bool
		err error
	}
	done := make(chan found, 1)
	// Intentional: the read runs on a goroutine of its own because provstore's Get takes no context. Past ctx's end
	// it is left to finish there: it ends once the database answers, and its result is dropped.
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("provisioned app lookup panicked", "project", slug, "panic", fmt.Sprint(rec))
				done <- found{err: errors.New("the provisioned app registry could not be read")}
			}
		}()
		_, ok, err := s.provStore.Get(slug)
		done <- found{ok: ok, err: err}
	}()
	select {
	case f := <-done:
		return f.ok, f.err
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// provisionedApps returns the registry rows annotated with live deploy status
// from the snapshot (for the home "Provisioned apps" panel).
func (s *Server) provisionedApps() []provisionedView {
	if s.provStore == nil {
		return nil
	}
	apps, err := s.provStore.List()
	if err != nil {
		return nil
	}
	snap := s.snapshot()
	var out []provisionedView
	for _, a := range apps {
		v := provisionedView{Slug: a.Slug, Source: a.Source}
		if snap != nil {
			if app := snap.AppByProject(a.Slug); app != nil {
				v.Deployed = true
				v.UpCount = app.UpCount()
				v.Total = app.Total()
			}
		}
		out = append(out, v)
	}
	return out
}
