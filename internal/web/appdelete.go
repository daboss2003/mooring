package web

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/deploylog"
	"github.com/daboss2003/mooring/internal/dockerexec"
)

// dockerDownAcquireTimeout bounds how long a delete waits for the shared git/deploy
// slot before giving up. The operator just re-authenticated and expects a brief wait;
// if a long deploy still holds it, the delete refuses (nothing deleted) so it can never
// proceed to wipe records while the containers are still up.
const dockerDownAcquireTimeout = 45 * time.Second

// appTeardownTimeout bounds an app delete's work (teardownApp, and the provisioned app's delete), its waits for the
// deploy gate and for a setup run's save included. A var so that a test can shorten it.
var appTeardownTimeout = 5 * time.Minute

// deleteAnswerSlack is what a delete page's answer has after the delete's own bounds: as long as the server's
// WriteTimeout gives any other page.
const deleteAnswerSlack = time.Minute

// extendDeleteDeadline moves the write deadline of a delete page's answer past what the delete can take: its work
// (appTeardownTimeout), then its audit entry (lifecycleAfterWait), plus deleteAnswerSlack. The server's WriteTimeout
// (60 s) would otherwise end the connection first, and the browser would get an empty reply instead of the 409 or
// the redirect. A delete page calls it first, before its checks wait for the database (each check at most
// lifecycleAfterWait, all of them less than this deadline), and again when its work begins.
func extendDeleteDeadline(w http.ResponseWriter) {
	// Intentional: an error is ignored: a writer that takes no deadline has none to extend, and the delete runs
	// either way.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(appTeardownTimeout + lifecycleAfterWait + deleteAnswerSlack))
}

// deleteLookupRefusal is a delete page's answer (503) when it could not read whether slug is an app.
func deleteLookupRefusal(slug string) string {
	return fmt.Sprintf("could not check whether %q is an app (Mooring's database could not be read) — nothing was deleted; try again", slug)
}

// deleteReauthLate is the app delete's answer (503) when its re-authentication did not end within its bound.
const deleteReauthLate = "Mooring's database did not answer in time — app not deleted; try again"

// deleteReauthUnavailable is the app delete's answer (503) when its re-authentication could not read the sign-in
// lockout or count the attempt toward it (nothing was checked), or could not record the use of a right 2FA code
// (reauthUnavailable).
const deleteReauthUnavailable = "Mooring's database could not be read or written — app not deleted; try again"

// deleteReauthBusy is the app delete's answer (503) when its password was not checked because the verify gate
// stayed full (reauthBusy): not counted toward the sign-in lockout.
const deleteReauthBusy = "server busy — app not deleted; try again"

// handleAppDelete permanently removes an app. It is the most destructive operator
// action, so beyond auth+CSRF it requires: the project must not be protected, the write
// plane must be armed (the teardown stops + removes containers), and the operator must
// RE-AUTHENTICATE (password, plus a TOTP code when 2FA is enabled) — gated by the same
// brute-force lockout as login. It then runs the full teardown: `compose down --volumes
// --remove-orphans` (containers, networks, AND data volumes), removes the run dir, the
// git object store (the local repo clone) and the compose file, and erases every per-app
// record. Irreversible.
func (s *Server) handleAppDelete(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("project")
	actor := sessionUser(r)
	peer := ClientIP(r.Context()).String()
	// First: every check below waits for the database (at most lifecycleAfterWait each), and its refusal must still
	// reach the browser.
	extendDeleteDeadline(w)

	if s.cfg.IsProtectedProject(slug) {
		pctx, cancel := afterAction(r.Context())
		_ = s.audit.Log(pctx, audit.Event{Actor: actor, IP: peer, Action: "app_delete", Target: slug, Outcome: audit.Deny, Level: audit.Security, Detail: "protected project"})
		cancel()
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	lctx, cancelLookup := afterAction(r.Context())
	exists, lerr := s.appExists(lctx, slug)
	cancelLookup()
	switch {
	case !exists && lerr != nil:
		s.log.Warn("app delete: could not read whether the app exists; nothing was deleted", "project", slug, "err", lerr.Error())
		http.Error(w, deleteLookupRefusal(slug), http.StatusServiceUnavailable)
		return
	case !exists:
		http.Error(w, "app not found", http.StatusNotFound)
		return
	}
	// The teardown stops + removes containers, so it needs the write plane.
	if s.runner != nil {
		if ok, reason := s.runner.WriteAllowed(); !ok {
			http.Error(w, reason, http.StatusForbidden)
			return
		}
	}

	// Re-authenticate, behind the SAME lockout as login (a failed delete attempt counts
	// toward it, so this endpoint can't be used to brute-force the password). It has lifecycleAfterWait in all;
	// what it records after the check (the lockout, its audit entry) waits up to lifecycleAfterWait each on a context
	// of its own (afterAction), so the answer can come later. None of it depends on the browser staying.
	rctx, cancelReauth := afterAction(r.Context())
	result := s.reauth(r.WithContext(rctx), "app_delete", slug, false)
	late := rctx.Err() != nil
	cancelReauth()
	if late {
		// Intentional: refused whatever reauth returned. Past its bound, what it writes after the check (the lock's
		// arming, the counters' clearing, the 2FA code's use) may not have reached the database: an answer about the
		// password then would be one the lockout may not have seen in full.
		actx, cancel := afterAction(r.Context())
		_ = s.audit.Log(actx, audit.Event{Actor: actor, IP: peer, Action: "app_delete", Target: slug, Outcome: audit.Deny, Level: audit.Security, Detail: "re-auth not completed: " + recordLate})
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

	// Again: from here, the teardown's own bound.
	extendDeleteDeadline(w)
	gateErr, errs := s.teardownApp(r.Context(), slug)
	// The audit entry waits for the database at most lifecycleAfterWait (afterAction), within the deadline above.
	actx, cancel := afterAction(r.Context())
	defer cancel()
	if gateErr != nil {
		// Nothing was deleted — the app is intact; the operator can retry.
		_ = s.audit.Log(actx, audit.Event{Actor: actor, IP: peer, Action: "app_delete", Target: slug, Outcome: audit.Deny, Level: audit.Security, Detail: "aborted before teardown: " + gateErr.Error()})
		http.Error(w, gateErr.Error(), http.StatusConflict)
		return
	}
	outcome, detail := audit.OK, "full teardown"
	if len(errs) > 0 {
		outcome, detail = audit.Error, fmt.Sprintf("%d teardown error(s) after containers were removed; first: %v", len(errs), errs[0])
		s.log.Warn("app delete completed with errors", "project", slug, "errors", len(errs), "first", errs[0])
	}
	_ = s.audit.Log(actx, audit.Event{Actor: actor, IP: peer, Action: "app_delete", Target: slug, Outcome: outcome, Level: audit.Security, Detail: detail})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// deleteDownJob is a delete's `down` call for slug (downJob): with its compose file when it has one, else by project
// name alone. Intentional: also by project name when the app's run dir does not exist. docker runs in that directory
// (the job's project directory), which it cannot enter then: the `down` would fail every time, and the delete with it.
// But only when none of the app's containers, in any state, mounts anything from that folder: a run dir that is
// missing while containers mount files from it is a disk that is not mounted, and the delete would remove the app and
// its records while its files are elsewhere. Then, and when the containers can't be read (fail closed), the error is
// the delete's refusal: nothing was deleted.
func (s *Server) deleteDownJob(ctx context.Context, slug string, action ...string) (dockerexec.Job, error) {
	job := s.downJob(slug, action...)
	runDir := filepath.Clean(s.appRunDir(slug))
	if _, err := os.Stat(runDir); !errors.Is(err, fs.ErrNotExist) {
		return job, nil
	}
	cctx, cancel := context.WithTimeout(ctx, startGuardTimeout)
	defer cancel()
	users, err := s.appContainers(cctx, slug)
	if err != nil {
		return dockerexec.Job{}, fmt.Errorf("the app's run folder is missing (%s), and its containers can't be checked for files they mount from it (%v) — nothing was deleted; delete again once Mooring can read the app's containers", runDir, err)
	}
	for _, u := range users {
		for _, b := range u.binds {
			if inRoot(runDir, b.src) {
				return dockerexec.Job{}, fmt.Errorf("the app's run folder is missing (%s), but its containers mount files from it — nothing was deleted; check that the disk holding %s is mounted, then delete again", runDir, s.appsRoot())
			}
		}
	}
	return byNameJob(slug, action...), nil
}

// appExists reports whether the slug names any app Mooring knows about (repo-backed, provisioned, or currently
// running in the snapshot), its reads waiting for the database at most until ctx ends. An app found by any of them is
// found (nil error), whatever the others returned; otherwise the error is that of each read that failed, joined.
func (s *Server) appExists(ctx context.Context, slug string) (bool, error) {
	var errs []error
	if s.gitStore != nil {
		_, ok, err := s.gitStore.Get(ctx, slug)
		if ok {
			return true, nil
		}
		errs = append(errs, err)
	}
	ok, err := s.provisionedLookup(ctx, slug)
	if ok {
		return true, nil
	}
	errs = append(errs, err)
	if snap := s.snapshot(); snap != nil && snap.AppByProject(slug) != nil {
		return true, nil
	}
	return false, errors.Join(errs...)
}

// verifyOperatorPassword checks a re-entered password against the configured hash,
// behind the same bounded argon2id gate login uses (so it can't be used to OOM a box). checked is
// false when the password was not checked: the gate stayed full for 2 s, or ctx ended while waiting
// for it. An empty password and an unknown user are checked, wrong ones.
func (s *Server) verifyOperatorPassword(ctx context.Context, username, password string) (ok, checked bool) {
	if password == "" {
		return false, true
	}
	sec := s.security()
	u, found := sec.user(username)
	if !found {
		return false, true
	}
	select {
	case s.verifySem <- struct{}{}:
	case <-time.After(2 * time.Second):
		return false, false
	case <-ctx.Done():
		return false, false
	}
	pwOK, _ := crypto.VerifyPassword(u.passwordHash, []byte(password))
	<-s.verifySem
	return pwOK, true
}

// deleteMarkID is the entry of s.heldDown that marks an app delete running (deleteRunning).
// Intentional: kept next to the deploy's mark (deployMarkID), under a key no container id can be (ids are
// hex), so the start guard, which asks heldDownByDeploy only about container ids, never sees it.
const deleteMarkID = "(delete)"

// markDelete marks slug as being deleted, until endDeleteMark (teardownApp), and records, for each setup run of
// slug in progress (beginSetupRun), that a delete was marked while it ran: none of them saves anything its script
// produced (beginCapture), also once this delete has ended.
func (s *Server) markDelete(slug string) {
	s.heldDownMu.Lock()
	defer s.heldDownMu.Unlock()
	held := s.heldDownOf(slug)
	held[deleteMarkID]++
	var runs []string
	for k := range held {
		if strings.HasPrefix(k, setupRunMarkPrefix) {
			runs = append(runs, k)
		}
	}
	for _, run := range runs {
		held[setupGoneKey(run)] = 1
	}
}

// endDeleteMark ends a mark markDelete set.
func (s *Server) endDeleteMark(slug string) { s.endHoldDown(slug, []string{deleteMarkID}) }

// deleteRunning reports whether a delete of slug is between its first docker call and its end. An operator's
// start, restart or redeploy is refused meanwhile (lifecycleBlock).
func (s *Server) deleteRunning(slug string) bool { return s.heldDownByDeploy(slug, deleteMarkID) }

// heldDownOf is slug's entry of s.heldDown, made when there is none. The caller holds heldDownMu.
func (s *Server) heldDownOf(slug string) map[string]int {
	if s.heldDown == nil {
		s.heldDown = map[string]map[string]int{}
	}
	if s.heldDown[slug] == nil {
		s.heldDown[slug] = map[string]int{}
	}
	return s.heldDown[slug]
}

// captureWaitPoll is how often a delete looks again whether a setup run of the app still saves its captured
// outputs (waitCaptures).
const captureWaitPoll = 10 * time.Millisecond

// waitCaptures waits, for a delete of slug that has marked itself (markDelete), until no setup run of slug saves
// what its script produced (beginCapture): none begins from the mark on, and one that began before would write the
// run dir or the env store after the delete removed them. A capture waits for the database at most
// lifecycleAfterWait (captureSetupOutputs), so this waits at most twice that; past it, or once ctx ends, it returns
// the delete's refusal (nothing was deleted).
func (s *Server) waitCaptures(ctx context.Context, slug string) error {
	wctx, cancel := context.WithTimeout(ctx, 2*lifecycleAfterWait)
	defer cancel()
	for s.heldDownByDeploy(slug, captureMarkID) {
		select {
		case <-wctx.Done():
			return fmt.Errorf("a setup run of %q is still saving what its script produced — nothing was deleted; try again in a moment", slug)
		case <-time.After(captureWaitPoll):
		}
	}
	return nil
}

// teardownApp removes EVERYTHING an app owns. It returns (gateErr, errs):
//   - gateErr != nil means the GATE failed — the containers could not be stopped
//     (busy lock, a setup run of the app still saving its captured outputs, a missing
//     run dir the app's containers mount files from (deleteDownJob), or `down` error)
//     — so NOTHING destructive ran; the app is intact and the caller should report
//     failure and let the operator retry.
//   - gateErr == nil means containers/volumes are gone and the rest ran best-effort
//     (removeAppData); errs holds any non-fatal cleanup failures (e.g. a leftover DB row). Identity rows
//     (git config / provision registry) are deleted LAST so a mid-teardown failure
//     still leaves the app discoverable for an idempotent retry.
//
//lint:ignore ST1008 two errors on purpose: the gate error is the one callers must act on, so it comes first
func (s *Server) teardownApp(ctx context.Context, slug string) (error, []error) {
	// Detach from the request context and give the teardown its own deadline. Otherwise, if the
	// operator's browser disconnects mid-`down` (or the box is slow under load), the request context is
	// cancelled, the exec wrapper SIGKILLs `docker compose down` partway (some containers removed, some
	// not) AND the destructive record deletes below run on a cancelled context — leaving the app
	// half-deleted. Detaching lets the whole teardown finish or fail cleanly as a unit.
	ctx, cancelAll := context.WithTimeout(context.WithoutCancel(ctx), appTeardownTimeout)
	defer cancelAll()

	// Hold the shared git/deploy slot for the WHOLE teardown (bounded blocking acquire,
	// not best-effort): this both serializes us with any in-flight deploy/fetch AND
	// stops a NEW deploy from bringing the app back up (or rewriting the object store)
	// while we remove it. If the slot can't be had in time, abort with nothing deleted.
	actx, cancel := context.WithTimeout(ctx, dockerDownAcquireTimeout)
	acqErr := s.gitDeploy.Acquire(actx)
	cancel()
	if acqErr != nil {
		return fmt.Errorf("another git/deploy operation is in progress, so %q's containers could not be stopped — nothing was deleted; try again in a moment", slug), nil
	}
	defer s.gitDeploy.Release()
	// From before the first docker call to the end, whatever the outcome: an operator's start, restart or
	// redeploy of the app is refused (lifecycleBlock), one already waiting for the docker slot too (it asks again
	// once it has the slot), so nothing starts containers or creates volumes of the app after `down --volumes`
	// that would keep running unmanaged once the records below are gone.
	s.markDelete(slug)
	defer s.endDeleteMark(slug)
	// A setup run's save of what its script produced, begun before the mark, ends before anything is removed.
	if err := s.waitCaptures(ctx, slug); err != nil {
		return err, nil
	}
	defer s.beginForeground()()
	// Suspend self-heal and the autoscaler for the app until the teardown is over: a snapshot taken
	// mid-`down` (some services gone, others still running) would otherwise read as copies to restore.
	// Released last; selfHeal.DeleteApp below also drops the lease row, after the containers are gone.
	defer s.leaseExpectedDown(ctx, slug)()

	// GATE: stop + remove containers, networks, AND named volumes (data) FIRST. This
	// must SUCCEED before any irreversible deletion — a skipped/failed `down` would
	// orphan live containers + data volumes while we wipe the records that track them.
	if s.runner != nil {
		// The app's compose file when it has one, else the project name alone (deleteDownJob), which refuses a
		// missing run dir that the app's containers mount files from.
		job, jerr := s.deleteDownJob(ctx, slug, "down", "--volumes", "--remove-orphans")
		if jerr != nil {
			return jerr, nil
		}
		if derr := s.runner.Run(ctx, job, func(string) {}); derr != nil {
			return fmt.Errorf("could not stop and remove %q's containers/volumes — nothing was deleted: %w", slug, derr), nil
		}
	}
	return nil, s.removeAppData(ctx, slug)
}

// removeAppData removes everything slug owns but its containers, networks and volumes, once a delete's `down` has
// removed those (teardownApp, handleProvisionDelete): its run dir, git object store, compose directory and deploy
// logs, its edge and L4 routes, every per-app record, and last its identity rows. Each removal is best-effort; the
// errors are those that failed, each naming what it removes.
func (s *Server) removeAppData(ctx context.Context, slug string) []error {
	var errs []error
	add := func(label string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", label, err))
		}
	}

	// On-disk trees, each confined to its owned parent (defense-in-depth).
	runDir := s.appRunDir(slug)
	if confinedUnder(runDir, s.appsRoot()) && filepath.Dir(filepath.Clean(runDir)) == filepath.Clean(s.appsRoot()) {
		add("run dir", os.RemoveAll(runDir))
	}
	gitRoot := filepath.Join(s.cfg.DataDir, "git")
	objDir := s.gitObjectDir(slug)
	if confinedUnder(objDir, gitRoot) && filepath.Dir(filepath.Clean(objDir)) == filepath.Clean(gitRoot) {
		add("git object store", os.RemoveAll(objDir))
	}
	add("compose file", s.removeComposeDir(slug))
	// Intentional: a name the store refuses (a discovered compose project such as my_project) has no deploy
	// logs: only an app's deploys write them.
	if s.deployLogs != nil && deploylog.ValidApp(slug) {
		// The store's errors already begin "deploy logs: ".
		if err := s.deployLogs.RemoveApp(slug); err != nil {
			errs = append(errs, err)
		}
	}

	// Clear the app's public edge + L4 routes and push the change live.
	if s.edgeRoutes != nil {
		add("edge routes", s.edgeRoutes.ReplaceProject(ctx, slug, nil))
		if s.edgeRecon != nil {
			_ = s.edgeRecon.Reconcile(ctx)
		}
	}
	if s.l4Routes != nil {
		add("l4 routes", s.l4Routes.ReplaceProject(ctx, slug, nil))
		if s.l4Reconcile != nil {
			_ = s.l4Reconcile(ctx)
		}
	}

	// Per-app records. Each delete runs on its own (no nested query while a cursor is
	// open — the single-connection pool would self-deadlock).
	if s.setupStore != nil {
		add("setup", s.setupStore.DeleteApp(ctx, slug))
	}
	if s.defStore != nil {
		add("definition", s.defStore.DeleteApp(ctx, slug))
	}
	if s.envStore != nil {
		add("env/secrets", s.envStore.DeleteApp(ctx, slug))
	}
	if s.cfgStore != nil {
		add("config files", s.cfgStore.DeleteApp(ctx, slug))
	}
	add("cert binding registration", s.dropCertBindingRecordsApp(ctx, slug))
	if s.scaling != nil {
		add("scaling", s.scaling.DeleteApp(ctx, slug))
	}
	if s.cronStore != nil {
		add("scheduled tasks", s.cronStore.DeleteApp(ctx, slug))
	}
	if s.selfHeal != nil {
		add("self-healing", s.selfHeal.DeleteApp(ctx, slug))
	}
	if s.opsStore != nil {
		add("ops", s.opsStore.DeleteApp(slug))
	}
	if s.imageScans != nil {
		add("vuln scans", s.imageScans.Delete(ctx, slug))
	}
	if s.imageUpdates != nil {
		add("image updates", s.imageUpdates.Delete(ctx, slug))
	}
	if s.serviceLogs != nil {
		s.serviceLogs.Delete(slug) // in-memory/file store; no error
		s.serviceLogs.Flush()      // persist the deletion NOW — this teardown is meant to erase the app's
		//                            captured output, so a crash before the periodic flush must not leave it
		//                            on disk and searchable after restart.
	}
	if s.alertStore != nil {
		add("alerts", s.alertStore.DeleteApp(ctx, slug))
	}
	if s.apiTokens != nil {
		_, err := s.apiTokens.RevokeAppScoped(ctx, slug)
		add("api tokens", err)
		s.refreshTokenUnion(ctx) // the revoked tokens' ranges leave /api/v1 and the edge now, not at the next refresh
	}
	// Monitor + deploy history (re-created only for LIVE projects, and this one is gone).
	if s.db != nil {
		_, e1 := s.db.ExecContext(ctx, `DELETE FROM apps WHERE project=?`, slug)
		add("monitor apps", e1)
		_, e2 := s.db.ExecContext(ctx, `DELETE FROM container_metrics WHERE project=?`, slug)
		add("monitor metrics", e2)
		_, e3 := s.db.ExecContext(ctx, `DELETE FROM deploys WHERE project=?`, slug)
		add("deploy ledger", e3)
	}
	// The edge request history: stored rows, the minutes not written yet, and requests the edge still
	// attributes to the app for a moment. Then its cached chart responses.
	add("edge request history", s.edgeHistory.DeleteApp(ctx, slug))
	s.svcMetrics.dropApp(slug)
	// The app's false-positive mutes (its accounts' app:<slug> scope). Its incidents and detections
	// stay: they are security records.
	if m, ok := s.incidentSvc.(interface {
		DeleteAppMutes(ctx context.Context, slug string) error
	}); ok {
		add("security mutes", m.DeleteAppMutes(ctx, slug))
	}
	// The app's sign-in baselines (its accounts' learned habits).
	if b, ok := s.incidentSvc.(interface {
		DeleteAppBaselines(ctx context.Context, slug string) error
	}); ok {
		add("security baselines", b.DeleteAppBaselines(ctx, slug))
	}
	// The app's log patterns (its services' learned templates). Intentional: asked of the incident
	// service (the engine), not s.patterns, which is nil while patterns are switched off: what was
	// learned before must still go with the app.
	if p, ok := s.incidentSvc.(interface {
		DeleteAppPatterns(ctx context.Context, slug string) error
	}); ok {
		add("security log patterns", p.DeleteAppPatterns(ctx, slug))
	}

	// Identity rows LAST: while either of these survives, appExists() still finds the
	// app, so an interrupted teardown can be retried to completion.
	if s.gitStore != nil {
		add("git config", s.gitStore.Delete(ctx, slug))
	}
	if s.provStore != nil {
		add("provision registry", s.provStore.Delete(ctx, slug))
	}

	return errs
}
